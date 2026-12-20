package collectors

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// CollectionMarker is the file every collection output root carries so that a
// walk can recognise one and step around it.
//
// Without it a run collects its own output while writing it. One test Mac
// held <run>/files/Users/plainbit/Desktop/<same run>/artifacts.db, and a
// later run swallowed that whole tree in turn, three levels deep. The copies
// are not harmless noise: a collection output contains the anti-forensic
// tool bundles themselves and the previous run's findings in plain text
// (artifacts.csv carries af_tool_name and af_tool_category), so the next run
// ends up reading its own verdicts back as fresh evidence. On that Mac the
// output sat on the Desktop, which iCloud Drive syncs, and 6,206 iCloud
// records are now copies of it -- every "Permanent Eraser" record in iCloud
// came from our own output, not from the user.
const CollectionMarker = ".triagectl-collection"

// legacyOutputDirRe matches the directory name collect.go builds for an
// output root, "<hostname>-20060102-150405". Collections made before the
// marker existed carry no marker, so they are recognised by that name
// together with the two things every output root has.
var legacyOutputDirRe = regexp.MustCompile(`-\d{8}-\d{6}$`)

// WriteCollectionMarker marks dir as a collection output root. Call it once,
// before collecting starts, so the walks that follow already see it.
func WriteCollectionMarker(dir string) error {
	body := fmt.Sprintf("triagectl collection output\nstarted: %s\n",
		time.Now().Format(time.RFC3339))
	return os.WriteFile(filepath.Join(dir, CollectionMarker), []byte(body), 0644)
}

// SelfGuardOffSentinel turns the skip off when this file exists.
//
// An absolute path, not something under the home directory, because the GUI
// reaches root by relaunching itself through
// AuthorizationExecuteWithPrivileges (auth_darwin.c). That runs as root, so
// os.UserHomeDir() in the collecting process is /var/root rather than the
// operator's home, and the environment of the process that asked for
// elevation is not carried across either -- a GUI app launched from Finder
// never had the shell's variables to begin with. A fixed path both
// processes can see is the only switch that survives the relaunch.
const SelfGuardOffSentinel = "/tmp/triagectl-self-guard-off"

// SelfGuardEnabled reports whether this run walks around collection outputs.
// TRIAGECTL_SELF_GUARD=off turns the skip off for a CLI run; the sentinel
// file above does the same for the GUI, which cannot see the variable.
//
// It exists because the skip has never been measured. The parse-time filter
// that does the same job for fs_event has been (parsers/fsevents.go: 15,773
// keyword matches on one machine, all of them paths through past collection
// output, dropping to 0 with the exclusion applied), but the collection-time
// skip postdates the only collection that could have served as a baseline,
// so there is no before/after pair for it. The one way to get one is to
// produce an un-guarded run deliberately and diff the two.
//
// A collection made with it off is contaminated on purpose: the
// displaced-file search will walk into this tool's own past outputs and
// report the copies it finds there as the tools' files turning up outside
// their own directories. It is a measurement, not evidence, and it should
// not be filed as one.
func SelfGuardEnabled() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TRIAGECTL_SELF_GUARD")), "off") {
		return false
	}
	if _, err := os.Stat(SelfGuardOffSentinel); err == nil {
		return false
	}
	return true
}

// isCollectionOutput reports whether dir is a collection output root -- this
// run's or an earlier one left on the machine.
func isCollectionOutput(dir string) bool {
	if !SelfGuardEnabled() {
		return false
	}
	if _, err := os.Lstat(filepath.Join(dir, CollectionMarker)); err == nil {
		return true
	}
	if !legacyOutputDirRe.MatchString(filepath.Base(dir)) {
		return false
	}
	if fi, err := os.Stat(filepath.Join(dir, "files")); err != nil || !fi.IsDir() {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "artifacts.db"))
	return err == nil
}

// cloudDocsDir is the iCloud Drive container, the same path the
// iclouddrive_files target collects.
const cloudDocsDir = "Library/Mobile Documents/com~apple~CloudDocs"

// syncedHomeDirs are the folders macOS moves into the iCloud Drive container
// when "Desktop & Documents Folders" is switched on. The switch is not
// readable from the folders themselves, but the move is: with it on, the
// container holds a Desktop/ (and Documents/) of its own. On the test Mac
// those two held 51,620 and 18 of the synced items.
var syncedHomeDirs = []string{"Desktop", "Documents"}

// SyncedOutputWarning reports why a collection written to dir would be
// uploaded to iCloud, or "" when it would not.
//
// This is a separate problem from collecting our own output, and the marker
// does not help with it: the collection holds mail, keychain and browser
// evidence copied off the Mac, and writing it into a synced folder sends all
// of that to the examiner's own iCloud account. On the test Mac the output
// went to ~/Desktop, and 6,206 iCloud records are copies of it.
func SyncedOutputWarning(dir string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	// Resolved, because the synced folders are reached through a link.
	real := dir
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		real = r
	}
	if isUnder(real, filepath.Join(home, cloudDocsDir)) {
		return "iCloud Drive 폴더 안"
	}
	for _, name := range syncedHomeDirs {
		if !isUnder(real, filepath.Join(home, name)) && !isUnder(dir, filepath.Join(home, name)) {
			continue
		}
		if fi, err := os.Stat(filepath.Join(home, cloudDocsDir, name)); err == nil && fi.IsDir() {
			return "~/" + name + " 는 iCloud Drive 와 동기화되고 있음"
		}
	}
	return ""
}

func isUnder(path, base string) bool {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// CollectionSettings records the settings this run actually used, so the
// collection says what it did instead of leaving it to be worked out
// afterwards.
//
// The skip state could only be inferred from whether
// collection_output_skipped had any rows, and that conflates "the skip was
// switched off" with "there was nothing to skip" -- so a run meant to
// measure the skip, which silently kept it on, looked exactly like a normal
// one. That happened: the sentinel was created a week before the run and
// /tmp had been cleared in between, and the only way to notice was that 11
// skip rows turned up where 0 were expected.
//
// The cloud-sync verdict is here for the same reason. It was only ever a
// line in the console or the GUI log, which scrolls away and is gone from
// the collection entirely.
func CollectionSettings(hostname, collectionDir string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "collection_settings",
		ArtifactType: "collection_settings",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"self_guard":          SelfGuardEnabled(),
			"self_guard_sentinel": SelfGuardOffSentinel,
			"output_dir":          collectionDir,
			"output_cloud_synced": SyncedOutputWarning(collectionDir),
		},
		Metadata: models.ArtifactMetadata{
			Success:     true,
			CollectedAt: time.Now().Format(time.RFC3339),
		},
	}
}

// searchTruncatedArtifact records a search root that was not walked to the
// end. The displaced-file search used to stop at a fixed depth, which was at
// least deterministic and written down; now that it walks in full, the only
// thing that can cut it short is the collection timeout, and that is
// nondeterministic. Returning fewer rows without saying so would be the
// worse trade -- an examiner would read a short list as "nothing there".
func searchTruncatedArtifact(collector, root, hostname, reason string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  collector,
		ArtifactType: "search_truncated",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"root":   root,
			"reason": reason,
			"search": "도구 파일 변위 탐색",
		},
		Metadata: models.ArtifactMetadata{
			Success:      false,
			ErrorMessage: "이 경로는 끝까지 탐색하지 못했습니다: " + reason,
			SourcePath:   root,
			CollectedAt:  time.Now().Format(time.RFC3339),
		},
	}
}

// skippedOutputArtifact records a subtree deliberately left out, so that
// "we walked around this" is never indistinguishable from "this was never
// there" -- the same reason parsers emit a parse_summary.
func skippedOutputArtifact(collector, path, hostname string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  collector,
		ArtifactType: "collection_output_skipped",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"path":   path,
			"reason": "triagectl 수집 산출물. 수집하면 이전 실행의 판정 결과가 다음 실행의 증거가 된다",
		},
		Metadata: models.ArtifactMetadata{
			Success:     true,
			SourcePath:  path,
			CollectedAt: time.Now().Format(time.RFC3339),
		},
	}
}
