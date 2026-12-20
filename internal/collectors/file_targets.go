package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/plonxyz/triagectl/internal/filecopy"
	"github.com/plonxyz/triagectl/internal/models"
)

// TargetFilter, when non-nil, restricts collection to the target IDs whose key
// is true. Nil means collect every target (default). Set by the CLI/GUI before
// collecting to honor a user's per-target selection.
var TargetFilter map[string]bool

func targetSelected(id string) bool {
	return TargetFilter == nil || TargetFilter[id]
}

// FileTargetsOutputDir is the collection directory; set by collect.go / app.go
// before collecting. Sources are copied into <dir>/files/ as they are found.
var FileTargetsOutputDir = ""

// OnFileCopyStart, when set by collect.go / app.go, is called with each
// source path right before it's copied -- so a long file_targets pass
// (thousands of files across dozens of directory targets, some individually
// large now that CopyOne has no size cap) shows more than a static "Running:
// file_targets" for its whole duration. Nil is a valid no-op default.
var OnFileCopyStart func(path string)

var (
	copyMu      sync.Mutex
	copyResults []filecopy.Result
	copiedSrc   map[string]bool
)

// ResetFileCopyResults clears the results of a previous run. Call before each
// collection (the GUI can collect repeatedly in one process).
func ResetFileCopyResults() {
	copyMu.Lock()
	defer copyMu.Unlock()
	copyResults = nil
	copiedSrc = make(map[string]bool)
}

// FileCopyResults returns the copy outcomes recorded during the last run. Safe
// to call once collection has finished.
func FileCopyResults() []filecopy.Result {
	copyMu.Lock()
	defer copyMu.Unlock()
	out := make([]filecopy.Result, len(copyResults))
	copy(out, copyResults)
	return out
}

// copyOnce copies a source the first time it is seen, so a file matched by two
// targets is not copied twice. Returns the SHA-256 when this call did the copy.
func copyOnce(target CollectionTarget, path string) string {
	if FileTargetsOutputDir == "" {
		return ""
	}

	copyMu.Lock()
	if copiedSrc == nil {
		copiedSrc = make(map[string]bool)
	}
	if copiedSrc[path] {
		copyMu.Unlock()
		return ""
	}
	copiedSrc[path] = true
	copyMu.Unlock()

	if OnFileCopyStart != nil {
		OnFileCopyStart(path)
	}

	res := filecopy.CopyOne(path, FileTargetsOutputDir)

	copyMu.Lock()
	copyResults = append(copyResults, res)
	copyMu.Unlock()

	return res.SHA256
}

// FileTargetsCollector collects files defined in collection_targets.json.
// It replaces all individual file-based collectors.
type FileTargetsCollector struct{}

func (c *FileTargetsCollector) ID() string          { return "file_targets" }
func (c *FileTargetsCollector) Name() string        { return "File Targets (JSON-driven)" }
func (c *FileTargetsCollector) Description() string { return "Collects files defined in configs/collection_targets.json" }
func (c *FileTargetsCollector) RequiresRoot() bool  { return true }

func (c *FileTargetsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	hostname, _ := os.Hostname()
	homeDir, _ := os.UserHomeDir()
	homeDirs := userHomeDirs(homeDir)

	targets, err := LoadTargets()
	if err != nil {
		return nil, err
	}

	var artifacts []models.Artifact
	// Filenames copied from a tool's own directories, and where each came
	// from. Fed to the displaced-file search below: a tool's collected files
	// are what define "this tool's file", so nothing is configured twice.
	toolFiles := map[string]string{}

	for _, target := range targets.Targets {
		if ctx.Err() != nil {
			break
		}
		if !targetSelected(target.ID) {
			continue
		}
		for _, rawPath := range target.Paths {
			for _, path := range expandPaths(rawPath, homeDirs) {
				// copyNow: copy each source the instant it is discovered, so
				// a volatile file cannot rotate away before we reach it.
				arts := collectTarget(ctx, target, path, hostname, true)
				artifacts = append(artifacts, arts...)

				if target.Collector == "af_tool_configs" {
					for _, a := range arts {
						src := a.Metadata.SourcePath
						if src == "" {
							continue
						}
						// Only names that identify the tool. A .tblkSetup
						// export carries an entire easy-rsa toolkit, and
						// searching the disk for "README" and "build-ca"
						// would match a few hundred unrelated files.
						if afFileNamesTool(filepath.Base(src), target.ID) {
							toolFiles[filepath.Base(src)] = filepath.Dir(src)
						}
					}
				}
			}
		}
	}

	artifacts = append(artifacts, collectDisplacedToolFiles(ctx, hostname, homeDirs, toolFiles)...)
	return artifacts, nil
}

// afFileNamesTool reports whether a filename identifies the tool whose target
// collected it. The target ID carries the tool name ("tunnelblick_plist",
// "onyx_logs"), so its first underscore-separated word is the tool.
//
// Words shorter than four characters are ignored, so a target named for a
// service like "vpn_profiles" cannot claim every filename containing "vpn".
func afFileNamesTool(base, targetID string) bool {
	word := targetID
	if i := strings.IndexByte(word, '_'); i > 0 {
		word = word[:i]
	}
	if len(word) < 4 {
		return false
	}
	return strings.Contains(strings.ToLower(base), strings.ToLower(word))
}

// collectTarget resolves a target path to artifacts. When copyNow is true each
// resolved source is copied immediately; when false the target is only
// enumerated (used by InspectTargets for the post-collection verification).
func collectTarget(ctx context.Context, target CollectionTarget, path, hostname string, copyNow bool) []models.Artifact {
	switch target.PathType {
	case "db":
		return collectDB(target, path, hostname, copyNow)
	case "dir":
		// A dir target may name a pattern, the same way a db target may.
		// Tunnelblick writes its settings export to a directory whose name
		// carries a timestamp ("Tunnelblick 설정 2026-08-20 13.16.07.396044
		// .tblkSetup"), so a glob is the only way to name it -- and a "glob"
		// target cannot take its place, because that one skips directories by
		// design (it copies bare files).
		if strings.ContainsAny(path, "*?[") {
			matches, err := filepath.Glob(path)
			if err != nil {
				return nil
			}
			var arts []models.Artifact
			for _, m := range matches {
				if info, err := os.Stat(m); err == nil && info.IsDir() {
					arts = append(arts, collectDir(ctx, target, m, hostname, copyNow)...)
				}
			}
			return arts
		}
		return collectDir(ctx, target, path, hostname, copyNow)
	case "glob":
		return collectGlob(target, path, hostname, copyNow)
	default: // "file"
		return collectFile(target, path, hostname, copyNow)
	}
}

func collectFile(target CollectionTarget, path, hostname string, copyNow bool) []models.Artifact {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	return []models.Artifact{fileRefArtifact(target, path, hostname, copyNow)}
}

func collectDB(target CollectionTarget, path, hostname string, copyNow bool) []models.Artifact {
	// A db target may name a pattern: Chrome keeps one History per profile
	// directory and the profile names are arbitrary. Expanding here rather
	// than switching the target to "glob" keeps dbWithCompanions, so each
	// match still brings its -wal/-shm along -- a glob target copies the bare
	// file, and the uncheckpointed tail of a live DB is exactly the most
	// recent activity.
	paths := []string{path}
	if strings.ContainsAny(path, "*?[") {
		matches, err := filepath.Glob(path)
		if err != nil || len(matches) == 0 {
			return nil
		}
		paths = matches
	}

	var arts []models.Artifact
	for _, base := range paths {
		info, err := os.Stat(base)
		if err != nil || info.IsDir() {
			continue
		}
		for _, p := range dbWithCompanions(base) {
			arts = append(arts, fileRefArtifact(target, p, hostname, copyNow))
		}
	}
	return arts
}

func collectGlob(target CollectionTarget, pattern, hostname string, copyNow bool) []models.Artifact {
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return nil
	}
	var arts []models.Artifact
	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil || info.IsDir() {
			continue
		}
		arts = append(arts, fileRefArtifact(target, match, hostname, copyNow))
	}
	return arts
}

func collectDir(ctx context.Context, target CollectionTarget, dirPath, hostname string, copyNow bool) []models.Artifact {
	// Optional extension allow-list (e.g. plist-only) to avoid pulling an entire
	// container (caches, binary blobs) when only config/state files matter.
	var exts map[string]bool
	if len(target.Extensions) > 0 {
		exts = make(map[string]bool, len(target.Extensions))
		for _, e := range target.Extensions {
			exts[strings.ToLower(strings.TrimPrefix(e, "."))] = true
		}
	}

	var arts []models.Artifact
	filepath.WalkDir(dirPath, func(path string, d os.DirEntry, err error) error {
		// Honor cancellation so a per-target timeout (or a stuck/dead mount)
		// aborts the walk instead of hanging. Returning the ctx error stops
		// WalkDir; the partial result is still returned and the post-collection
		// verification pass records whatever was left uncollected.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			// A collection output root -- this run's or an earlier one --
			// is walked around rather than into. dirPath itself is never
			// skipped: if someone points a target at a collection on
			// purpose, that is their call to make.
			if path != dirPath && isCollectionOutput(path) {
				arts = append(arts, skippedOutputArtifact(target.Collector, path, hostname))
				return filepath.SkipDir
			}
			return nil
		}
		if exts != nil {
			ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))
			if !exts[ext] {
				return nil
			}
		}
		arts = append(arts, fileRefArtifact(target, path, hostname, copyNow))
		return nil
	})
	return arts
}

func fileRefArtifact(target CollectionTarget, path, hostname string, copyNow bool) models.Artifact {
	var hash string
	if copyNow {
		hash = copyOnce(target, path)
	}
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  target.Collector,
		ArtifactType: "file_ref",
		Hostname:     hostname,
		Metadata: models.ArtifactMetadata{
			Success:      true,
			RequiresRoot: target.Permission == "root" || target.Permission == "root_fda",
			SourcePath:   path,
			FileHash:     hash,
			CollectedAt:  time.Now().Format(time.RFC3339),
		},
	}
}

// expandPaths resolves one configured path to every location it names. A
// "~/" target expands to ONE PATH PER USER HOME on the machine, not just the
// home of whoever is running the tool.
//
// 38 of the 61 configured target paths start with "~/" -- Safari and Chrome
// history, Mail, keychains, TCC grants, shell history, SSH keys, quarantine
// events. Expanding them against a single os.UserHomeDir() meant that on a
// Mac with more than one account, every other account's evidence was never
// copied at all: not collected, not parsed, and not reported as missing,
// because the verification pass re-enumerated through the same single-home
// expansion. Running under sudo made it worse -- $HOME can resolve to
// /var/root, so the target user's own home could be skipped entirely.
func expandPaths(path string, homeDirs []string) []string {
	if !strings.HasPrefix(path, "~/") {
		return []string{path}
	}
	out := make([]string, 0, len(homeDirs))
	for _, home := range homeDirs {
		out = append(out, filepath.Join(home, path[2:]))
	}
	return out
}

// userHomeDirs lists every home directory a "~/" target should expand to:
// every account under /Users, plus the home of the running user when that
// isn't one of them (a sudo'd run's /var/root, or a non-standard home), so
// this can only ever collect a superset of what the old single-home
// behavior did. "Shared" and dot-entries are not accounts.
//
// Falls back to just runningHome if /Users can't be read, rather than
// returning nothing and silently collecting no user data at all.
func userHomeDirs(runningHome string) []string {
	seen := map[string]bool{}
	var homes []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		homes = append(homes, p)
	}

	entries, err := os.ReadDir("/Users")
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || name == "Shared" || strings.HasPrefix(name, ".") {
				continue
			}
			add(filepath.Join("/Users", name))
		}
	}
	add(runningHome)
	return homes
}
