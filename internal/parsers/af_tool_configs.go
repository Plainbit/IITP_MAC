package parsers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

type afTarget struct {
	toolName string
	category string
	relPath  string // relative to files/Users/<username>/
	walk     bool
	fileType string
}

var afTargets = []afTarget{
	{"Tunnelblick", "network_obfuscation", "Library/Application Support/Tunnelblick/Configurations", true, "config"},
	// TBLogs is where the logs actually are; Logs is the legacy name. Their
	// contents are parsed by parseTunnelblick -- these entries record each
	// file's existence, size and mtime.
	{"Tunnelblick", "network_obfuscation", "Library/Application Support/Tunnelblick/TBLogs", true, "log"},
	{"Tunnelblick", "network_obfuscation", "Library/Application Support/Tunnelblick/Logs", true, "log"},
	{"Tunnelblick", "network_obfuscation", "Library/Preferences/net.tunnelblick.tunnelblick.plist", false, "plist"},
	{"OnyX", "privacy_cleaner", "Library/Preferences/com.titanium.OnyX.plist", false, "plist"},
	{"OnyX", "privacy_cleaner", "Library/Application Support/OnyX", true, "config"},
	{"Permanent Eraser", "secure_delete", "Library/Preferences/com.edenwaith.permanenteraser.plist", false, "plist"},
	{"Permanent Eraser", "secure_delete", "Library/Application Support/Permanent Eraser", true, "config"},
	{"Permanent Eraser", "secure_delete", "Library/Logs/Permanent Eraser", true, "log"},

	// A tool's own log says when it ran and on what, which is the strongest
	// thing its files can carry -- OnyX had none of these collected.
	{"OnyX", "privacy_cleaner", "Library/Logs/OnyX", true, "log"},

	// swiftGuard and SilentEye had NO targets at all, so nothing of theirs was
	// ever collected. Their preference files are globbed because neither
	// bundle ID is known here, and guessing one would silently collect
	// nothing while looking like it worked.
	{"swiftGuard", "antiforensic_guard", "Library/Preferences/*swiftGuard*.plist", false, "plist"},
	{"swiftGuard", "antiforensic_guard", "Library/Preferences/*swiftguard*.plist", false, "plist"},
	{"swiftGuard", "antiforensic_guard", "Library/Application Support/swiftGuard", true, "config"},
	{"swiftGuard", "antiforensic_guard", "Library/Logs/swiftGuard", true, "log"},
	{"SilentEye", "encryption_hiding", "Library/Preferences/*SilentEye*.plist", false, "plist"},
	{"SilentEye", "encryption_hiding", "Library/Preferences/*silenteye*.plist", false, "plist"},
	{"SilentEye", "encryption_hiding", "Library/Application Support/SilentEye", true, "config"},

	// The directory name carries the version, so two of them side by side is
	// the evidence: this Mac holds 8.0.1 and 8.0.3, matching the 8.0.1 bundle
	// found in the Trash.
	{"Tunnelblick", "network_obfuscation", "Library/Caches/com.apple.helpd/Generated/Tunnelblick*", true, "cache"},

	// Collected but unparsed is the same as uncollected from the report's
	// point of view: the collector copied 46 files out of a .tblkSetup export
	// and the database held nothing about any of them, because only paths
	// listed here become artifacts. These mirror the collect targets added
	// alongside them.
	{"Tunnelblick", "network_obfuscation", "Desktop/*.tblkSetup", true, "config"},
	{"Tunnelblick", "network_obfuscation", "Downloads/*.tblkSetup", true, "config"},
	{"Tunnelblick", "network_obfuscation", "Documents/*.tblkSetup", true, "config"},
	{"Tunnelblick", "network_obfuscation", "Desktop/Tunnelblick*.tar.gz", false, "archive"},
	{"Tunnelblick", "network_obfuscation", "Downloads/Tunnelblick*.tar.gz", false, "archive"},
	{"Tunnelblick", "network_obfuscation", "Documents/Tunnelblick*.tar.gz", false, "archive"},
	{"Tunnelblick", "network_obfuscation", "Downloads/*.ovpn", false, "config"},
	{"Tunnelblick", "network_obfuscation", "Desktop/*.ovpn", false, "config"},
	{"Tunnelblick", "network_obfuscation", "Documents/*.ovpn", false, "config"},
}

func parseAFToolConfigs(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)

	// Filenames collected from each tool's own directories, and where each
	// came from. Fed to parseDisplacedToolFiles below: the tool's own files
	// are what define "this tool's file", so nothing is configured twice.
	//
	// Every directory, not the last one seen. Tunnelblick's preferences
	// plist is collected from ~/Library/Preferences and again from inside a
	// .tblkSetup export on the Desktop; keeping only the export made the
	// real plist read as a copy displaced from it, on every collection.
	owned := map[string][]ownedFile{}
	own := func(t afTarget, p string) {
		name, dir := filepath.Base(p), filepath.Dir(p)
		for _, o := range owned[name] {
			if o.dir == dir {
				return
			}
		}
		owned[name] = append(owned[name], ownedFile{t, dir})
	}

	for _, t := range afTargets {
		target := userPath(filesDir, username, filepath.FromSlash(t.relPath))
		// A target may name a pattern, on either branch. Tunnelblick's help
		// cache directory carries the version in its own name ("Tunnelblick
		// Help*8.0.3 (build 6303)"), which is the point -- two of them side by
		// side is what says an upgrade happened.
		for _, absPath := range afTargetMatches(target) {
			if t.walk {
				if _, err := os.Stat(absPath); err != nil {
					// Not-exist is the normal case (the tool isn't installed).
					// Anything else means an anti-forensic tool's config
					// directory was present but unreadable -- precisely the
					// evidence this project exists to surface, so it cannot be
					// dropped on the floor.
					if !os.IsNotExist(err) {
						artifacts = append(artifacts, parseSummary("af_tool_configs", hostname, absPath, 0, 0,
							t.toolName+" 설정 디렉토리에 접근하지 못함: "+err.Error()))
					}
					continue
				}
				// WalkDir, not a single ReadDir level: Tunnelblick's profiles are
				// .tblk BUNDLES, so Configurations holds nothing but directories
				// and skipping those listed every profile as no files at all --
				// while the collector had already copied and hashed the config
				// inside each one. Recursing matches what was collected.
				var unreadable int
				_ = filepath.WalkDir(absPath, func(p string, d os.DirEntry, werr error) error {
					if werr != nil {
						unreadable++
						return nil
					}
					if d.IsDir() {
						return nil
					}
					info, ierr := d.Info()
					if ierr != nil {
						unreadable++
						return nil
					}
					artifacts = append(artifacts, makeAFArtifact(filesDir, hostname, t, p, info, manifest))
					// The TBLogs files arrive through this branch, and they
					// are the whole point -- all six were copied to ~/tmp2 on
					// a verified collection. Registering only the non-walk
					// branch would have left the map without them.
					own(t, p)
					return nil
				})
				if unreadable > 0 {
					artifacts = append(artifacts, parseSummary("af_tool_configs", hostname, absPath, 0, unreadable,
						fmt.Sprintf("%s 설정 트리에서 %d개 항목을 읽지 못함", t.toolName, unreadable)))
				}
				continue
			}
			info, err := os.Stat(absPath)
			if err != nil {
				continue
			}
			artifacts = append(artifacts, makeAFArtifact(filesDir, hostname, t, absPath, info, manifest))
			own(t, absPath)
		}
	}
	return append(artifacts, parseDisplacedToolFiles(filesDir, hostname, owned, manifest)...)
}

// ownedFile remembers which target collected a filename and from where, so a
// copy of it somewhere else can be told apart from the original.
type ownedFile struct {
	target afTarget
	dir    string
}

// afToolOwnsName reports whether a filename identifies the tool, which is
// what separates a copy of the tool's file from a file that merely sat in a
// directory belonging to it.
//
// Words shorter than four characters are ignored, so a tool named for a
// service ("VPN Gate") cannot claim every filename containing "vpn".
func afToolOwnsName(base, tool string) bool {
	b := strings.ToLower(base)
	for _, word := range strings.Fields(strings.ToLower(tool)) {
		if len(word) >= 4 && strings.Contains(b, word) {
			return true
		}
	}
	return false
}

// parseDisplacedToolFiles reports a tool's own files that the collector found
// outside the tool's directories -- copies made to a path of someone's
// choosing, which no fixed target list can name.
//
// The collector's displaced-file search already copied them into files/, so
// this only has to walk that tree, which is around 9,000 entries. The DB is
// built entirely from parsers reading files/, so without this the copies
// would sit on disk and appear nowhere in the report.
func parseDisplacedToolFiles(filesDir, hostname string, owned map[string][]ownedFile, manifest FileManifest) []models.Artifact {
	if len(owned) == 0 {
		return nil
	}
	var artifacts []models.Artifact
	_ = filepath.WalkDir(filesDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		homes := owned[d.Name()]
		if len(homes) == 0 {
			return nil // not a tool file
		}
		o, isHome := nearestHome(filepath.Dir(p), homes)
		if isHome {
			return nil // the original itself
		}
		// Collecting a directory does not make everything inside it the
		// tool's file. A .tblkSetup export carries an entire easy-rsa
		// toolkit, and treating COPYING, README and build-ca as Tunnelblick's
		// files matched a few hundred unrelated copies.
		if !afToolOwnsName(d.Name(), o.target.toolName) {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		a := makeAFArtifact(filesDir, hostname, o.target, p, info, manifest)
		// Its own type, so a copy is never read as the tool's own file in
		// its own place: af_tool_config is where the tool keeps its files,
		// and this is a copy found somewhere else.
		a.ArtifactType = "af_tool_file_displaced"
		a.Data["displaced_from"] = originalPath(filesDir, o.dir)
		a.Data["file_type"] = "displaced"
		artifacts = append(artifacts, a)
		return nil
	})
	return artifacts
}

// nearestHome picks which of a file's homes a copy found in dir was taken
// from, and reports whether dir is one of those homes itself.
//
// A copy keeps the layout it was copied from, so the home sharing the most
// trailing path components wins: a copy under .../wharf/ingest/3135174/
// Users/plainbit came from the export that also ends in Users/plainbit, not
// from ~/Library/Preferences. When the path says nothing, the earlier home
// wins, and afTargets lists a tool's own locations before the exports that
// copy them.
func nearestHome(dir string, homes []ownedFile) (ownedFile, bool) {
	best, bestN := homes[0], -1
	for _, h := range homes {
		if h.dir == dir {
			return h, true
		}
		if n := sharedTail(dir, h.dir); n > bestN {
			best, bestN = h, n
		}
	}
	return best, false
}

// sharedTail counts the trailing path components two directories share.
func sharedTail(a, b string) int {
	as := strings.Split(filepath.ToSlash(a), "/")
	bs := strings.Split(filepath.ToSlash(b), "/")
	n := 0
	for n < len(as) && n < len(bs) && as[len(as)-1-n] == bs[len(bs)-1-n] {
		n++
	}
	return n
}

// afTargetMatches resolves one target path, which may be a glob pattern.
// A plain path is returned as-is so a name containing no metacharacter never
// pays for a directory read.
func afTargetMatches(path string) []string {
	if !strings.ContainsAny(path, "*?[") {
		return []string{path}
	}
	matches, err := filepath.Glob(path)
	if err != nil {
		return nil
	}
	return matches
}

func makeAFArtifact(filesDir, hostname string, t afTarget, path string, info os.FileInfo, manifest FileManifest) models.Artifact {
	origPath := originalPath(filesDir, path)
	modTime, _ := fileTimes(manifest, filesDir, path, info)
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "af_tool_configs",
		ArtifactType: "af_tool_config",
		Hostname:     hostname,
		// tool_file, not tool_executed. These rows record that one of the
		// tool's own files exists, with its size and mtime -- a preferences
		// plist, a profile, a log file. That is not an execution record, and
		// the evidence-class rules class the type install_config, so the old tag
		// contradicted its own class and made the report badge read "실행".
		// Where a log's CONTENTS do prove the app ran, that is a separate
		// artifact (parseTunnelblick emits tunnelblick_session), so tagging
		// the file itself as execution also counted the same act twice.
		Tags:         []string{"antiforensic:tool_file", "antiforensic"},
		Data: map[string]interface{}{
			"af_tool_name":     t.toolName,
			"af_tool_category": t.category,
			"file_type":        t.fileType,
			"path":             origPath,
			"name":             info.Name(),
			"size":             info.Size(),
			"mod_time":         modTime.Format(time.RFC3339),
		},
		Metadata: models.ArtifactMetadata{
			Success:     true,
			SourcePath:  path,
			CollectedAt: nowStr(),
		},
	}
}
