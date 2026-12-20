package parsers

import (
	"io/fs"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseSharedFileLists reads macOS's LSSharedFileList entries
// (~/Library/Application Support/com.apple.sharedfilelist/*.sfl3, *.sfl4) —
// per-app "recent items", favorites, and recently-used-application lists.
//
// Each file is an NSKeyedArchiver plist whose items carry a "Name" (usually
// the referenced file's name) and a "uuid", plus an opaque CFURLBookmarkData
// blob this parser does not decode (see nsArchivedItems). The list name
// (derived from the filename) and, for per-app recent-document lists, the
// owning bundle ID are recorded alongside each item.
func parseSharedFileLists(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	baseDir := userPath(filesDir, username, "Library", "Application Support", "com.apple.sharedfilelist")

	filepath.WalkDir(baseDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".sfl3" && ext != ".sfl4" {
			return nil
		}

		root, decodeErr := decodePlist(path)
		if decodeErr != nil {
			return nil
		}

		listName := strings.TrimSuffix(d.Name(), ext)
		bundleID := ""
		if filepath.Base(filepath.Dir(path)) == "com.apple.LSSharedFileList.ApplicationRecentDocuments" {
			bundleID = listName
		}

		for _, item := range nsArchivedItemsAny(root) {
			name, _ := item["Name"].(string)
			uuid, _ := item["uuid"].(string)
			bookmark, _ := item["Bookmark"].([]byte)

			// A top-level list (RecentDocuments, FavoriteVolumes, ...) names
			// its entries. A per-application list does not: its only usable
			// field is the bookmark, so requiring Name dropped all of them.
			if name == "" && len(bookmark) == 0 {
				continue
			}

			data := map[string]interface{}{
				"list_name": listName,
				"bundle_id": bundleID,
				"name":      name,
				"uuid":      uuid,
			}
			if len(bookmark) > 0 {
				data["bookmark_size"] = len(bookmark)
				data["bookmark_strings"] = bookmarkStrings(bookmark)
			}

			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "recent_items",
				ArtifactType: "shared_file_list_item",
				Hostname:     hostname,
				Data:         data,
				Metadata:     models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
			})
		}
		return nil
	})
	return artifacts
}

// bookmarkStringsMax caps how much of one bookmark is carried into the row.
// Enough for a deep path and the keys around it; a blob that needs more
// than this is better read from the collected file itself.
const bookmarkStringsMax = 512

// bookmarkStrings lists the readable text inside a CFURLBookmarkData blob,
// separated by " | ".
//
// It deliberately stops short of reconstructing a path. The blob holds the
// path one component at a time -- "Users", "plainbit", "Desktop",
// "예제 Tunnelblick VPN 설정", "config.ovpn" -- and joining those with
// slashes is the obvious next step and the wrong one: that guesses at a
// binary layout nothing here has verified. Tried on the test Mac it
// produced "/Users/plainbit/triagectl-output+/..." for one entry, a
// separator byte read as text, and every one of the seven bookmarks there
// pointed at a file already deleted, so there was nothing left on disk to
// check a reconstruction against.
//
// What the runs are is a fact: these byte sequences decode as UTF-8 and
// occur in this blob. That is enough to recognise an entry and to let the
// report's keyword search reach it, and it claims nothing further. Decoding
// the format properly is worth doing against an independent implementation,
// the way fsevents.go was.
func bookmarkStrings(b []byte) string {
	var out []string
	seen := map[string]bool{}
	total := 0
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		s := string(b[start:end])
		start = -1
		if utf8.RuneCountInString(s) < 3 || !utf8.ValidString(s) || seen[s] {
			return
		}
		seen[s] = true
		total += len(s) + 3
		if total > bookmarkStringsMax {
			return
		}
		out = append(out, s)
	}
	for i, c := range b {
		if c >= 0x20 && c != 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(b))
	return strings.Join(out, " | ")
}
