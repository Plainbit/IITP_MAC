package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseRootSavedState enumerates <bundleID>.savedState bundles under
// /private/var/root/Library/Saved Application State -- root running a GUI
// app at all is unusual and notable on its own. windows.plist inside each
// bundle is an NSKeyedArchiver-encoded window-geometry blob with little
// forensic value beyond "this app ran as root at this time", so this
// records bundle identity and timing only, not its contents.
func parseRootSavedState(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	dir := filepath.Join(filesDir, "private", "var", "root", "Library", "Saved Application State")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".savedState") {
			continue
		}
		bundlePath := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}

		// The bundle directory itself has no manifest entry (only the
		// individual files inside it were copied) and its own mtime under
		// filesDir is just "when we copied it" -- the most recent real
		// mtime among its contents, via the manifest, is what actually
		// answers "when was this saved-state bundle last touched".
		fileCount := 0
		var totalSize int64
		var lastMod time.Time
		if inner, err := os.ReadDir(bundlePath); err == nil {
			for _, f := range inner {
				fi, err := f.Info()
				if err != nil {
					continue
				}
				fileCount++
				totalSize += fi.Size()
				if t, _ := fileTimes(manifest, filesDir, filepath.Join(bundlePath, f.Name()), fi); t.After(lastMod) {
					lastMod = t
				}
			}
		}
		if lastMod.IsZero() {
			// No inner file yielded a usable time (empty bundle, or none
			// had a manifest entry) -- fall back to the bundle directory's
			// own mtime, same as before this fix.
			lastMod = info.ModTime()
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "saved_state",
			ArtifactType: "root_saved_state",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"bundle_id":  strings.TrimSuffix(e.Name(), ".savedState"),
				"mod_time":   lastMod.Format(time.RFC3339),
				"file_count": fileCount,
				"total_size": totalSize,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: bundlePath, CollectedAt: nowStr()},
		})
	}
	return artifacts
}
