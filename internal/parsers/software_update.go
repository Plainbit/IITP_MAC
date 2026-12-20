package parsers

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseSoftwareUpdateDB reads plist files under /private/var/db/softwareupdate
// -- Apple's software update history/state tracking. Stores the full decoded
// plist rather than hardcoding key names, since the schema isn't stable
// public API and differs across macOS versions.
func parseSoftwareUpdateDB(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	dir := filepath.Join(filesDir, "private", "var", "db", "softwareupdate")
	manifest := loadFileManifest(filesDir)

	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.ToLower(filepath.Ext(path)) != ".plist" {
			return nil
		}
		root, decodeErr := decodePlist(path)
		if decodeErr != nil {
			return nil
		}
		content, ok := root.(map[string]interface{})
		if !ok {
			return nil
		}

		var modTime *time.Time
		if info, err := os.Stat(path); err == nil {
			t, _ := fileTimes(manifest, filesDir, path, info)
			modTime = &t
		}

		rel, _ := filepath.Rel(dir, path)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "software_update",
			ArtifactType: "software_update_record",
			Hostname:     hostname,
			EventTime:    modTime,
			Data: map[string]interface{}{
				"name":    strings.TrimSuffix(d.Name(), filepath.Ext(d.Name())),
				"rel_path": filepath.ToSlash(rel),
				"record":  content,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		return nil
	})
	return artifacts
}
