package parsers

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parsePrebootPlists reads plist files under /System/Volumes/Preboot
// (per-volume UUID directories holding FileVault/recovery configuration).
// Stores the full decoded plist rather than hardcoding key names, since
// content varies by volume/UUID and macOS version.
func parsePrebootPlists(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	dir := filepath.Join(filesDir, "System", "Volumes", "Preboot")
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
			CollectorID:  "system_config",
			ArtifactType: "preboot_plist",
			Hostname:     hostname,
			EventTime:    modTime,
			Data: map[string]interface{}{
				"rel_path": filepath.ToSlash(rel),
				"content":  content,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		return nil
	})
	return artifacts
}
