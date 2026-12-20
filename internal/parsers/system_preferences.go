package parsers

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// systemPreferenceDirs are walked by parseSystemPreferences, each backing a
// distinct collection target (library_preferences, coreservices_plists,
// data_volume_preferences) that all get the same treatment.
var systemPreferenceDirs = []string{
	"Library/Preferences",
	"System/Library/CoreServices",
	"System/Volumes/Data/Library/Preferences",
}

// parseSystemPreferences mirrors user_preferences.go for system-wide plist
// domains: one artifact per plist, decoding its full content rather than
// hardcoding per-domain schema (hundreds of arbitrary domains, each with its
// own structure).
func parseSystemPreferences(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	manifest := loadFileManifest(filesDir)
	for _, rel := range systemPreferenceDirs {
		dir := filepath.Join(filesDir, filepath.FromSlash(rel))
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

			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "system_preferences",
				ArtifactType: "system_preference_domain",
				Hostname:     hostname,
				EventTime:    modTime,
				Data: map[string]interface{}{
					"domain":      strings.TrimSuffix(d.Name(), ".plist"),
					"source_dir":  rel,
					"preferences": content,
				},
				Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
			})
			return nil
		})
	}
	return artifacts
}
