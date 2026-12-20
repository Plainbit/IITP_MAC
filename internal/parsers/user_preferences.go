package parsers

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseUserPreferences reads every plist under ~/Library/Preferences
// (including ByHost/) — one artifact per file, decoding its full content
// rather than hardcoding per-domain schema knowledge, since each of the
// hundreds of preference domains has its own arbitrary structure. The
// filename (minus .plist) is the preference domain / bundle ID.
func parseUserPreferences(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	prefsDir := userPath(filesDir, username, "Library", "Preferences")
	manifest := loadFileManifest(filesDir)

	filepath.WalkDir(prefsDir, func(path string, d fs.DirEntry, err error) error {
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

		domain := strings.TrimSuffix(d.Name(), ".plist")
		byHost := filepath.Base(filepath.Dir(path)) == "ByHost"

		var modTime *time.Time
		if info, err := os.Stat(path); err == nil {
			t, _ := fileTimes(manifest, filesDir, path, info)
			modTime = &t
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "user_preferences",
			ArtifactType: "user_preference_domain",
			Hostname:     hostname,
			EventTime:    modTime,
			Data: map[string]interface{}{
				"domain":      domain,
				"by_host":     byHost,
				"preferences": content,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		return nil
	})
	return artifacts
}
