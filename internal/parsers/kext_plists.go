package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseKextPlists reads each kernel extension bundle's Info.plist under
// /Library/Extensions/*.kext, recording identity/version -- third-party
// kexts here are a classic (if now-deprecated on Apple Silicon) persistence
// and rootkit vector.
func parseKextPlists(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	extDir := filepath.Join(filesDir, "Library", "Extensions")
	entries, err := os.ReadDir(extDir)
	if err != nil {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".kext") {
			continue
		}
		plistPath := filepath.Join(extDir, e.Name(), "Contents", "Info.plist")
		root, decodeErr := decodePlist(plistPath)
		if decodeErr != nil {
			continue
		}
		m, ok := root.(map[string]interface{})
		if !ok {
			continue
		}

		var modTime *time.Time
		if info, err := os.Stat(plistPath); err == nil {
			t, _ := fileTimes(manifest, filesDir, plistPath, info)
			modTime = &t
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "kernel_extensions",
			ArtifactType: "kext_bundle",
			Hostname:     hostname,
			EventTime:    modTime,
			Data: map[string]interface{}{
				"bundle_name": e.Name(),
				"identifier":  m["CFBundleIdentifier"],
				"version":     m["CFBundleVersion"],
				"executable":  m["CFBundleExecutable"],
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: plistPath, CollectedAt: nowStr()},
		})
	}
	return artifacts
}
