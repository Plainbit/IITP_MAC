package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseDHCPLeases reads plist lease files under
// /private/var/db/dhcpclient/leases -- one per network interface, recording
// what DHCP handed out (IP, router, lease window). Stores the full decoded
// plist rather than hardcoding key names, since the exact schema isn't
// stable public API.
func parseDHCPLeases(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	dir := filepath.Join(filesDir, "private", "var", "db", "dhcpclient", "leases")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		root, decodeErr := decodePlist(path)
		if decodeErr != nil {
			continue
		}
		content, ok := root.(map[string]interface{})
		if !ok {
			continue
		}

		var modTime *time.Time
		if info, err := os.Stat(path); err == nil {
			t, _ := fileTimes(manifest, filesDir, path, info)
			modTime = &t
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "network_config",
			ArtifactType: "dhcp_lease",
			Hostname:     hostname,
			EventTime:    modTime,
			Data: map[string]interface{}{
				"interface": strings.TrimSuffix(e.Name(), filepath.Ext(e.Name())),
				"lease":     content,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}
