package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseEtcCommon reads /private/etc/*.common -- legacy NetInfo-era shared
// config files -- as plain text. Format varies per file, so content is
// stored as-is rather than parsed into fields.
func parseEtcCommon(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	dir := filepath.Join(filesDir, "private", "etc")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".common") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		modTime, _ := fileTimes(manifest, filesDir, path, info)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "system_config",
			ArtifactType: "etc_common_file",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"name":     e.Name(),
				"content":  string(content),
				"mod_time": modTime.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

// parseEtcLocaltime records metadata for /private/etc/localtime -- a symlink
// macOS resolves to a TZif zoneinfo file under /var/db/timezone/zoneinfo/.
// The zone name (e.g. "Asia/Seoul") lives in the symlink's target path, but
// filecopy.CopyOne opens it through os.Stat/os.Open, which follow the
// symlink and copy the resolved TZif binary content -- the original link
// target isn't preserved anywhere in the collected tree, so this can only
// report that the file exists and its size/mod time, not the zone name.
// system_timezone (from the separate `readlink /etc/localtime` live
// command) is the artifact that actually answers "which timezone".
func parseEtcLocaltime(filesDir, hostname string) []models.Artifact {
	path := filepath.Join(filesDir, "private", "etc", "localtime")
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil
	}
	modTime, _ := fileTimes(loadFileManifest(filesDir), filesDir, path, info)
	return []models.Artifact{{
		Timestamp:    time.Now(),
		CollectorID:  "system_config",
		ArtifactType: "etc_localtime_file",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"size":     info.Size(),
			"mod_time": modTime.Format(time.RFC3339),
		},
		Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
	}}
}
