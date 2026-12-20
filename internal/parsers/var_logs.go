package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseVarLogs records metadata (not full content) for /private/var/log/*.log.
// These files can be large and their line formats vary per subsystem with no
// single schema to parse; the raw files are already collected in full for
// manual review, so this just indexes what exists and when it was last
// written, rather than inflating artifacts.db with unbounded log text.
func parseVarLogs(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	dir := filepath.Join(filesDir, "private", "var", "log")
	matches, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		modTime, _ := fileTimes(manifest, filesDir, path, info)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "system_logs",
			ArtifactType: "var_log_file",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"name":     info.Name(),
				"size":     info.Size(),
				"mod_time": modTime.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

// parseVarLogContents applies parseSyslogStyleFile to every
// /private/var/log/*.log file except install.log (which has its own
// dedicated parser/table above), each into its own table named after the
// file -- e.g. wifi.log becomes var_log_wifi. These are written through the
// same syslogd/asl mechanism install.log is, so the same BSD/ISO line
// parsing applies; a line neither recognizes still keeps its raw text via
// parseSyslogStyleFile, never a fabricated field.
func parseVarLogContents(filesDir, hostname string) []models.Artifact {
	dir := filepath.Join(filesDir, "private", "var", "log")
	matches, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil {
		return nil
	}
	var artifacts []models.Artifact
	for _, path := range matches {
		name := filepath.Base(path)
		if name == "install.log" {
			continue
		}
		artifacts = append(artifacts, parseSyslogStyleFile(filesDir, path, "system_logs", varLogArtifactType(name), hostname)...)
	}
	return artifacts
}

// varLogArtifactType turns a /var/log file name into a table-safe artifact
// type, e.g. "wifi.log" -> "var_log_wifi", "appfirewall.log" ->
// "var_log_appfirewall".
func varLogArtifactType(name string) string {
	name = strings.TrimSuffix(name, filepath.Ext(name))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		default:
			b.WriteByte('_')
		}
	}
	return "var_log_" + b.String()
}
