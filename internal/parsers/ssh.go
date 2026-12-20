package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

var sshPrivateKeyNames = map[string]bool{
	"id_rsa": true, "id_ecdsa": true, "id_ed25519": true,
}

func parseSSH(filesDir, username, hostname string) []models.Artifact {
	if username == "" {
		return nil
	}
	sshDir := userPath(filesDir, username, ".ssh")
	if _, err := os.Stat(sshDir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return []models.Artifact{parseSummary("ssh_keys", hostname, sshDir, 0, 0, "stat: "+err.Error())}
	}
	manifest := loadFileManifest(filesDir)

	var all []models.Artifact

	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return []models.Artifact{parseSummary("ssh_keys", hostname, sshDir, 0, 0, "readdir: "+err.Error())}
	}

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		path := filepath.Join(sshDir, name)
		info, err := e.Info()
		if err != nil {
			continue
		}

		// A rotated backup (e.g. known_hosts.old, written when ssh replaces a
		// host key) carries the same content shape as its live counterpart;
		// classify it the same way, just flagged as a backup rather than the
		// current file.
		rotated := false
		classifyName := name
		if trimmed := strings.TrimSuffix(name, ".old"); trimmed != name {
			rotated = true
			classifyName = trimmed
		}

		switch {
		case sshPrivateKeyNames[classifyName]:
			modTime, birthTime := fileTimes(manifest, filesDir, path, info)
			all = append(all, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "ssh_config",
				ArtifactType: "ssh_private_key",
				Hostname:     hostname,
				EventTime:    ptrTime(birthTime),
				Data: map[string]interface{}{
					"path":     "/" + filepath.ToSlash(strings.TrimPrefix(path, filesDir+string(filepath.Separator))),
					"key_type": classifyName,
					"rotated":  rotated,
					"mod_time": modTime.Format(time.RFC3339),
					"size":     info.Size(),
					"mode":     info.Mode().String(),
				},
				Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
			})

		case strings.HasSuffix(classifyName, ".pub"):
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				// Falling through with empty content would emit an artifact
				// that looks like a genuinely empty key/config file --
				// affirmatively wrong, not merely missing.
				all = append(all, parseSummary("ssh_keys", hostname, path, 0, 0, "read: "+readErr.Error()))
				continue
			}
			keyType := strings.TrimSuffix(classifyName, ".pub")
			modTime, birthTime := fileTimes(manifest, filesDir, path, info)
			all = append(all, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "ssh_config",
				ArtifactType: "ssh_public_key",
				Hostname:     hostname,
				EventTime:    ptrTime(birthTime),
				Data: map[string]interface{}{
					"path":     "/" + filepath.ToSlash(strings.TrimPrefix(path, filesDir+string(filepath.Separator))),
					"key_type": keyType,
					"rotated":  rotated,
					"mod_time": modTime.Format(time.RFC3339),
					"size":     info.Size(),
					"content":  string(content),
				},
				Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
			})

		case classifyName == "config":
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				// Falling through with empty content would emit an artifact
				// that looks like a genuinely empty key/config file --
				// affirmatively wrong, not merely missing.
				all = append(all, parseSummary("ssh_keys", hostname, path, 0, 0, "read: "+readErr.Error()))
				continue
			}
			all = append(all, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "ssh_config",
				ArtifactType: "ssh_config",
				Hostname:     hostname,
				Data: map[string]interface{}{
					"path":    "/" + filepath.ToSlash(strings.TrimPrefix(path, filesDir+string(filepath.Separator))),
					"rotated": rotated,
					"content": string(content),
				},
				Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
			})

		case classifyName == "known_hosts":
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				// Falling through with empty content would emit an artifact
				// that looks like a genuinely empty key/config file --
				// affirmatively wrong, not merely missing.
				all = append(all, parseSummary("ssh_keys", hostname, path, 0, 0, "read: "+readErr.Error()))
				continue
			}
			for i, line := range strings.Split(string(content), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				all = append(all, models.Artifact{
					Timestamp:    time.Now(),
					CollectorID:  "ssh_config",
					ArtifactType: "ssh_known_host",
					Hostname:     hostname,
					Data: map[string]interface{}{
						"line_number": i + 1,
						"entry":       line,
						"rotated":     rotated,
					},
					Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
				})
			}

		case classifyName == "authorized_keys":
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				// Falling through with empty content would emit an artifact
				// that looks like a genuinely empty key/config file --
				// affirmatively wrong, not merely missing.
				all = append(all, parseSummary("ssh_keys", hostname, path, 0, 0, "read: "+readErr.Error()))
				continue
			}
			for i, line := range strings.Split(string(content), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				all = append(all, models.Artifact{
					Timestamp:    time.Now(),
					CollectorID:  "ssh_config",
					ArtifactType: "ssh_authorized_key",
					Hostname:     hostname,
					Data: map[string]interface{}{
						"line_number": i + 1,
						"key":         line,
						"rotated":     rotated,
					},
					Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
				})
			}
		}
	}
	return all
}
