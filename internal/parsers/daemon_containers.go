package parsers

import (
	"io/fs"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseDaemonContainers reads each daemon container's
// .com.apple.containermanagerd.metadata.plist (a plain, non-archived plist)
// under ~/Library/Daemon Containers/<UUID>/, mapping the otherwise-opaque
// UUID directory name to the owning bundle identifier.
func parseDaemonContainers(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	baseDir := userPath(filesDir, username, "Library", "Daemon Containers")

	filepath.WalkDir(baseDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != ".com.apple.containermanagerd.metadata.plist" {
			return nil
		}
		root, decodeErr := decodePlist(path)
		if decodeErr != nil {
			return nil
		}
		m, ok := root.(map[string]interface{})
		if !ok {
			return nil
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "saved_state",
			ArtifactType: "daemon_container",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"container_uuid": filepath.Base(filepath.Dir(path)),
				"identifier":     m["MCMMetadataIdentifier"],
				"creator":        m["MCMMetadataCreator"],
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		return nil
	})
	return artifacts
}
