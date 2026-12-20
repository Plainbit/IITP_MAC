package parsers

import (
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseSpotlight reads Spotlight's per-user application index
// (~/Library/Application Support/com.apple.spotlight/appList.dat), an
// NSKeyedArchiver-encoded list of SPApplicationQueryResult entries — every
// app Spotlight has indexed for search, with its bundle ID and path.
func parseSpotlight(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	path := userPath(filesDir, username, "Library", "Application Support", "com.apple.spotlight", "appList.dat")

	root, err := decodePlist(path)
	if err != nil {
		return artifacts
	}

	for _, item := range nsArchivedItems(root) {
		name, hasName := item["displayName"]
		bundleID, hasBundle := item["bundleID"]
		if !hasName && !hasBundle {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "spotlight",
			ArtifactType: "spotlight_indexed_app",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"display_name": name,
				"bundle_id":    bundleID,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}
