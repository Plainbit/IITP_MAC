package parsers

import (
	"os"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseSpelling reads the user's custom spelling dictionary
// (~/Library/Group Containers/group.com.apple.AppleSpell/Library/Spelling/LocalDictionary),
// a plain newline-separated list of user-added words — one artifact per word.
//
// dynamic-text.dat / dynamic-text-tmp.dat (in the same directory) are a
// separate, undocumented Apple binary format ("DynamicDictionary-4" magic)
// used for predictive-text learning; there is no public format reference for
// it, so this parser does not attempt to decode it — it remains collected
// and hashed as raw evidence only (see MANIFEST.txt).
func parseSpelling(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	path := userPath(filesDir, username, "Library", "Group Containers", "group.com.apple.AppleSpell", "Library", "Spelling", "LocalDictionary")

	content, err := os.ReadFile(path)
	if err != nil {
		return artifacts
	}

	for i, line := range strings.Split(string(content), "\n") {
		word := strings.TrimSpace(line)
		if word == "" {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "user_data",
			ArtifactType: "spelling_dictionary_word",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"line_number": i + 1,
				"word":        word,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}
