package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

// FileBasedCollectors are collectors that only copy source files; their
// artifacts (type "file_ref") are not written to files/live/, since the
// copied files and MANIFEST.txt already record them and there can be
// hundreds of thousands.
//
// live_commands is deliberately NOT in this set even though its real output
// is files/live/*.txt. Its artifacts are execution records -- which command
// ran, with which arguments, whether it succeeded, and its exit code and
// stderr when it didn't -- not duplicates of the files. Excluding it threw
// those away, so a failed command left an empty .txt behind and nothing
// anywhere explaining why: exactly the gap that let a failed csrutil be
// read as "SIP disabled". 34 rows, so there is no volume argument for
// dropping them.
var FileBasedCollectors = map[string]bool{
	"file_targets": true,
	"unified_logs": true,
}

// bulkArtifactTypes is the part of a file-copying collector's output that the
// volume argument above is actually about -- one row per copied file.
var bulkArtifactTypes = map[string]bool{"file_ref": true}

// LiveArtifacts returns the artifacts of collectorID that belong in
// files/live/.
//
// Excluding a whole collector also threw away everything else it had to say,
// which is not bulky and is sometimes the only record of anything.
// collection_output_skipped is the clearest case: it exists so that walking
// around a past collection output is visible rather than silent, and
// file_targets is exactly the collector that emits it, so it never reached
// the database at all. Drop the per-file rows; keep the rest.
func LiveArtifacts(collectorID string, arts []models.Artifact) []models.Artifact {
	if !FileBasedCollectors[collectorID] {
		return arts
	}
	kept := make([]models.Artifact, 0, 8)
	for _, a := range arts {
		if !bulkArtifactTypes[a.ArtifactType] {
			kept = append(kept, a)
		}
	}
	return kept
}

// WriteLiveArtifacts saves a collector's artifacts to files/live/<collectorID>.json.
func WriteLiveArtifacts(collectionDir, collectorID string, artifacts []models.Artifact) error {
	liveDir := filepath.Join(collectionDir, "files", "live")
	if err := os.MkdirAll(liveDir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(artifacts, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(liveDir, collectorID+".json"), data, 0644)
}

// ReadLiveArtifacts reads all collector JSON files from files/live/ and returns combined artifacts.
func ReadLiveArtifacts(collectionDir string) ([]models.Artifact, error) {
	liveDir := filepath.Join(collectionDir, "files", "live")
	entries, err := os.ReadDir(liveDir)
	if err != nil {
		return nil, err
	}

	var all []models.Artifact
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(liveDir, e.Name()))
		if err != nil {
			continue
		}
		var artifacts []models.Artifact
		if err := json.Unmarshal(data, &artifacts); err != nil {
			continue
		}
		all = append(all, artifacts...)
	}
	return all, nil
}
