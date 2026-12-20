package parsers

import (
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseSpotlightStore indexes the collected Spotlight index store
// (.Spotlight-V100/Store-V2) without interpreting it.
//
// The store is worth having because it keeps metadata for files that no
// longer exist -- it can show a file was on this Mac after a secure-delete
// tool wiped it, and it carries kMDItem attributes like the download source
// and last-used time for things whose other traces are gone. Some of it is
// plain text: a keyword search of a real Mac's
// Store-V2/<UUID>/Cache/.../NNNNNNN.txt matched an anti-forensic tool name.
//
// What it is NOT is a format this code has read. Store-V2 is Apple-private,
// nothing here has been verified against a real one, and a guessed layout
// published as evidence fields is exactly what this project does not do. So
// this records what was collected -- path, size, and the file's real time
// from the manifest rather than the copy's fresh mtime -- and leaves the
// contents in files/ for manual review. Same bargain as parseVarLogs.
//
// A keyword search over the plain-text parts is the obvious next step. It
// should show every hit and say where each one came from, not filter: a
// RECON ITR case folder on the Desktop is a real file on this Mac and its
// indexed text is a real fact about it, so dropping those hits would be
// hiding evidence. What a hit does not license is the inference -- a tool's
// name inside a forensic report is not that tool having run here, so a hit
// must not set af_tool_name on its own.
//
// The blocker is attribution, not filtering. A Cache file is named by a
// number (4454690.txt), so a match in it says nothing about which document
// the text was extracted from, and without that an examiner cannot tell a
// report that mentions the tool from the tool's own log. Whether the file
// carries its source path or id is unknown -- nothing here has read one.
// Read a real one before designing this.
//
// (This tool's own past outputs are the separate case: there the hit really
// would be our previous findings read back as new ones. See
// collectors/self.go.)
func parseSpotlightStore(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	manifest := loadFileManifest(filesDir)

	for _, root := range []string{
		filepath.Join(filesDir, "System", "Volumes", "Data", ".Spotlight-V100"),
		filepath.Join(filesDir, ".Spotlight-V100"),
	} {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error { //nolint:errcheck
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			modTime, _ := fileTimes(manifest, filesDir, path, info)
			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "spotlight",
				ArtifactType: "spotlight_store_file",
				Hostname:     hostname,
				Data: map[string]interface{}{
					"path":     originalPath(filesDir, path),
					"name":     info.Name(),
					"size":     info.Size(),
					"mod_time": modTime.Format(time.RFC3339),
				},
				Metadata: models.ArtifactMetadata{
					Success:      true,
					RequiresRoot: true,
					SourcePath:   path,
					CollectedAt:  nowStr(),
				},
			})
			return nil
		})
	}
	return artifacts
}
