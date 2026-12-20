package output

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/filecopy"
)

// FileCopyResult is the outcome of copying one source file. Files are copied by
// the collectors at discovery time (see internal/filecopy); this package only
// reports on the results.
type FileCopyResult = filecopy.Result

// ManifestEntry is one acquired file's record in MANIFEST.json: the same
// facts as a MANIFEST.txt row, plus the original SourceModTime/BirthTime
// that a re-stat of the copy under files/ can never recover (the copy is a
// fresh os.Create'd file with its own mtime/birthtime from when it was
// written, not the source's).
type ManifestEntry struct {
	SourcePath string    `json:"source_path"`
	SHA256     string    `json:"sha256"`
	SizeBytes  int64     `json:"size_bytes"`
	ModTime    time.Time `json:"mtime"`
	BirthTime  time.Time `json:"birthtime,omitempty"`
	// Origin is "generated" for a file this tool produced rather than
	// copied, and empty for acquired evidence. See generatedManifestEntries.
	Origin string `json:"origin,omitempty"`
}

// WriteFileManifest writes the evidence inventory to destDir/files/MANIFEST.txt
// (human-readable) and destDir/files/MANIFEST.json (machine-readable, keyed
// by source_path for parsers.LoadFileManifest): every file actually
// acquired, with its SHA-256, size, and original timestamps.
//
// It lists acquired evidence only. A source that was skipped, errored, or had
// rotated away before it could be copied was never acquired — there is nothing
// to hold custody of — so it belongs in the acquisition log (VERIFY.txt), not
// here.
func WriteFileManifest(results []FileCopyResult, destDir string) error {
	manifestPath := filepath.Join(destDir, "files", "MANIFEST.txt")
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0755); err != nil {
		return err
	}
	f, err := os.Create(manifestPath)
	if err != nil {
		return err
	}
	defer f.Close()

	fmt.Fprintf(f, "수집 증거 목록 (확보된 파일만; 미확보 항목은 VERIFY.txt 참조)\n")
	fmt.Fprintf(f, "%-64s\t%-12s\t%s\n", "SHA256", "SIZE_BYTES", "SOURCE_PATH")
	fmt.Fprintf(f, "%s\n", strings.Repeat("-", 120))

	acquired := 0
	var totalBytes int64
	var entries []ManifestEntry
	for _, r := range results {
		if r.NotFound || r.Skipped || r.Error != "" {
			continue
		}
		fmt.Fprintf(f, "%-64s\t%-12d\t%s\n", r.SHA256, r.SizeBytes, r.SourcePath)
		acquired++
		totalBytes += r.SizeBytes
		entries = append(entries, ManifestEntry{
			SourcePath: r.SourcePath,
			SHA256:     r.SHA256,
			SizeBytes:  r.SizeBytes,
			ModTime:    r.SourceModTime,
			BirthTime:  r.SourceBirthTime,
		})
	}

	fmt.Fprintf(f, "%s\n", strings.Repeat("-", 120))
	fmt.Fprintf(f, "확보 파일: %d개, 총 %d bytes\n", acquired, totalBytes)

	generated, genErr := generatedManifestEntries(destDir, entries)
	if len(generated) > 0 {
		var genBytes int64
		fmt.Fprintf(f, "\n이 도구가 생성한 파일 (복사한 증거가 아니라 수집 중 만들어진 산출물)\n")
		fmt.Fprintf(f, "%-64s\t%-12s\t%s\n", "SHA256", "SIZE_BYTES", "PATH_IN_COLLECTION")
		fmt.Fprintf(f, "%s\n", strings.Repeat("-", 120))
		for _, e := range generated {
			fmt.Fprintf(f, "%-64s\t%-12d\t%s\n", e.SHA256, e.SizeBytes, e.SourcePath)
			genBytes += e.SizeBytes
		}
		fmt.Fprintf(f, "%s\n", strings.Repeat("-", 120))
		fmt.Fprintf(f, "생성 파일: %d개, 총 %d bytes\n", len(generated), genBytes)
		entries = append(entries, generated...)
	}
	if genErr != nil {
		fmt.Fprintf(f, "\n생성 파일 해시 중 오류: %v\n", genErr)
	}

	jsonPath := filepath.Join(destDir, "files", "MANIFEST.json")
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(jsonPath, data, 0644)
}

// manifestOwnFiles are the inventory files themselves, which cannot record
// their own hashes.
var manifestOwnFiles = map[string]bool{
	"MANIFEST.txt": true, "MANIFEST.json": true, "VERIFY.txt": true,
}

// generatedManifestEntries hashes everything under files/ that the copy
// results do not already account for.
//
// Two things land there without going through filecopy: `log collect`
// writes system.logarchive straight into the output directory, and the live
// commands write their own output under files/live/. On a real collection
// that came to 1,047 and 40 files, 773 MB, among them the unified log --
// the single largest body of evidence a collection produces, with no
// integrity record at all, while several parser notes stated that
// everything was hashed in MANIFEST.
//
// They are found by elimination rather than by naming the two directories.
// Naming them would leave the next thing written outside filecopy silently
// unhashed, which is exactly how these two were missed. Only files the copy
// results do not already account for are read and hashed; the acquired
// evidence is matched by path and skipped.
func generatedManifestEntries(destDir string, acquired []ManifestEntry) ([]ManifestEntry, error) {
	filesDir := filepath.Join(destDir, "files")
	recorded := make(map[string]bool, len(acquired))
	for _, e := range acquired {
		recorded[e.SourcePath] = true
	}

	var out []ManifestEntry
	var firstErr error
	walkErr := filepath.WalkDir(filesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(filesDir, path)
		if relErr != nil || manifestOwnFiles[rel] {
			return nil
		}
		// The in-collection path read as a source path, which is the form
		// filecopy records; parsers.originalPath is the same mapping in the
		// other direction.
		asSource := "/" + filepath.ToSlash(rel)
		if recorded[asSource] {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		sum, hashErr := sha256File(path)
		if hashErr != nil {
			if firstErr == nil {
				firstErr = hashErr
			}
			return nil
		}
		out = append(out, ManifestEntry{
			SourcePath: asSource,
			SHA256:     sum,
			SizeBytes:  info.Size(),
			ModTime:    info.ModTime(),
			Origin:     "generated",
		})
		return nil
	})
	if walkErr != nil && firstErr == nil {
		firstErr = walkErr
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SourcePath < out[j].SourcePath })
	return out, firstErr
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
