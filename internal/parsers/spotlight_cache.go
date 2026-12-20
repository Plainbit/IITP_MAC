package parsers

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/analysis"
	"github.com/plonxyz/triagectl/internal/models"
)

// spotlightCacheContextBytes is how much text each match carries with it.
//
// A Cache file is named by a number and holds no path or identifier of the
// document its text was extracted from, so nothing here can say where a
// match came from. What it can do is hand over enough surrounding text for a
// person to recognise it -- a verified sample opened with "package
// collectors", which identifies it as Go source at a glance. That is the
// whole reason this is a context window and not a boolean.
const spotlightCacheContextBytes = 300

// parseSpotlightCache searches the collected Spotlight text cache for
// anti-forensic tool keywords.
//
// The cache holds the full text Spotlight extracted from every indexed
// document, which is why it is worth searching at all: it can still carry
// the contents of a file that has since been deleted. It is also the reason
// a hit proves less than it looks like. The text has no provenance, and on
// this project's own test machine the indexed documents include a
// third-party forensic tool's case folder and this repository's source --
// both of which name every anti-forensic tool in plain text.
//
// So every hit is recorded and none are filtered, and no hit sets
// af_tool_name: the row says a keyword occurs in collected text and carries
// the text around it, and the examiner decides what it means. Hiding hits
// because they might be explainable would be hiding what is on the machine.
func parseSpotlightCache(filesDir, hostname string) []models.Artifact {
	keywords := analysis.AFContentKeywords()
	if len(keywords) == 0 {
		return nil
	}

	var artifacts []models.Artifact
	manifest := loadFileManifest(filesDir)
	scanned, matched := 0, 0

	for _, root := range []string{
		filepath.Join(filesDir, "System", "Volumes", "Data", ".Spotlight-V100"),
		filepath.Join(filesDir, ".Spotlight-V100"),
	} {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error { //nolint:errcheck
			if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".txt") {
				return nil
			}
			body, readErr := os.ReadFile(path)
			if readErr != nil {
				return nil
			}
			scanned++
			lower := strings.ToLower(string(body))

			hit := false
			for _, kw := range keywords {
				first := strings.Index(lower, kw.Keyword)
				if first < 0 {
					continue
				}
				hit = true
				// One row per file and keyword, carrying the number of
				// occurrences and the first one in context. A file that
				// mentions a tool forty times is one fact, not forty.
				count := strings.Count(lower, kw.Keyword)
				info, _ := d.Info()
				var modTime time.Time
				if info != nil {
					modTime, _ = fileTimes(manifest, filesDir, path, info)
				}
				artifacts = append(artifacts, models.Artifact{
					Timestamp:    time.Now(),
					CollectorID:  "spotlight",
					ArtifactType: "spotlight_cache_match",
					Hostname:     hostname,
					Data: map[string]interface{}{
						"path":        originalPath(filesDir, path),
						"name":        d.Name(),
						"keyword":     kw.Keyword,
						"tool":        kw.Tool,
						"category":    kw.Category,
						"match_count": count,
						"offset":      first,
						"context":     cacheContext(string(body), first, len(kw.Keyword)),
						"mod_time":    modTime.Format(time.RFC3339),
					},
					Metadata: models.ArtifactMetadata{
						Success:      true,
						RequiresRoot: true,
						SourcePath:   path,
						CollectedAt:  nowStr(),
					},
				})
			}
			if hit {
				matched++
			}
			return nil
		})
	}

	if scanned == 0 {
		return artifacts
	}
	// Unconditional, like every other parser's summary: "searched 53,896
	// files, 90 of them matched" and "never ran" must not look alike.
	// row_count is the rows produced; the scan totals ride alongside so a
	// zero can be read as "searched and found nothing" rather than "did not
	// search".
	sum := parseSummary("spotlight_cache", hostname,
		filepath.Join(filesDir, ".Spotlight-V100"), len(artifacts), 0, "")
	sum.Data["files_scanned"] = scanned
	sum.Data["files_matched"] = matched
	sum.Data["keywords"] = len(keywords)
	artifacts = append(artifacts, sum)
	return artifacts
}

// cacheContext returns the text around a match, trimmed to whole-ish lines so
// the snippet reads as text rather than a slice through a word.
func cacheContext(body string, at, kwLen int) string {
	start := at - spotlightCacheContextBytes
	if start < 0 {
		start = 0
	}
	end := at + kwLen + spotlightCacheContextBytes
	if end > len(body) {
		end = len(body)
	}
	s := strings.TrimSpace(body[start:end])
	return strings.ToValidUTF8(s, "")
}
