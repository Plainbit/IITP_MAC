package collectors

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/unifiedlog"
)

// UnifiedLogPeriod sets how far back to collect unified logs.
// Empty string = no limit (full retention). Examples: "1h", "24h", "7d", "30d".
var UnifiedLogPeriod = ""

// UnifiedLogOutputDir is the collection directory; set by collect.go / app.go before collecting.
var UnifiedLogOutputDir = ""

// OnUnifiedLogExtract, when set by collect.go / app.go, is called once per
// category as its extract starts and finishes -- mirroring
// parsers.OnUnifiedLogProgress on the other side.
//
// Extraction is four `log show` runs over the whole archive and can take
// minutes. Without this the collector sits on one step with nothing on
// screen, which reads as hung rather than working. Nil is a valid no-op
// default.
var OnUnifiedLogExtract func(message string)

func reportExtract(format string, a ...interface{}) {
	if OnUnifiedLogExtract != nil {
		OnUnifiedLogExtract(fmt.Sprintf(format, a...))
	}
}

type UnifiedLogsCollector struct{}

func (c *UnifiedLogsCollector) ID() string   { return "unified_logs" }
func (c *UnifiedLogsCollector) Name() string { return "Unified Logs" }
func (c *UnifiedLogsCollector) Description() string {
	return "Collects unified log archive via log collect (portable .logarchive)"
}
func (c *UnifiedLogsCollector) RequiresRoot() bool { return true }

func (c *UnifiedLogsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	if UnifiedLogOutputDir == "" {
		return nil, nil
	}

	hostname, _ := os.Hostname()
	archivePath := filepath.Join(UnifiedLogOutputDir, "files", "system.logarchive")

	args := []string{"collect", "--output", archivePath}
	if UnifiedLogPeriod != "" {
		args = append(args, "--last", UnifiedLogPeriod)
	}

	cmd := exec.CommandContext(ctx, "log", args...)
	if err := cmd.Run(); err != nil {
		return nil, err
	}

	// What `log collect` actually produced. The row used to carry nothing
	// at all -- no path, no size, no period -- which left the biggest
	// artifact in the collection with no record of its own extent, and no
	// way to tell a full archive from one cut short by --last.
	files, bytes := archiveExtent(archivePath)
	data := map[string]interface{}{
		// Not "path": the archive has no location on the examined Mac to
		// name. `log collect` creates it inside the output directory, so
		// the only place it exists is this collection -- which is what the
		// invariant check flagged when the field was called path, and it
		// was right to. A column named path says "here is where this lived
		// on the machine", and nothing lived here.
		"path_in_collection": archivePath,
		"file_count":         files,
		"total_bytes":        bytes,
	}
	if UnifiedLogPeriod != "" {
		data["period"] = UnifiedLogPeriod
		data["scope_note"] = "`log collect --last " + UnifiedLogPeriod +
			"` 로 수집했습니다. 이 기간보다 오래된 로그는 아카이브에 없습니다."
	} else {
		data["scope_note"] = "기간 제한 없이 `log collect` 로 수집했습니다."
	}

	artifacts := []models.Artifact{{
		Timestamp:    time.Now(),
		CollectorID:  c.ID(),
		ArtifactType: "logarchive",
		Hostname:     hostname,
		Data:         data,
		Metadata: models.ArtifactMetadata{
			Success:      true,
			RequiresRoot: true,
			SourcePath:   archivePath,
			CollectedAt:  time.Now().Format(time.RFC3339),
		},
	}}

	return append(artifacts, extractCategories(ctx, archivePath,
		filepath.Join(UnifiedLogOutputDir, "files"), hostname)...), nil
}

// extractCategories runs `log show` over the archive once per category and
// writes each result into the collection.
//
// It is here, in the collector, because `log show` is the only reader of a
// .logarchive and it exists only on macOS -- which is where this half
// always runs. Leaving it to the analyzer made the analyzer macOS-only too,
// and on a measured collection that was 5,019,351 of 8,492,560 rows: an
// examiner who collected on a borrowed Mac and went home to a Windows
// machine lost 59% of the evidence with nothing but a summary row saying
// so.
//
// The output is `log show --style json` verbatim, gzipped, not a parsed
// form: this half copies and hashes, it does not interpret. The analyzer
// decodes it with exactly the code it uses on a live `log show`, so a
// collection extracted here and one parsed on a Mac produce the same rows.
//
// A failure here is recorded and does not stop the collection -- the
// archive is already written, and an analyzer on a Mac can still read it.
// A partial file is kept rather than deleted, because the analyzer detects
// a truncated stream and reports the count it got as partial; discarding it
// would turn evidence that was collected into evidence that was not.
//
// The four run at once. Each `log show` reads the whole archive whatever its
// predicate selects, so the time goes on reading, not on output: on the
// 2026-11-18 collection security wrote 1.8MB and took 181s, process wrote
// 123MB and took 188s, and one after another the four added 676s -- eleven
// minutes -- to a collection. They share nothing but the archive, which
// they only read, and each writes its own file. Run together the wait
// should approach the slowest one rather than the sum; how close depends
// on the Mac's cores and disk, and has not been measured yet.
//
// Every category gets its artifact, cancelled or not: a context that ends
// mid-run kills the processes, and that is recorded as each one's error
// rather than leaving the categories that had not started unaccounted for.
func extractCategories(ctx context.Context, archivePath, filesDir, hostname string) []models.Artifact {
	out := make([]models.Artifact, len(unifiedlog.Predicates))
	reportExtract("unified_log %d개 카테고리 동시 추출 중... (log show)", len(unifiedlog.Predicates))
	begin := time.Now()
	var wg sync.WaitGroup
	for i, p := range unifiedlog.Predicates {
		wg.Add(1)
		go func(i int, p unifiedlog.Predicate) {
			defer wg.Done()
			out[i] = extractCategory(ctx, archivePath, filesDir, hostname, p)
		}(i, p)
	}
	wg.Wait()
	reportExtract("unified_log 추출 끝: %v", time.Since(begin).Round(time.Second))
	return out
}

// extractCategory extracts one category and records the outcome.
func extractCategory(ctx context.Context, archivePath, filesDir, hostname string, p unifiedlog.Predicate) models.Artifact {
	dest := unifiedlog.ExtractPath(filesDir, p.Name)
	start := time.Now()
	size, errStr := extractOne(ctx, archivePath, dest, p.Predicate)
	if errStr != "" {
		reportExtract("unified_log_%s 추출 실패: %s", p.Name, errStr)
	} else {
		reportExtract("unified_log_%s 추출 완료: %.1f MB (%v)",
			p.Name, float64(size)/1e6, time.Since(start).Round(time.Second))
	}

	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "unified_logs",
		ArtifactType: "unified_log_extract",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"category":           p.Name,
			"predicate":          p.Predicate,
			"path_in_collection": dest,
			"gz_bytes":           size,
			"seconds":            time.Since(start).Round(time.Second).Seconds(),
			"error":              errStr,
			"note": "`log show --style json` 출력을 그대로 gzip 한 것입니다. " +
				"분석기는 이 파일을 읽어 unified_log_" + p.Name + " 테이블을 만들므로, " +
				"macOS 가 아닌 곳에서도 같은 결과가 나옵니다. 원본 아카이브는 그대로 보존됩니다. " +
				"네 카테고리를 동시에 추출하므로 seconds 를 더한 값은 걸린 시간이 아닙니다.",
		},
		Metadata: models.ArtifactMetadata{
			Success:      errStr == "",
			ErrorMessage: errStr,
			RequiresRoot: true,
			SourcePath:   dest,
			CollectedAt:  time.Now().Format(time.RFC3339),
		},
	}
}

// extractOne writes one category's `log show` output to destPath, gzipped.
// It returns the bytes written and a description of any failure.
func extractOne(ctx context.Context, archivePath, destPath, predicate string) (int64, string) {
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return 0, "디렉터리를 만들 수 없음: " + err.Error()
	}
	f, err := os.Create(destPath)
	if err != nil {
		return 0, "파일을 만들 수 없음: " + err.Error()
	}

	gz := gzip.NewWriter(f)
	cmd := exec.CommandContext(ctx, "log", unifiedlog.ShowArgs(archivePath, predicate)...)
	cmd.Stdout = gz
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	// Close in order and keep the first failure: a gzip writer that cannot
	// flush its tail leaves a file that reads as truncated, and that is
	// worth saying here rather than leaving the analyzer to discover it.
	closeErr := gz.Close()
	if cerr := f.Close(); closeErr == nil {
		closeErr = cerr
	}

	var size int64
	if st, serr := os.Stat(destPath); serr == nil {
		size = st.Size()
	}

	switch {
	case runErr != nil:
		msg := "log show 실패: " + runErr.Error()
		if s := strings.TrimSpace(stderr.String()); s != "" {
			msg += " -- " + s
		}
		return size, msg
	case closeErr != nil:
		return size, "압축 마무리 실패 (파일이 잘렸을 수 있음): " + closeErr.Error()
	case size == 0:
		return 0, "출력이 비어 있음"
	}
	return size, ""
}

// archiveExtent counts the files and bytes `log collect` wrote. A
// .logarchive is a directory, so its size is the sum of what is inside it.
func archiveExtent(root string) (files int, total int64) {
	filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error { //nolint:errcheck
		if err != nil || d.IsDir() {
			return nil
		}
		if info, infoErr := d.Info(); infoErr == nil {
			files++
			total += info.Size()
		}
		return nil
	})
	return files, total
}
