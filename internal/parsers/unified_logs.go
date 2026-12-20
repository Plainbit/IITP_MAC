package parsers

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
	"github.com/plonxyz/triagectl/internal/unifiedlog"
)

type logEntry struct {
	Timestamp        string `json:"timestamp"`
	EventMessage     string `json:"eventMessage"`
	MessageType      string `json:"messageType"`
	ProcessImagePath string `json:"processImagePath"`
	Subsystem        string `json:"subsystem"`
	ProcessID        int    `json:"processID"`
}

// OnUnifiedLogProgress, when set by report_cmd.go/app.go, is called with a
// short human-readable message per predicate and periodically within a
// predicate's stream -- see parsers.OnFSEventProgress for the same pattern.
var OnUnifiedLogProgress func(message string)

// unifiedLogBatchSize bounds how many artifacts StreamUnifiedLogs holds in
// memory at once before flushing to SQLite.
const unifiedLogBatchSize = 5000

// StreamUnifiedLogs runs `log show` once per predicate and writes
// unified_log_<category> rows straight to SQLite as it decodes them, instead
// of buffering the whole `log show` JSON output (cmd.Output()) and then the
// whole decoded []logEntry slice in memory before returning, like the old
// parseUnifiedLogs did. On a real collection this table can be the largest
// in the whole database by a wide margin (a verified real run: ~5 million
// unified_log_* rows out of ~5.2 million total) -- log show's JSON output
// for that many entries, plus the decoded struct slice, plus the
// []models.Artifact this package used to build from it, were three
// full copies of a many-GB dataset all live in memory at once. This is
// called separately from ParseAll/analysis.RunAll, the same way
// StreamFSEvents is -- report_cmd.go/app.go call it after the main
// parse+analyze+write pipeline, once the SQLite writer already exists.
func StreamUnifiedLogs(collectionDir string, writer *output.SQLiteWriter) (err error) {
	// See parsers.runParser: a panic here must not discard the artifacts.db
	// every earlier stage already wrote.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("통합 로그 파싱이 panic으로 중단됨: %v\n%s", r, debug.Stack())
		}
	}()

	// The examined Mac's name, not this machine's -- see CollectedHostname.
	hostname := CollectedHostname(collectionDir)
	filesDir := filepath.Join(collectionDir, "files")
	archivePath := filepath.Join(filesDir, "system.logarchive")

	// Both of these used to be a bare `return nil`, which left the
	// unified_log_* tables simply absent -- indistinguishable from an
	// archive that parsed to zero rows.
	if SkipUnifiedLogs {
		return writer.Write(unifiedLogSummary(hostname, archivePath, "", "", "", 0,
			"건너뜀 (--skip-unified-logs) -- 아카이브가 없다는 뜻이 아니라 파싱을 하지 않은 것"))
	}

	// The archive is no longer the only source: a collection made by a
	// collector that extracts has the `log show` output in it, and that is
	// what makes this parseable off macOS. Missing BOTH is the failure.
	_, archiveErr := os.Stat(archivePath)
	haveExtract := false
	for _, pred := range unifiedlog.Predicates {
		if _, err := os.Stat(unifiedlog.ExtractPath(filesDir, pred.Name)); err == nil {
			haveExtract = true
			break
		}
	}
	if archiveErr != nil && !haveExtract {
		return writer.Write(unifiedLogSummary(hostname, archivePath, "", "", "", 0,
			"로그 아카이브도 수집 시 추출물도 없음: "+archiveErr.Error()))
	}

	for _, pred := range unifiedlog.Predicates {
		if OnUnifiedLogProgress != nil {
			OnUnifiedLogProgress(fmt.Sprintf("unified_log_%s 파싱 중...", pred.Name))
		}
		extractPath := unifiedlog.ExtractPath(filesDir, pred.Name)
		count, origin, errStr, err := streamLogShow(archivePath, extractPath, pred.Name, pred.Predicate, hostname, writer)
		if err != nil {
			return err
		}
		if err := writer.Write(unifiedLogSummary(hostname, archivePath, pred.Name, pred.Predicate, origin, count, errStr)); err != nil {
			return err
		}
	}
	return nil
}

// unifiedLogSummary is the per-predicate diagnostic for unified log parsing,
// mirroring fsevents_parse_summary. It exists for two reasons a forensic
// reader needs and could not previously get:
//
//   - A `log show` that never ran (missing binary, bad predicate, corrupt
//     archive) produced an empty unified_log_<category> table that looked
//     exactly like an archive with nothing matching.
//   - The unified_log_* tables are a PREDICATE-FILTERED SUBSET of the
//     archive, not the archive. Recording the exact predicate makes the
//     exclusion explicit and reproducible instead of invisible. The archive
//     itself is collected in full and stays on disk, so anything excluded
//     here is still available to re-query directly with `log show`.
//
// source names which of the two readings produced the rows --
// "collection_extract" or "log_show". They are meant to be equivalent, and
// are decoded by the same code, but they were taken at different times on
// different machines, and a reader comparing two reports should not have to
// guess which.
func unifiedLogSummary(hostname, archivePath, category, predicate, source string, rowCount int, errStr string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "unified_logs",
		ArtifactType: "unified_log_parse_summary",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"category":  category,
			"predicate": predicate,
			"source":    source,
			"row_count": rowCount,
			"error":     errStr,
			"note":      "unified_log_* 테이블은 위 predicate로 걸러낸 부분집합이며 아카이브 전체가 아닙니다. 원본 .logarchive는 수집물에 그대로 보존되어 있습니다.",
		},
		Metadata: models.ArtifactMetadata{
			Success:      errStr == "",
			ErrorMessage: errStr,
			SourcePath:   archivePath,
			CollectedAt:  nowStr(),
		},
	}
}

// streamLogShow runs `log show` for one predicate and decodes its JSON
// array output incrementally via json.Decoder -- reading one []logEntry
// element at a time straight off the process's stdout pipe -- rather than
// reading the whole output into a []byte (cmd.Output()) and unmarshaling
// the whole array at once (json.Unmarshal).
//
// Returns (rows written, description of any log-show-side failure, fatal
// error). A `log show` failure is NOT fatal -- one bad predicate must not
// cost the caller the other three categories, nor the whole report -- but it
// is returned as errStr so the caller records it on the summary artifact
// instead of it looking like an archive with no matching entries. Only a
// SQLite write failure propagates as a real error, since that's this
// process's own fault rather than the archive's.
func streamLogShow(archivePath, extractPath, category, predicate, hostname string, writer *output.SQLiteWriter) (int, string, string, error) {
	src, errStr := openLogJSON(archivePath, extractPath, predicate)
	if src == nil {
		return 0, "", errStr, nil
	}
	stdout := src.r
	origin := src.origin
	// Name what was actually read. A collection carried as its database and
	// extracts has no system.logarchive in it, and a source_path pointing at
	// a file that is not there reads as a missing original rather than as a
	// different, present one.
	readPath := archivePath
	if origin == "collection_extract" {
		readPath = extractPath
	}

	dec := json.NewDecoder(stdout)
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		src.close() //nolint:errcheck
		if err != nil {
			return 0, origin, src.what + " 출력이 JSON 배열이 아님 (predicate 오류/아카이브 손상 가능): " + err.Error(), nil
		}
		return 0, origin, src.what + " 출력이 JSON 배열로 시작하지 않음 (predicate 오류/아카이브 손상 가능)", nil
	}

	var batch []models.Artifact
	count := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := writer.WriteMany(batch); err != nil {
			return err
		}
		batch = batch[:0]
		return nil
	}

	truncatedAt := ""
	for dec.More() {
		var entry logEntry
		if err := dec.Decode(&entry); err != nil {
			// One malformed element ends this predicate's stream, so every
			// remaining entry is lost. Silently breaking here reported the
			// partial count as if it were the complete result.
			truncatedAt = fmt.Sprintf("%d건 처리 후 스트림이 중단됨 -- 이 카테고리는 부분 결과입니다: %v", count, err)
			break
		}
		count++

		process := filepath.Base(entry.ProcessImagePath)
		var eventTime *time.Time
		for _, layout := range []string{
			"2006-01-02 15:04:05.000000-0700",
			"2006-01-02 15:04:05.000000+0000",
			time.RFC3339,
		} {
			if t, err := time.Parse(layout, entry.Timestamp); err == nil {
				eventTime = &t
				break
			}
		}

		batch = append(batch, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "unified_logs",
			ArtifactType: "unified_log_" + category,
			Hostname:     hostname,
			EventTime:    eventTime,
			Data: map[string]interface{}{
				"category":      category,
				"event_message": entry.EventMessage,
				"message_type":  entry.MessageType,
				"process":       process,
				"process_path":  entry.ProcessImagePath,
				"subsystem":     entry.Subsystem,
				"pid":           entry.ProcessID,
				"timestamp":     entry.Timestamp,
			},
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  readPath,
				CollectedAt: nowStr(),
			},
		})

		if len(batch) >= unifiedLogBatchSize {
			if err := flush(); err != nil {
				src.close() //nolint:errcheck
				return count, origin, truncatedAt, err
			}
		}
		if OnUnifiedLogProgress != nil && count%100000 == 0 {
			OnUnifiedLogProgress(fmt.Sprintf("unified_log_%s: %d건 처리", category, count))
		}
	}

	if err := flush(); err != nil {
		src.close() //nolint:errcheck
		return count, origin, truncatedAt, err
	}

	// A non-zero `log show` exit used to propagate straight up and abort the
	// entire report. Record it and let the other predicates run.
	if err := src.close(); err != nil {
		if truncatedAt != "" {
			return count, origin, truncatedAt + " / " + src.what + " 종료 오류: " + err.Error(), nil
		}
		return count, origin, src.what + " 종료 오류: " + err.Error(), nil
	}
	return count, origin, truncatedAt, nil
}

// logJSON is one category's `log show --style json` output, from whichever
// of the two places it can come.
type logJSON struct {
	r      io.Reader
	close  func() error
	origin string // recorded on the summary row
	what   string // names the source in an error message
}

// openLogJSON prefers the extract the collector made.
//
// That extract is what lets this run anywhere: `log show` is the only
// reader of a .logarchive and exists only on macOS, so a collection with
// no extract can only be parsed on a Mac. Falling back to running it keeps
// collections taken before the collector did this readable, and keeps the
// Mac path working if an extract failed.
//
// Which one was used goes on the summary row. It is not a detail: rows from
// an extract were filtered by the predicate as it stood at collection time,
// on the machine under examination, minutes after the archive was made.
func openLogJSON(archivePath, extractPath, predicate string) (*logJSON, string) {
	if f, err := os.Open(extractPath); err == nil {
		gz, gzErr := gzip.NewReader(f)
		if gzErr == nil {
			return &logJSON{
				r: gz,
				close: func() error {
					gz.Close() //nolint:errcheck
					return f.Close()
				},
				origin: "collection_extract",
				what:   "수집 시 추출물",
			}, ""
		}
		f.Close() //nolint:errcheck
		// A corrupt extract is not a reason to go quiet: say so, then try
		// the archive, which is still here.
		if _, serr := os.Stat(archivePath); serr != nil {
			return nil, "수집 시 추출물을 읽을 수 없고(" + gzErr.Error() + ") 아카이브도 없습니다"
		}
	}

	cmd := exec.Command("log", unifiedlog.ShowArgs(archivePath, predicate)...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "stdout 파이프 생성 실패: " + err.Error()
	}
	if err := cmd.Start(); err != nil {
		return nil, "이 수집물에는 unified_log 추출물이 없고, `log show` 도 실행할 수 없습니다 (" +
			err.Error() + "). `log show` 는 macOS 전용이므로, 이 수집물은 Mac 에서 분석해야 " +
			"unified_log 가 채워집니다 -- 지금 결과에 unified_log 행이 없는 것은 " +
			"로그에 아무것도 없었다는 뜻이 아닙니다"
	}
	return &logJSON{
		r: stdout,
		close: func() error {
			// Drain before Wait: a decode error above leaves output unread,
			// and Wait would otherwise block on the still-full pipe.
			io.Copy(io.Discard, stdout) //nolint:errcheck
			return cmd.Wait()
		},
		origin: "log_show",
		what:   "log show",
	}, ""
}
