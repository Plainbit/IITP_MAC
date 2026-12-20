package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl"
	"github.com/plonxyz/triagectl/internal/analysis"
	"github.com/plonxyz/triagectl/internal/gui"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
	"github.com/plonxyz/triagectl/internal/parsers"
	"github.com/plonxyz/triagectl/internal/report"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App is the analyzer GUI. It never touches the machine under examination:
// it is pointed at a directory the collector produced and does the parsing,
// scoring and report rendering there.
type App struct {
	ctx context.Context

	// reports serves the finished report back to this window. It is wired
	// into the asset server in main.go and only given a directory once a
	// run has written one.
	reports *reportServer
}

func NewApp() *App { return &App{reports: &reportServer{}} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// SelectCollectionDir asks for the directory the collector wrote.
func (a *App) SelectCollectionDir() string {
	return gui.SelectDir(a.ctx, "수집물 디렉터리 선택")
}

// GenerateReport parses a collection and renders its report.
//
// It takes no options any more. The four the GUI used to offer -- CSV,
// Timeline, skipping unified logs, decrypting the login keychain -- were
// either a developer switch or an export nobody asked this window for, and
// all four are still on triagectl-analyze as --csv, --timeline,
// --skip-unified-logs and --decrypt-keychain.
func (a *App) GenerateReport(collectionDir string) gui.CollectionResult {
	startTime := time.Now()

	if collectionDir == "" {
		return gui.CollectionResult{Error: "수집물 디렉터리를 선택하십시오."}
	}
	dir, why := resolveCollectionDir(collectionDir)
	if why != "" {
		return gui.CollectionResult{Error: why}
	}
	collectionDir = dir

	// Analysis reads the evidence tree; 불러오기 does not. A directory
	// carrying only artifacts.db is a collection (see resolveCollectionDir)
	// but there is nothing here to parse, and parsing it anyway would write
	// an empty database over the one already there.
	if st, err := os.Stat(filepath.Join(collectionDir, "files")); err != nil || !st.IsDir() {
		return gui.CollectionResult{Error: "이 디렉터리에는 files/ 가 없어 분석할 원본이 없습니다. " +
			"이미 분석된 수집물이라면 '📂 불러오기' 로 여십시오: " + collectionDir}
	}

	// Classify by the rules the collection was taken under, not this
	// machine's: a tool the operator added in the collector travels in
	// configs-used/ and exists nowhere else.
	triagectl.SetCollectionConfigDir(collectionDir)

	runtime.EventsEmit(a.ctx, "log", "수집 데이터 로드 중...")
	liveArtifacts, err := output.ReadLiveArtifacts(collectionDir)
	if err != nil {
		return gui.CollectionResult{Error: "수집 데이터 읽기 실패: " + err.Error()}
	}

	runtime.EventsEmit(a.ctx, "log", "파일 파싱 중...")
	parsers.OnParserStart = func(name string) {
		runtime.EventsEmit(a.ctx, "log", "  파싱: "+name)
	}
	fileArtifacts := parsers.ParseAll(collectionDir)

	allArtifacts := append(liveArtifacts, fileArtifacts...)

	runtime.EventsEmit(a.ctx, "log", "분석 실행 중...")
	analysis.OnProgress = func(message string) {
		runtime.EventsEmit(a.ctx, "log", "  "+message)
	}
	allArtifacts = analysis.RunAll(allArtifacts)

	var emptyResults []models.CollectionResult

	// A Data key that cannot have a column of its own is a field of the
	// evidence that this database will not contain. Say so.
	output.OnDroppedColumn = func(table, key, reason string) {
		runtime.EventsEmit(a.ctx, "log",
			fmt.Sprintf("경고: %s 의 '%s' 값을 기록하지 못했습니다 -- %s", table, key, reason))
	}

	dbPath := filepath.Join(collectionDir, "artifacts.db")
	os.Remove(dbPath) // re-running report on the same dir shouldn't duplicate rows
	sqliteWriter, err := output.NewSQLiteWriter(dbPath)
	if err != nil {
		return gui.CollectionResult{Error: "SQLite 작성기 초기화 실패: " + err.Error()}
	}
	defer sqliteWriter.Close()
	if err := sqliteWriter.WriteMany(allArtifacts); err != nil {
		return gui.CollectionResult{Error: "SQLite 기록 실패: " + err.Error()}
	}
	runtime.EventsEmit(a.ctx, "log", "SQLite: "+dbPath)

	runtime.EventsEmit(a.ctx, "log", "FSEvents 파싱 중...")
	parsers.OnFSEventProgress = func(message string) {
		runtime.EventsEmit(a.ctx, "log", "  "+message)
	}
	if err := parsers.StreamFSEvents(collectionDir, sqliteWriter); err != nil {
		return gui.CollectionResult{Error: "FSEvents 기록 실패: " + err.Error()}
	}

	runtime.EventsEmit(a.ctx, "log", "통합 로그(unified_logs) 파싱 중...")
	parsers.OnUnifiedLogProgress = func(message string) {
		runtime.EventsEmit(a.ctx, "log", "  "+message)
	}
	if err := parsers.StreamUnifiedLogs(collectionDir, sqliteWriter); err != nil {
		return gui.CollectionResult{Error: "통합 로그 기록 실패: " + err.Error()}
	}

	// artifacts.db is now the source of truth for everything below --
	// CSV/timeline/HTML all query it directly instead of taking this slice,
	// so it can be freed here rather than sitting in memory for the rest of
	// report generation (fsevents alone can put this in the millions of
	// entries on a real collection).
	db := sqliteWriter.DB()
	allArtifacts = nil
	liveArtifacts = nil
	fileArtifacts = nil

	// Integrity checks over the finished database, before anything is
	// rendered from it. They are written into artifacts.db as well as
	// logged, so a report carries its own verdict rather than leaving it
	// in a window someone has already closed.
	invResults := output.CheckInvariants(db, collectionDir, time.Now())
	// The checks are about the examined collection, so their rows name it
	// the way every other row does -- one meaning per column.
	sqliteWriter.WriteMany(output.InvariantArtifacts(parsers.CollectedHostname(collectionDir), invResults)) //nolint:errcheck
	violations := 0
	for _, r := range invResults {
		if r.Violated() {
			violations++
			runtime.EventsEmit(a.ctx, "log",
				fmt.Sprintf("  [무결성] %s: %d행 -- %s", r.Name, r.Count, r.Means))
		}
	}
	if violations == 0 {
		runtime.EventsEmit(a.ctx, "log",
			fmt.Sprintf("  무결성 점검 %d건: 위반 없음", len(invResults)))
	}

	reportPath := filepath.Join(collectionDir, "report.html")
	elapsed := time.Since(startTime)
	if err := report.GenerateHTMLReport(reportPath, db, emptyResults, elapsed); err != nil {
		return gui.CollectionResult{Error: "HTML 리포트 생성 실패: " + err.Error()}
	}
	runtime.EventsEmit(a.ctx, "log", "HTML 리포트: "+reportPath)

	// Only now, with the file actually written: until this point a request
	// under reportRoute would serve a half-built or stale report.
	a.reports.serve(collectionDir)

	return gui.CollectionResult{
		OutputDir: collectionDir,
		Total:     len(allArtifacts),
		Elapsed:   elapsed.Round(time.Millisecond).String(),
	}
}

// OpenCollection shows the report for a collection that has already been
// analyzed, without parsing anything again.
//
// Closing the analyzer used to mean losing the report until the whole
// analysis had been repeated -- 36 minutes on a real collection -- because
// the only thing that ever pointed the server at a directory was the end
// of a run. That was tolerable while the report was a page you read once.
// It stopped being tolerable when the sections started paging through the
// whole database and answering SQL, because then it is something an
// examiner comes back to.
//
// It re-renders rather than serving the report.html already sitting there.
// The file is a snapshot of the template that produced it, so an older one
// opens but behaves like the build that wrote it -- its sections would
// still be 200 static rows. GenerateHTMLReport only queries artifacts.db,
// which is the expensive part that is already done.
func (a *App) OpenCollection(collectionDir string) gui.CollectionResult {
	start := time.Now()

	if collectionDir == "" {
		return gui.CollectionResult{Error: "수집물 디렉터리를 선택하십시오."}
	}
	dir, why := resolveCollectionDir(collectionDir)
	if why != "" {
		return gui.CollectionResult{Error: why}
	}

	dbPath := filepath.Join(dir, "artifacts.db")
	if _, err := os.Stat(dbPath); err != nil {
		return gui.CollectionResult{Error: "이 수집물에는 artifacts.db 가 없습니다. " +
			"아직 분석한 적이 없는 수집물이므로 '보고서 생성' 으로 한 번 분석해야 합니다: " + dir}
	}

	runtime.EventsEmit(a.ctx, "log", "기존 분석 결과 불러오는 중: "+dbPath)
	db, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(dbPath)+"?mode=ro")
	if err != nil {
		return gui.CollectionResult{Error: "artifacts.db 를 열지 못했습니다: " + err.Error()}
	}
	defer db.Close()

	reportPath := filepath.Join(dir, "report.html")
	if err := report.GenerateHTMLReport(reportPath, db, nil, time.Since(start)); err != nil {
		return gui.CollectionResult{Error: "HTML 리포트 생성 실패: " + err.Error()}
	}
	runtime.EventsEmit(a.ctx, "log", "HTML 리포트: "+reportPath)
	a.reports.serve(dir)

	return gui.CollectionResult{
		OutputDir: dir,
		Elapsed:   time.Since(start).Round(time.Millisecond).String(),
	}
}

// resolveCollectionDir turns what the user typed into a directory this can
// actually work in, or explains why it cannot.
//
// It exists because the first thing that noticed a bad path used to be
// SQLite, and it noticed late: sql.Open does not touch the file, so a wrong
// directory surfaced as "unable to open database: no such file or
// directory" from the first write, well after parsing had already run. The
// checks below are the ones whose failure the examiner can act on, in the
// order that makes the message specific.
func resolveCollectionDir(in string) (dir, problem string) {
	dir = strings.TrimSpace(in)
	dir = strings.Trim(dir, "\"'")
	// A path typed by hand often starts with ~, which is the shell's
	// expansion and not the filesystem's; Go would look for a directory
	// literally named "~".
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, strings.TrimPrefix(dir, "~"))
		}
	}
	if !filepath.IsAbs(dir) {
		// A GUI launched from Finder has / as its working directory, so a
		// relative path means something different here than in a terminal.
		return "", "절대 경로를 지정하십시오: " + dir
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", "디렉터리를 열 수 없습니다: " + err.Error()
	}
	if !info.IsDir() {
		return "", "디렉터리가 아닙니다: " + dir
	}

	// files/ or artifacts.db makes a directory a collection. Either alone is
	// enough, because the two halves travel separately on purpose: a
	// collection that has already been analyzed can be carried as its
	// artifacts.db and report.html -- a few gigabytes instead of the whole
	// evidence tree -- and opened on another machine. That matters most on
	// Windows, where copying the tree is itself the lossy step: paths over
	// MAX_PATH and NFD filenames drop thousands of files that the database
	// already holds parsed rows for. 불러오기 reads only the database, so a
	// copy that lost files produces the same report as one that did not.
	//
	// GenerateReport still needs files/ and says so itself; what this
	// decides is only whether the path names a collection at all.
	//
	// Pointing one level too high is the easy mistake, so look just below
	// before giving up.
	if isCollectionDir(dir) {
		return dir, writableProblem(dir)
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			inner := filepath.Join(dir, e.Name())
			if isCollectionDir(inner) {
				return inner, writableProblem(inner)
			}
		}
	}
	return "", "수집물이 아닙니다 (files/ 도 artifacts.db 도 없습니다): " + dir

}

// isCollectionDir reports whether dir holds either half of a collection.
func isCollectionDir(dir string) bool {
	if st, err := os.Stat(filepath.Join(dir, "files")); err == nil && st.IsDir() {
		return true
	}
	if st, err := os.Stat(filepath.Join(dir, "artifacts.db")); err == nil && !st.IsDir() {
		return true
	}
	return false
}

// writableProblem reports why the analyzer cannot write into dir, or "".
//
// The report, the database, the CSVs and the timeline all land beside the
// evidence, so a directory that reads fine but cannot be written to fails
// the whole run -- and it failed late and obscurely, as SQLite's "unable
// to open database file" at the first INSERT. A collection opened from a
// disk image, a read-only volume, or a folder this app has not been
// granted access to all look like that. Probing with a real file says
// which, before any work is done.
func writableProblem(dir string) string {
	probe := filepath.Join(dir, ".triagectl-write-test")
	f, err := os.Create(probe)
	if err != nil {
		// The common case has a specific cause and a one-line cure: the
		// collector elevates itself, so a collection it made is owned by
		// root, readable by anyone and writable by nobody else. Saying
		// "permission denied" alone sends the examiner looking at macOS
		// privacy settings, which is the wrong place. See
		// ownerhint_darwin.go -- the check needs a macOS stat struct, and
		// off macOS there is no such ownership to report.
		if hint := rootOwnedHint(dir); hint != "" {
			return hint
		}
		return "이 디렉터리에 쓸 수 없습니다 (보고서·DB 가 여기 생성됩니다): " + err.Error()
	}
	f.Close()
	os.Remove(probe)
	return ""
}
