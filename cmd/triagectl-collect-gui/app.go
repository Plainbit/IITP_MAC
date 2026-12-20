package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/plonxyz/triagectl/internal/collectors"
	"github.com/plonxyz/triagectl/internal/gui"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App is the collector GUI. It runs on the machine under examination and
// does one thing: acquire artifacts and write them out. Parsing, scoring
// and report rendering live in the analyzer, a separate app, so none of
// that work -- minutes of CPU and gigabytes of writes -- happens here.
type App struct {
	ctx               context.Context
	lastCollectionDir string
}

func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// SelectOutputDir opens a native directory picker and returns the chosen path.
func (a *App) SelectOutputDir() string {
	return gui.SelectDir(a.ctx, "Select Output Directory")
}

type PrivilegeStatus struct {
	IsRoot     bool `json:"is_root"`
	HasFDA     bool `json:"has_fda"`
	UID        int  `json:"uid"`
	SIPEnabled bool `json:"sip_enabled"`
}

// CheckPrivileges returns whether the app is running as root, has Full Disk
// Access, and whether SIP is enabled -- all surfaced together in the same
// pre-flight check screen, since SIP (like missing root/FDA) means some
// artifacts (e.g. the system-level KnowledgeC app-usage history) won't
// collect, and the operator should see that before starting, not just in
// collection_status.html afterward.
func (a *App) CheckPrivileges() PrivilegeStatus {
	uid := os.Getuid()
	euid := os.Geteuid()
	isRoot := uid == 0 || euid == 0

	// FDA check: try opening a TCC-protected file
	hasFDA := false
	home, _ := os.UserHomeDir()
	tccPath := filepath.Join(home, "Library/Application Support/com.apple.TCC/TCC.db")
	if f, err := os.Open(tccPath); err == nil {
		f.Close()
		hasFDA = true
	}

	sipEnabled, _, _ := collectors.CheckSIP()

	return PrivilegeStatus{IsRoot: isRoot, HasFDA: hasFDA, UID: uid, SIPEnabled: sipEnabled}
}

// RequestAdminAndRestart re-launches the binary with administrator privileges
// using macOS Authorization Services (AuthorizationExecuteWithPrivileges).
// This maintains the app bundle context so FDA is preserved in the elevated process.
func (a *App) RequestAdminAndRestart() string {
	exe, err := os.Executable()
	if err != nil {
		return "실행 경로를 찾을 수 없습니다: " + err.Error()
	}

	if status := requestAdminAndRelaunch(exe); status != 0 {
		return fmt.Sprintf("관리자 권한 요청 실패 (code: %d)", status)
	}

	// Give the elevated process time to start before exiting
	time.Sleep(500 * time.Millisecond)
	os.Exit(0)
	return ""
}

// OpenFDASettings opens macOS System Settings to the Full Disk Access page.
func (a *App) OpenFDASettings() {
	exec.Command("open", "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles").Run()
}

// CollectionOptions is what an acquisition needs. The report-generation
// fields it used to carry -- output formats, skip_unified_logs, the
// keychain password -- moved to the analyzer's AnalyzeOptions along with
// the code that read them, so the collector no longer describes work it
// does not do.
type CollectionOptions struct {
	Collectors  []string `json:"collectors"`
	TargetIDs   []string `json:"target_ids"`  // selected file_targets IDs (empty = all)
	CommandIDs  []string `json:"command_ids"` // selected live_commands IDs (empty = all)
	OutputDir   string   `json:"output_dir"`
	Timeout     int      `json:"timeout"`
	Concurrency int      `json:"concurrency"`
	LogPeriod   string   `json:"log_period"` // e.g. "1h", "7d", "30d"; empty = all
}

// CollectionItem is a single selectable unit within a collector, sent to the

type CollectionItem struct {
	Collector    string `json:"collector"` // file_targets | live_commands | unified_logs
	ID           string `json:"id"`
	Description  string `json:"description"`
	RequiresRoot bool   `json:"requires_root"`
	Permission   string `json:"permission,omitempty"`
}

// GetCollectionItems parses the collector config files and returns every
// selectable item, grouped by collector, for the frontend selection list.
func (a *App) GetCollectionItems() []CollectionItem {
	var items []CollectionItem

	if targets, err := collectors.LoadTargets(); err == nil {
		for _, t := range targets.Targets {
			items = append(items, CollectionItem{
				Collector:    "file_targets",
				ID:           t.ID,
				Description:  t.Description,
				RequiresRoot: t.Permission == "root" || t.Permission == "root_fda",
				Permission:   t.Permission,
			})
		}
	}

	if cmds, err := collectors.LoadLiveCommands(); err == nil {
		for _, c := range cmds.Commands {
			items = append(items, CollectionItem{
				Collector:    "live_commands",
				ID:           c.ID,
				Description:  c.Description,
				RequiresRoot: c.RequiresRoot,
			})
		}
	}

	items = append(items, CollectionItem{
		Collector:    "unified_logs",
		ID:           "unified_logs",
		Description:  "통합 로그 아카이브 (.logarchive) + 분석용 추출 (log show, 수 분 소요)",
		RequiresRoot: true,
	})

	return items
}

func (a *App) Collect(opts CollectionOptions) gui.CollectionResult {
	startTime := time.Now()

	outDir := opts.OutputDir
	if outDir == "" {
		home, _ := os.UserHomeDir()
		outDir = filepath.Join(home, "triagectl-output")
	}

	ts := startTime.Format("20060102-150405")
	hostname, _ := os.Hostname()
	collectionDir := filepath.Join(outDir, fmt.Sprintf("%s-%s", hostname, ts))

	if err := os.MkdirAll(collectionDir, 0755); err != nil {
		return gui.CollectionResult{Error: err.Error()}
	}
	// Before anything is collected, so the walks that follow already see it
	// and step around this directory instead of collecting it as evidence.
	if err := collectors.WriteCollectionMarker(collectionDir); err != nil {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("경고: 수집 산출물 표식을 쓰지 못했습니다(%v). 이 디렉토리가 수집 대상 안에 있으면 자기 자신을 수집할 수 있습니다.", err))
	}
	// The rules this run collects under, kept with it: a tool the operator
	// added here exists in no other copy of the config, so without this the
	// analyzer would collect its paths and then not recognise them.
	if err := collectors.WriteConfigsUsed(collectionDir); err != nil {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("경고: 사용한 설정을 수집물에 기록하지 못했습니다(%v). 분석기가 자기 쪽 설정으로 분류합니다.", err))
	}
	if !collectors.SelfGuardEnabled() {
		runtime.EventsEmit(a.ctx, "log",
			fmt.Sprintf("⚠️ 자기 산출물 건너뛰기가 꺼져 있습니다 (%s). 변위 파일 탐색이 과거 산출물 안의 도구 사본을 보고합니다. 가드 측정용 수집이며 증거로 쓰면 안 됩니다.", collectors.SelfGuardOffSentinel))
	}
	if why := collectors.SyncedOutputWarning(collectionDir); why != "" {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf(
			"⚠️ 출력 디렉토리가 클라우드로 동기화됩니다 (%s). 수집물에 담기는 메일·키체인·브라우저 기록이 조사자의 iCloud 계정으로 업로드됩니다. 동기화되지 않는 위치나 외장 디스크를 쓰십시오.", why))
	}

	// Written before collecting so it survives even a run that is cut short.
	output.WriteLiveArtifacts(collectionDir, "collection_settings", //nolint:errcheck
		[]models.Artifact{collectors.CollectionSettings(hostname, collectionDir)})

	activeCollectors := filterCollectors(opts.Collectors)
	collectors.TargetFilter = sliceToSet(opts.TargetIDs)
	collectors.CommandFilter = sliceToSet(opts.CommandIDs)
	collectors.UnifiedLogPeriod = opts.LogPeriod
	collectors.FileTargetsOutputDir = collectionDir
	collectors.ResetFileCopyResults()
	collectors.UnifiedLogOutputDir = collectionDir
	collectors.LiveCommandOutputDir = collectionDir
	// Extraction is four `log show` runs over the whole archive; without
	// this the collector sits silent on one step for minutes.
	collectors.OnUnifiedLogExtract = func(message string) {
		runtime.EventsEmit(a.ctx, "log", "  "+message)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 7200
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()

	total := len(activeCollectors)
	semaphore := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	resultsCh := make(chan models.CollectionResult, total)

	for i, c := range activeCollectors {
		wg.Add(1)
		go func(c collectors.Collector, idx int) {
			defer wg.Done()

			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			runtime.EventsEmit(a.ctx, "collector:start", map[string]interface{}{
				"id": c.ID(), "index": idx, "total": total,
			})

			// file_targets copies the bulk of the filesystem and unified_logs
			// now runs `log show` once per category over the whole archive;
			// give both the full global budget instead of a tight
			// per-collector timeout so a large disk or a long log retention
			// isn't cut short (both are ctx-cancellable, so they stay bounded
			// by the global timeout — no infinite hang). See the same change
			// in cmd/triagectl-collect/collect.go for why unified_logs moved.
			cCtx := ctx
			cCancel := context.CancelFunc(func() {})
			if c.ID() != "file_targets" && c.ID() != "unified_logs" {
				cCtx, cCancel = context.WithTimeout(ctx, 600*time.Second)
			}
			defer cCancel()

			start := time.Now()
			artifacts, err := c.Collect(cCtx)
			dur := time.Since(start)

			errStr := ""
			if err != nil {
				errStr = err.Error()
			}

			runtime.EventsEmit(a.ctx, "collector:done", map[string]interface{}{
				"id":    c.ID(),
				"count": len(artifacts),
				"error": errStr,
			})

			resultsCh <- models.CollectionResult{
				CollectorID: c.ID(),
				Artifacts:   artifacts,
				Error:       err,
				Duration:    dur,
				StartedAt:   start,
			}
		}(c, i)
	}

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	var rawArtifacts []models.Artifact
	for r := range resultsCh {
		if r.Error == nil {
			if live := output.LiveArtifacts(r.CollectorID, r.Artifacts); len(live) > 0 {
				output.WriteLiveArtifacts(collectionDir, r.CollectorID, live) //nolint:errcheck
			}
			rawArtifacts = append(rawArtifacts, r.Artifacts...)
		}
	}

	runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("[1/2] 아티팩트 수집: %d개", len(rawArtifacts)))

	// Sources were copied by the collectors as they were discovered; collect the
	// outcomes and write the integrity manifest.
	fileResults := collectors.FileCopyResults()
	output.WriteFileManifest(fileResults, collectionDir) //nolint:errcheck
	copied := 0
	for _, r := range fileResults {
		if !r.Skipped && !r.NotFound && r.Error == "" {
			copied++
		}
	}
	runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("원본 파일 복사: %d개 → %s/files/", copied, collectionDir))

	// Completeness/integrity check (see collect.go): independently re-enumerate
	// configured targets and confirm each expected file was collected at the
	// right size, so a silent partial collection is surfaced.
	runtime.EventsEmit(a.ctx, "log", "[2/2] 수집 검증 중...")
	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	statuses := collectors.InspectTargets(verifyCtx)
	verifyCancel()

	seenExpected := make(map[string]bool)
	var expectedFiles []string
	for _, s := range statuses {
		for _, f := range s.Files {
			if !seenExpected[f] {
				seenExpected[f] = true
				expectedFiles = append(expectedFiles, f)
			}
		}
	}

	verifyRep := output.VerifyCollection(expectedFiles, fileResults, collectionDir, startTime)
	output.WriteVerifyReport(verifyRep, collectionDir) //nolint:errcheck

	statusRows, statusSum := collectors.BuildCollectionStatus(statuses, fileResults, startTime)
	collectors.WriteCollectionStatusHTML(statusRows, statusSum, hostname, collectionDir) //nolint:errcheck

	// This app elevates itself, so everything it just wrote belongs to
	// root. The analyzer runs unprivileged and writes its report into this
	// same directory, which it cannot do until ownership moves.
	if n, err := collectors.HandOverOwnership(collectionDir); err != nil {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf(
			"⚠️ 소유권 이전 실패 (%d개 처리): %v — 분석 전에 chown 이 필요할 수 있습니다", n, err))
	} else if n > 0 {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("소유권 이전: %d개 항목", n))
	}

	if statusSum.Denied > 0 {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf(
			"⚠️ 권한 부족으로 접근 못한 대상 %d개 — sudo + 전체 디스크 접근(FDA) 필요", statusSum.Denied))
	}
	if statusSum.Error > 0 || statusSum.Partial > 0 || verifyRep.HasProblems() {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf(
			"⚠️ 수집 불완전 — 오류: %d, 부분: %d, 누락파일: %d (collection_status.html 참고)",
			statusSum.Error, statusSum.Partial, len(verifyRep.Missing)))
	} else {
		runtime.EventsEmit(a.ctx, "log", fmt.Sprintf(
			"✓ 수집 완료 — 원본 %d개 복사, 대상 %d개 확인 (collection_status.html)", copied, statusSum.Total))
	}

	a.lastCollectionDir = collectionDir

	return gui.CollectionResult{
		OutputDir: collectionDir,
		Total:     len(rawArtifacts),
		Elapsed:   time.Since(startTime).Round(time.Millisecond).String(),
	}
}

// GetLastCollectionDir returns the directory from the most recent Collect() call.
func (a *App) GetLastCollectionDir() string {
	return a.lastCollectionDir
}

// GenerateReport runs Phase 2: read files/live/ → analyze → generate HTML.

func sliceToSet(ids []string) map[string]bool {
	if len(ids) == 0 {
		return nil
	}
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func filterCollectors(ids []string) []collectors.Collector {
	if len(ids) == 0 {
		return collectors.Registry
	}
	allowed := make(map[string]bool)
	for _, id := range ids {
		allowed[id] = true
	}
	var filtered []collectors.Collector
	for _, c := range collectors.Registry {
		if allowed[c.ID()] {
			filtered = append(filtered, c)
		}
	}
	if len(filtered) == 0 {
		return collectors.Registry
	}
	return filtered
}

// ListAFTools returns the anti-forensic tools the next collection will use,
// built-in and operator-added alike.
func (a *App) ListAFTools() []collectors.AFTool {
	tools, err := collectors.ListAFTools()
	if err != nil {
		runtime.EventsEmit(a.ctx, "log", "안티포렌식 도구 목록을 읽지 못했습니다: "+err.Error())
		return nil
	}
	return tools
}

// AFCategories returns the categories already in use, for the picker.
func (a *App) AFCategories() []string { return collectors.AFCategories() }

// AddAFTool registers a tool and the paths to collect for it. Its name
// becomes a detection keyword, so the analyzer finds it in downloads, app
// lists and FSEvents too -- not only under the paths given here.
func (a *App) AddAFTool(name, category string, paths []string) string {
	if err := collectors.AddAFTool(name, category, paths); err != nil {
		return err.Error()
	}
	runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("안티포렌식 도구 추가: %s (%s) · 경로 %d개", name, category, len(paths)))
	return ""
}

// RemoveAFTool drops a tool, built-in or added alike. RestoreAFTools puts
// the built-in set back.
func (a *App) RemoveAFTool(name string) string {
	if err := collectors.RemoveAFTool(name); err != nil {
		return err.Error()
	}
	runtime.EventsEmit(a.ctx, "log", "안티포렌식 도구 삭제: "+name)
	return ""
}

// SetAFToolEnabled turns a tool off or back on. Off means off for both
// halves: its paths leave the collection list and its name stops being a
// detection keyword.
func (a *App) SetAFToolEnabled(name string, enabled bool) string {
	if err := collectors.SetAFToolEnabled(name, enabled); err != nil {
		return err.Error()
	}
	state := "사용"
	if !enabled {
		state = "사용 안 함 (수집·탐지 모두)"
	}
	runtime.EventsEmit(a.ctx, "log", "안티포렌식 도구 "+state+": "+name)
	return ""
}

// AddAFToolPath adds one collection path to an existing tool.
func (a *App) AddAFToolPath(name, path string) string {
	if err := collectors.AddAFToolPath(name, path); err != nil {
		return err.Error()
	}
	runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("안티포렌식 도구 경로 추가: %s ← %s", name, path))
	return ""
}

// RemoveAFToolPath drops one collection path from a tool.
func (a *App) RemoveAFToolPath(name, path string) string {
	if err := collectors.RemoveAFToolPath(name, path); err != nil {
		return err.Error()
	}
	runtime.EventsEmit(a.ctx, "log", fmt.Sprintf("안티포렌식 도구 경로 삭제: %s ← %s", name, path))
	return ""
}

// RestoreAFTools puts the built-in tools back, keeping operator-added ones.
func (a *App) RestoreAFTools() string {
	if err := collectors.RestoreAFTools(); err != nil {
		return err.Error()
	}
	runtime.EventsEmit(a.ctx, "log", "안티포렌식 도구 목록을 기본값으로 복원했습니다 (내가 추가한 도구는 유지)")
	return ""
}
