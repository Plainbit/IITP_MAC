package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/plonxyz/triagectl/internal/collectors"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
	"github.com/plonxyz/triagectl/internal/progress"
)

func runCollect(args []string) {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	outputDir := fs.String("output", "./triagectl-output", "출력 디렉토리")
	listFlag := fs.Bool("list", false, "사용 가능한 collector 목록 출력 후 종료")
	timeout := fs.Int("timeout", 7200, "전체 타임아웃 (초)")
	collectorFilter := fs.String("collectors", "", "실행할 collector ID (쉼표 구분; 기본: 전체)")
	targetFilter := fs.String("targets", "", "수집할 file_targets 대상 ID (쉼표 구분; 기본: 전체)")
	commandFilter := fs.String("commands", "", "실행할 live_commands 명령 ID (쉼표 구분; 기본: 전체)")
	collectorTimeout := fs.Int("collector-timeout", 600, "collector별 타임아웃 (초)")
	concurrency := fs.Int("concurrency", 4, "동시 실행 collector 수")
	_ = fs.Bool("collect-files", false, "원본 파일 복사 + SHA256 매니페스트 생성 (deprecated: 항상 수집됨)")
	logPeriod := fs.String("log-period", "", "unified_logs 수집 기간 (예: 1h, 7d; 기본: 전체)")
	fs.Parse(args)

	if *listFlag {
		printCollectors()
		return
	}

	collectors.UnifiedLogPeriod = *logPeriod
	collectors.TargetFilter = csvToSet(*targetFilter)
	collectors.CommandFilter = csvToSet(*commandFilter)

	// Print banner
	banner := fmt.Sprintf("IITP_MAC v%s", version)
	const boxWidth = 39
	pad := boxWidth - displayWidth(banner)
	left := pad / 2
	right := pad - left
	fmt.Println("╔═══════════════════════════════════════╗")
	fmt.Printf("║%s%s%s║\n", strings.Repeat(" ", left), banner, strings.Repeat(" ", right))
	fmt.Println("╚═══════════════════════════════════════╝")
	fmt.Println()

	if enabled, _, err := collectors.CheckSIP(); err == nil && enabled {
		fmt.Println("⚠️  SIP(System Integrity Protection)가 켜져 있습니다.")
		fmt.Println("    이 경우 시스템 수준 보호 아티팩트(예: 시스템 KnowledgeC 앱 사용 이력)가 수집되지 않을 수 있습니다.")
		fmt.Println("    수집 후 collection_status.html에서 SIP로 막힌 대상을 확인할 수 있습니다.")
		fmt.Println()
	}

	// Create output directory
	ts := time.Now().Format("20060102-150405")
	hostname, _ := os.Hostname()
	collectionDir := filepath.Join(*outputDir, fmt.Sprintf("%s-%s", hostname, ts))

	if err := os.MkdirAll(collectionDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "출력 디렉토리 생성 실패: %v\n", err)
		os.Exit(1)
	}
	// Before anything is collected, so the walks that follow already see it
	// and step around this directory instead of collecting it as evidence.
	if err := collectors.WriteCollectionMarker(collectionDir); err != nil {
		fmt.Fprintf(os.Stderr, "경고: 수집 산출물 표식을 쓰지 못했습니다(%v). 이 디렉토리가 수집 대상 안에 있으면 자기 자신을 수집할 수 있습니다.\n", err)
	}
	// The rules this run collects under, kept with it -- see the same call
	// in the GUI.
	if err := collectors.WriteConfigsUsed(collectionDir); err != nil {
		fmt.Fprintf(os.Stderr, "경고: 사용한 설정을 수집물에 기록하지 못했습니다(%v). 분석기가 자기 쪽 설정으로 분류합니다.\n", err)
	}
	collectors.UnifiedLogOutputDir = collectionDir
	collectors.LiveCommandOutputDir = collectionDir
	collectors.FileTargetsOutputDir = collectionDir
	collectors.ResetFileCopyResults()
	// Extraction is four `log show` runs over the whole archive; without
	// this the collector sits silent on one step for minutes.
	collectors.OnUnifiedLogExtract = func(message string) {
		fmt.Printf("  %s\n", message)
	}
	fmt.Printf("출력 디렉토리: %s\n\n", collectionDir)

	if !collectors.SelfGuardEnabled() {
		fmt.Printf("⚠️  자기 산출물 건너뛰기가 꺼져 있습니다 (TRIAGECTL_SELF_GUARD=off 또는 %s).\n", collectors.SelfGuardOffSentinel)
		fmt.Println("    변위 파일 탐색이 과거 산출물 안의 도구 사본을 찾아내 보고합니다.")
		fmt.Println("    가드가 무엇을 걸러내는지 재기 위한 수집이며, 증거로 쓰면 안 됩니다.")
		fmt.Println()
	}

	if why := collectors.SyncedOutputWarning(collectionDir); why != "" {
		fmt.Printf("⚠️  출력 디렉토리가 클라우드로 동기화됩니다 (%s).\n", why)
		fmt.Println("    수집물에는 메일·키체인·브라우저 기록 등 이 Mac에서 복사한 증거가 들어갑니다.")
		fmt.Println("    그대로 두면 그 증거가 조사자의 iCloud 계정으로 업로드됩니다.")
		fmt.Println("    -output 으로 동기화되지 않는 위치나 외장 디스크를 지정하십시오.")
		fmt.Println()
	}

	// Written before collecting so it survives even a run that is cut short.
	if err := output.WriteLiveArtifacts(collectionDir, "collection_settings",
		[]models.Artifact{collectors.CollectionSettings(hostname, collectionDir)}); err != nil {
		fmt.Fprintf(os.Stderr, "수집 설정 기록 실패: %v\n", err)
	}

	activeCollectors := filterCollectors(*collectorFilter)
	tracker := progress.NewTracker(len(activeCollectors))
	collectors.OnFileCopyStart = tracker.File

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Second)
	defer cancel()

	startTime := time.Now()
	fmt.Println("[1/2] 아티팩트 수집 및 원본 파일 복사 중...")
	fmt.Println()

	semaphore := make(chan struct{}, *concurrency)
	var wg sync.WaitGroup
	resultsCh := make(chan models.CollectionResult, len(activeCollectors))

	for _, collector := range activeCollectors {
		wg.Add(1)
		go func(c collectors.Collector) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			tracker.Start(c.Name())

			// file_targets copies the bulk of the filesystem and unified_logs
			// now runs `log show` once per category over the whole archive;
			// give both the full global budget instead of the tighter
			// per-collector timeout so a large disk or a long log retention
			// isn't cut short (both are ctx-cancellable, so they are still
			// bounded by --timeout — no infinite hang).
			//
			// unified_logs was inside the per-collector timeout when all it
			// did was `log collect`. Extraction scales with how much the
			// machine logged, which is not something a fixed 600s knows
			// anything about, and being cut short there is a partial extract
			// — exactly the silent incompleteness this collector exists to
			// avoid.
			collectorCtx := ctx
			collectorCancel := context.CancelFunc(func() {})
			if c.ID() != "file_targets" && c.ID() != "unified_logs" {
				collectorCtx, collectorCancel = context.WithTimeout(ctx, time.Duration(*collectorTimeout)*time.Second)
			}
			defer collectorCancel()

			start := time.Now()
			artifacts, err := c.Collect(collectorCtx)
			dur := time.Since(start)

			resultsCh <- models.CollectionResult{
				CollectorID: c.ID(),
				Artifacts:   artifacts,
				Error:       err,
				Duration:    dur,
				StartedAt:   start,
			}
		}(collector)
	}

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	totalArtifacts := 0
	successfulCollectors := 0
	failedCollectors := 0

	for result := range resultsCh {
		if result.Error != nil {
			tracker.Fail(result.CollectorID, result.Error)
			failedCollectors++
			continue
		}
		if live := output.LiveArtifacts(result.CollectorID, result.Artifacts); len(live) > 0 {
			if err := output.WriteLiveArtifacts(collectionDir, result.CollectorID, live); err != nil {
				fmt.Fprintf(os.Stderr, "live 기록 실패 (%s): %v\n", result.CollectorID, err)
			}
		}
		totalArtifacts += len(result.Artifacts)
		tracker.Success(result.CollectorID, len(result.Artifacts))
		successfulCollectors++
	}

	tracker.Finish()

	// Sources were copied by the collectors as they were discovered; collect the
	// outcomes and write the integrity manifest.
	fileResults := collectors.FileCopyResults()
	if err := output.WriteFileManifest(fileResults, collectionDir); err != nil {
		fmt.Fprintf(os.Stderr, "파일 매니페스트 기록 실패: %v\n", err)
	}
	copied, skipped, failed, notfound := 0, 0, 0, 0
	for _, r := range fileResults {
		switch {
		case r.NotFound:
			notfound++
		case r.Skipped:
			skipped++
		case r.Error != "":
			failed++
		default:
			copied++
		}
	}
	fmt.Printf("  복사: %d  건너뜀: %d  파일없음: %d  실패: %d\n", copied, skipped, notfound, failed)
	fmt.Printf("  매니페스트: %s\n", filepath.Join(collectionDir, "files", "MANIFEST.txt"))

	// Completeness/integrity check: independently re-inspect the configured
	// targets and confirm each expected file was actually collected at the
	// right size. Catches silent partial collection (e.g. a timeout cutting
	// the target loop short).
	fmt.Println("\n[2/2] 수집 검증 중...")
	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Second)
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
	if err := output.WriteVerifyReport(verifyRep, collectionDir); err != nil {
		fmt.Fprintf(os.Stderr, "검증 리포트 기록 실패: %v\n", err)
	}

	// Target-level status report (HTML): shows, per configured target, whether
	// it was collected, absent (file not present), or failed (error/timeout).
	statusRows, statusSum := collectors.BuildCollectionStatus(statuses, fileResults, startTime)
	if err := collectors.WriteCollectionStatusHTML(statusRows, statusSum, hostname, collectionDir); err != nil {
		fmt.Fprintf(os.Stderr, "상태 리포트 기록 실패: %v\n", err)
	}

	fmt.Printf("  대상: %d  수집: %d  부분: %d  오류: %d  접근거부: %d  SIP: %d  파일미존재: %d\n",
		statusSum.Total, statusSum.Collected, statusSum.Partial, statusSum.Error,
		statusSum.Denied, statusSum.SIP, statusSum.Absent)
	if statusSum.Denied > 0 {
		fmt.Println("  ⚠️  권한 부족으로 접근 못한 대상이 있습니다 — sudo + 전체 디스크 접근(FDA)로 재실행하세요.")
	}
	if verifyRep.HasProblems() || statusSum.Error > 0 || statusSum.Partial > 0 {
		fmt.Printf("  ⚠️  수집이 불완전합니다. 상세: %s\n", filepath.Join(collectionDir, "collection_status.html"))
		fmt.Println("     (per-collector 타임아웃을 늘리려면 --collector-timeout 옵션을 사용하세요)")
	} else {
		fmt.Printf("  상태 리포트: %s\n", filepath.Join(collectionDir, "collection_status.html"))
	}

	// Collected as root, so hand the result to whoever asked for it --
	// otherwise the analyzer, which runs unprivileged, cannot write its
	// report beside the evidence.
	if n, err := collectors.HandOverOwnership(collectionDir); err != nil {
		fmt.Printf("  ⚠️  소유권 이전 실패 (%d개 처리): %v\n", n, err)
		fmt.Println("     분석 전에 chown 이 필요할 수 있습니다.")
	} else if n > 0 {
		fmt.Printf("  소유권 이전: %d개 항목\n", n)
	}

	duration := time.Since(startTime)

	// Print summary
	fmt.Println()
	fmt.Println("═══════════════════════════════════════")
	fmt.Println("수집 요약")
	fmt.Println("═══════════════════════════════════════")
	fmt.Printf("소요 시간:        %v\n", duration.Round(time.Millisecond))
	fmt.Printf("총 아티팩트:      %d\n", totalArtifacts)
	fmt.Printf("성공한 collector: %d\n", successfulCollectors)
	fmt.Printf("실패한 collector: %d\n", failedCollectors)
	fmt.Println()

	fmt.Println()
	fmt.Println("출력 파일:")
	fmt.Printf("  - live 데이터: %s\n", filepath.Join(collectionDir, "files", "live"))
	fmt.Printf("  - 원본 파일:   %s\n", filepath.Join(collectionDir, "files"))
	fmt.Println()
	fmt.Printf("리포트 생성: triagectl report --input %s --html\n", collectionDir)
	fmt.Println()
	fmt.Println("수집 완료!")
}

func printCollectors() {
	fmt.Println("사용 가능한 Collector:")
	fmt.Println("======================")
	for _, collector := range collectors.Registry {
		rootRequired := ""
		if collector.RequiresRoot() {
			rootRequired = " [ROOT 필요]"
		}
		fmt.Printf("  %-25s - %s%s\n", collector.ID(), collector.Description(), rootRequired)
	}
	fmt.Printf("\n총 %d개\n", len(collectors.Registry))

	// Granular items selectable via --targets / --commands.
	if targets, err := collectors.LoadTargets(); err == nil {
		fmt.Println("\nfile_targets 대상 (--targets):")
		fmt.Println("==============================")
		for _, t := range targets.Targets {
			fmt.Printf("  %-24s - %s\n", t.ID, t.Description)
		}
	}
	if cmds, err := collectors.LoadLiveCommands(); err == nil {
		fmt.Println("\nlive_commands 명령 (--commands):")
		fmt.Println("================================")
		for _, c := range cmds.Commands {
			fmt.Printf("  %-24s - %s\n", c.ID, c.Description)
		}
	}
}

// csvToSet parses a comma-separated ID list into a lookup set, or nil when
// empty (meaning "all").
func csvToSet(s string) map[string]bool {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	m := make(map[string]bool)
	for _, id := range strings.Split(s, ",") {
		if id = strings.TrimSpace(id); id != "" {
			m[id] = true
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func filterCollectors(filter string) []collectors.Collector {
	if filter == "" {
		return collectors.Registry
	}
	allowed := make(map[string]bool)
	for _, id := range strings.Split(filter, ",") {
		id = strings.TrimSpace(id)
		if id != "" {
			allowed[id] = true
		}
	}
	var filtered []collectors.Collector
	for _, c := range collectors.Registry {
		if allowed[c.ID()] {
			filtered = append(filtered, c)
		}
	}
	if len(filtered) == 0 {
		fmt.Fprintf(os.Stderr, "경고: '%s'에 해당하는 collector 없음, 전체 실행\n", filter)
		return collectors.Registry
	}
	return filtered
}
