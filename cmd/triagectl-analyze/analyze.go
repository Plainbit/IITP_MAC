package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl"
	"github.com/plonxyz/triagectl/internal/analysis"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
	"github.com/plonxyz/triagectl/internal/parsers"
	"github.com/plonxyz/triagectl/internal/report"
	"golang.org/x/term"
)

func runReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	inputDir := fs.String("input", "", "수집 디렉토리 경로 (필수)")
	outputDir := fs.String("output", "", "리포트 출력 디렉토리 (기본: 수집 디렉토리)")
	enableHTML := fs.Bool("html", false, "HTML 리포트 생성")
	enableTimeline := fs.Bool("timeline", false, "timeline.csv 생성 (Timesketch 형식)")
	enableCSV := fs.Bool("csv", false, "artifacts.csv 생성")
	skipUnifiedLogs := fs.Bool("skip-unified-logs", false, "unified log 파싱 건너뛰기 (log show 4회 호출로 느림; 테스트용)")
	decryptKeychain := fs.Bool("decrypt-keychain", false, "로그인 키체인(login.keychain-db) 완전 복호화 -- macOS 로그인 비밀번호를 직접 입력받음")
	fs.Parse(args)

	if *inputDir == "" {
		fmt.Fprintf(os.Stderr, "오류: --input <수집디렉토리> 가 필요합니다.\n\n")
		fs.Usage()
		os.Exit(1)
	}

	if !*enableHTML && !*enableTimeline && !*enableCSV {
		fmt.Fprintf(os.Stderr, "오류: --html, --timeline, --csv 중 하나 이상을 지정하세요.\n\n")
		fs.Usage()
		os.Exit(1)
	}

	collectionDir, err := filepath.Abs(*inputDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "경로 오류: %v\n", err)
		os.Exit(1)
	}

	outDir := *outputDir
	if outDir == "" {
		outDir = collectionDir
	}

	fmt.Printf("수집 데이터 로드: %s\n", collectionDir)
	startTime := time.Now()

	// Classify by the rules the collection was taken under -- see the same
	// call in the analyzer GUI.
	triagectl.SetCollectionConfigDir(collectionDir)

	liveArtifacts, err := output.ReadLiveArtifacts(collectionDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "수집 데이터 읽기 실패: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  라이브 데이터: %d개 아티팩트\n", len(liveArtifacts))

	if *skipUnifiedLogs {
		parsers.SkipUnifiedLogs = true
		fmt.Println("(unified log 파싱 건너뜀: --skip-unified-logs)")
	}

	fmt.Println("파일 파싱 중...")
	parserCount := 0
	parsers.OnParserStart = func(name string) {
		parserCount++
		fmt.Printf("  [%d] %s\n", parserCount, name)
	}
	fileArtifacts := parsers.ParseAll(collectionDir)
	fmt.Printf("  파일 파싱: %d개 아티팩트\n", len(fileArtifacts))

	artifacts := append(liveArtifacts, fileArtifacts...)

	fmt.Println("분석 실행 중...")
	analysis.OnProgress = func(message string) {
		fmt.Printf("  %s\n", message)
	}
	artifacts = analysis.RunAll(artifacts)

	elapsed := time.Since(startTime)

	var emptyResults []models.CollectionResult

	// A Data key that cannot have a column of its own is a field of the
	// evidence that this database will not contain. Say so.
	output.OnDroppedColumn = func(table, key, reason string) {
		fmt.Fprintf(os.Stderr, "경고: %s 의 '%s' 값을 기록하지 못했습니다 -- %s\n", table, key, reason)
	}

	dbPath := filepath.Join(outDir, "artifacts.db")
	os.Remove(dbPath) // re-running report on the same dir shouldn't duplicate rows
	sqliteWriter, err := output.NewSQLiteWriter(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "SQLite 작성기 초기화 실패: %v\n", err)
		os.Exit(1)
	}
	defer sqliteWriter.Close()
	if err := sqliteWriter.WriteMany(artifacts); err != nil {
		fmt.Fprintf(os.Stderr, "SQLite 기록 실패: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  SQLite: %s\n", dbPath)

	fmt.Println("FSEvents 파싱 중...")
	parsers.OnFSEventProgress = func(message string) {
		fmt.Printf("  %s\n", message)
	}
	if err := parsers.StreamFSEvents(collectionDir, sqliteWriter); err != nil {
		fmt.Fprintf(os.Stderr, "FSEvents 기록 실패: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("통합 로그(unified_logs) 파싱 중...")
	parsers.OnUnifiedLogProgress = func(message string) {
		fmt.Printf("  %s\n", message)
	}
	if err := parsers.StreamUnifiedLogs(collectionDir, sqliteWriter); err != nil {
		fmt.Fprintf(os.Stderr, "통합 로그 기록 실패: %v\n", err)
		os.Exit(1)
	}

	if *decryptKeychain {
		fmt.Println("\n로그인 키체인(login.keychain-db) 복호화")
		fmt.Println("  주의: 여기 입력하는 비밀번호는 저장되지 않고 복호화에만 사용됩니다.")
		fmt.Print("  macOS 로그인 비밀번호: ")
		pwBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			fmt.Fprintf(os.Stderr, "  비밀번호 입력 실패: %v\n", err)
		} else {
			filesDir := filepath.Join(collectionDir, "files")
			username := parsers.ResolveUsername(collectionDir)
			hostname := parsers.CollectedHostname(collectionDir)
			kcArtifacts := parsers.DecryptKeychain(filesDir, username, string(pwBytes), hostname)
			if err := sqliteWriter.WriteMany(kcArtifacts); err != nil {
				fmt.Fprintf(os.Stderr, "  키체인 복호화 결과 기록 실패: %v\n", err)
			} else {
				fmt.Printf("  완료: %d개 아티팩트\n", len(kcArtifacts))
			}
		}
	}

	// artifacts.db is now the source of truth for everything below --
	// CSV/timeline/HTML all query it directly instead of taking this slice,
	// so it can be freed here rather than sitting in memory for the rest of
	// report generation (fsevents alone can put this in the millions of
	// entries on a real collection).
	db := sqliteWriter.DB()
	artifacts = nil
	liveArtifacts = nil
	fileArtifacts = nil

	// Integrity checks over the finished database, before anything is
	// rendered from it. They are written into artifacts.db as well as
	// printed, so a report carries its own verdict rather than leaving it
	// in a terminal someone has already closed.
	invResults := output.CheckInvariants(db, collectionDir, time.Now())
	// The checks are about the examined collection, so their rows name it
	// the way every other row does -- one meaning per column.
	invArtifacts := output.InvariantArtifacts(parsers.CollectedHostname(collectionDir), invResults)
	if err := sqliteWriter.WriteMany(invArtifacts); err != nil {
		fmt.Fprintf(os.Stderr, "무결성 점검 기록 실패: %v\n", err)
	}
	violations := 0
	for _, r := range invResults {
		if r.Violated() {
			violations++
			fmt.Printf("  [무결성] %s: %d행 -- %s\n", r.Name, r.Count, r.Means)
		}
	}
	if violations == 0 {
		fmt.Printf("  무결성 점검 %d건: 위반 없음\n", len(invResults))
	}

	// Counted from the DB, not the in-memory slice, now that fs_event's own
	// anti-forensic rows are written directly by StreamFSEvents above and
	// never appear in that slice.
	// The same condition report.html's buildFindings uses, so the two counts
	// agree.
	if findingsCount, err := output.CountArtifacts(db,
		"WHERE tags LIKE '%antiforensic%'"); err == nil {
		fmt.Printf("  Findings (안티포렌식): %d건\n", findingsCount)
	}

	if *enableCSV {
		csvPath := filepath.Join(outDir, "artifacts.csv")
		csvWriter, err := output.NewCSVWriter(csvPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "CSV 작성기 초기화 실패: %v\n", err)
		} else {
			if err := csvWriter.WriteFromDB(db); err != nil {
				fmt.Fprintf(os.Stderr, "CSV 기록 실패: %v\n", err)
			} else {
				fmt.Printf("  CSV: %s\n", csvPath)
			}
			csvWriter.Close()
		}
	}

	if *enableTimeline {
		timelinePath := filepath.Join(outDir, "timeline.csv")
		if err := output.GenerateTimeline(db, timelinePath, report.Summarize); err != nil {
			fmt.Fprintf(os.Stderr, "타임라인 생성 실패: %v\n", err)
		} else {
			fmt.Printf("  타임라인: %s\n", timelinePath)
		}
	}

	if *enableHTML {
		reportPath := filepath.Join(outDir, "report.html")
		if err := report.GenerateHTMLReport(reportPath, db, emptyResults, elapsed); err != nil {
			fmt.Fprintf(os.Stderr, "HTML 리포트 생성 실패: %v\n", err)
		} else {
			fmt.Printf("  HTML 리포트: %s\n", reportPath)
		}
	}

	fmt.Printf("\n완료 (소요 시간: %v)\n", elapsed.Round(time.Millisecond))
}
