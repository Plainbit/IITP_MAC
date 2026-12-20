package main

import (
	"database/sql"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/report"
)

// runOpen renders the report from a collection that has already been
// analyzed, without analyzing it again -- the command-line counterpart of
// the analyzer GUI's 📂 불러오기.
//
// It is what makes this binary useful on Windows. Analysis itself needs
// macOS for one step (parsers.StreamUnifiedLogs shells out to `log show`,
// which is the only reader of a .logarchive and accounts for 59% of the
// rows on a measured collection), but nothing here parses: the rows are
// already in artifacts.db, so a collection analyzed once on the Mac opens
// with everything in it on any machine.
//
// It also reads nothing but the database, so a collection carried as
// artifacts.db alone opens the same as the whole tree -- which matters on
// Windows, where copying the tree is the step that loses files to MAX_PATH
// and NFD.
func runOpen(args []string) {
	fs := flag.NewFlagSet("open", flag.ExitOnError)
	input := fs.String("open", "", "이미 분석된 수집물 디렉터리 또는 artifacts.db 경로")
	outputDir := fs.String("output", "", "리포트 출력 위치 (기본: artifacts.db 와 같은 디렉터리)")
	fs.Parse(args)

	dbPath, err := resolveDBPath(*input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	outDir := *outputDir
	if outDir == "" {
		outDir = filepath.Dir(dbPath)
	}

	start := time.Now()
	fmt.Printf("기존 분석 결과 불러오는 중: %s\n", dbPath)

	// ToSlash because this is a URI, not a path: a Windows backslash in
	// file:C:\...\artifacts.db is not a separator to SQLite.
	db, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(dbPath)+"?mode=ro")
	if err != nil {
		fmt.Fprintf(os.Stderr, "artifacts.db 를 열지 못했습니다: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	// sql.Open does not touch the file, so without this the first failure
	// would come out of the report generator and read like a report bug.
	if err := db.Ping(); err != nil {
		fmt.Fprintf(os.Stderr, "artifacts.db 를 읽을 수 없습니다: %v\n", err)
		os.Exit(1)
	}

	reportPath := filepath.Join(outDir, "report.html")
	if err := report.GenerateHTMLReport(reportPath, db, nil, time.Since(start)); err != nil {
		fmt.Fprintf(os.Stderr, "HTML 리포트 생성 실패: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("  HTML 리포트: %s\n", reportPath)
	fmt.Printf("\n완료 (소요 시간: %v)\n", time.Since(start).Round(time.Millisecond))
}

// resolveDBPath accepts either the database itself or the directory holding
// it, including the doubled directory a collection is often copied into.
func resolveDBPath(in string) (string, error) {
	if in == "" {
		return "", fmt.Errorf("오류: --open <수집물 디렉터리|artifacts.db> 가 필요합니다")
	}
	abs, err := filepath.Abs(in)
	if err != nil {
		return "", fmt.Errorf("경로 오류: %v", err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("열 수 없습니다: %v", err)
	}
	if !st.IsDir() {
		return abs, nil
	}
	if direct := filepath.Join(abs, "artifacts.db"); fileExists(direct) {
		return direct, nil
	}
	if entries, err := os.ReadDir(abs); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if inner := filepath.Join(abs, e.Name(), "artifacts.db"); fileExists(inner) {
				return inner, nil
			}
		}
	}
	return "", fmt.Errorf("이 디렉터리에는 artifacts.db 가 없습니다. "+
		"아직 분석한 적이 없는 수집물이라면 --input 으로 분석해야 합니다 (macOS 필요): %s", abs)
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
