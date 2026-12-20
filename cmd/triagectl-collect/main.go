package main

import (
	"fmt"
	"os"
)

const version = "0.2.0"

// IITP_MAC collect is the half that runs on the machine under examination.
//
// It is a separate binary from analyze on purpose. Parsing a collection
// means reading every byte back, resolving anti-forensic signatures and
// rendering a report -- minutes of CPU and a few GB of writes that have no
// business happening on the evidence machine. Collection writes the
// artifacts, hashes them, and stops; everything after that happens
// wherever the examiner works.
func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "--version", "-version", "version":
			fmt.Printf("IITP_MAC collect v%s\n", version)
			return
		case "--help", "-help", "-h", "help":
			printUsage()
			return
		}
	}
	runCollect(args)
}

func printUsage() {
	fmt.Printf(`IITP_MAC collect v%s -- 아티팩트 수집

사용법:
  iitpmac-collect [플래그]

플래그:
  --output <디렉토리>         출력 디렉토리 (기본: ./triagectl-output)
  --collectors <id,id,...>   실행할 collector ID 목록 (기본: 전체)
  --timeout <초>             전체 타임아웃 (기본: 7200)
  --concurrency <수>         동시 실행 collector 수 (기본: 4)
  --collector-timeout <초>   collector별 타임아웃 (기본: 600)
  --log-period <기간>        unified_logs 수집 기간 (예: 7d, 24h; 기본: 전체)
  --collect-files            원본 파일 복사 + SHA256 매니페스트 생성
  --list                     사용 가능한 collector 목록 출력 후 종료

수집이 끝나면 출력 디렉토리를 조사자 머신으로 옮기고 iitpmac-analyze 로 분석하십시오.

`, version)
}

// displayWidth returns terminal column width of s.
// Hangul and other wide East-Asian characters count as 2 columns.
func displayWidth(s string) int {
	width := 0
	for _, r := range s {
		if r >= 0x1100 {
			width += 2
		} else {
			width++
		}
	}
	return width
}
