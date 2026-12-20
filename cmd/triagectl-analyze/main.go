package main

import (
	"fmt"
	"os"
)

const version = "0.2.0"

// IITP_MAC analyze is the half that runs where the examiner works.
//
// It never touches the machine under examination: it takes a collection
// directory that iitpmac-collect produced and parses, classifies and renders
// it there. Keeping it out of the collect binary keeps the evidence
// machine's workload to copying and hashing.
func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "--version", "-version", "version":
			fmt.Printf("IITP_MAC analyze v%s\n", version)
			return
		case "--help", "-help", "-h", "help":
			printUsage()
			return
		case "--open", "-open":
			runOpen(args)
			return
		}
	}
	runReport(args)
}

func printUsage() {
	fmt.Printf(`IITP_MAC analyze v%s -- 수집물 분석 및 리포트 생성

사용법:
  iitpmac-analyze --input <수집물 디렉토리> [플래그]      수집물을 분석합니다 (macOS 필요)
  iitpmac-analyze --open  <수집물 디렉토리|artifacts.db>  이미 분석된 결과를 엽니다 (OS 무관)

분석 (--input):
  --input <디렉토리>          분석할 수집 디렉토리 (필수)
  --output <디렉토리>         리포트 출력 위치 (기본: 수집 디렉토리)
  --html                     HTML 리포트 생성
  --timeline                 timeline.csv 생성 (Timesketch 형식)
  --csv                      artifacts.csv 생성
  --skip-unified-logs        unified log 파싱 건너뛰기 (테스트용)
  --ioc-file <경로>          IOC 파일 경로 (한 줄에 하나씩)

불러오기 (--open):
  --open <경로>              artifacts.db 또는 그것이 든 디렉토리
  --output <디렉토리>         리포트 출력 위치 (기본: DB 와 같은 디렉토리)

  파싱을 하지 않고 artifacts.db 만 읽어 report.html 을 다시 만듭니다.
  Windows 에서도 그대로 돕니다 -- 분석은 unified log 때문에 macOS 가
  필요하지만, 한 번 분석된 수집물을 여는 데는 아무것도 필요 없습니다.

`, version)
}
