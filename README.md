# iitpmac

macOS 디지털 포렌식 수집·분석 도구 (IITP_MAC).

켜져 있는 Mac 에서 증거 파일과 시스템의 현재 상태를 원본 그대로 수집하고, 그
수집물을 조사자 장비에서 파싱해 안티포렌식 도구와 행위의 흔적을 중심으로
분석한다. 빠르게 훑어보는 triage 가 아니라, 무엇을 가져왔고 무엇을 못 가져왔는지까지
남기는 포렌식 수집이 목적이다.

> 이 프로젝트는 Anthropic 의 Claude(Claude Code)를 사용해 개발했다.

> [plonxyz/triagectl](https://github.com/plonxyz/triagectl) 프로젝트를 참고해 진행되었습니다. 

## 특징

- **수집과 분석의 분리**: 수집기(`iitpmac-collect`)는 검체 Mac 에서 복사와 해시만
  하고, 파싱·분석·리포트는 분석기(`iitpmac-analyze`)가 조사자 장비에서 한다.
- **완전성과 무결성**: 수집한 모든 파일의 SHA-256 을 `MANIFEST.txt`·`MANIFEST.json`
  에 기록한다. 수집이 끝나면 대상을 다시 확인해 누락, 크기 불일치, 접근 거부, SIP
  차단을 사유별로 `VERIFY.txt` 와 `collection_status.html` 에 남긴다.
- **설정 기반 수집**: 무엇을 수집할지는 `configs/` 의 JSON 이 정한다. 수집기 GUI
  에서 안티포렌식 도구를 끄거나 추가할 수 있고, 그 실행에 쓰인 설정은 수집물에 함께
  저장된다.
- **안티포렌식 흔적 분석**: 도구 10종(BleachBit, Permanent Eraser, File Shredder,
  SilentEye, Tunnelblick, VPN Gate, swiftGuard, CyberChef, OnyX, obfsproxy)과 명령
  패턴 9종을 정의하고, 찾은 흔적마다 증거 등급을 매긴다 (직접 실행, 직접 상태 변경,
  설치/설정, 획득, 파일시스템 흔적, 언급).
- **점수 없음**: 이 판은 흔적에 점수를 매기지 않고 증거 등급으로만 분류한다.
- **단일 파일 리포트**: `report.html` 하나에 요약, 타임라인, FSEvents, 파일 ID
  이동·이름변경 이력, PC 정보, 아티팩트 표, DB 검색이 들어 있다.
- **Windows 에서 열람**: 분석이 끝난 `artifacts.db` 는 Windows 용 분석기로 열어
  리포트를 다시 만들 수 있다.

## 수집 범위

| 구분 | 개수 | 설정 파일 |
|---|---|---|
| 파일·DB 수집 대상 | 71개 (기본 54 + 안티포렌식 도구 전용 17), 경로 99개 | `collection_targets.json`, `antiforensic_tools.json` |
| 라이브 명령 | 36개 | `live_commands.json` |
| 통합 로그 | `log collect` 로 만든 `.logarchive` 1개 | (수집기 내장) |

분석기는 이 수집물에서 아티팩트 97종을 만든다 (진단·수집 기록, 키워드 매칭,
같은 레코드의 재수록은 제외한 수). 항목별 설명은 [COLLECTORS.md](COLLECTORS.md)
에 있다.

## 사용법

### 수집 (검체 Mac)

전체 디스크 접근(FDA) 권한을 준 터미널에서 root 로 실행한다.

```bash
sudo ./iitpmac-collect --output /Volumes/EVIDENCE/iitpmac-output
```

`<output>/<호스트명>-<YYYYMMDD-HHMMSS>/` 아래에 수집물이 생긴다.

| 플래그 | 설명 | 기본값 |
|---|---|---|
| `--output <dir>` | 출력 디렉터리 | `./triagectl-output` |
| `--collectors <ids>` | 실행할 collector ID (쉼표 구분) | 전체 |
| `--targets <ids>` | 수집할 파일 대상 ID (쉼표 구분) | 전체 |
| `--commands <ids>` | 실행할 라이브 명령 ID (쉼표 구분) | 전체 |
| `--log-period <기간>` | 통합 로그 수집 기간 (예: `1h`, `7d`) | 전체 |
| `--timeout <sec>` | 전체 타임아웃 | 7200 |
| `--collector-timeout <sec>` | collector 별 타임아웃 | 600 |
| `--concurrency <n>` | 동시 실행 collector 수 | 4 |
| `--list` | collector 목록 출력 후 종료 | |

GUI 수집기(`IITP_MAC_Collect.app`)는 실행하면 스스로 관리자 권한을 요청한다.

### 분석 (조사자 장비)

```bash
# 수집물 분석 (통합 로그 해석 때문에 macOS 필요)
./iitpmac-analyze --input <수집물 디렉터리> --html

# 이미 분석된 결과를 다시 열어 report.html 생성 (OS 무관, Windows 포함)
./iitpmac-analyze --open <수집물 디렉터리|artifacts.db>
```

| 플래그 | 설명 |
|---|---|
| `--input <dir>` | 분석할 수집 디렉터리 (필수) |
| `--output <dir>` | 결과 출력 위치 (기본: 수집 디렉터리) |
| `--html` | `report.html` 생성 |
| `--csv` | `artifacts.csv` 생성 |
| `--timeline` | `timeline.csv` 생성 (Timesketch 형식) |
| `--decrypt-keychain` | 로그인 키체인 완전 복호화 (macOS 로그인 비밀번호를 직접 입력받음) |
| `--skip-unified-logs` | 통합 로그 파싱 건너뛰기 (테스트용) |

`artifacts.db` 는 항상 만들어진다. GUI 분석기(`IITP_MAC_Analyze`)는 `artifacts.db`
와 `report.html` 을 만든다.

### 결과 DB 조회

`artifacts.db` 는 아티팩트 유형마다 테이블이 하나씩 있고, 데이터 필드가 열로
펼쳐져 있다. 안티포렌식 흔적으로 판정된 행에는 증거 등급(`af_evidence_class`)이,
도구가 특정되면 도구 이름(`af_tool_name`)이 채워진다.

```sql
-- 테이블 목록
SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name;

-- 특정 도구의 FSEvents 흔적
SELECT path, flags FROM fs_event WHERE af_tool_name = 'Permanent Eraser';

-- 안티포렌식 도구에 부여된 TCC 권한
SELECT client, service, auth_value FROM tcc_permission WHERE af_tool_name != '';

-- 다운로드 격리(quarantine) 기록
SELECT event_time, agent_name, data_url, origin_url
FROM quarantine_event ORDER BY event_time DESC;
```

리포트의 각 섹션에 있는 "전체 조회 SQL" 을 펼치면 그 항목을 그대로 뽑는 쿼리가 있다.

## 빌드

Go 1.26 이상이 필요하다 (`go.mod`).

```bash
make build        # iitpmac-collect, iitpmac-analyze
make release      # 위와 같고 최적화·strip
make gui-release  # GUI .app 두 개 (Mac, Wails·Xcode 명령행 도구 필요)
make win-analyze  # Windows 용 분석기 iitpmac-analyze.exe, IITP_MAC_Analyze.exe
```

Mac 빌드는 cgo 로 SQLite 를 쓰고, Windows 분석기는 `CGO_ENABLED=0` 으로 순수 Go
SQLite 드라이버(`internal/sqlitedriver`)를 쓴다.

### Mac 없이 타입 검사

도구는 macOS 에서만 돌지만 GUI 를 제외하면 교차 컴파일로 타입 검사가 된다.
Windows 에서:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\buildcheck.ps1
```

`darwin/arm64`·`darwin/amd64` 와 Windows 분석기에 대해 `go build` 와 `go vet` 을
돌린다. `go` 는 `PATH`, `%TRIAGECTL_GOROOT%`, `%GOROOT%`,
`%USERPROFILE%\go-sdk\go` 순으로 찾는다.

## 프로젝트 구조

```
cmd/triagectl-collect/        CLI 수집기 (검체 Mac)
cmd/triagectl-analyze/        CLI 분석기 (조사자 장비)
cmd/triagectl-collect-gui/    GUI 수집기
cmd/triagectl-analyze-gui/    GUI 분석기
configs/                      수집 대상·라이브 명령·안티포렌식 정의 (JSON)
internal/
  collectors/                 수집 대상 열거, 복사, 라이브 명령 실행
  filecopy/                   파일 복사 (macOS)
  parsers/                    수집물 파서
  unifiedlog/                 통합 로그 추출 조건 (수집기·분석기 공용)
  analysis/                   안티포렌식 판정·증거 등급 분류
  output/                     SQLite, CSV, 타임라인, 매니페스트, 검증
  report/                     HTML 리포트 생성
  models/                     데이터 모델
  sqlitedriver/               SQLite 드라이버 선택 (cgo / 순수 Go)
  gui/, progress/             GUI·진행 표시 공용 코드
```

## 라이선스

GPL-3.0

## 면책

이 도구는 권한이 있는 포렌식 조사와 사고 대응에만 사용해야 한다. 어떤 시스템에서든
실행하기 전에 적법한 권한을 확보할 것.
