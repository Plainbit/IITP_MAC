# buildcheck.ps1 -- Mac 없이 Windows에서 이 프로젝트를 타입 검사한다.
#
# 수집기는 macOS 전용이고, 분석기는 아니다. 먼저 GOOS=darwin 으로 전부 타입
# 검사하고, 이어서 분석기 둘을 GOOS=windows 로 빌드한다. 앞쪽은 쓸 수 있는 실행
# 파일을 만드는 게 목적이 아니라 컴파일러가 코드를 끝까지 읽게 하는 것이 목적이다
# -- 정의되지 않은 식별자, 타입 불일치, 없는 필드, 안 쓰는 import 를 여기서
# 잡는다. 뒤쪽은 진짜 산출물이다.
#
# //go:build 로 갈리는 자리가 세 군데 있어서 (filecopy 의 stat, 분석기 GUI 의
# root 소유 힌트, internal/sqlitedriver) 한쪽만 검사하면 다른 쪽이 깨진 채로
# 통과한다. 그래서 두 GOOS 를 다 돈다.
#
# cmd/triagectl-gui 도 검사한다. 한동안 빠져 있었는데, app.go 에 `import "C"`
# (-framework Security) 가 있으면 CGO_ENABLED=0 에서 그 파일이 통째로 빌드에서
# 제외되기 때문이었다. 즉 "GUI 만 못 본다"가 아니라 GUI 코드 전체가 한 줄도
# 검사되지 않았고, 다른 함수의 변수를 참조하는 코드가 그대로 통과해 Mac 에서
# 빌드할 때야 드러났다. 지금은 C 호출이 auth_darwin.go 한 파일로 분리돼 있고
# auth_nocgo.go 가 비-cgo 빌드용 스텁을 제공하므로, app.go 는 평범한 Go 로서
# 여기서 검사된다. 실제 바이너리는 여전히 Mac 에서 cgo 로 빌드한다.
#
# 이 파일은 UTF-8 BOM 으로 저장되어 있다. Windows PowerShell 5.1 은 BOM 이 없는
# .ps1 을 ANSI 로 읽어서 아래 한글 출력이 깨진다.
#
# 사용:
#   powershell -ExecutionPolicy Bypass -File scripts\buildcheck.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\buildcheck.ps1 -Arch arm64
#   powershell -ExecutionPolicy Bypass -File scripts\buildcheck.ps1 -Format

param(
    [string[]]$Arch = @("arm64", "amd64"),
    [switch]$Format
)

$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent $PSScriptRoot)

# --- Go 찾기 -----------------------------------------------------------------
# 시스템에 설치하지 않고 zip 을 풀어 쓰는 방식이라 PATH 에 없는 것이 정상이다.
$go = $null
$cmd = Get-Command go -ErrorAction SilentlyContinue
if ($cmd) {
    $go = $cmd.Source
} else {
    $candidates = @()
    if ($env:TRIAGECTL_GOROOT) { $candidates += "$env:TRIAGECTL_GOROOT\bin\go.exe" }
    if ($env:GOROOT)           { $candidates += "$env:GOROOT\bin\go.exe" }
    $candidates += "$env:USERPROFILE\go-sdk\go\bin\go.exe"
    foreach ($c in $candidates) { if (Test-Path $c) { $go = $c; break } }
}
if (-not $go) {
    Write-Output "go 를 찾지 못했습니다."
    Write-Output "  go.dev 에서 windows-amd64 zip 을 받아 %USERPROFILE%\go-sdk 에 풀거나,"
    Write-Output "  TRIAGECTL_GOROOT 환경변수로 GOROOT 를 지정하십시오."
    exit 1
}
Write-Output "go: $go"
& $go version
Write-Output ""

# 설치된 툴체인으로만 돌린다. go.mod 가 더 높은 버전을 요구하면 조용히
# 내려받는 대신 그 자리에서 알려주는 쪽이 낫다.
$env:GOTOOLCHAIN = "local"
$env:GOOS = "darwin"
$env:CGO_ENABLED = "0"

$targets = @("./internal/...", "./cmd/...")
$failed = @()

foreach ($a in $Arch) {
    $env:GOARCH = $a
    Write-Output "=== build darwin/$a ==="
    & $go build $targets
    if ($LASTEXITCODE -ne 0) { $failed += "build darwin/$a" } else { Write-Output "  통과" }
}

# 아키텍처마다 다시 돌 이유가 없으므로 vet 은 한 번만.
$env:GOARCH = $Arch[0]
Write-Output ""
Write-Output "=== vet darwin/$($Arch[0]) ==="
& $go vet $targets
if ($LASTEXITCODE -ne 0) { $failed += "vet" } else { Write-Output "  통과" }

# --- gofmt (-Format 일 때만, 실패로 치지 않음) --------------------------------
# 두 가지 이유로 기본에서 뺐다.
#  1) git 의 core.autocrlf=true 때문에 작업 트리가 CRLF 라, gofmt -l 은 거의 모든
#     파일을 신고한다. 줄바꿈을 맞춰 다시 비교해야 진짜 차이가 남는다.
#  2) 그렇게 걸러도 17개 파일이 남는데, 전부 struct/const 블록의 컬럼 정렬이고
#     오늘 이전부터 어긋나 있던 것이다. 빌드 게이트가 늘 빨간색이면 쓸모가 없다.
# 여기서 gofmt -w 를 돌리면 전 파일이 LF 로 바뀌어 거대한 가짜 diff 가 생긴다.
if ($Format) {
    $gofmt = Join-Path (Split-Path $go) "gofmt.exe"
    Write-Output ""
    Write-Output "=== gofmt (줄바꿈 차이는 무시) ==="
    $flagged = @(& $gofmt -l internal cmd 2>$null)
    $real = @()
    foreach ($f in $flagged) {
        if (-not (Test-Path $f)) { continue }
        $have = ([IO.File]::ReadAllText($f) -replace "`r`n", "`n").TrimEnd()
        $want = ((& $gofmt $f | Out-String) -replace "`r`n", "`n").TrimEnd()
        if ($have -ne $want) { $real += $f }
    }
    if ($real.Count -gt 0) {
        Write-Output "  정렬이 어긋난 파일 $($real.Count)개 (참고용, 실패 아님):"
        $real | ForEach-Object { Write-Output "    $_" }
    } else {
        Write-Output "  통과"
    }
    Write-Output "  (CRLF 로만 달라 보인 파일 $($flagged.Count - $real.Count)개는 제외)"
}

# --- Windows 분석기 ----------------------------------------------------------
# 분석기는 Windows 에서 실제로 돌아가야 하므로 타입 검사가 아니라 빌드다.
# CGO_ENABLED=0 이 핵심이다 -- 그래야 internal/sqlitedriver 의 !cgo 쪽이 뽑혀
# 순수 Go SQLite 가 들어간다. C 컴파일러 없이 cgo 쪽을 고르면 mattn/go-sqlite3
# 의 스텁이 들어가는데, 그건 sql.Open 에서 nil 을 돌려주고 첫 쿼리에서 죽는다.
# 수집기는 여기서 안 돈다. macOS 전용이고, 그래야 맞다.
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$winTargets = @("./cmd/triagectl-analyze/", "./cmd/triagectl-analyze-gui/")
Write-Output ""
# -tags desktop,production 은 Wails 가 요구한다. 없으면 Wails 가 자기 스텁을
# 컴파일해서, 빌드는 깨끗이 통과하고 실행하면 "Wails applications will not
# build without the correct build tags" 대화상자만 뜬다. 태그 없이 검사하면
# 배포본이 아닌 것을 검사하는 셈이다. Makefile 의 win-analyze 와 같은 태그다.
$winTags = "desktop,production"
Write-Output "=== build windows/amd64 (분석기) ==="
& $go build -tags $winTags -o "$env:TEMP\triagectl-buildcheck\" $winTargets
if ($LASTEXITCODE -ne 0) { $failed += "build windows/amd64" } else { Write-Output "  통과" }

Write-Output ""
Write-Output "=== vet windows/amd64 (분석기) ==="
& $go vet -tags $winTags $winTargets
if ($LASTEXITCODE -ne 0) { $failed += "vet windows/amd64" } else { Write-Output "  통과" }

Write-Output ""
Write-Output "수집기는 macOS 전용입니다. Windows 는 분석기만 빌드합니다."
Write-Output "GUI 는 비-cgo 스텁으로 타입 검사만 합니다 (실제 권한 상승은 Mac 의 cgo 빌드)."
if ($failed.Count -gt 0) {
    Write-Output "실패: $($failed -join ', ')"
    exit 1
}
Write-Output "전부 통과"
exit 0
