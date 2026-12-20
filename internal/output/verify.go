package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// VerifyReport is the acquisition log: what the collection was expected to
// acquire, what it verified, and every source that was not acquired and why.
type VerifyReport struct {
	Expected int      // in-scope files the config resolves to
	Verified int      // acquired and size matches the current source
	Missing  []string // in scope but never acquired (e.g. dropped by a timeout)
	Mismatch []string // acquired but size differs from the source (partial copy)
	Skipped  []string // not acquired by design: symbolic links (target recorded) and non-regular files. CopyOne has no size cap.
	NotFound []string // rotated away before it could be copied (not a failure)
	Errored  []string // acquisition attempted and failed

	// CloudOnly is the subset of Errored whose source was an evicted iCloud
	// placeholder: the name was there, the contents were not, and macOS
	// could not fetch them in time. Separated because "the copy failed" and
	// "the bytes are not on this disk" are different facts, and only the
	// second tells the examiner the file has to be obtained from the
	// account instead.
	CloudOnly []string
	// Fetched were dataless at collection time but did materialise. They
	// were acquired, so they count as verified; they are listed because the
	// disk alone did not hold them.
	Fetched []string
}

// HasProblems reports whether the collection is incomplete or inconsistent.
// Skipped and NotFound are expected outcomes, not problems.
//
// CloudOnly counts. It is not the tool failing, but it is content the
// collection does not have, and a run that quietly reports itself complete
// while some files exist only in an account is the kind of gap this report
// exists to prevent.
func (r VerifyReport) HasProblems() bool {
	return len(r.Missing) > 0 || len(r.Mismatch) > 0 ||
		len(r.Errored) > 0 || len(r.CloudOnly) > 0
}

// VerifyCollection cross-checks the files the config points to (expected)
// against what was actually copied into destDir/files/.
//
//   - expected: source paths from collectors.InspectTargets(), an independent
//     re-enumeration that is NOT affected by collection-time timeouts, so it
//     reveals silently dropped files.
//   - results: the copy outcomes recorded by the collectors as they copied each
//     source at discovery time (collectors.FileCopyResults).
//
// A file counts as Missing when the config points to it but no copy was
// attempted, or the copied file is gone. It counts as Mismatch when the copied
// size differs from the source's current size (truncated / partial copy).
// `since` is the collection start time: a not-yet-copied file created after it
// was never in scope for this collection, so it is excluded entirely rather
// than counted as a drop.
func VerifyCollection(expected []string, results []FileCopyResult, destDir string, since time.Time) VerifyReport {
	bySrc := make(map[string]FileCopyResult, len(results))
	for _, r := range results {
		bySrc[r.SourcePath] = r
	}

	var rep VerifyReport

	// Completeness: every in-scope file the config currently resolves to must
	// have been acquired at the right size.
	for _, src := range expected {
		r, attempted := bySrc[src]
		if !attempted {
			if fi, err := os.Stat(src); err == nil && fi.ModTime().After(since) {
				continue // created after collection started — out of scope
			}
			rep.Expected++
			rep.Missing = append(rep.Missing, src)
			continue
		}
		rep.Expected++
		if r.NotFound || r.Skipped || r.Error != "" {
			continue // not acquired; itemized from the copy log below
		}
		dstInfo, derr := os.Stat(r.DestPath)
		if derr != nil {
			rep.Missing = append(rep.Missing, src)
			continue
		}
		if srcInfo, serr := os.Stat(src); serr == nil && srcInfo.Size() != dstInfo.Size() {
			rep.Mismatch = append(rep.Mismatch, src)
			continue
		}
		rep.Verified++
	}

	// Non-acquisitions come from the copy log, not from `expected`: a source
	// that rotated away no longer exists, so re-enumeration cannot see it.
	for _, r := range results {
		switch {
		case r.NotFound:
			rep.NotFound = append(rep.NotFound, r.SourcePath)
		case r.Skipped:
			// A link's target is the reason it matters, so it is recorded on
			// the same line rather than left to the reader to go and look up.
			if r.LinkTarget != "" {
				rep.Skipped = append(rep.Skipped, fmt.Sprintf("%s  (%s -> %s)", r.SourcePath, r.SkipReason, r.LinkTarget))
			} else {
				rep.Skipped = append(rep.Skipped, fmt.Sprintf("%s  (%s)", r.SourcePath, r.SkipReason))
			}
		case r.Error != "" && r.Dataless:
			rep.CloudOnly = append(rep.CloudOnly,
				fmt.Sprintf("%s  (iCloud 전용 - 로컬에 내용 없음; %s)", r.SourcePath, r.Error))
		case r.Error != "":
			rep.Errored = append(rep.Errored, fmt.Sprintf("%s  (%s)", r.SourcePath, r.Error))
		default:
			if r.Dataless {
				rep.Fetched = append(rep.Fetched, r.SourcePath)
			}
		}
	}
	return rep
}

// WriteVerifyReport writes the acquisition log to destDir/files/VERIFY.txt.
//
// This is the counterpart to MANIFEST.txt: the manifest lists what was
// acquired, this lists what was not and why, so a gap between the source
// system and the collection is always explainable.
func WriteVerifyReport(rep VerifyReport, destDir string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "수집 로그 (확보 결과 및 미확보 사유)\n")
	fmt.Fprintf(&b, "=====================================\n")
	fmt.Fprintf(&b, "확보한 파일 목록은 MANIFEST.txt 참조\n\n")

	fmt.Fprintf(&b, "수집 대상 (설정 기준):     %d\n", rep.Expected)
	fmt.Fprintf(&b, "검증 완료 (크기 일치):     %d\n", rep.Verified)
	fmt.Fprintf(&b, "누락 (미수집):             %d\n", len(rep.Missing))
	fmt.Fprintf(&b, "크기 불일치 (부분 복사):   %d\n", len(rep.Mismatch))
	fmt.Fprintf(&b, "복사 에러:                 %d\n", len(rep.Errored))
	fmt.Fprintf(&b, "iCloud 전용 (내용 없음):   %d\n", len(rep.CloudOnly))
	fmt.Fprintf(&b, "건너뜀 (비정규 파일):      %d\n", len(rep.Skipped))
	fmt.Fprintf(&b, "수집 중 삭제됨:            %d\n", len(rep.NotFound))

	section := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n[%s]\n", title)
		for _, it := range items {
			fmt.Fprintf(&b, "  %s\n", it)
		}
	}

	section("누락 - 설정 대상이나 수집되지 않음", rep.Missing)
	section("크기 불일치 - 원본과 복사본 크기가 다름", rep.Mismatch)
	section("복사 에러", rep.Errored)
	section("iCloud 전용 - 이름과 크기만 로컬에 있고 내용은 계정에만 있음. 수집 실패가 아니라 이 디스크에 없는 것", rep.CloudOnly)
	section("iCloud 에서 내려받아 수집 - 수집 시점에 로컬에 내용이 없었음", rep.Fetched)
	section("건너뜀 - 심볼릭 링크 및 비정규 파일 (링크는 대상 경로 기록)", rep.Skipped)
	section("수집 중 삭제됨 - 열거 후 복사 전에 사라짐 (회전 디렉토리에서 정상)", rep.NotFound)

	return os.WriteFile(filepath.Join(destDir, "files", "VERIFY.txt"), []byte(b.String()), 0644)
}
