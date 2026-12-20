package collectors

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/filecopy"
)

// PathOutcome classifies why a configured target path did or did not collect.
type PathOutcome string

const (
	OutcomeCollected PathOutcome = "수집됨"    // present and all files copied
	OutcomePartial   PathOutcome = "부분 수집"  // some files copied, some failed/missing
	OutcomeError     PathOutcome = "오류"     // present but nothing collected (errors)
	OutcomeSIP       PathOutcome = "SIP 보호" // unreadable because SIP protects the path
	OutcomeDenied    PathOutcome = "접근 거부"  // unreadable: root/FDA privileges missing
	OutcomeAbsent    PathOutcome = "파일 미존재" // configured path does not exist (not a failure)
	OutcomeEmpty     PathOutcome = "비어 있음"  // present but no files to collect
)

// PathRow is a reconciled per-path status combining the target inspection with
// the actual copy results.
type PathRow struct {
	Status    TargetPathStatus
	Outcome   PathOutcome
	Total     int // files the path resolved to
	Collected int // copied OK (size verified separately by MANIFEST)
	Skipped   int // intentionally skipped: symbolic link or non-regular file (no size cap)
	Errored   int // copy attempted but failed
	Missing   int // resolved now but never copied (dropped during collection)
	NotFound  int // source vanished during collection (volatile dir; not a failure)
	Detail    string
}

// StatusSummary is the headline count of path outcomes.
//
// ExcludedByExt and Vanished are file counts, not path counts, and are not
// failures -- they are reported here rather than per-row so the fact stays
// visible without a note in every 비고 cell implying something broke.
type StatusSummary struct {
	Total, Collected, Partial, Error, SIP, Denied, Absent, Empty int

	ExcludedByExt int // files an "extensions" allow-list left uncollected
	Vanished      int // files deleted/replaced between enumeration and copy
}

// BuildCollectionStatus reconciles the target inspection against the copy
// results, classifying each configured path. `since` is the collection start
// time, used to tell a genuine drop from a file that only appeared afterwards
// (volatile dirs like fseventsd write continuously during collection).
func BuildCollectionStatus(statuses []TargetPathStatus, results []filecopy.Result, since time.Time) ([]PathRow, StatusSummary) {
	bySrc := make(map[string]filecopy.Result, len(results))
	for _, r := range results {
		bySrc[r.SourcePath] = r
	}

	var rows []PathRow
	var sum StatusSummary
	for _, s := range statuses {
		row := PathRow{Status: s}
		var firstErr string
		for _, f := range s.Files {
			r, ok := bySrc[f]
			if !ok {
				// Never copied. A file created after collection started is not
				// part of this collection's scope at all — exclude it entirely
				// rather than counting it as a drop.
				if fi, err := os.Stat(f); err == nil && fi.ModTime().After(since) {
					continue
				}
				row.Total++
				row.Missing++
				continue
			}
			row.Total++
			switch {
			case r.NotFound:
				row.NotFound++
			case r.Skipped:
				row.Skipped++
			case r.Error != "":
				row.Errored++
				if firstErr == "" {
					firstErr = r.Error
				}
			default:
				if _, err := os.Stat(r.DestPath); err != nil {
					row.Missing++
				} else {
					row.Collected++
				}
			}
		}

		failed := row.Errored + row.Missing
		switch {
		case s.AccessDenied:
			// Unreadable, not absent. Separate SIP from a plain privilege gap.
			if isSIPPath(s.Path) {
				row.Outcome = OutcomeSIP
				row.Detail = "SIP 보호로 접근 불가 (root여도 수집 불가)"
			} else {
				row.Outcome = OutcomeDenied
				row.Detail = "권한 부족으로 접근 불가 — root / 전체 디스크 접근(FDA) 필요"
			}
		case !s.Exists:
			row.Outcome = OutcomeAbsent
			row.Detail = "파일이 존재하지 않음 — 수집 실패가 아님"
		case row.Total == 0:
			row.Outcome = OutcomeEmpty
			row.Detail = "경로는 있으나 수집할 파일 없음"
		case failed == 0:
			row.Outcome = OutcomeCollected
			row.Detail = okDetail(row)
		case row.Collected+row.Skipped == 0:
			row.Outcome = OutcomeError
			row.Detail = errDetail(firstErr, row)
		default:
			row.Outcome = OutcomePartial
			row.Detail = errDetail(firstErr, row)
		}

		sum.ExcludedByExt += s.ExcludedByExt
		sum.Vanished += row.NotFound

		switch row.Outcome {
		case OutcomeCollected:
			sum.Collected++
		case OutcomePartial:
			sum.Partial++
		case OutcomeError:
			sum.Error++
		case OutcomeSIP:
			sum.SIP++
		case OutcomeDenied:
			sum.Denied++
		case OutcomeAbsent:
			sum.Absent++
		case OutcomeEmpty:
			sum.Empty++
		}
		sum.Total++
		rows = append(rows, row)
	}

	// Problems first (Error, Partial, Denied), then the rest.
	rank := map[PathOutcome]int{
		OutcomeError: 0, OutcomePartial: 1, OutcomeDenied: 2,
		OutcomeSIP: 3, OutcomeCollected: 4, OutcomeEmpty: 5, OutcomeAbsent: 6,
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return rank[rows[i].Outcome] < rank[rows[j].Outcome]
	})
	return rows, sum
}

// sipPrefixes are paths protected by System Integrity Protection: unreadable
// even as root, so a permission error there is SIP rather than a missing
// privilege the operator can grant.
var sipPrefixes = []string{
	"/System/",
	"/bin/",
	"/sbin/",
	"/private/var/db/CoreDuet/",
	"/private/var/db/ConfigurationProfiles/",
}

func isSIPPath(p string) bool {
	// /usr is SIP-protected except /usr/local.
	if strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/usr/local/") {
		return true
	}
	for _, prefix := range sipPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// okDetail notes non-failure conditions on an otherwise-collected target.
//
// The 비고 column is reserved for things that actually went wrong. Counts
// that merely describe a normal outcome -- files that rotated away before
// they could be copied (row.NotFound), files an extension allow-list left
// behind -- are deliberately NOT written here: sitting in the same column as
// copy errors, they read as failures on a row whose own badge says 수집됨.
// They are reported in the summary cards at the top of the page instead,
// where they are a count rather than a complaint.
func okDetail(row PathRow) string {
	if row.Skipped > 0 {
		// filecopy.CopyOne has no size cap (see its doc comment); the only
		// skip reason it can produce is a non-regular file.
		return fmt.Sprintf("건너뜀 %d개 (심볼릭 링크/비정규 파일 — VERIFY.txt에 링크 대상 기록)", row.Skipped)
	}
	return ""
}

// errDetail describes a failed or partially-collected target. It takes the
// whole row so a partial result also accounts for its NotFound/Skipped
// files: otherwise the fraction can differ from Collected+Missing with
// nothing explaining the remainder, the same gap okDetail had.
func errDetail(firstErr string, row PathRow) string {
	var parts []string
	if firstErr != "" {
		parts = append(parts, "복사 오류: "+firstErr)
	}
	if row.Missing > 0 {
		parts = append(parts, fmt.Sprintf("미수집 %d개 (수집 중 누락/타임아웃)", row.Missing))
	}
	if row.NotFound > 0 {
		parts = append(parts, fmt.Sprintf("수집 중 사라짐 %d개 (복사 전 삭제/교체됨 — 수집 실패가 아님)", row.NotFound))
	}
	if row.Skipped > 0 {
		parts = append(parts, fmt.Sprintf("건너뜀 %d개 (심볼릭 링크/비정규 파일 — VERIFY.txt에 링크 대상 기록)", row.Skipped))
	}
	return strings.Join(parts, "; ")
}

// WriteCollectionStatusHTML renders the reconciled status to
// destDir/collection_status.html.
func WriteCollectionStatusHTML(rows []PathRow, sum StatusSummary, hostname, destDir string) error {
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
	b.WriteString("<title>IITP_MAC 수집 상태</title><style>")
	b.WriteString(statusCSS)
	b.WriteString("</style></head><body>")

	fmt.Fprintf(&b, "<h1>IITP_MAC 수집 상태 리포트</h1>")
	fmt.Fprintf(&b, "<p class=\"meta\">호스트: %s · 생성: %s</p>",
		html.EscapeString(hostname), time.Now().Format("2006-01-02 15:04:05"))

	// Summary cards
	b.WriteString("<div class=\"cards\">")
	card(&b, "전체 대상", sum.Total, "total")
	card(&b, "수집됨", sum.Collected, "ok")
	card(&b, "부분 수집", sum.Partial, "warn")
	card(&b, "오류", sum.Error, "err")
	card(&b, "접근 거부", sum.Denied, "warn")
	card(&b, "SIP 보호", sum.SIP, "muted")
	card(&b, "파일 미존재", sum.Absent, "muted")
	// File counts, not path counts -- see StatusSummary. Muted because
	// neither is a failure.
	card(&b, "비어 있음", sum.Empty, "muted")
	b.WriteString("</div>")

	// File counts, kept in their own row: every card above counts configured
	// target paths and they sum to 전체 대상, while these count individual
	// files. Mixing the two in one row makes that total look wrong.
	if sum.ExcludedByExt > 0 || sum.Vanished > 0 {
		b.WriteString("<div class=\"cards\">")
		if sum.ExcludedByExt > 0 {
			card(&b, "확장자 필터 제외(파일)", sum.ExcludedByExt, "muted")
		}
		if sum.Vanished > 0 {
			card(&b, "수집 중 사라짐(파일)", sum.Vanished, "muted")
		}
		b.WriteString("</div>")
	}

	switch {
	case sum.Error > 0 || sum.Partial > 0:
		b.WriteString("<p class=\"banner err\">⚠️ 수집되지 않았거나 부분만 수집된 대상이 있습니다. 아래 표에서 확인하세요.</p>")
	case sum.Denied > 0:
		b.WriteString("<p class=\"banner err\">⚠️ 권한 부족으로 접근하지 못한 대상이 있습니다. sudo 및 전체 디스크 접근(FDA) 권한으로 다시 실행하세요.</p>")
	default:
		b.WriteString("<p class=\"banner ok\">✓ 접근 가능한 모든 대상이 수집되었습니다.</p>")
	}

	b.WriteString("<table><thead><tr>")
	for _, h := range []string{"상태", "타겟 ID", "설명", "경로", "유형", "권한", "파일(수집/전체)", "비고"} {
		fmt.Fprintf(&b, "<th>%s</th>", h)
	}
	b.WriteString("</tr></thead><tbody>")

	for _, r := range rows {
		fmt.Fprintf(&b, "<tr class=\"%s\">", outcomeClass(r.Outcome))
		fmt.Fprintf(&b, "<td><span class=\"badge %s\">%s</span></td>", outcomeClass(r.Outcome), html.EscapeString(string(r.Outcome)))
		fmt.Fprintf(&b, "<td>%s</td>", html.EscapeString(r.Status.TargetID))
		fmt.Fprintf(&b, "<td>%s</td>", html.EscapeString(r.Status.Description))
		fmt.Fprintf(&b, "<td class=\"path\">%s</td>", html.EscapeString(r.Status.RawPath))
		fmt.Fprintf(&b, "<td>%s</td>", html.EscapeString(r.Status.PathType))
		fmt.Fprintf(&b, "<td>%s</td>", html.EscapeString(r.Status.Permission))
		fmt.Fprintf(&b, "<td class=\"num\">%d/%d</td>", r.Collected, r.Total)
		fmt.Fprintf(&b, "<td class=\"detail\">%s</td>", html.EscapeString(r.Detail))
		b.WriteString("</tr>")
	}
	b.WriteString("</tbody></table></body></html>")

	return os.WriteFile(filepath.Join(destDir, "collection_status.html"), []byte(b.String()), 0644)
}

func card(b *strings.Builder, label string, n int, class string) {
	fmt.Fprintf(b, "<div class=\"card %s\"><div class=\"n\">%d</div><div class=\"l\">%s</div></div>", class, n, label)
}

func outcomeClass(o PathOutcome) string {
	switch o {
	case OutcomeCollected:
		return "ok"
	case OutcomePartial, OutcomeDenied:
		return "warn"
	case OutcomeError:
		return "err"
	default: // SIP / absent / empty: nothing collectable, not a failure
		return "muted"
	}
}

const statusCSS = `
:root{color-scheme:light dark}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:2rem;background:#fff;color:#1a1a1a}
h1{font-size:1.4rem;margin:0 0 .25rem}
.meta{color:#666;margin:0 0 1.25rem;font-size:.85rem}
.cards{display:flex;flex-wrap:wrap;gap:.75rem;margin-bottom:1rem}
.card{border:1px solid #e2e2e2;border-radius:10px;padding:.6rem 1rem;min-width:92px}
.card .n{font-size:1.5rem;font-weight:700}
.card .l{font-size:.75rem;color:#666}
.card.ok .n{color:#1a7f37}.card.warn .n{color:#9a6700}.card.err .n{color:#cf222e}.card.muted .n{color:#666}
.banner{padding:.6rem .9rem;border-radius:8px;font-size:.9rem}
.banner.ok{background:#eaf6ec;color:#1a7f37}.banner.err{background:#fbe9ea;color:#cf222e}
table{border-collapse:collapse;width:100%;font-size:.82rem;margin-top:1rem}
th,td{border-bottom:1px solid #eee;padding:.45rem .6rem;text-align:left;vertical-align:top}
th{background:#fafafa;position:sticky;top:0;font-weight:600}
td.path{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all;max-width:340px}
td.num{text-align:right;white-space:nowrap}
/* The 비고 column was unconditionally red, so a note explaining a perfectly
   normal outcome -- an extension allow-list, files that rotated away before
   they could be copied -- read as a failure. Red now comes from the row's
   own outcome (err/warn below), not from the column. */
td.detail{color:#666;max-width:300px}
tr.err td.detail,tr.warn td.detail{color:#cf222e}
.badge{display:inline-block;padding:.1rem .45rem;border-radius:6px;font-size:.72rem;font-weight:600;white-space:nowrap}
.badge.ok{background:#eaf6ec;color:#1a7f37}.badge.warn{background:#fff4d6;color:#9a6700}
.badge.err{background:#fbe9ea;color:#cf222e}.badge.muted{background:#f0f0f0;color:#666}
tr.err td.detail,tr.warn td.detail{font-weight:500}
@media (prefers-color-scheme:dark){
body{background:#141414;color:#e6e6e6}.meta,.card .l{color:#9a9a9a}
.card{border-color:#333}th{background:#1e1e1e}th,td{border-color:#2a2a2a}
.banner.ok{background:#12261a;color:#4ac26b}.banner.err{background:#2b1416;color:#ff6b74}
.badge.ok{background:#12261a;color:#4ac26b}.badge.warn{background:#2b2410;color:#e3b341}
.badge.err{background:#2b1416;color:#ff6b74}.badge.muted{background:#242424;color:#9a9a9a}
td.detail{color:#9a9a9a}
tr.err td.detail,tr.warn td.detail{color:#ff6b74}
}
`
