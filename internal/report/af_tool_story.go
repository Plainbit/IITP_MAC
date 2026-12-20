package report

import (
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/output"
)

// afToolStory is what a collection can say happened to one tool, in order:
// it was fetched, it was installed, it ran. Each stage is filled only where
// a record actually shows it, so a story that stops early says the evidence
// stopped there -- not that the next stage did not happen.
type afToolStory struct {
	Downloaded     string // first acquisition time
	DownloadedFrom string // the table it came from -- recent_file's is a ctime, the rest are the download itself

	// Installed is the app bundle's inode ctime. That is an UPPER BOUND on
	// the install, not the install: ctime moves on any metadata change, so a
	// permissions sweep or a restore resets it. InstallShared says how many
	// tools share this timestamp to the minute -- on the verified collection
	// five apps sit inside 2026-09-02 19:06:22..24, which is one bulk
	// operation over /Applications and not five installs.
	Installed     string
	InstallShared int

	Ran      bool
	RunCount int    // 0 when running is evidenced but not countable
	RunKind  string // what the count was counted FROM
	RunProof string // what showed it ran -- named when there is no count
	FirstRun string
	LastRun  string

	Target   string // what it was configured to connect to
	TargetIP string // the address the download page named for that host
}

// afToolStories reads the per-tool detail the summary needs. Deliberately a
// handful of small queries against the few tables that carry these facts --
// the alternative is another pass over every af_tool_name-bearing table,
// which on a real collection means 1,408 fs_event rows for Tunnelblick alone
// that say nothing about when it ran.
//
// mergeInto folds a service's rows into its client, the same way the tool
// table does: the VPN Gate download page is where Tunnelblick's connection
// target is recorded, so without the fold the target goes missing.
func afToolStories(db *sql.DB, mergeInto map[string]string) map[string]*afToolStory {
	out := map[string]*afToolStory{}
	get := func(tool string) *afToolStory {
		if t, ok := mergeInto[tool]; ok {
			tool = t
		}
		if out[tool] == nil {
			out[tool] = &afToolStory{}
		}
		return out[tool]
	}
	// Earliest is what matters for a first-acquisition time, and MIN over an
	// empty/NULL column yields NULL rather than an error.
	minTime := func(q string, args ...interface{}) map[string]string {
		res := map[string]string{}
		rows, err := db.Query(q, args...)
		if err != nil {
			return res
		}
		defer rows.Close()
		for rows.Next() {
			var tool, t sql.NullString
			if rows.Scan(&tool, &t) == nil && tool.String != "" && t.String != "" {
				res[tool.String] = t.String
			}
		}
		return res
	}

	// --- 다운로드 -----------------------------------------------------------
	// Every table that can carry an acquisition, earliest first.
	for _, t := range []string{"recent_file", "chrome_download", "safari_download", "quarantine_event"} {
		for tool, when := range minTime(
			`SELECT af_tool_name, MIN(event_time) FROM "` + t + `"
			 WHERE af_evidence_class = 'acquisition' AND af_tool_name IS NOT NULL AND af_tool_name != ''
			 GROUP BY af_tool_name`) {
			s := get(tool)
			if s.Downloaded == "" || afBefore(when, s.Downloaded) {
				s.Downloaded, s.DownloadedFrom = when, t
			}
		}
	}

	// --- 설치 ---------------------------------------------------------------
	for _, t := range []string{"user_application", "system_application"} {
		for tool, when := range minTime(
			`SELECT af_tool_name, MIN(COALESCE(NULLIF(install_time,''), mod_time)) FROM "` + t + `"
			 WHERE af_tool_name IS NOT NULL AND af_tool_name != '' GROUP BY af_tool_name`) {
			s := get(tool)
			if s.Installed == "" || afBefore(when, s.Installed) {
				s.Installed = when
			}
		}
	}

	// --- 실행 ---------------------------------------------------------------
	// Three sources, and they do NOT mean the same thing, so the count keeps
	// the name of what produced it.
	//
	//   app_usage           one row per use session -- a real run count
	//   tunnelblick_session event='launched' in the app's own log -- a real
	//                       launch count (quit/updater rows are not launches).
	//                       Every row of the table, though, was written by a
	//                       running Tunnelblick (tunnelblickProvesRunning), so
	//                       all of them set the time range: counting only the
	//                       launches dropped 06-01 14:32 ("already running",
	//                       before the first launch) and 08-20 13:15..13:22
	//                       (updater check, quit) -- the session in which the
	//                       VPN Gate profile was imported.
	//   tcc_permission      the app asked for a permission, which proves it
	//                       was running but says nothing about how often:
	//                       OnyX's two prompts are 2 seconds apart, one run
	//
	// proof names the source when it shows running without a count: a
	// Tunnelblick log holding only quit/updater lines proves a run as surely
	// as a permission prompt, and the note must not credit the prompt.
	countRuns := func(q, kind, proof string, args ...interface{}) {
		rows, err := db.Query(q, args...)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var tool, first, last sql.NullString
			var n int
			if rows.Scan(&tool, &n, &first, &last) != nil || tool.String == "" {
				continue
			}
			s := get(tool.String)
			s.Ran = true
			if s.RunProof == "" {
				s.RunProof = proof
			}
			if kind != "" && n > s.RunCount {
				s.RunCount, s.RunKind = n, kind
			}
			if first.String != "" && (s.FirstRun == "" || afBefore(first.String, s.FirstRun)) {
				s.FirstRun = first.String
			}
			if last.String != "" && (s.LastRun == "" || afBefore(s.LastRun, last.String)) {
				s.LastRun = last.String
			}
		}
	}
	// start_time, not event_time: app_usage rows carry the usage window in
	// start_time/end_time and leave event_time empty, so reading event_time
	// gave a run COUNT with no time beside it.
	countRuns(`SELECT af_tool_name, COUNT(*), MIN(start_time), MAX(end_time) FROM app_usage
	           WHERE af_tool_name IS NOT NULL AND af_tool_name != '' GROUP BY af_tool_name`, "실행 기록", "앱 사용 기록")
	countRuns(`SELECT af_tool_name, SUM(event = 'launched'), MIN(event_time), MAX(event_time) FROM tunnelblick_session
	           WHERE af_tool_name IS NOT NULL AND af_tool_name != '' GROUP BY af_tool_name`,
		"실행 로그의 시작 기록 (이미 실행 중·업데이트 확인·종료 기록은 실행 시각 범위에만 넣었습니다)", "실행 로그")
	// kind "" -- proves it ran, contributes no count.
	countRuns(`SELECT af_tool_name, COUNT(*), MIN(last_modified), MAX(last_modified) FROM tcc_permission
	           WHERE tags LIKE '%tool_tcc_prompted%' GROUP BY af_tool_name`, "", "권한 요청 기록")

	// --- 접속 대상 -----------------------------------------------------------
	if rows, err := db.Query(
		`SELECT af_tool_name, remote, proto FROM tunnelblick_vpn_config
		 WHERE remote IS NOT NULL AND remote != ''`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var tool, remote, proto sql.NullString
			if rows.Scan(&tool, &remote, &proto) != nil {
				continue
			}
			// "vpn314046814.opengw.net 1772" -- host and port, space separated.
			target := strings.Join(strings.Fields(remote.String), ":")
			if proto.String != "" {
				target += " (" + strings.ToUpper(proto.String) + ")"
			}
			get(tool.String).Target = target
		}
	}

	// How many tools share each install minute. Counted after every tool's
	// install time is known, because the point is the collision.
	shared := map[string]int{}
	for _, s := range out {
		if s.Installed != "" {
			shared[afShortTime(s.Installed)]++
		}
	}
	for _, s := range out {
		if s.Installed != "" {
			s.InstallShared = shared[afShortTime(s.Installed)]
		}
	}

	// The profile dials a HOSTNAME; no log here records the address it
	// resolved to, or even that a connection was made. The one address the
	// collection holds is the ip= parameter on the page the profile was
	// downloaded from, so it is reported as what that page said -- not as
	// where traffic went.
	for _, t := range []string{"chrome_download", "chrome_visit", "chrome_history", "safari_history"} {
		cols := afTableColumns(db, t)
		var urlCols []string
		for _, c := range []string{"url", "tab_url", "referrer"} {
			if cols[c] {
				urlCols = append(urlCols, `"`+c+`"`)
			}
		}
		if len(urlCols) == 0 {
			continue
		}
		rows, err := db.Query(`SELECT af_tool_name, ` + strings.Join(urlCols, ",") + ` FROM "` + t + `"
			WHERE af_tool_name IS NOT NULL AND af_tool_name != ''`)
		if err != nil {
			continue
		}
		for rows.Next() {
			vals := make([]interface{}, len(urlCols)+1)
			strs := make([]sql.NullString, len(urlCols)+1)
			for i := range strs {
				vals[i] = &strs[i]
			}
			if rows.Scan(vals...) != nil {
				continue
			}
			s := get(strs[0].String)
			for _, u := range strs[1:] {
				if ip := afIPFromURL(u.String); ip != "" && s.TargetIP == "" {
					s.TargetIP = ip
				}
			}
		}
		rows.Close()
	}
	return out
}

// afIPFromURL pulls a server address out of a download-page URL's ip=
// parameter -- VPN Gate's per-server page carries it, which is the only
// place this collection records the address behind the profile's hostname.
// Parsed as a query parameter, not matched as a substring, so a digit run
// elsewhere in the URL cannot be read as an address.
func afIPFromURL(raw string) string {
	if raw == "" || !strings.Contains(raw, "ip=") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	v := u.Query().Get("ip")
	if net := strings.TrimSpace(v); net != "" && strings.Count(net, ".") == 3 {
		return net
	}
	return ""
}

// afToolStoryLine renders one tool's story as a summary line: what it was
// observed doing, in order, stopping where the evidence stops.
//
// usageFrom is the oldest app-usage record the collection still holds
// (afUsageWindowStart), or "" when there are none. short formats a time for
// the line; the caller drops the year when the whole summary shares one.
func afToolStoryLine(name string, s *afToolStory, usageFrom string, short func(string) string) AFOverviewLine {
	if s == nil {
		s = &afToolStory{}
	}
	unknownRun := s.runUnknown(usageFrom)

	// The stages a record shows, and then whether it ran -- the question
	// an examiner asks next, so it is answered on every line, including
	// when the answer is that this collection cannot tell.
	var stages []string
	if s.Downloaded != "" {
		stages = append(stages, "다운로드")
	}
	if s.Installed != "" {
		stages = append(stages, "설치")
	}
	switch {
	case s.Ran && s.RunCount > 0:
		stages = append(stages, fmt.Sprintf("실행 %d회", s.RunCount))
	case s.Ran:
		stages = append(stages, "실행")
	case unknownRun:
		stages = append(stages, "실행 확인 불가")
	case len(stages) > 0:
		stages = append(stages, "실행 기록 없음")
	}
	text := strings.Join(stages, " · ")
	if text == "" {
		text = "경로에 이름만 나타남 (사용 증거 아님)"
	}

	// When. An install time shared by several tools is not shown: it is
	// one batch operation over /Applications, not this tool's install, and
	// a date on the line would read as one. Nor is a download or install
	// time later than the first recorded run: both are ctimes, and one that
	// postdates a run is not when the tool arrived -- Tunnelblick's line read
	// "06-01 15:28 다운로드 · 08-20 13:14 설치" beside a run already under way
	// at 06-01 14:32. The notes keep the values and say why.
	var when []string
	if s.Downloaded != "" && !s.afterFirstRun(s.Downloaded) {
		when = append(when, short(s.Downloaded)+" 다운로드")
	}
	if s.Installed != "" && s.InstallShared <= 1 && !s.afterFirstRun(s.Installed) {
		when = append(when, short(s.Installed)+" 설치")
	}
	if s.Ran && s.FirstRun != "" {
		// Compared as shown: OnyX's two permission prompts are two seconds
		// apart, which printed "06-01 18:03 ~ 06-01 18:03".
		if s.LastRun != "" && short(s.LastRun) != short(s.FirstRun) {
			when = append(when, short(s.FirstRun)+" ~ "+short(s.LastRun)+" 실행")
		} else {
			when = append(when, short(s.FirstRun)+" 실행")
		}
	}
	var details []string
	if len(when) > 0 {
		details = append(details, strings.Join(when, " · "))
	}
	if s.Target != "" {
		details = append(details, "접속 설정 "+s.Target)
	}

	// Everything that qualifies the line, for whoever hovers over it.
	var notes []string
	if n := s.downloadNote(); n != "" {
		notes = append(notes, n)
	}
	if n := s.installNote(); n != "" {
		notes = append(notes, n)
	}
	if s.Ran {
		if s.RunCount > 0 {
			notes = append(notes, "실행 횟수 근거: "+s.RunKind)
		} else {
			notes = append(notes, "실행 확인 근거: "+s.RunProof+" — 횟수는 알 수 없습니다")
		}
		if s.FirstRun == "" {
			notes = append(notes, "실행 시각은 남아 있지 않습니다")
		}
	}
	if s.Target != "" {
		t := "접속 설정은 설정 파일에 적힌 대상이며, 실제로 접속한 기록은 이 수집에 없습니다"
		if s.TargetIP != "" {
			t += ". 내려받은 페이지가 알린 주소: " + s.TargetIP
		}
		notes = append(notes, t)
	}
	if unknownRun {
		notes = append(notes, "앱 사용 기록(knowledgeC)은 "+afShortTime(usageFrom)+
			" 이후 것만 남아 있어, 그보다 앞선 실행은 나타나지 않습니다")
	}
	return AFOverviewLine{Name: name, Text: text, Details: details, Note: strings.Join(notes, "\n")}
}

// runUnknown says whether this collection cannot tell if the tool ran.
//
// A tool that was on this Mac before the oldest app-usage record left is
// one whose running cannot be ruled out from this collection. knowledgeC
// keeps about four weeks: Permanent Eraser's two runs on 2026-10-13 are in
// the 11-09 collection, whose records start 10-12, and gone from the 11-18
// one, whose records start 10-18 -- the same tool read "2회 실행" and then
// "실행 증거는 없습니다", and the second is what an examiner would take as
// "it was not run". So when the tool's first trace predates the records,
// the question is open rather than answered. Only when both times can be
// read.
func (s *afToolStory) runUnknown(usageFrom string) bool {
	if s.Ran || usageFrom == "" {
		return false
	}
	from, ok := afParseTime(usageFrom)
	if !ok {
		return false
	}
	for _, v := range []string{s.Downloaded, s.Installed} {
		if t, ok := afParseTime(v); ok && t.Before(from) {
			return true
		}
	}
	return false
}

// afterFirstRun says whether a stage time falls after the tool's first
// recorded run, in which case it cannot be when that stage happened.
func (s *afToolStory) afterFirstRun(v string) bool {
	if !s.Ran || s.FirstRun == "" || v == "" {
		return false
	}
	t, ok := afParseTime(v)
	first, ok2 := afParseTime(s.FirstRun)
	return ok && ok2 && t.After(first)
}

// downloadNote qualifies the download time. recent_file's is the file's
// ctime, which moves whenever the file's metadata does after it arrived;
// the browser and quarantine tables record the download itself.
func (s *afToolStory) downloadNote() string {
	switch {
	case s.Downloaded == "":
		return ""
	case s.afterFirstRun(s.Downloaded) && s.DownloadedFrom == "recent_file":
		return fmt.Sprintf("다운로드 파일의 ctime(%s)이 첫 실행(%s)보다 늦어 다운로드 시각으로 볼 수 없습니다 "+
			"— ctime 은 받은 뒤에도 파일 속성이 바뀌면 함께 바뀝니다", afShortTime(s.Downloaded), afShortTime(s.FirstRun))
	case s.afterFirstRun(s.Downloaded):
		return fmt.Sprintf("다운로드 기록(%s)이 첫 실행(%s)보다 늦어, 처음 받은 기록이 아닙니다",
			afShortTime(s.Downloaded), afShortTime(s.FirstRun))
	case s.DownloadedFrom == "recent_file":
		return "다운로드 시각은 파일 ctime 이라, 실제로 받은 시각은 이 시각이거나 그 이전입니다"
	}
	return ""
}

// installNote qualifies the install time, for the summary line's hover text.
func (s *afToolStory) installNote() string {
	switch {
	case s.Installed == "":
		return ""
	case s.afterFirstRun(s.Installed):
		note := fmt.Sprintf("설치 시각으로 잡힌 앱 번들 ctime(%s)이 첫 실행(%s)보다 늦어, "+
			"처음 설치한 시각이 아니라 그 뒤에 번들이 다시 바뀐 시각입니다", afShortTime(s.Installed), afShortTime(s.FirstRun))
		if s.InstallShared > 1 {
			note += fmt.Sprintf(" (도구 %d개가 같은 시각)", s.InstallShared)
		}
		return note
	case s.InstallShared > 1:
		return fmt.Sprintf("설치 시각은 앱 번들 ctime(%s)인데 도구 %d개가 같은 시각이라 "+
			"일괄 작업으로 보이며, 실제 설치는 이보다 이전입니다", afShortTime(s.Installed), s.InstallShared)
	}
	return "설치 시각은 앱 번들 ctime이라, 실제 설치는 이 시각이거나 그 이전입니다"
}

// afBefore orders two stored timestamps by the instant they name. The
// tables do not share one layout -- event_time is UTC with a Z, while
// install_time and tcc_permission.last_modified carry the Mac's +09:00 --
// and as strings 2026-06-01T18:03+09:00 sorts after 2026-06-01T10:00Z
// though it is the earlier instant.
func afBefore(a, b string) bool {
	ta, oka := afParseTime(a)
	tb, okb := afParseTime(b)
	if oka && okb {
		return ta.Before(tb)
	}
	return a < b
}

// afUsageWindowStart is the oldest app-usage record in the collection --
// the start of the window in which a run would have left a knowledgeC
// trace. Read off the data, not assumed from a retention period: how long
// macOS keeps these varies, and what matters is what this collection has.
func afUsageWindowStart(db *sql.DB) string {
	var v sql.NullString
	if db.QueryRow(`SELECT MIN(NULLIF(start_time,'')) FROM app_usage`).Scan(&v) != nil {
		return ""
	}
	return v.String
}

// afTableColumns is the column set of one table, or empty if it does not
// exist -- the browser tables are absent on a collection where the browser
// was never installed.
func afTableColumns(db *sql.DB, table string) map[string]bool {
	out := map[string]bool{}
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			out[n] = true
		}
	}
	return out
}

// afShortTime renders a stored timestamp in local time without seconds --
// these lines are read for sequence, not for precision.
//
// Two layouts, because the columns really do differ: event_time is written
// as 2026-08-20T04:14:54.000Z, while tcc_permission.last_modified keeps the
// Mac's own offset (2026-06-01T18:03:04+09:00). Parsing only the first would
// silently fall through to the raw-string branch and print UTC text as if it
// were local time.
func afShortTime(s string) string {
	if t, ok := afParseTime(s); ok {
		return t.Local().Format("2006-01-02 15:04")
	}
	if len(s) >= 16 {
		return strings.Replace(s[:16], "T", " ", 1)
	}
	return s
}

// afParseTime reads a stored timestamp in either of the layouts the tables
// use (see afShortTime).
func afParseTime(s string) (time.Time, bool) {
	for _, layout := range []string{output.DBTimeLayout, time.RFC3339, "2006-01-02T15:04:05Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
