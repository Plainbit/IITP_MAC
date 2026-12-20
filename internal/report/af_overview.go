package report

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/plonxyz/triagectl/internal/analysis"
)

// AFOverviewLine is one item of the summary, written as a report line rather
// than as prose: a name, what happened in a few words, when.
//
// It used to be a sentence plus a detail line carrying every qualification
// -- what an app-bundle ctime does and does not mean, how long knowledgeC
// keeps records, why history lines repeat. All of it true, and it buried
// the finding; the user found it read like nothing else in a report. The
// qualifications are kept, in Note, shown on hover, and the tables below
// still carry the full basis.
type AFOverviewLine struct {
	Name    string   // the tool, or the act ("SIP 해제됨", "Gatekeeper 우회 명령 3종")
	Text    string   // what happened, 개조식: "다운로드 · 설치 · 실행 2회"
	Code    bool     // Text is command lines, set in a monospace face
	Details []string // when, and anything else worth a line of its own
	Note    string   // qualifications, shown on hover
}

// AFOverview is the box at the very top of the report: what anti-forensic
// activity this machine shows.
//
// Deliberately anti-forensic only. Everything else the collection holds is an
// artifact listing further down; this answers the one question an examiner
// opens the report with, and answering more than that would dilute it.
//
// It used to carry a second list, "확인할 수 없는 것" -- the shell history's
// missing timestamps, a protection this run could not read. Removed on
// request; afEvidenceLimits went with it and is in git history if that
// belongs somewhere else, e.g. the 진단 section.
type AFOverview struct {
	Happened []AFOverviewLine
	Clean    bool // nothing anti-forensic found at all -- said outright, not left blank

	// Year is set when every time in the summary falls in one year; the
	// lines then leave it out and the heading states it once.
	Year int
}

// buildAFOverview states what happened on this machine, one line per tool.
//
// tools comes from afToolNames. The per-tool detail (when it was fetched,
// when it ran, what it connected to) comes from afToolStories, which reads
// only the handful of tables carrying those facts rather than re-walking
// 730,394 rows that are almost all fs_event.
func buildAFOverview(db *sql.DB, tools []string) *AFOverview {
	o := &AFOverview{}

	// One line per tool, saying what that tool was observed doing in order --
	// fetched, installed, run N times -- and stopping where the evidence
	// stops. The grouped form this replaces ("도구 3종이 실행되었습니다") named
	// the tools but not what any of them actually did, so the reader had to
	// go to the table for the one fact the summary exists to give.
	stories := afToolStories(db, afServiceMergeMap(db))

	var rows []string
	for _, name := range tools {
		// A service still standing on its own row was not tied to any client,
		// so it is reported separately below rather than counted as a tool.
		if analysis.AFIsService(name) {
			if client := afServiceClient(db, name); client == "" {
				o.Happened = append(o.Happened, AFOverviewLine{
					Name: name,
					Text: "익명화 서비스 접속 프로필만 있음",
					Note: "설치된 클라이언트와 연결되지 않았습니다. 프로필만 있고 이를 쓰는 프로그램은 확인되지 않습니다",
				})
			}
			continue
		}
		rows = append(rows, name)
	}

	// The year goes on the heading when it is the same everywhere, so each
	// time reads "06-01 18:02" rather than repeating 2026 a dozen times.
	years := map[int]bool{}
	for _, name := range rows {
		s := stories[name]
		if s == nil {
			s = &afToolStory{}
			stories[name] = s
		}
		for _, v := range []string{s.Downloaded, s.Installed, s.FirstRun, s.LastRun} {
			if t, ok := afParseTime(v); ok {
				years[t.Local().Year()] = true
			}
		}
	}
	short := afShortTime
	if len(years) == 1 {
		for y := range years {
			o.Year = y
		}
		short = func(v string) string {
			if t, ok := afParseTime(v); ok {
				return t.Local().Format("01-02 15:04")
			}
			return afShortTime(v)
		}
	}

	usageFrom := afUsageWindowStart(db)
	for _, name := range rows {
		o.Happened = append(o.Happened, afToolStoryLine(name, stories[name], usageFrom, short))
	}

	// --- what happened: acts belonging to no tool ---
	// The most direct evidence there is -- someone typing a command, or a
	// protection found switched off -- and none of it carries a tool name, so
	// no tool line above would show it.
	o.Happened = append(o.Happened, afToollessActs(db)...)

	if len(o.Happened) == 0 {
		o.Clean = true
	}
	return o
}

// afServiceMergeMap says which client each service's evidence belongs to.
//
// A service is not a second tool. VPN Gate is a relay Tunnelblick was
// configured to reach, so listing them side by side reports one act twice --
// fetching the client and fetching a profile for it is a single acquisition.
// Folding the service in makes the summary say what happened once.
//
// Only services the collection can actually tie to a client are folded. A VPN
// Gate profile on a machine with no OpenVPN client installed is a finding in
// its own right and keeps its own row; guessing an owner for it would be
// inventing the link.
func afServiceMergeMap(db *sql.DB) map[string]string {
	out := map[string]string{}
	for _, s := range analysis.AFServiceNames() {
		if client := afServiceClient(db, s); client != "" && client != s {
			out[s] = client
		}
	}
	return out
}

// afServiceClient names the client configured to reach a service, when the
// collection can show it. A Tunnelblick profile's `remote` line records the
// host it dials, so a VPN Gate relay there ties the two together as one act
// rather than two independent findings.
func afServiceClient(db *sql.DB, service string) string {
	rows, err := db.Query(`SELECT af_tool_name, remote, profile, keychain_account FROM tunnelblick_vpn_config`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var tool, remote, profile, account sql.NullString
		if rows.Scan(&tool, &remote, &profile, &account) != nil {
			continue
		}
		for _, field := range []string{remote.String, profile.String, account.String} {
			if analysis.AFServiceMatches(service, field) {
				return tool.String
			}
		}
	}
	return ""
}

// afToollessActs reports anti-forensic evidence with no tool behind it.
// afShellCommandSample caps how many distinct commands the summary names.
// The point is to show what was run, not to reproduce the history.
const afShellCommandSample = 3

// afCompactCommands writes commands that differ only in what they act on
// once: "xattr -d com.apple.quarantine ./a, ./b, ./c" rather than the whole
// command three times, which is what the Gatekeeper line printed on a
// verified collection. Anything that does not share at least a command and
// one argument, or where one command is nothing but the shared part, is
// left as it was.
func afCompactCommands(cmds []string) string {
	plain := strings.Join(cmds, " / ")
	if len(cmds) < 2 {
		return plain
	}
	words := make([][]string, len(cmds))
	shortest := -1
	for i, c := range cmds {
		words[i] = strings.Fields(c)
		if shortest < 0 || len(words[i]) < shortest {
			shortest = len(words[i])
		}
	}
	common := 0
	for common < shortest {
		same := true
		for _, w := range words[1:] {
			if w[common] != words[0][common] {
				same = false
				break
			}
		}
		if !same {
			break
		}
		common++
	}
	if common < 2 {
		return plain
	}
	tails := make([]string, len(words))
	for i, w := range words {
		if len(w) == common {
			return plain
		}
		tails[i] = strings.Join(w[common:], " ")
	}
	return strings.Join(words[0][:common], " ") + " " + strings.Join(tails, ", ")
}

func afToollessActs(db *sql.DB) []AFOverviewLine {
	var out []AFOverviewLine

	// A protection observed switched off is a state, not a claim about who
	// switched it: reported as the state, with no actor attached.
	var sipEnabled, sipDetermined sql.NullBool
	if db.QueryRow(`SELECT enabled, determined FROM sip_status LIMIT 1`).
		Scan(&sipEnabled, &sipDetermined) == nil && sipDetermined.Bool && !sipEnabled.Bool {
		out = append(out, AFOverviewLine{
			Name: "SIP 해제됨",
			Note: "SIP(시스템 무결성 보호)가 꺼진 상태만 확인됩니다. 언제 누가 껐는지는 이 기록으로 알 수 없습니다",
		})
	}
	var gkEnabled, gkDetermined sql.NullBool
	if db.QueryRow(`SELECT enabled, determined FROM gatekeeper_status LIMIT 1`).
		Scan(&gkEnabled, &gkDetermined) == nil && gkDetermined.Bool && !gkEnabled.Bool {
		out = append(out, AFOverviewLine{
			Name: "Gatekeeper 해제됨",
			Note: "꺼진 상태만 확인됩니다. 언제 누가 껐는지는 이 기록으로 알 수 없으며, " +
				"이 상태에서는 서명되지 않은 프로그램도 Gatekeeper 검사 없이 실행될 수 있습니다",
		})
	}

	// Shell commands carry no tool name by design, so they are reported here
	// by what they did, one line per kind of act.
	labels := map[string]string{
		"antiforensic:history_clear":      "히스토리 삭제 명령",
		"antiforensic:log_disable":        "로그 끄기 명령",
		"antiforensic:secure_delete":      "안전삭제 명령",
		"antiforensic:time_change":        "시각 변경 명령",
		"antiforensic:sip_disable":        "SIP 끄기 명령",
		"antiforensic:gatekeeper_disable": "Gatekeeper 끄기 명령",
		"antiforensic:gatekeeper_bypass":  "Gatekeeper 우회 명령",
	}

	// What is counted is DISTINCT command lines, not rows.
	//
	// macOS Terminal keeps a history per window under ~/.zsh_sessions as well
	// as ~/.zsh_history, and they overlap: on a verified collection all
	// three files held 1,001 lines with the same commands on the same line
	// numbers. Counting rows reported "rm -P /tmp/afest" -- one line, present
	// once in each of three files -- as three executions, and would have
	// reported three xattr commands as nine. The files they came from are
	// kept so the detail can say why the row count is not a run count.
	//
	// And the commands' times: a shell history only has per-command
	// timestamps if the shell was configured to write them, and none of
	// those 3,003 entries had one.
	type shellKind struct {
		label    string
		rows     int
		commands []string
		seen     map[string]bool
		files    map[string]bool
		timed    int
	}
	kinds := map[string]*shellKind{}
	for _, t := range []string{"zsh_history", "bash_history"} {
		rows, err := db.Query("SELECT tags, command, event_time, source_path FROM " + t +
			" WHERE tags IS NOT NULL AND tags != '' ORDER BY id")
		if err != nil {
			continue
		}
		for rows.Next() {
			var tags, command, eventTime, source sql.NullString
			if rows.Scan(&tags, &command, &eventTime, &source) != nil {
				continue
			}
			for tag, label := range labels {
				// The whole quoted tag, not a substring of the list:
				// "antiforensic:gatekeeper_disable" is a prefix of
				// "antiforensic:gatekeeper_disabled", and SIP's pair is
				// built the same way.
				if !strings.Contains(tags.String, `"`+tag+`"`) {
					continue
				}
				k := kinds[label]
				if k == nil {
					k = &shellKind{label: label, seen: map[string]bool{}, files: map[string]bool{}}
					kinds[label] = k
				}
				k.rows++
				k.files[source.String] = true
				if strings.TrimSpace(eventTime.String) != "" {
					k.timed++
				}
				if c := strings.TrimSpace(command.String); c != "" && !k.seen[c] {
					k.seen[c] = true
					k.commands = append(k.commands, c)
				}
			}
		}
		rows.Close()
	}

	names := make([]string, 0, len(kinds))
	for n := range kinds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		k := kinds[name]
		n := len(k.commands)

		shown := k.commands
		if len(shown) > afShellCommandSample {
			shown = shown[:afShellCommandSample]
		}
		cmds := afCompactCommands(shown)
		if n > len(shown) {
			cmds += fmt.Sprintf(" 외 %d종", n-len(shown))
		}

		dup := len(k.files) > 1 && k.rows > n
		var note string
		switch {
		case k.timed == 0 && dup:
			note = fmt.Sprintf("셸 히스토리에는 명령별 시각이 없고, 같은 줄이 히스토리 파일 %d개에 겹쳐 남아 있어 "+
				"언제·몇 번 실행됐는지는 알 수 없습니다", len(k.files))
		case k.timed == 0:
			note = "셸 히스토리에는 명령별 시각이 없어 언제 실행됐는지는 알 수 없습니다"
		case dup:
			note = fmt.Sprintf("같은 줄이 히스토리 파일 %d개에 겹쳐 남아 있어, 줄 수는 실행 횟수가 아닙니다",
				len(k.files))
		}
		out = append(out, AFOverviewLine{
			Name: fmt.Sprintf("%s %d종", k.label, n),
			Text: cmds,
			Code: true,
			Note: note,
		})
	}
	return out
}

