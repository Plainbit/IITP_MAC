package parsers

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func parseLiveUsers(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "user_accounts")
	var arts []models.Artifact

	// dscacheutil -q user outputs blank-line separated records: key: value
	var current map[string]string
	flush := func() {
		if current == nil {
			return
		}
		uid := current["uid"]
		name := current["name"]
		if name == "" || uid == "" {
			return
		}
		// dscacheutil calls this field "dir", not "home" -- reading the
		// wrong key left home_dir empty on all 265 accounts.
		home := current["dir"]
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "user_accounts",
			ArtifactType: "user_account",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"username":  name,
				"uid":       uid,
				"real_name": current["gecos"],
				"home_dir":  home,
				"shell":     current["shell"],
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			current = nil
			continue
		}
		if current == nil {
			current = make(map[string]string)
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			current[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	flush()

	// The old fallback here called scanUsersDir(), which did
	// os.ReadDir("/Users") -- the LIVE filesystem of whatever machine was
	// running. Report generation normally happens on an analyst workstation,
	// not the seized Mac, so when the dscacheutil output was missing or
	// empty this silently attributed the ANALYST'S OWN user accounts to the
	// collected host, stamped Success: true. That is evidence contamination,
	// not a fallback, so it's gone: an empty account list is now reported as
	// a failure to read rather than backfilled from the wrong machine.
	if len(arts) == 0 {
		return []models.Artifact{parseSummary("user_accounts", hostname,
			filepath.Join(liveDir, "user_accounts.txt"), 0, 0,
			"사용자 계정 목록을 읽지 못함 (dscacheutil 출력 없음). 실행 중인 PC의 /Users를 대신 읽지 않습니다 -- 수집 대상의 계정이 아니기 때문입니다.")}
	}
	return arts
}

// whoLineRe matches plain `who` output (not `who -a`, which mixes in
// run-level/reboot/dead-process pseudo-entries with different column shapes):
//
//	plainbit ttys000  Aug 10 10:15
//	plainbit ttys001  Aug 10 11:20 (192.168.1.5)
//
// This sidesteps the guessed-binary-struct problem that keeps utmpx.go's
// field decoder disabled: `who` calls the OS's own getutmpx()-based routine
// to interpret the current session table, so its output already reflects
// this machine's real ABI instead of an assumed one. A line that doesn't
// match still keeps its raw text with no fabricated fields, same as
// installLogLineReBSD/ISO.
var whoLineRe = regexp.MustCompile(`^(\S+)\s+(\S+)\s+(\w{3}\s+\d{1,2}\s+\d{2}:\d{2})(?:\s+\(([^)]+)\))?$`)

// parseWhoSessions reads `who` output: one artifact per currently logged-in
// session (user, terminal line, login time, remote host if any). `who`'s
// timestamps carry no year, same as BSD syslog lines, but this is live
// output describing sessions active right now -- not a historical log file
// that can span a year boundary -- so anchoring to the current year carries
// none of parseSyslogTimestamp's cross-year risk.
func parseWhoSessions(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "who_sessions")
	var arts []models.Artifact
	year := time.Now().Year()
	loc := subjectLocation(liveDir)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		data := map[string]interface{}{"raw_line": line}
		var eventTime *time.Time

		if m := whoLineRe.FindStringSubmatch(line); m != nil {
			data["user"] = m[1]
			data["line"] = m[2]
			data["host"] = m[4]
			if t, ok := parseWhoTimestamp(m[3], year, loc); ok {
				eventTime = &t
			}
		}

		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "user_sessions",
			ArtifactType: "login_session",
			Hostname:     hostname,
			EventTime:    eventTime,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}

// parseWhoTimestamp parses a "Jan _2 15:04" who timestamp (no year, no
// seconds) against year.
func parseWhoTimestamp(s string, year int, loc *time.Location) (time.Time, bool) {
	t, err := time.ParseInLocation("Jan _2 15:04 2006", fmt.Sprintf("%s %d", s, year), loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

