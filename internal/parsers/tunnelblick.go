package parsers

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// tunnelblickLogDirs are where Tunnelblick writes its own logs, relative to a
// user's home. TBLogs is the current name. Logs is kept because an older
// install may still use it, and a directory that isn't there costs nothing to
// look for -- the collection target carries both for the same reason.
var tunnelblickLogDirs = []string{
	"Library/Application Support/Tunnelblick/TBLogs",
	"Library/Application Support/Tunnelblick/Logs",
}

// parseTunnelblick reads Tunnelblick's own logs, which are the only source in
// a collection that says WHEN the VPN client ran and when it stopped. The app
// bundle, its preferences and its filesystem traces all show that it was
// installed; none of them show that it was ever used. On a real collection
// Tunnelblick therefore showed install evidence alone, with no record that
// it had run, while these logs held its launch and quit times to the
// microsecond.
//
// Four files, three timestamp shapes, one line parser:
//
//	Tunnelblick Launcher.log      2026-06-01 14:32:11.308 <msg>
//	tunnelblick-log.txt           2026-08-20 13:15:06.142676: <msg>
//	tunnelblick-quit-log.txt      2026-08-20 13:22:53.327778 <msg>
//	tunnelblick-updater-log.txt   2026-08-20 13:15:07.030877 <msg>
//
// Each has a "-old" sibling holding the previous session.
func parseTunnelblick(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	artifacts = append(artifacts, parseTunnelblickConfigs(filesDir, username, hostname)...)

	for _, rel := range tunnelblickLogDirs {
		dir := userPath(filesDir, username, filepath.FromSlash(rel))
		entries, err := os.ReadDir(dir)
		if err != nil {
			// Not-exist is the normal case: Tunnelblick isn't installed, or
			// this is the legacy directory name. Anything else means an
			// anti-forensic tool's log directory was present and unreadable,
			// which must not pass as "the tool was never used".
			if !os.IsNotExist(err) {
				artifacts = append(artifacts, parseSummary("tunnelblick", hostname, dir, 0, 0,
					"로그 디렉토리를 열거하지 못함: "+err.Error()))
			}
			continue
		}

		var files, lines, unparsed, connLogs, emptyFiles, ran, notLaunched int
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			path := filepath.Join(dir, name)
			files++

			// Tunnelblick writes one log per VPN connection alongside these.
			// Their absence is itself a finding, so they are counted even
			// though their OpenVPN-format contents are not parsed here.
			if strings.HasSuffix(name, ".openvpn.log") || strings.HasSuffix(name, ".script.log") {
				connLogs++
			}
			if info, ierr := e.Info(); ierr == nil && info.Size() == 0 {
				emptyFiles++
			}

			got, n, bad := parseTunnelblickFile(filesDir, path, name, hostname)
			artifacts = append(artifacts, got...)
			lines += n
			unparsed += bad
			for _, a := range got {
				switch {
				case a.ArtifactType == "tunnelblick_session":
					ran++
				case a.Data["event"] == "not_launched":
					notLaunched++
				}
			}
		}

		artifacts = append(artifacts, parseScopeNote("tunnelblick", hostname, dir, lines, unparsed, fmt.Sprintf(
			"로그 파일 %d개에서 %d줄 파싱 (해석 못한 줄 %d, 빈 파일 %d). "+
				"실행 중이었음이 확인되는 이벤트 %d건, 로그인했으나 실행되지 않은 기록 %d건 "+
				"-- 후자는 실행 증거가 아니므로 안티포렌식 태그를 달지 않고 tunnelblick_log_entry 로만 기록합니다. "+
				"연결별 OpenVPN 로그 %d개 -- 이 파서는 개수만 세고 내용은 해석하지 않습니다. "+
				"0개라면 연결한 적이 없거나 로그가 제거된 것이며, 이 로그만으로는 구분할 수 없습니다.",
			files, lines, unparsed, emptyFiles, ran, notLaunched, connLogs)))
	}
	return artifacts
}

// tunnelblickConfigsRel holds Tunnelblick's VPN profiles. Each profile is a
// .tblk BUNDLE -- a directory -- with the OpenVPN config nested inside at
// Contents/Resources/config.ovpn. The collector walks the tree recursively so
// the file is copied and hashed, but af_tool_configs only lists one directory
// level and skips directories, so every .tblk was enumerated as nothing at
// all: the configs were in the collection and absent from the report.
const tunnelblickConfigsRel = "Library/Application Support/Tunnelblick/Configurations"

// parseTunnelblickConfigs reads each OpenVPN profile. A config's `remote` line
// names the server the client was set up to reach -- the one place in a
// collection that states it outright, rather than leaving it to be inferred
// from a filename.
func parseTunnelblickConfigs(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	root := userPath(filesDir, username, filepath.FromSlash(tunnelblickConfigsRel))
	if _, err := os.Stat(root); err != nil {
		if !os.IsNotExist(err) {
			artifacts = append(artifacts, parseSummary("tunnelblick", hostname, root, 0, 0,
				"VPN 프로필 디렉토리에 접근하지 못함: "+err.Error()))
		}
		return artifacts
	}

	manifest := loadFileManifest(filesDir)
	var found, failed, withKeys int
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(d.Name())) {
		case ".ovpn", ".conf":
		default:
			return nil
		}
		found++
		art, perr := parseOVPNFile(filesDir, p, hostname, manifest)
		if perr != nil {
			// A profile that exists but cannot be read is not a profile that
			// isn't there, and this is the file naming the VPN server.
			failed++
			artifacts = append(artifacts, parseSummary("tunnelblick", hostname, p, 0, 0, "read: "+perr.Error()))
			return nil
		}
		if art.Data["has_key_material"] == true {
			withKeys++
		}
		artifacts = append(artifacts, art)
		return nil
	})

	artifacts = append(artifacts, parseScopeNote("tunnelblick", hostname, root, found, failed, fmt.Sprintf(
		"VPN 프로필 %d개 해석 (실패 %d). 그중 %d개는 인증서·키·자격증명이 파일 안에 직접 들어 있습니다 "+
			"-- 존재와 크기만 기록하고 내용은 리포트에 옮기지 않습니다. "+
			"원본은 수집물에 그대로 보존되어 MANIFEST에 해시까지 기록되어 있습니다.",
		found, failed, withKeys)))
	return artifacts
}

// ovpnDirectiveBlocks are inline sections whose contents are directives rather
// than key material, so their lines are parsed instead of skipped.
var ovpnDirectiveBlocks = map[string]bool{"connection": true}

// ovpnKeyMaterialBlocks are the inline sections that carry secrets.
var ovpnKeyMaterialBlocks = map[string]bool{
	"key": true, "cert": true, "ca": true, "tls-auth": true,
	"tls-crypt": true, "tls-crypt-v2": true, "auth-user-pass": true,
	"secret": true, "pkcs12": true,
}

// parseOVPNFile reads one OpenVPN config. Directive lines are recorded
// verbatim; inline <tag>...</tag> blocks are recorded as name and line count
// only. Those blocks hold certificates, private keys and sometimes the account
// password, and a report is made to be read and shared -- a key copied into it
// would travel with it. The original is collected byte-for-byte and hashed, so
// the material is preserved, just not reprinted.
func parseOVPNFile(filesDir, path, hostname string, manifest FileManifest) (models.Artifact, error) {
	f, err := os.Open(path)
	if err != nil {
		return models.Artifact{}, err
	}
	defer f.Close()

	var directives, remotes, inline []string
	settings := map[string]string{}
	hasKeys := false
	block, blockLines := "", 0

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if block != "" {
			// EqualFold, not ==: the opening tag was lowercased, so a file
			// written as <CA>...</CA> would never match its own close and the
			// entire rest of the file would be swallowed as block content.
			if strings.EqualFold(line, "</"+block+">") {
				inline = append(inline, fmt.Sprintf("%s(%d줄)", block, blockLines))
				directives = append(directives,
					fmt.Sprintf("<%s> %d줄 -- 내용 미기록 (원본은 수집물에 보존)", block, blockLines))
				if ovpnKeyMaterialBlocks[block] {
					hasKeys = true
				}
				block, blockLines = "", 0
			} else {
				blockLines++
			}
			continue
		}
		if len(line) > 2 && strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			tag := strings.ToLower(strings.Trim(line, "<>"))
			// Blocks are opaque by default so an unrecognised tag can never
			// leak its contents. <connection> is the exception: it holds
			// directives, not secrets, and skipping it would drop the `remote`
			// inside -- the one field this parser exists to recover.
			if !ovpnDirectiveBlocks[tag] {
				// The closing handler records the block as one summary line,
				// so the opening tag is not recorded again here.
				block, blockLines = tag, 0
				continue
			}
			directives = append(directives, line)
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		directives = append(directives, line)
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		switch key := strings.ToLower(parts[0]); key {
		case "remote":
			// "remote <host> [port] [proto]", and a config may list several.
			remotes = append(remotes, strings.Join(parts[1:], " "))
		case "proto", "port", "cipher", "auth", "dev":
			if len(parts) > 1 {
				settings[key] = parts[1]
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return models.Artifact{}, err
	}
	if block != "" {
		// An unterminated block means the file was truncated mid-secret.
		directives = append(directives, fmt.Sprintf("<%s> 닫히지 않음 -- 파일이 잘렸을 수 있음", block))
	}

	data := map[string]interface{}{
		"source":           "config_file",
		"path":             originalPath(filesDir, path),
		"name":             filepath.Base(path),
		"directives":       strings.Join(directives, "\n"),
		"directive_count":  len(directives),
		"has_key_material": hasKeys,
		"af_tool_name":     "Tunnelblick",
		"af_tool_category": "network_obfuscation",
	}
	if p := tblkProfileName(path); p != "" {
		data["profile"] = p
	}
	if len(remotes) > 0 {
		data["remote"] = strings.Join(remotes, "; ")
	}
	if len(inline) > 0 {
		data["inline_blocks"] = strings.Join(inline, ", ")
	}
	for k, v := range settings {
		data[k] = v
	}

	var when *time.Time
	if info, serr := os.Stat(path); serr == nil {
		t, _ := fileTimes(manifest, filesDir, path, info)
		when = &t
		data["mod_time"] = t.Format(time.RFC3339)
	}

	return models.Artifact{
		Timestamp:    time.Now(),
		EventTime:    when,
		CollectorID:  "tunnelblick",
		ArtifactType: "tunnelblick_vpn_config",
		Hostname:     hostname,
		// Prefixed tag as well as the bare one: every other producer emits
		// both, and the report's badge lookup keys off the prefix.
		Tags: []string{"antiforensic:tool_configured", "antiforensic"},
		Data:         data,
		Metadata: models.ArtifactMetadata{
			Success:     true,
			SourcePath:  path,
			CollectedAt: nowStr(),
		},
	}, nil
}

// tblkProfileName returns the .tblk bundle a config lives in -- the profile
// name shown in Tunnelblick's own UI.
func tblkProfileName(path string) string {
	for _, seg := range strings.Split(filepath.ToSlash(path), "/") {
		if strings.HasSuffix(strings.ToLower(seg), ".tblk") {
			return seg[:len(seg)-len(".tblk")]
		}
	}
	return ""
}

func parseTunnelblickFile(filesDir, path, logFile, hostname string) (arts []models.Artifact, lines, unparsed int) {
	f, err := os.Open(path)
	if err != nil {
		return []models.Artifact{parseSummary("tunnelblick", hostname, path, 0, 0, "open: "+err.Error())}, 0, 0
	}
	defer f.Close()

	origPath := originalPath(filesDir, path)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNum := 0

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		lineNum++
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines++

		eventTime, msg, stamped := parseTunnelblickTime(line)
		var when *time.Time
		if stamped {
			when = &eventTime
		} else {
			// A line that doesn't open with a timestamp is still recorded.
			// An unrecognised shape must become a visible count, not a gap.
			unparsed++
			msg = line
		}

		artType, event, reason := "tunnelblick_log_entry", "", ""
		data := map[string]interface{}{
			"path":        origPath,
			"log_file":    logFile,
			"line_number": lineNum,
			"message":     msg,
			"raw_line":    line,

			"af_tool_name":     "Tunnelblick",
			"af_tool_category": "network_obfuscation",
		}
		var tags []string

		if stamped {
			event, reason = tunnelblickEvent(msg)
			if event != "" {
				data["event"] = event
			}
			if reason != "" {
				data["reason"] = reason
			}
			// Only events that prove the app ran are tagged. "not_launched" is
			// therefore left untagged on purpose: tagging it would list
			// evidence that Tunnelblick did NOT run as anti-forensic evidence
			// about Tunnelblick. It stays fully
			// queryable as a log entry carrying its event field, and the scope
			// note reports how many there were.
			if tunnelblickProvesRunning[event] {
				artType = "tunnelblick_session"
				tags = []string{"antiforensic:tool_executed", "antiforensic"}
			}

			if svc, acct := tunnelblickKeychain(msg); acct != "" {
				artType = "tunnelblick_vpn_config"
				data["keychain_service"] = svc
				data["keychain_account"] = acct
				tags = []string{"antiforensic:tool_configured", "antiforensic"}
			}
		}

		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			EventTime:    when,
			CollectorID:  "tunnelblick",
			ArtifactType: artType,
			Hostname:     hostname,
			Tags:         tags,
			Data:         data,
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  path,
				CollectedAt: nowStr(),
			},
		})
	}

	// Scan() returning false means EOF or a read error; only Err() tells them
	// apart, and a truncated log would otherwise report as a complete one.
	if err := scanner.Err(); err != nil {
		arts = append(arts, parseSummary("tunnelblick", hostname, path, lines, 0,
			"scan aborted at line "+strconv.Itoa(lineNum)+" -- 파일이 일부만 파싱됨: "+err.Error()))
	}
	return arts, lines, unparsed
}

// tunnelblickProvesRunning marks the events that can only have been written by
// a running Tunnelblick. "not_launched" is deliberately absent: the login
// helper writes it precisely when the app did NOT start.
var tunnelblickProvesRunning = map[string]bool{
	"launched":        true,
	"already_running": true,
	"quit_requested":  true,
	"quit_finished":   true,
	"updater_check":   true,
}

// tunnelblickEvent classifies a log message into a lifecycle event, returning
// the event name and the reason Tunnelblick gave. An unrecognised message
// returns "" and is still recorded verbatim by the caller.
func tunnelblickEvent(msg string) (event, reason string) {
	switch {
	case strings.HasPrefix(msg, "Launching Tunnelblick because "):
		return "launched", strings.TrimPrefix(msg, "Launching Tunnelblick because ")

	case strings.HasPrefix(msg, "Not launching Tunnelblick because "):
		reason = strings.TrimPrefix(msg, "Not launching Tunnelblick because ")
		// "it is already runnning" -- the triple n is Tunnelblick's own
		// spelling. Matching the stem keeps this working if it is ever fixed.
		if strings.Contains(reason, "already run") {
			return "already_running", reason
		}
		return "not_launched", reason

	case strings.HasPrefix(msg, "applicationShouldTerminate:"):
		return "quit_requested", strings.TrimSpace(strings.TrimPrefix(msg, "applicationShouldTerminate:"))

	case strings.HasPrefix(msg, "Finished shutting down Tunnelblick"):
		return "quit_finished", ""

	case strings.HasPrefix(msg, "app updater:"):
		return "updater_check", ""
	}
	return "", ""
}

// tunnelblickKeychain pulls the service and account out of a keychain message:
//
//	Can't find Keychain item to delete: service = 'Tunnelblick Management
//	Password'; account = 'vpngate_vpn314046814.opengw.net_udp_1772'; ...
//
// The account is the configuration's name, and it is the only place in a
// collection that records WHICH VPN the client was set up for. It is stored
// verbatim: its internal structure is the naming convention of whoever
// produced the .ovpn file, not something Tunnelblick guarantees, so splitting
// it into host/protocol/port here would be inventing fields.
func tunnelblickKeychain(msg string) (service, account string) {
	if !strings.Contains(msg, "Keychain item") {
		return "", ""
	}
	return quotedAfter(msg, "service"), quotedAfter(msg, "account")
}

// quotedAfter returns the value in `<key> = '<value>'`.
func quotedAfter(s, key string) string {
	marker := key + " = '"
	i := strings.Index(s, marker)
	if i < 0 {
		return ""
	}
	rest := s[i+len(marker):]
	j := strings.Index(rest, "'")
	if j < 0 {
		return ""
	}
	return rest[:j]
}

// parseTunnelblickTime reads the stamp that opens a TBLogs line and returns it
// with the remainder. The main log terminates the stamp with ":" and uses six
// fractional digits, the launcher uses three and no colon; Go accepts a
// fractional second the layout does not mention, so one layout covers both.
//
// TBLogs carries NO timezone -- the stamp is the Mac's local wall clock. It is
// read in the local zone, which is correct because the report is generated on
// the Mac that was collected. raw_line is kept on every artifact so the value
// can be re-derived if that assumption ever fails.
func parseTunnelblickTime(line string) (time.Time, string, bool) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return time.Time{}, "", false
	}
	stamp := parts[0] + " " + strings.TrimSuffix(parts[1], ":")
	t, err := time.ParseInLocation("2006-01-02 15:04:05", stamp, time.Local)
	if err != nil {
		return time.Time{}, "", false
	}
	msg := ""
	if len(parts) == 3 {
		msg = parts[2]
	}
	return t, msg, true
}
