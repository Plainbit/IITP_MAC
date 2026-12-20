package parsers

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func parseShellHistory(filesDir, username, hostname string) []models.Artifact {
	var all []models.Artifact
	if username == "" {
		return all
	}

	bash := userPath(filesDir, username, ".bash_history")
	all = append(all, parseHistoryFile(filesDir, bash, "bash_history", hostname)...)

	zsh := userPath(filesDir, username, ".zsh_history")
	all = append(all, parseHistoryFile(filesDir, zsh, "zsh_history", hostname)...)

	sessionsDir := userPath(filesDir, username, ".zsh_sessions")
	entries, err := os.ReadDir(sessionsDir)
	if err != nil && !os.IsNotExist(err) {
		// Per-session history is often the only copy of commands the main
		// .zsh_history hasn't been flushed with yet; losing the whole
		// directory to an unreported error must not look like "no sessions".
		all = append(all, parseSummary("shell_history", hostname, sessionsDir, 0, 0, "readdir: "+err.Error()))
	}
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || (!strings.HasSuffix(name, ".historynew") && !strings.HasSuffix(name, ".history")) {
				continue
			}
			path := filepath.Join(sessionsDir, name)
			all = append(all, parseHistoryFile(filesDir, path, "zsh_history", hostname)...)
		}
	}

	zshrc := userPath(filesDir, username, ".zshrc")
	all = append(all, parseShellRC(filesDir, zshrc, "zsh_rc", hostname)...)

	all = append(all, shellHistoryScopeNote(all, hostname, userPath(filesDir, username, "")))
	return all
}

// shellHistoryScopeNote states what the collected history can and cannot
// answer, because absence here is the easiest thing in the report to
// misread.
//
// A shell history file is not a log. zsh trims it to SAVEHIST entries and
// keeps only the newest, and it records no time at all unless
// EXTENDED_HISTORY is set. On the 2026-11 collections every zsh history file
// held exactly 1,000 commands (macOS's SAVEHIST) with no timestamp on any, and the
// anti-forensic commands an earlier collection had captured were simply gone
// -- aged out, not absent. Without this note an examiner reads "no rm -P in
// the history" as "rm -P was never run", which the file cannot support.
func shellHistoryScopeNote(all []models.Artifact, hostname, userDir string) models.Artifact {
	perFile := map[string]int{}
	total, timed := 0, 0
	for _, a := range all {
		if a.ArtifactType != "zsh_history" && a.ArtifactType != "bash_history" {
			continue
		}
		total++
		path, _ := a.Data["path"].(string)
		perFile[path]++
		if a.EventTime != nil {
			timed++
		}
	}
	if total == 0 {
		return parseScopeNote("shell_history", hostname, userDir, 0, 0,
			"셸 히스토리가 수집되지 않았거나 비어 있습니다. 명령이 실행되지 않았다는 뜻은 아닙니다.")
	}

	files := make([]string, 0, len(perFile))
	for p := range perFile {
		files = append(files, p)
	}
	sort.Strings(files)
	parts := make([]string, 0, len(files))
	for _, p := range files {
		name := p
		if i := strings.LastIndex(p, "/"); i >= 0 {
			name = p[i+1:]
		}
		parts = append(parts, fmt.Sprintf("%s %d건", name, perFile[p]))
	}

	note := fmt.Sprintf("셸 히스토리 %d건 (%s). ", total, strings.Join(parts, ", "))
	switch timed {
	case 0:
		note += "실행 시각을 가진 항목이 하나도 없습니다 -- EXTENDED_HISTORY 가 꺼져 있으면 zsh 는 명령만 적고 시각을 남기지 않습니다. "
	case total:
		note += "모든 항목에 실행 시각이 있습니다. "
	default:
		note += fmt.Sprintf("실행 시각이 있는 항목은 %d건뿐입니다 (나머지 %d건은 시각 미상). ", timed, total-timed)
	}
	note += "히스토리 파일은 로그가 아닙니다: zsh 는 SAVEHIST 개수만 남기고 오래된 것부터 버리므로, " +
		"여기 없는 명령을 '실행한 적 없다'로 읽으면 안 됩니다. 실제로 이전 수집에서 잡혔던 안티포렌식 명령이 " +
		"이후 수집에서는 밀려 나가 사라진 사례가 있습니다."
	return parseScopeNote("shell_history", hostname, userDir, total, 0, note)
}

// parseShellRC reads a shell startup/config file (.zshrc, .bash_profile,
// etc.) as a single artifact holding the full content -- unlike history
// files, this isn't a per-command log, so one artifact per line would just
// fragment what's really one config document. Aliases, exported PATH/env
// changes, and auto-run commands here are a common persistence/tampering
// vector (e.g. a malicious alias shadowing sudo, or a curl-pipe-sh appended
// at the end).
func parseShellRC(filesDir, path, artifactType, hostname string) []models.Artifact {
	content, err := os.ReadFile(path)
	if err != nil {
		// An unreadable .zshrc is not the same as one that isn't there: this
		// file is a known persistence vector (a shadowing alias, an appended
		// curl-pipe-sh), so failing to read it has to be visible.
		if os.IsNotExist(err) {
			return nil
		}
		return []models.Artifact{parseSummary("shell_history", hostname, path, 0, 0, "read: "+err.Error())}
	}
	var modTime *time.Time
	if info, err := os.Stat(path); err == nil {
		t, _ := fileTimes(loadFileManifest(filesDir), filesDir, path, info)
		modTime = &t
	}
	origPath := originalPath(filesDir, path)
	return []models.Artifact{{
		Timestamp:    time.Now(),
		CollectorID:  "shell_history",
		ArtifactType: artifactType,
		Hostname:     hostname,
		EventTime:    modTime,
		Data: map[string]interface{}{
			"path":    origPath,
			"content": string(content),
		},
		Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
	}}
}

func parseHistoryFile(filesDir, path, histType, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	f, err := os.Open(path)
	if err != nil {
		// A history file that exists but can't be opened (permission) must
		// not look like a user with no shell history.
		if !os.IsNotExist(err) {
			artifacts = append(artifacts, parseSummary("shell_history", hostname, path, 0, 0, "open: "+err.Error()))
		}
		return artifacts
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// A history file is one command per line, but a single pasted blob (a
	// base64 payload, a long curl one-liner) can exceed bufio's 64KB default
	// -- at which point Scan() stops and EVERY LATER COMMAND in the file is
	// silently dropped. That long line is also exactly what an investigation
	// is most likely to care about. Matches install_log.go's 1MB ceiling.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNum := 0
	for scanner.Scan() {
		line := scanner.Text()
		lineNum++
		startLine := lineNum
		if histType == "zsh_history" {
			// zsh writes a newline inside a command as a backslash at the
			// end of the line, and reads it back by turning that backslash
			// into a newline and appending the next line (readhistline in
			// zsh's hist.c). Read line by line, a pasted multi-line command
			// became several "commands", each ending in a stray backslash.
			for strings.HasSuffix(line, `\`) {
				line = line[:len(line)-1] + "\n"
				if !scanner.Scan() {
					break
				}
				lineNum++
				line += scanner.Text()
			}
			line = zshUnmetafy(line)
		}
		if line == "" {
			continue
		}

		cmd := line
		var eventTime *time.Time
		if strings.HasPrefix(line, ": ") {
			if idx := strings.Index(line, ";"); idx >= 0 {
				cmd = line[idx+1:]
				tsPart := line[2:idx]
				if colonIdx := strings.Index(tsPart, ":"); colonIdx >= 0 {
					tsPart = tsPart[:colonIdx]
				}
				if ts, err := strconv.ParseInt(strings.TrimSpace(tsPart), 10, 64); err == nil && ts > 0 {
					t := time.Unix(ts, 0)
					eventTime = &t
				}
			}
		}
		if cmd == "" {
			continue
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			EventTime:    eventTime,
			CollectorID:  "shell_history",
			ArtifactType: histType,
			Hostname:     hostname,
			// path is what makes line_number citable. ~/.zsh_history and every
			// ~/.zsh_sessions/*.history file are emitted under the same
			// "zsh_history" type, and each numbers its own lines from 1 -- so
			// without the source path, the same command recorded in two files
			// renders as two identical rows and reads as "ran twice".
			// For zsh, raw_line is the entry as zsh reads it back (encoding
			// undone, continuation lines joined) and line_number is the
			// first of its lines in the file.
			Data: map[string]interface{}{
				"path":        originalPath(filesDir, path),
				"command":     cmd,
				"raw_line":    line,
				"line_number": startLine,
			},
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  path,
				CollectedAt: nowStr(),
			},
		})
	}

	// Scan() returning false means either EOF or a read error (including
	// one hit while joining zsh continuation lines); only Err()
	// tells them apart. A line over the 1MB ceiling above, or an I/O error
	// mid-file, otherwise ends the loop and reports the commands read so far
	// as if they were the whole file.
	if err := scanner.Err(); err != nil {
		artifacts = append(artifacts, parseSummary("shell_history", hostname, path, len(artifacts), 0,
			"scan aborted at line "+strconv.Itoa(lineNum)+" -- file is only partially parsed: "+err.Error()))
	}
	return artifacts
}

// zshUnmetafy undoes the encoding zsh writes its history in. zsh keeps
// NUL and the bytes 0x83-0xA2 for its own use, so when a command contains
// one it is written as Meta (0x83) followed by that byte XOR 0x20
// (unmetafy in zsh's utils.c). UTF-8 Hangul is full of such bytes: on the
// 2026-11 collections every zsh history file had 12 Korean lines that were
// invalid UTF-8 as stored and all valid once undone. bash does not do this.
func zshUnmetafy(s string) string {
	i := strings.IndexByte(s, 0x83)
	if i < 0 {
		return s
	}
	b := []byte(s[:i])
	for ; i < len(s); i++ {
		if s[i] == 0x83 && i+1 < len(s) {
			i++
			b = append(b, s[i]^0x20)
		} else {
			b = append(b, s[i])
		}
	}
	return string(b)
}
