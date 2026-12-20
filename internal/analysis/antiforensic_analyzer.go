package analysis

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// AntiForensicAnalyzer detects evidence of anti-forensic activity.
type AntiForensicAnalyzer struct{}

func (a *AntiForensicAnalyzer) Name() string { return "antiforensic" }

// ── Main Analyze ────────────────────────────────────────────────────────────

func (a *AntiForensicAnalyzer) Analyze(artifacts []models.Artifact) []models.Artifact {
	ensureAFConfig() // load signatures from configs/antiforensic_tools.json (once)

	// Pass 1: per-artifact detection -- by far the slowest pass on a large
	// collection (fs_event alone can run into the millions of rows), so it
	// reports progress every 200,000 artifacts rather than staying silent
	// until the whole pass finishes.
	total := len(artifacts)
	for i := range artifacts {
		a.analyzeOne(artifacts, i)
		if OnProgress != nil && (i+1)%200000 == 0 {
			OnProgress(fmt.Sprintf("안티포렌식 분석: 아티팩트 스캔 %d / %d", i+1, total))
		}
	}

	// Pass 2: time manipulation via shell history timestamps
	if OnProgress != nil {
		OnProgress("안티포렌식 분석: 시간 조작 탐지")
	}
	a.detectTimeManipulation(artifacts)

	// Pass 3: infer history deletion window by cross-referencing session vs global history
	if OnProgress != nil {
		OnProgress("안티포렌식 분석: 히스토리 삭제 추론")
	}
	a.detectHistoryDeletion(artifacts)

	// Pass 4: assign the evidence class.
	//
	// The passes above only TAG. The class is resolved here, once per
	// artifact, from the final tag set (see af_evidence.go). The report
	// displays the class.
	if OnProgress != nil {
		OnProgress("안티포렌식 분석: 증거 등급 분류")
	}
	for i := range artifacts {
		if class, ok := AFEvidenceClassOf(artifacts[i]); ok {
			artifacts[i].Data["af_evidence_class"] = class
		}
	}

	// fs_event/fsevents_file/fs_event_context are handled entirely outside
	// this in-memory pipeline now -- see parsers.StreamFSEvents, which writes
	// them straight to SQLite as it parses instead of holding them in the
	// artifact slice this Analyze call receives. fs_event alone was already
	// documented as capable of running into the millions of rows; keeping
	// that in memory through parsing + this analyzer + the final SQLite
	// write was the direct cause of a real OOM kill on a large collection.
	// MatchFSEventPath (below) is the keyword-matching logic StreamFSEvents
	// calls inline per record, shared with what used to be this analyzer's
	// "fs_event" case.

	return artifacts
}

// shellKeywordSeparators are the characters that can precede a command name
// in a shell line: whitespace, and the operators that start a new command.
var shellKeywordSeparators = " \t\n;|&(`"

// containsShellKeyword reports whether cmd contains kw starting at a shell
// word boundary -- the start of the line, or just after a separator.
//
// A plain strings.Contains here produced real false positives, because these
// keywords are command names and a command name is a whole word. "date " is
// a substring of "softwareupdate --fetch-full-installer ...", so on a real
// collection 16 of 19 antiforensic:time_change findings were softwareupdate
// invocations -- 84% of that detection was noise, and each one
// landed in the report as evidence of clock tampering. Only "sudo date
// 0601160026" was genuine.
//
// Verified against that machine's full history (5,799 commands): this drops
// exactly those 16 and keeps all 21 genuine matches, with no new detections.
// Anchoring only the start is deliberate -- keywords like "rm -P" and "log
// config --mode level:off" carry their own trailing context, and requiring a
// trailing boundary too would break a command at end of line.
func containsShellKeyword(cmd, kw string) bool {
	if kw == "" {
		return false
	}
	for off := 0; off < len(cmd); {
		j := strings.Index(cmd[off:], kw)
		if j < 0 {
			return false
		}
		i := off + j
		// cmd[i-1] is compared as a byte: every separator is ASCII, and a
		// UTF-8 continuation byte is >= 0x80, so it can never match one.
		if i == 0 || strings.ContainsRune(shellKeywordSeparators, rune(cmd[i-1])) {
			return true
		}
		off = i + 1
	}
	return false
}

func (a *AntiForensicAnalyzer) analyzeOne(artifacts []models.Artifact, i int) {
	art := artifacts[i]

	switch art.ArtifactType {

	// Shell command matching
	case "bash_history", "zsh_history":
		cmd := getString(art.Data, "command")
		cmdLower := strings.ToLower(cmd)

		for _, p := range shellPatterns {
			matched := false
			for _, kw := range p.keywords {
				if containsShellKeyword(cmdLower, strings.ToLower(kw)) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}

			artifacts[i].Tags = appendUnique(artifacts[i].Tags, p.tag, "antiforensic")

			// Extract exact deletion timestamp from EXTENDED_HISTORY when clearing detected
			if p.tag == "antiforensic:history_clear" {
				raw := getString(art.Data, "raw_line")
				if ts, ok := parseExtendedHistoryTS(raw); ok {
					t := time.Unix(ts, 0)
					artifacts[i].Data["cleared_at"] = t.Local().Format("2006-01-02 15:04:05")
					artifacts[i].Data["cleared_at_unix"] = ts
				}
			}
		}

	// SIP disabled
	case "sip_status":
		if enabled, ok := art.Data["enabled"].(bool); ok && !enabled {
			artifacts[i].Tags = appendUnique(artifacts[i].Tags, "antiforensic:sip_disabled", "antiforensic")
		}

	// Gatekeeper disabled -- the state half of the same pairing as SIP; the
	// command half is gatekeeper_disable / gatekeeper_bypass in
	// command_patterns. "enabled" is only present when spctl's output could
	// be read (securityPostureArtifact), so an undetermined state is never
	// mistaken for a disabled one.
	case "gatekeeper_status":
		if enabled, ok := art.Data["enabled"].(bool); ok && !enabled {
			artifacts[i].Tags = appendUnique(artifacts[i].Tags, "antiforensic:gatekeeper_disabled", "antiforensic")
		}

	// Anti-forensic tool installed (from /Applications)
	case "system_application", "user_application":
		name := strings.ToLower(strings.TrimSuffix(getString(art.Data, "name"), ".app"))
		for knownApp, category := range antiForensicAppNames {
			if strings.Contains(name, strings.ToLower(knownApp)) {
				artifacts[i].Tags = appendUnique(artifacts[i].Tags,
					fmt.Sprintf("antiforensic:tool_installed:%s", category),
					"antiforensic:tool_installed",
					"antiforensic",
				)
				artifacts[i].Data["af_tool_name"] = knownApp
				artifacts[i].Data["af_tool_category"] = category
				break
			}
		}

	// Anti-forensic tool downloaded (quarantine DB)
	case "quarantine_event":
		combined := strings.ToLower(
			getString(art.Data, "data_url") + " " +
			getString(art.Data, "origin_url") + " " +
			getString(art.Data, "agent_name"),
		)
		for _, kw := range antiForensicDownloadKeywords {
			if strings.Contains(combined, kw) {
				artifacts[i].Tags = appendUnique(artifacts[i].Tags,
					"antiforensic:tool_downloaded",
					"antiforensic",
				)
				if info, ok := antiForensicDownloadTools[kw]; ok {
					artifacts[i].Data["af_tool_name"] = info.name
					artifacts[i].Data["af_tool_category"] = info.category
				}
				break
			}
		}

	// Anti-forensic tool download page visited (browser history).
	//
	// A visit, not a download -- tagged tool_downloaded it displayed as
	// 다운로드, so six visits to vpngate.net read as six downloads. The
	// scoring rules already class browser history `reference`, and the file
	// they live in says the artifact_type rules must precede the
	// tool_downloaded tag rule for exactly this reason; the badge was the
	// half that never got corrected. A download that really happened is a
	// chrome_download/safari_download row, or a quarantine_event.
	case "safari_history", "chrome_history", "chrome_visit":
		url := strings.ToLower(getString(art.Data, "url"))
		for _, kw := range antiForensicDownloadKeywords {
			if strings.Contains(url, kw) {
				artifacts[i].Tags = appendUnique(artifacts[i].Tags,
					"antiforensic:tool_download_page",
					"antiforensic",
				)
				if info, ok := antiForensicDownloadTools[kw]; ok {
					artifacts[i].Data["af_tool_name"] = info.name
					artifacts[i].Data["af_tool_category"] = info.category
				}
				break
			}
		}

	// Anti-forensic tool downloaded (browser download lists). Distinct from
	// quarantine_event above: recent macOS leaves LSQuarantine's URL columns
	// empty for Chrome, so the quarantine row records that Chrome fetched
	// something and nothing about what. The browser's own download list is
	// where the URL survives -- and the target path, which names the file even
	// when the chain is gone.
	case "chrome_download", "safari_download":
		combined := strings.ToLower(
			getString(art.Data, "url") + " " +
				getString(art.Data, "url_chain") + " " +
				getString(art.Data, "tab_url") + " " +
				getString(art.Data, "referrer") + " " +
				getString(art.Data, "path"))
		for _, kw := range antiForensicDownloadKeywords {
			if strings.Contains(combined, kw) {
				artifacts[i].Tags = appendUnique(artifacts[i].Tags,
					"antiforensic:tool_downloaded",
					"antiforensic",
				)
				if info, ok := antiForensicDownloadTools[kw]; ok {
					artifacts[i].Data["af_tool_name"] = info.name
					artifacts[i].Data["af_tool_category"] = info.category
				}
				break
			}
		}

	// Anti-forensic tool used (KnowledgeC — stores bundle IDs, not display names)
	case "app_usage":
		bundleID := strings.ToLower(getString(art.Data, "app_name"))
		if toolName, category, ok := matchBundleID(bundleID); ok {
			artifacts[i].Tags = appendUnique(artifacts[i].Tags,
				fmt.Sprintf("antiforensic:tool_executed:%s", category),
				"antiforensic:tool_executed",
				"antiforensic",
			)
			artifacts[i].Data["af_tool_name"] = toolName
			artifacts[i].Data["af_tool_category"] = category
		}

	// Anti-forensic tool registered a LaunchDaemon/LaunchAgent.
	//
	// A registration, not an execution: the plist says the tool is set up to
	// be launched, and says nothing about whether it ever was. Classed
	// install_config, so tool_executed contradicted its own class.
	case "system_launch_agent", "system_launch_daemon", "user_launch_agent":
		name := strings.ToLower(getString(art.Data, "name"))
		path := strings.ToLower(getString(art.Data, "path"))
		combined := name + " " + path
		if toolName, category, ok := matchBundleID(combined); ok {
			artifacts[i].Tags = appendUnique(artifacts[i].Tags,
				fmt.Sprintf("antiforensic:tool_daemon:%s", category),
				"antiforensic",
			)
			artifacts[i].Data["af_tool_name"] = toolName
			artifacts[i].Data["af_tool_category"] = category
		}

	// Anti-forensic tool registered in Background Task Management.
	//
	// Same as the LaunchDaemon case: a registration is not an execution, and
	// the class assigned is install_config.
	case "login_item_btm":
		// Flatten all values in the btm entry to search for known tool keywords
		var combined strings.Builder
		for _, v := range art.Data {
			combined.WriteString(strings.ToLower(fmt.Sprintf("%v", v)))
			combined.WriteString(" ")
		}
		s := combined.String()
		for appName, category := range antiForensicAppNames {
			if strings.Contains(s, strings.ToLower(appName)) {
				artifacts[i].Tags = appendUnique(artifacts[i].Tags,
					fmt.Sprintf("antiforensic:tool_btm:%s", category),
					"antiforensic",
				)
				artifacts[i].Data["af_tool_name"] = appName
				artifacts[i].Data["af_tool_category"] = category
				break
			}
		}
		if toolName, category, ok := matchBundleID(s); ok {
			artifacts[i].Tags = appendUnique(artifacts[i].Tags,
				fmt.Sprintf("antiforensic:tool_btm:%s", category),
				"antiforensic",
			)
			if getString(artifacts[i].Data, "af_tool_name") == "" {
				artifacts[i].Data["af_tool_name"] = toolName
				artifacts[i].Data["af_tool_category"] = category
			}
		}

	// Anti-forensic tool granted TCC permissions.
	//
	// Whether this evidences EXECUTION depends on the service. Most TCC
	// services only get a row when the app itself requests access, and to
	// request it the app has to be running -- so that row does prove it ran.
	// Full Disk Access is the exception: System Settings lets a user drag an
	// app straight into the list. On the verified collection OnyX asked for
	// MediaLibrary (18:03:04) and AppData (18:03:06) before its Full Disk
	// Access row appeared (18:03:16) -- three grants in twelve seconds, which
	// is what an app prompting in sequence looks like.
	//
	// tool_tcc_prompted therefore classes direct_execution and tool_tcc_granted
	// stays install_config. The old code tagged both tool_executed, which the
	// evidence-class rules then overrode to install_config for every one of them --
	// so a Full Disk Access row read as 실행 while a genuine prompt got no
	// execution credit at all.
	case "tcc_permission":
		client := strings.ToLower(getString(art.Data, "client"))
		if toolName, category, ok := matchBundleID(client); ok {
			tag := "antiforensic:tool_tcc_granted"
			if AFTCCNeedsAppToAsk(getString(art.Data, "service")) {
				tag = "antiforensic:tool_tcc_prompted"
			}
			artifacts[i].Tags = appendUnique(artifacts[i].Tags,
				fmt.Sprintf("%s:%s", tag, category),
				"antiforensic",
			)
			artifacts[i].Data["af_tool_name"] = toolName
			artifacts[i].Data["af_tool_category"] = category
		}

	// Anti-forensic tool in a recently-used file's path.
	//
	// Only one sitting DIRECTLY inside ~/Downloads is an acquisition; the
	// keyword matching anywhere else is the tool's name in a path and
	// nothing more. On a real collection that is 209 of 216 rows, and
	// tagging them all tool_downloaded made every one display as 다운로드.
	// This is the same split the scoring rules already make (path_dir
	// "Downloads" ahead of the blanket recent_file rule), so tag and class
	// now agree by construction instead of by luck.
	//
	// fileSitsIn gets the ORIGINAL path, not the lowercased one used for
	// keyword matching -- it compares the "Downloads" component literally.
	case "recent_file":
		origPath := getString(art.Data, "path")
		path := strings.ToLower(origPath)
		for _, kw := range antiForensicDownloadKeywords {
			if strings.Contains(path, kw) {
				tag := "antiforensic:tool_name_in_path"
				if fileSitsIn(origPath, "Downloads") {
					tag = "antiforensic:tool_downloaded"
				}
				artifacts[i].Tags = appendUnique(artifacts[i].Tags,
					tag,
					"antiforensic",
				)
				if info, ok := antiForensicDownloadTools[kw]; ok {
					artifacts[i].Data["af_tool_name"] = info.name
					artifacts[i].Data["af_tool_category"] = info.category
				}
				break
			}
		}

	}
}

// MatchFSEventPath checks an FSEvents path against all three known
// anti-forensic keyword styles a path could carry: an app bundle folder
// matches a display name, a LaunchDaemon/Preferences plist matches a
// reverse-DNS bundle ID, a staged installer matches a download keyword.
// Exported for parsers.StreamFSEvents, which calls this inline per record
// while streaming fs_event straight to SQLite -- fs_event is large enough
// (can run into the millions of rows) that it's never held in the artifact
// slice this package's Analyze normally works over, so this match can't run
// through the usual per-artifact-type switch in analyzeOne.
//
// The app-display-name check is case-SENSITIVE against the original path
// (not lowercased) -- fs_event paths include macOS-generated random temp
// filenames (e.g. Biome/tmp/.tmp.<random>), and a short mixed-case tool name
// like "OnyX" can turn up by pure coincidence in a random string if matched
// case-insensitively. Confirmed on a real collection: a Biome tmp filename
// containing "...1OnYxWemBG..." matched "onyx" case-insensitively but does
// NOT contain the literal substring "OnyX".
//
// The download-keyword check stays case-insensitive (same as its other call
// sites in analyzeOne: quarantine_event, recent_file, browser history --
// keeping antiForensicDownloadKeywords's casing behavior consistent across
// all of them, since those callers already lowercase their own input and
// changing this one's case-sensitivity without changing theirs would just
// silently break matching wherever the config value's case doesn't happen
// to line up), but skips any keyword shorter than
// fsEventDownloadKeywordMinLen: short generic keywords are exactly as prone
// to coincidental substring collisions in fs_event paths as the app name
// was (confirmed on the same real collection: "onyx", 4 chars, matched the
// same "...1OnYxWemBG..." Biome tmp filename) while every other configured
// download keyword is long enough (9+ chars) that this doesn't cost any
// real detection.
func MatchFSEventPath(path string) (toolName, category string, ok bool) {
	ensureAFConfig()

	for name, info := range antiForensicAppNamesExact {
		if strings.Contains(path, name) {
			return info.name, info.category, true
		}
	}
	lower := strings.ToLower(path)
	if n, c, ok := matchBundleID(lower); ok {
		return n, c, true
	}
	for _, kw := range antiForensicDownloadKeywords {
		if len(kw) < fsEventDownloadKeywordMinLen {
			continue
		}
		if strings.Contains(lower, kw) {
			if info, ok := antiForensicDownloadTools[kw]; ok {
				return info.name, info.category, true
			}
			return kw, "", true
		}
	}
	return "", "", false
}

// fsEventDownloadKeywordMinLen is the minimum download-keyword length
// MatchFSEventPath will match against an fs_event path -- see its doc
// comment.
const fsEventDownloadKeywordMinLen = 6

// matchBundleID checks if a bundle ID contains any known AF tool keyword.
func matchBundleID(bundleID string) (displayName, category string, ok bool) {
	lower := strings.ToLower(bundleID)
	for keyword, cat := range antiForensicBundleIDs {
		if strings.Contains(lower, keyword) {
			name := antiForensicBundleIDNames[keyword]
			if name == "" {
				name = keyword
			}
			return name, cat, true
		}
	}
	return "", "", false
}

// ── Time manipulation detection ─────────────────────────────────────────────

func (a *AntiForensicAnalyzer) detectTimeManipulation(artifacts []models.Artifact) {
	// Collect shell history entries that have EXTENDED_HISTORY timestamps
	type tsEntry struct {
		idx int
		ts  int64
		cmd string
	}

	var entries []tsEntry
	for i, art := range artifacts {
		if art.ArtifactType != "bash_history" && art.ArtifactType != "zsh_history" {
			continue
		}
		raw := getString(art.Data, "raw_line")
		ts, ok := parseExtendedHistoryTS(raw)
		if !ok {
			continue
		}
		entries = append(entries, tsEntry{idx: i, ts: ts, cmd: getString(art.Data, "command")})
	}

	if len(entries) < 2 {
		return
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ts < entries[j].ts
	})

	for i := 1; i < len(entries); i++ {
		delta := entries[i].ts - entries[i-1].ts
		// Backward jump → impossible without time change
		if delta < -60 {
			idx := entries[i].idx
			artifacts[idx].Tags = appendUnique(artifacts[idx].Tags,
				"antiforensic:timestamp_backward_jump",
				"antiforensic:time_change",
				"antiforensic",
			)
		}
	}
}

// ── History deletion inference ──────────────────────────────────────────────

// detectHistoryDeletion cross-references session history files vs ~/.zsh_history.
// If session files contain commands older than the earliest entry in global history,
// history was deleted in that window.
func (a *AntiForensicAnalyzer) detectHistoryDeletion(artifacts []models.Artifact) {
	type tsEntry struct {
		idx  int
		ts   int64
	}

	var sessionEntries []tsEntry
	var globalEntries  []tsEntry

	for i, art := range artifacts {
		if art.ArtifactType != "bash_history" && art.ArtifactType != "zsh_history" {
			continue
		}
		raw := getString(art.Data, "raw_line")
		ts, ok := parseExtendedHistoryTS(raw)
		if !ok {
			continue
		}
		if strings.Contains(art.Metadata.SourcePath, ".zsh_sessions") {
			sessionEntries = append(sessionEntries, tsEntry{i, ts})
		} else {
			globalEntries = append(globalEntries, tsEntry{i, ts})
		}
	}

	// Need both to compare
	if len(sessionEntries) == 0 || len(globalEntries) == 0 {
		return
	}

	sort.Slice(sessionEntries, func(i, j int) bool { return sessionEntries[i].ts < sessionEntries[j].ts })
	sort.Slice(globalEntries,  func(i, j int) bool { return globalEntries[i].ts  < globalEntries[j].ts  })

	sessionMin := sessionEntries[0].ts
	globalMin  := globalEntries[0].ts

	const minGap = int64(60) // ignore sub-minute noise
	if sessionMin >= globalMin-minGap {
		return
	}

	// History was deleted somewhere in [sessionMin, globalMin]
	window := fmt.Sprintf("%s ~ %s",
		time.Unix(sessionMin, 0).Local().Format("2006-01-02 15:04:05"),
		time.Unix(globalMin, 0).Local().Format("2006-01-02 15:04:05"),
	)

	// Tag the earliest global history entry — this is where history "restarts" after deletion
	target := globalEntries[0].idx
	artifacts[target].Tags = appendUnique(artifacts[target].Tags,
		"antiforensic:history_deletion_inferred",
		"antiforensic",
	)
	artifacts[target].Data["deletion_inferred_window"] = window
	artifacts[target].Data["session_earliest"]          = time.Unix(sessionMin, 0).Local().Format("2006-01-02 15:04:05")
	artifacts[target].Data["global_earliest"]           = time.Unix(globalMin, 0).Local().Format("2006-01-02 15:04:05")
	artifacts[target].Data["gap_seconds"]               = globalMin - sessionMin
}

// parseExtendedHistoryTS extracts the Unix timestamp from zsh EXTENDED_HISTORY lines.
// Format: ": <unix_ts>:<elapsed>;<command>"
func parseExtendedHistoryTS(raw string) (int64, bool) {
	if !strings.HasPrefix(raw, ": ") {
		return 0, false
	}
	// ": 1717123456:0;command"
	rest := raw[2:]
	colonIdx := strings.Index(rest, ":")
	if colonIdx < 0 {
		return 0, false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(rest[:colonIdx]), 10, 64)
	if err != nil {
		return 0, false
	}
	return ts, true
}
