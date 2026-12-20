package parsers

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
	"golang.org/x/text/unicode/norm"
)

// FileManifest maps a file's original absolute source path (e.g.
// "/Users/plainbit/.ssh/id_rsa") to what output.WriteFileManifest recorded
// about it at collection time -- notably its real ModTime/BirthTime. A
// parser that needs a collected file's real timestamps must look it up
// here, keyed by originalPath(filesDir, path): the copy under filesDir is a
// fresh os.Create'd file, so its own on-disk mtime/birthtime just reflect
// when it was copied, not when the source was really last touched or
// created.
type FileManifest map[string]output.ManifestEntry

// loadFileManifest reads files/MANIFEST.json (written by
// output.WriteFileManifest during collect). Returns an empty, non-nil
// manifest on any read/parse error -- a missing or corrupt manifest (e.g. a
// collection made before MANIFEST.json existed) just means every lookup
// misses and callers fall back to the copy's own timestamps, not a crash.
func loadFileManifest(filesDir string) FileManifest {
	m := FileManifest{}
	data, err := os.ReadFile(filepath.Join(filesDir, "MANIFEST.json"))
	if err != nil {
		return m
	}
	var entries []output.ManifestEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return m
	}
	for _, e := range entries {
		m[e.SourcePath] = e
	}
	return m
}

// originalPath reconstructs a collected file's original absolute source
// path (e.g. "/Users/plainbit/.ssh/id_rsa") from its path inside filesDir,
// for looking it up in a FileManifest.
//
// Spelled as the Mac spelled it, not as the copy being read spells it. A
// collection copied to Windows comes back with its names composed (NFC),
// while macOS wrote them decomposed (NFD) and MANIFEST.json and every
// record on the Mac -- FSEvents, recent files -- say NFD. Taken from the
// copy, a Hangul path missed its manifest entry and was dated with the
// collection's own copy time: on the 11-18 collection all 2,082 mail
// bodies (the mailbox names are Korean), and the Tunnelblick export
// archives at 2026-11-18 14:29 instead of 2026-06-01 and 2026-08-20. It
// also no longer matched the same path in any record.
func originalPath(filesDir, path string) string {
	return macSpelling(filesDir, "/"+filepath.ToSlash(strings.TrimPrefix(path, filesDir+string(filepath.Separator))))
}

// spellings holds, per files directory, the NFC form of every collected
// path (and each of its parent directories) whose NFC form differs from
// how MANIFEST.json spells it. Built once per directory, keyed by it
// because the analyzer GUI analyses one collection after another in the
// same process.
var (
	spellingsMu sync.Mutex
	spellings   = map[string]map[string]string{}
)

// macSpelling returns p as MANIFEST.json spells it, or p unchanged when the
// manifest does not hold it in another form -- every ASCII path, a path
// the copy already spells the Mac's way, a collection without a manifest.
func macSpelling(filesDir, p string) string {
	spellingsMu.Lock()
	m, ok := spellings[filesDir]
	if !ok {
		m = map[string]string{}
		for src := range loadFileManifest(filesDir) {
			// Parent directories too: a directory is not a manifest entry,
			// but parsers record directories (displaced_from, iCloud
			// folders) and they must match their files' paths.
			for s := src; s != ""; {
				if n := norm.NFC.String(s); n != s {
					m[n] = s
				}
				i := strings.LastIndex(s, "/")
				if i < 0 {
					break
				}
				s = s[:i]
			}
		}
		spellings[filesDir] = m
	}
	spellingsMu.Unlock()
	if len(m) == 0 {
		return p
	}
	if s, ok := m[norm.NFC.String(p)]; ok {
		return s
	}
	return p
}

// fileTimes returns a collected file's real mtime/birthtime via the
// manifest, keyed by its original source path, falling back to the copy's
// own filesystem timestamps when the manifest has no entry (e.g. a
// pre-MANIFEST.json collection).
func fileTimes(manifest FileManifest, filesDir, path string, fallback os.FileInfo) (modTime, birthTime time.Time) {
	if e, ok := manifest[originalPath(filesDir, path)]; ok {
		return e.ModTime, e.BirthTime
	}
	return fallback.ModTime(), fallback.ModTime()
}

// SkipUnifiedLogs, when true, makes ParseAll skip unified log parsing.
// It can dominate report generation time -- five million rows on a measured
// collection -- so this lets callers opt out for faster iteration. Default
// false (parsed as usual).
//
// It is slower still on a collection the collector did not extract, where
// it falls back to running `log show` four times over the full .logarchive.
var SkipUnifiedLogs = false

// OnParserStart, when set by report_cmd.go/app.go, is called with each
// parser's name right before it runs -- so a slow parse phase (unified_logs
// alone is millions of rows, and on a collection with no extract it runs
// `log show` four times over the full .logarchive first) shows more than a
// static "파일 파싱 중..." for its whole duration. Nil is a valid no-op
// default.
var OnParserStart func(name string)

// namedParser pairs a parser with the name OnParserStart reports for it.
// user is the account it was run for, or "" for a system-scoped parser.
type namedParser struct {
	name string
	user string
	fn   func() []models.Artifact
}

// ParseAll reads all collected artifacts and parses them into structured
// models. fsevents and unified_logs are deliberately NOT in this list -- see
// StreamFSEvents/StreamUnifiedLogs, called separately once a SQLite writer
// exists. fs_event and unified_log_* are the two artifact types that can run
// into the millions of rows on a real collection (a verified real run: ~5
// million unified_log_* rows alone), and holding that many in the slice this
// function returns (on top of everything else, through analysis.RunAll,
// through the final SQLite write) was the direct cause of a real OOM kill.
func ParseAll(collectionDir string) []models.Artifact {
	// The examined Mac's name, not this machine's -- see CollectedHostname.
	hostname := CollectedHostname(collectionDir)
	filesDir := filepath.Join(collectionDir, "files")
	liveDir := filepath.Join(collectionDir, "files", "live")

	// userScoped is rebuilt per account: every parser in here reads only
	// under files/Users/<username>/. Previously these ran once, against
	// whichever account ResolveUsername happened to return first, so on a
	// multi-account Mac the rest were collected but never parsed.
	userScoped := func(username string) []namedParser {
		return []namedParser{
			{"browser_history", username, func() []models.Artifact { return parseBrowserHistory(filesDir, username, hostname) }},
			{"knowledgec", username, func() []models.Artifact { return parseKnowledgeCUser(filesDir, username, hostname) }},
			{"tcc", username, func() []models.Artifact { return parseTCCUser(filesDir, username, hostname) }},
			{"quarantine", username, func() []models.Artifact { return parseQuarantine(filesDir, username, hostname) }},
			{"shell_history", username, func() []models.Artifact { return parseShellHistory(filesDir, username, hostname) }},
			{"af_tool_configs", username, func() []models.Artifact { return parseAFToolConfigs(filesDir, username, hostname) }},
			{"tunnelblick", username, func() []models.Artifact { return parseTunnelblick(filesDir, username, hostname) }},
			{"ssh", username, func() []models.Artifact { return parseSSH(filesDir, username, hostname) }},
			{"address_book", username, func() []models.Artifact { return parseAddressBook(filesDir, username, hostname) }},
			{"mail", username, func() []models.Artifact { return parseMail(filesDir, username, hostname) }},
			{"mail_body", username, func() []models.Artifact { return parseMailMessages(filesDir, username, hostname) }},
			{"keychains", username, func() []models.Artifact { return parseKeychains(filesDir, username, hostname) }},
			{"keyboard_services", username, func() []models.Artifact { return parseKeyboardServices(filesDir, username, hostname) }},
			{"safari_container", username, func() []models.Artifact { return parseSafariContainer(filesDir, username, hostname) }},
			{"stocks_cache", username, func() []models.Artifact { return parseStocksCache(filesDir, username, hostname) }},
			{"shared_file_lists", username, func() []models.Artifact { return parseSharedFileLists(filesDir, username, hostname) }},
			{"spotlight", username, func() []models.Artifact { return parseSpotlight(filesDir, username, hostname) }},
			{"safari_plists", username, func() []models.Artifact { return parseSafariPlists(filesDir, username, hostname) }},
			{"daemon_containers", username, func() []models.Artifact { return parseDaemonContainers(filesDir, username, hostname) }},
			{"user_preferences", username, func() []models.Artifact { return parseUserPreferences(filesDir, username, hostname) }},
			{"spelling", username, func() []models.Artifact { return parseSpelling(filesDir, username, hostname) }},
			{"photos_library", username, func() []models.Artifact { return parsePhotosLibrary(filesDir, username, hostname) }},
			{"photos_catalog", username, func() []models.Artifact { return parsePhotosCatalog(filesDir, username, hostname) }},
			{"photos_derivatives", username, func() []models.Artifact { return parsePhotosDerivatives(filesDir, username, hostname) }},
			{"photos_cloudsync", username, func() []models.Artifact { return parsePhotosCloudSyncState(filesDir, username, hostname) }},
			{"icloud_drive_db", username, func() []models.Artifact { return parseICloudDriveSessionDB(filesDir, username, hostname) }},
			{"icloud_drive_files", username, func() []models.Artifact { return parseICloudDriveFiles(filesDir, username, hostname) }},
		}
	}

	// systemScoped reads fixed system paths or live command output; running
	// these once per account would duplicate every row.
	systemScoped := []namedParser{
		{"launch_agents", "", func() []models.Artifact { return parseLaunchAgents(filesDir, hostname) }},
		{"knowledgec_system", "", func() []models.Artifact { return parseKnowledgeCSystem(filesDir, hostname) }},
		{"tcc_system", "", func() []models.Artifact { return parseTCCSystem(filesDir, hostname) }},
		{"system_keychains", "", func() []models.Artifact { return parseSystemKeychains(filesDir, hostname) }},
		{"kext_plists", "", func() []models.Artifact { return parseKextPlists(filesDir, hostname) }},
		{"system_preferences", "", func() []models.Artifact { return parseSystemPreferences(filesDir, hostname) }},
		{"etc_common", "", func() []models.Artifact { return parseEtcCommon(filesDir, hostname) }},
		{"etc_localtime", "", func() []models.Artifact { return parseEtcLocaltime(filesDir, hostname) }},
		{"btm_files", "", func() []models.Artifact { return parseBTMFiles(filesDir, hostname) }},
		{"dhcp_leases", "", func() []models.Artifact { return parseDHCPLeases(filesDir, hostname) }},
		{"software_update_db", "", func() []models.Artifact { return parseSoftwareUpdateDB(filesDir, hostname) }},
		{"var_logs", "", func() []models.Artifact { return parseVarLogs(filesDir, hostname) }},
		{"var_log_contents", "", func() []models.Artifact { return parseVarLogContents(filesDir, hostname) }},
		{"install_log", "", func() []models.Artifact { return parseInstallLog(filesDir, hostname) }},
		{"utmpx", "", func() []models.Artifact { return parseUTMPXFields(filesDir, hostname) }},
		{"spotlight_store", "", func() []models.Artifact { return parseSpotlightStore(filesDir, hostname) }},
		{"spotlight_cache", "", func() []models.Artifact { return parseSpotlightCache(filesDir, hostname) }},
		{"preboot_plists", "", func() []models.Artifact { return parsePrebootPlists(filesDir, hostname) }},
		{"root_saved_state", "", func() []models.Artifact { return parseRootSavedState(filesDir, hostname) }},

		// Live command parsers (read from files/live/*.txt)
		{"live_system", "", func() []models.Artifact { return parseLiveSystem(liveDir, hostname) }},
		{"live_processes", "", func() []models.Artifact { return parseLiveProcesses(liveDir, hostname) }},
		{"live_network", "", func() []models.Artifact { return parseLiveNetwork(liveDir, hostname) }},
		{"live_users", "", func() []models.Artifact { return parseLiveUsers(liveDir, hostname) }},
		{"who_sessions", "", func() []models.Artifact { return parseWhoSessions(liveDir, hostname) }},
		{"live_environment", "", func() []models.Artifact { return parseLiveEnvironment(liveDir, hostname) }},
		{"live_persistence", "", func() []models.Artifact { return parseLivePersistence(liveDir, hostname) }},
		{"live_apps", "", func() []models.Artifact { return parseLiveApps(liveDir, hostname) }},
		{"photos_originals", "", func() []models.Artifact { return parsePhotosOriginals(liveDir, hostname) }},
	}

	var list []namedParser
	usernames := ResolveUsernames(collectionDir)
	for _, username := range usernames {
		list = append(list, userScoped(username)...)
	}
	list = append(list, systemScoped...)

	var all []models.Artifact
	// Recorded so a collection with no parsable user home is an explicit
	// finding rather than a report that merely has no user data in it.
	if len(usernames) == 0 {
		all = append(all, parseSummary("parse_all", hostname, filepath.Join(filesDir, "Users"), 0, 0,
			"수집물에서 사용자 홈 디렉토리를 찾지 못함 -- 사용자 범위 파서가 하나도 실행되지 않았습니다"))
	}

	for _, p := range list {
		label := p.name
		if p.user != "" {
			label = p.name + " (" + p.user + ")"
		}
		if OnParserStart != nil {
			OnParserStart(label)
		}
		arts := runParser(p, hostname)
		all = append(all, arts...)
		all = append(all, parserRollCall(p, hostname, arts))
	}
	return all
}

// parserRollCall records that a parser ran and how much it produced -- for
// every parser, every account, whether or not it found anything.
//
// Most parsers still have no diagnostics of their own, so "this account has
// no Safari history" and "this parser silently failed" are the same empty
// result in the output. One row per parser per run makes that answerable
// directly: `SELECT parser, user FROM parser_run WHERE artifact_count = 0`
// lists everything that produced nothing, which can then be checked against
// what the collector actually copied for that account.
//
// Artifacts a parser emitted purely to describe itself are not counted as
// findings, so a parser whose only output was a failure summary still reads
// as zero.
func parserRollCall(p namedParser, hostname string, arts []models.Artifact) models.Artifact {
	produced := 0
	for _, a := range arts {
		switch a.ArtifactType {
		case "parse_summary", "parser_run":
		default:
			produced++
		}
	}
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  p.name,
		ArtifactType: "parser_run",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"parser":         p.name,
			"user":           p.user,
			"artifact_count": produced,
		},
		Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
	}
}

// runParser runs one parser, converting a panic into a recorded failure for
// just that parser instead of losing the entire collection.
//
// Evidence comes off a seized machine and can be corrupt, truncated, or
// deliberately malformed; a parser that indexes into it wrongly takes the
// whole process down. ParseAll runs ~45 parsers sequentially and completes
// BEFORE the first SQLite write, so before this a single panic anywhere in
// that list meant no artifacts.db and no report at all -- every other
// parser's work discarded too. (A real instance: a 21-byte .emlx whose
// length prefix overflowed int64, fixed in mail_emlx.go.)
//
// The stack is kept in the summary because a panic is a bug in this tool,
// not a property of the evidence, and it has to be diagnosable from the
// output of a run that can't easily be repeated.
func runParser(p namedParser, hostname string) (arts []models.Artifact) {
	defer func() {
		if r := recover(); r != nil {
			// arts is the named return: on a panic it still holds whatever
			// the deferred call sees, which is nil here since `return
			// p.fn()` never completed. Anything that parser had built is
			// gone, so the count is reported as 0 rather than guessed at.
			arts = append(arts, parseSummary(p.name, hostname, "", 0, 0,
				fmt.Sprintf("파서가 panic으로 중단됨 (이 파서의 결과는 없음, 다른 파서는 정상 진행): %v\n%s", r, debug.Stack())))
		}
	}()
	return p.fn()
}

// ResolveUsernames returns every collected user home under files/Users, in
// directory order. The collector now copies all of them (see
// collectors.userHomeDirs), so parsing must cover all of them too --
// ResolveUsername below returns only the first, which silently reduced a
// multi-account Mac to whichever account sorted first.
func ResolveUsernames(collectionDir string) []string {
	usersDir := filepath.Join(collectionDir, "files", "Users")
	entries, err := os.ReadDir(usersDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && e.Name() != "Shared" && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	return names
}

// ResolveUsername returns the first collected username, for the one caller
// that is genuinely single-account: keychain decryption takes one password,
// which belongs to one login keychain.
func ResolveUsername(collectionDir string) string {
	if names := ResolveUsernames(collectionDir); len(names) > 0 {
		return names[0]
	}
	return ""
}

// userPath builds a path under files/Users/<username>/...
func userPath(filesDir, username string, parts ...string) string {
	return filepath.Join(append([]string{filesDir, "Users", username}, parts...)...)
}

// now returns the current time as RFC3339 string.
func nowStr() string { return time.Now().Format(time.RFC3339) }

// parseSummary is the diagnostic artifact a parser emits so that "this Mac
// had no such evidence" is never indistinguishable from "reading it
// failed". Without one, a schema change, a permission error, or a truncated
// file all render as a clean empty section, and an examiner has no way to
// know a whole evidence source was silently skipped.
//
// It is emitted UNCONDITIONALLY -- including on a successful read of zero
// rows, which is exactly the case that otherwise looks identical to a
// failure. dropped counts records the parser saw but could not use (a failed
// Scan, an unreadable member file); a non-zero value means the row count
// above it is incomplete.
//
// Every adopter writes to the single "parse_summary" table rather than one
// table per parser, so the examiner has one place to answer "did anything
// fail?". quarantine/mail/fsevents predate this and keep their own
// *_parse_summary types, which carry extra source-specific fields.
// parseScopeNote records something a parser deliberately did NOT parse --
// an allow-list exclusion, an unsupported-but-preserved file format -- as
// distinct from something that went wrong.
//
// Both need to be visible, but they are not the same claim, and conflating
// them makes the failure channel useless: a real run had installed_apps
// reporting Success:false with an "excluded 2734 apps" message, so "did
// anything fail?" answered yes for a filter working exactly as designed.
// The text goes in "note", "error" stays empty, and Success stays true, so
// `WHERE error != ''` means only genuine failures.
func parseScopeNote(collectorID, hostname, sourcePath string, rowCount, excluded int, note string) models.Artifact {
	a := parseSummary(collectorID, hostname, sourcePath, rowCount, excluded, "")
	a.Data["note"] = note
	return a
}

func parseSummary(collectorID, hostname, sourcePath string, rowCount, dropped int, errStr string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  collectorID,
		ArtifactType: "parse_summary",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"parser":        collectorID,
			"row_count":     rowCount,
			"dropped_count": dropped,
			"error":         errStr,
		},
		Metadata: models.ArtifactMetadata{
			Success:      errStr == "",
			ErrorMessage: errStr,
			SourcePath:   sourcePath,
			CollectedAt:  nowStr(),
		},
	}
}

// openCopiedDB copies a DB file to a temp path and returns the temp path.
// Caller is responsible for removing the temp file.
func openCopiedDB(src string) (string, error) {
	data, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(os.TempDir(), "parsers_"+filepath.Base(src))
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return "", err
	}
	return tmp, nil
}

// openCopiedDBWithWAL is openCopiedDB plus its -wal/-shm sidecars, when
// present next to src. SQLite in WAL mode keeps the most recent writes in
// the -wal file until it's checkpointed back into the main file; a
// frequently-appended DB (quarantine events, keychain items, mail, TCC
// grants...) can silently be missing its newest rows if only the main file
// is read. Callers open the result with "?mode=ro": this was previously
// "?immutable=1" on a theory that immutable skips WAL recovery, but testing
// against a real WAL-backed Envelope Index showed both options apply the
// WAL identically (same table list, same row counts) -- that theory was
// wrong. mode=ro is kept anyway as the more conservative choice: it doesn't
// assert a guarantee (the file will never change) that a live WAL-backed
// source file being copied mid-write can't actually make.
func openCopiedDBWithWAL(src string) (string, error) {
	tmp, err := openCopiedDB(src)
	if err != nil {
		return "", err
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if data, err := os.ReadFile(src + suf); err == nil {
			os.WriteFile(tmp+suf, data, 0600) //nolint:errcheck
		}
	}
	return tmp, nil
}

// removeCopiedDB removes a temp DB written by openCopiedDBWithWAL, including
// its -wal/-shm sidecars if they were copied (os.Remove on a path that was
// never created is harmless). Forensic parsers shouldn't leave copies of
// parsed evidence sitting in the system temp directory after the tool exits.
func removeCopiedDB(tmp string) {
	os.Remove(tmp)
	os.Remove(tmp + "-wal")
	os.Remove(tmp + "-shm")
}

// macEpoch is the reference point ("Mac absolute time" / Core Data timestamp,
// 2001-01-01 00:00:00 UTC) used throughout Apple's Cocoa/Core Data frameworks
// (AddressBook, KeyboardServices, Keychain cdat/mdat, quarantine events, ...).
var macEpoch = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

// subjectLocation is the time zone the examined Mac was set to, for reading
// log timestamps that carry none of their own.
//
// BSD syslog lines ("Nov  3 10:52:20") are written in the machine's local
// time. Parsing them with time.Parse silently calls that UTC, which on the
// test Mac (Asia/Seoul) moved every such row nine hours into the future:
// wifi.log's last entry, written at 10:52:20 local as the collection ran,
// was stored as 10:52:20Z -- nine hours after the collection that captured
// it. 1,992 rows across wifi.log, system.log and fsck_apfs.log were dated
// past the mod time of the very file holding them.
//
// The zone comes from `readlink /etc/localtime`, already captured live and
// already parsed into the system_timezone artifact, so nothing new is
// collected for this. time.ParseInLocation then applies whatever offset
// that zone had on the date in question, which is what makes this correct
// for zones with daylight saving rather than only for fixed ones.
//
// Falling back to UTC when the link is missing or names a zone this system
// has no tzdata for keeps the old behaviour for that one case rather than
// dropping the timestamp.
func subjectLocation(liveDir string) *time.Location {
	out := readLive(liveDir, "localtime_link")
	if idx := strings.Index(out, "zoneinfo/"); idx >= 0 {
		out = out[idx+len("zoneinfo/"):]
	}
	if out == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(out)
	if err != nil {
		return time.UTC
	}
	return loc
}

// macAbsoluteTime converts a Mac absolute time (seconds since 2001-01-01) to a
// time.Time. Zero or negative input (unset field) yields a zero time.Time.
func macAbsoluteTime(seconds float64) time.Time {
	if seconds <= 0 {
		return time.Time{}
	}
	return macEpoch.Add(time.Duration(seconds * float64(time.Second)))
}

// formatMacTime formats a Mac absolute time field for storage in an artifact,
// returning "" instead of the Go zero-time string ("0001-01-01T00:00:00Z")
// when the source column was unset -- an unset timestamp must not be
// rendered as a value that looks like a real (if implausible) date.
func formatMacTime(seconds float64) string {
	t := macAbsoluteTime(seconds)
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// safeUTF8 returns s as-is if it is valid, printable UTF-8 text; otherwise it
// reports the value as encrypted/binary rather than emitting corrupted bytes
// into a JSON artifact. Several Keychain attribute columns (labl, svce, acct)
// are only in the clear for some item classes — others are themselves
// encrypted blobs even though the column is nominally a text field.
func safeUTF8(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if !utf8.Valid(b) {
		return "[encrypted/binary]"
	}
	return string(b)
}

// blobValue is safeUTF8 for columns whose bytes are DATA rather than text:
// it hex-encodes what isn't valid UTF-8 instead of replacing it.
//
// safeUTF8 maps every non-UTF-8 value to the same placeholder string, which
// is fine for a field that is genuinely encrypted and unreadable, but
// destroys identity when the bytes ARE the identity. On a real collection
// iCloud Drive's item_id and item_parent_id are binary blobs: 17,603
// distinct ids all became the literal text "[encrypted/binary]", so every
// parent appeared to point at every child and the folder structure could not
// be reconstructed at all -- while the output looked complete.
//
// The "hex:" prefix keeps a hex-encoded blob distinguishable from a string
// that merely happens to look like hex.
func blobValue(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) && isDisplayableText(b) {
		return string(b)
	}
	return "hex:" + hex.EncodeToString(b)
}

// isDisplayableText reports whether b is text a person can read, as opposed
// to bytes that merely decode without error.
//
// utf8.Valid alone is not enough: every byte below 0x80 is valid UTF-8,
// including the C0 control range, so a binary field made of small values
// passes it and then renders as garbage. A real one did -- the Photos
// syncstatus.plist accountFlags value is the six bytes 08 01 10 00 18 01,
// which reached the report as unreadable glyphs. Tab, newline and carriage
// return are kept, since those appear in genuine text.
func isDisplayableText(b []byte) bool {
	for _, r := range string(b) {
		if r == 9 || r == 10 || r == 13 { // tab, newline, carriage return
			continue
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
