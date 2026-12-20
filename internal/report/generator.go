package report

import (
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/analysis"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
)

//go:embed report_template.html
var templateFS embed.FS

// sql.js (github.com/sql-js/sql.js, MIT licensed) -- lets the report's DB
// Explorer section run real SQL queries against artifacts.db entirely
// client-side (SQLite compiled to WebAssembly), with no server and no
// network access needed at view time. Vendored rather than CDN-loaded so
// the report keeps working offline/air-gapped.
//
//go:embed vendor/sql-wasm.js
var sqlJSGlue string

//go:embed vendor/sql-wasm.wasm
var sqlJSWasm []byte

// CollectorStat holds per-collector statistics
type CollectorStat struct {
	ID       string
	Count    int
	Duration string
	Success  bool
}

// PCStatusItem is one line in the PC 정보 box's security-posture grid
// (Gatekeeper/SIP/Firewall/FileVault/XProtect/APFS encryption).
type PCStatusItem struct {
	Name    string
	Enabled bool
	Detail  string // optional extra text shown next to the badge (e.g. XProtect version)

	// Unknown marks a control whose state could not be determined because
	// the live command reporting it produced no output (see
	// parsers.securityPostureArtifact). Rendered as 확인 불가, never as
	// 비활성: a control we failed to read is not a control we found off.
	Unknown bool
}

// FindingRow represents a row in the findings table
type FindingRow struct {
	ArtifactType   string
	CollectorID    string
	Summary        string
	Tags           []string
	DataJSON       string
	IsAntiForensic bool
	AFCategory     string // CSS row class selector: "삭제"|"변조"|"은닉"|"실행"|…
	AFAction       string // 행위 배지: "설치"|"다운로드"|"실행"|"삭제"|"변조"|"은닉"
	AFToolType     string // 도구 배지: "삭제 도구"|"익명화 도구"|…; 비어있으면 미표시
	ToolName       string // af_tool_name as-is (e.g. "OnyX"); empty if this finding isn't tied to a specific tool

	// EvidenceClass/EvidenceLabel say what kind of evidence this row is (see
	// af_evidence.go). ClassOrder sorts by it, most direct first.
	EvidenceClass string
	EvidenceLabel string
	ClassOrder    int    // analysis.AFClassOrder; 0 when the row has no class
	EventTime     string // display string; "시각 불명" if unreliable
	EventTimeSec  int64  // unix seconds for sorting; 0 = unknown (sorted to end)
}

// FileIDHistoryEntry is one fs_event record in a file_id's path history.
type FileIDHistoryEntry struct {
	Path       string
	EventTime  string // "~<time>" approximate, from the source .fseventsd file's own creation time (see buildFileIDHistory); empty if that couldn't be resolved either
	Flags      string
	SourceFile string
	Renamed    bool // flags include "RenamedOrMoved" -- the strongest signal this is a genuine rename/move, not just an unrelated later event under the same reused ID
	Removed    bool // flags include "Removed" -- the file_id is freed here and may be reused by a later, unrelated file
}

// FileIDHistoryGroup is one fs_event file_id's path history: every distinct
// path seen for that file_id, in chronological order, surfacing a
// rename/move that a path-only view of fs_event can't show (see
// fsevents.go's file_id doc comment -- the ID stays stable across renames
// and moves on the same volume while the file exists). Only file_ids with
// more than one distinct path are included; a file_id that never repeats
// under a different path has nothing to show here.
//
// Split at every Removed event: a deleted file's ID can be reused by a
// completely unrelated later file (see fsevents.go), so treating everything
// under one numeric FileID as one continuous history past a delete would be
// a false link, not a real rename/move -- see buildFileIDHistory.
type FileIDHistoryGroup struct {
	FileID  int64
	Entries []FileIDHistoryEntry
}

// ArtifactTypeRow is one previewed row within an ArtifactTypeSection: the
// resolved event time (never fabricated -- "시각 불명" like every other
// resolveEventTime consumer) plus every non-base column, stringified for
// display.
type ArtifactTypeRow struct {
	EventTime string
	Values    map[string]string

	// Link, when non-empty, is an href (relative to report.html itself) that
	// opens this row's underlying file directly in a browser -- report.html
	// is always written next to the files/ directory it references. Only
	// set for artifact types verified to raw-copy the file their "path"
	// column names (see mediaLinkArtifactTypes); a "path" column alone
	// doesn't mean the bytes were ever collected, e.g. recent_file only
	// records a listing.
	Link string

	// Renderable says whether Link points at a format a browser draws
	// inline. Offering one label for both cases misleads: on a real report
	// the 24 Photos derivatives were 20 .jpeg, 3 .ithmb (Apple's own
	// thumbnail container, which no browser renders) and one extensionless
	// config file, and clicking "파일 보기" on the last four either
	// downloaded them or dumped binary into a text window.
	Renderable bool

	// LinkExt is the file's extension, shown when it isn't renderable so the
	// row says what the format actually is instead of just failing.
	LinkExt string
}

// browserRenderableImageExts are the image formats a browser draws inline
// from a file:// URL. Deliberately a short allow-list of formats verified to
// work rather than a guess at everything: anything absent simply gets a
// download link with its extension named, which is honest, while a wrong
// guess produces the broken behaviour this replaces.
var browserRenderableImageExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true,
	".webp": true, ".bmp": true, ".heic": true,
}

// fixedColumnOrder overrides the default column set for a preview table --
// which is otherwise the alphabetical union of every Data key -- for types
// where that ordering buries what matters or repeats what is already shown.
//
// It selects as well as orders, so a column left out here is simply not
// previewed. Nothing is lost by that: the full Data map is written to
// artifacts.db regardless, and the DB Explorer queries it in full. This
// only decides what the summary table puts in front of an examiner.
//
// See report_template.html for the matching header labels on
// mail_message_body.
var fixedColumnOrder = map[string][]string{
	// No "date": the 시각 column already shows it, since the message's Date
	// header is now this artifact's event time. Likewise photos_derivative
	// and icloud_drive_file drop their own mod_time, which the 시각 column
	// was repeating verbatim.
	"mail_message_body": {"from", "to", "subject", "body_text"},
	"photos_derivative": {"name", "relative_path", "size", "uuid_in_filename", "path"},
	"icloud_drive_file": {"name", "is_directory", "content_local", "size", "note", "path"},
}

// mediaLinkArtifactTypes are artifact types whose "path" Data column names a
// file that a collection_targets.json target actually raw-copies in full
// (e.g. photos_originals), so linking to it from the report is safe.
var mediaLinkArtifactTypes = map[string]bool{
	"photos_library_original": true,
	// Derivatives are raw-copied in full by the photos_derivatives target.
	// Linking them matters most when the originals are gone: they are then
	// the only images on the disk, so this is the only way an examiner can
	// see what the missing originals depicted.
	"photos_derivative": true,
}

// mediaFileLink builds an href, relative to report.html's own directory, to
// an actually-collected source file (report.html is always written next to
// the files/ directory it references, at <collection_dir>/report.html and
// <collection_dir>/files/...). Each path segment is percent-encoded on its
// own (spaces, unicode filenames) without escaping the "/" separators.
func mediaFileLink(absPath string) string {
	if !strings.HasPrefix(absPath, "/") {
		return ""
	}
	parts := strings.Split(absPath, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "files" + strings.Join(parts, "/")
}

// ArtifactTypeSection is one per-type page in the report's nav, replacing
// the old fixed System/Accounts & Auth/Execution/User Activity/Network &
// Logs groupings: one entry per table that actually exists in artifacts.db,
// named after the real artifact_type rather than a curated category, so
// nothing collected is hidden behind a hand-picked section that happens not
// to mention it.
type ArtifactTypeSection struct {
	ArtifactType string
	RowCount     int
	Truncated    bool
	Note         string
	Columns      []string
	Rows         []ArtifactTypeRow
}

// artifactTypeNotes are per-type warnings shown beside the row count, for
// tables whose columns are easy to read as something they are not.
//
// Only FSEvents needs one so far, and it needs it badly: the records carry
// no time of their own, and the times that are available say when macOS
// flushed a batch of events to disk, not when any of them happened. A
// reader who takes the 시각 column at face value there will date activity
// to the wrong minute and read unrelated operations as simultaneous.
var artifactTypeNotes = map[string]string{
	"fs_event": "FSEvents 레코드 자체에는 시각이 없습니다. macOS가 이벤트를 모았다가 비동기로 기록하므로 " +
		"행위 시점과 기록 시점이 다릅니다. 순서는 log_id 로 보고, 시점이 중요하면 파일시스템 메타데이터와 대조하십시오. " +
		"file_id 는 이름이나 경로가 바뀌어도 같은 값이라, 그것으로 걸러내면 한 파일의 이력을 따라갈 수 있습니다.",
	"fs_event_context": "container_written 은 이 레코드가 담긴 컨테이너 파일이 디스크에 쓰인 시각이지, " +
		"레코드 하나하나가 일어난 시각이 아닙니다. 같은 값을 가진 수천 행은 같은 시각에 일어난 일이 아니라 " +
		"한 번에 기록된 일입니다.",
}

// IntegrityCheck is what CheckInvariants concluded about this parse, read
// back from the rows it wrote into artifacts.db.
type IntegrityCheck struct {
	ChecksRun int
	Violated  int
	Rows      int
	Errored   int
}

// buildIntegrityCheck reads the parse_invariant_summary row. A missing
// table means the analyzer that produced this database predates the
// checks, and nothing is claimed in that case rather than "0 violations".
func buildIntegrityCheck(db *sql.DB) *IntegrityCheck {
	var run, violated, rows, errored sql.NullFloat64
	err := db.QueryRow(
		`SELECT checks_run, violated, rows_affected, checks_errored
		 FROM parse_invariant_summary ORDER BY id DESC LIMIT 1`).
		Scan(&run, &violated, &rows, &errored)
	if err != nil {
		return nil
	}
	return &IntegrityCheck{
		ChecksRun: int(run.Float64),
		Violated:  int(violated.Float64),
		Rows:      int(rows.Float64),
		Errored:   int(errored.Float64),
	}
}

// ParseGap is a source the analyzer did not read, or read only in part.
//
// Its absence from the report looks exactly like a Mac that had nothing
// there: a Windows analysis of a collection with no unified-log extract
// has no unified_log rows at all, and the only record of why was a
// collapsed table under 진단 while the header said "위반 없음". So the
// header says it.
type ParseGap struct {
	What       string // what is missing, e.g. "통합 로그 (security · network)"
	Detail     string // why, as the analyzer recorded it
	UnifiedLog bool
}

// parseGapTables are the parsers' own summary tables. live_command is left
// out on purpose: it is the collector's record of what it ran, not a parse.
var parseGapTables = []struct{ table, label string }{
	{"unified_log_parse_summary", "통합 로그"},
	{"parse_summary", ""},
	{"fsevents_parse_summary", "FSEvents"},
	{"mail_parse_summary", "메일"},
	{"quarantine_parse_summary", "격리 이벤트"},
}

// buildParseGaps reads every failed row of the parse summary tables. A table
// an older analyzer never wrote is skipped, not reported as clean.
func buildParseGaps(db *sql.DB) []ParseGap {
	var out []ParseGap
	for _, t := range parseGapTables {
		cols := afTableColumns(db, t.table)
		if !cols["success"] || !cols["error_message"] {
			continue
		}
		name := `''`
		switch {
		case cols["category"]:
			name = "category"
		case cols["parser"]:
			name = "parser"
		}
		rows, err := db.Query(`SELECT COALESCE(` + name + `,''), COALESCE(source_path,''), COALESCE(error_message,'')
			FROM "` + t.table + `" WHERE success = 0 ORDER BY id`)
		if err != nil {
			continue
		}
		var parts, details []string
		seen := map[string]bool{}
		for rows.Next() {
			var n, src, msg string
			if rows.Scan(&n, &src, &msg) != nil {
				continue
			}
			if t.table == "parse_summary" {
				// One parser can fail on one file and not another, so each
				// failure is its own entry, named by parser and file.
				what := n
				if i := strings.LastIndexAny(src, `/\`); i >= 0 && i+1 < len(src) {
					what += " (" + src[i+1:] + ")"
				}
				out = append(out, ParseGap{What: what, Detail: msg})
				continue
			}
			if n != "" {
				parts = append(parts, n)
			}
			if !seen[msg] {
				seen[msg] = true
				details = append(details, msg)
			}
		}
		rows.Close()
		if len(details) > 0 {
			what := t.label
			if len(parts) > 0 {
				what += " (" + strings.Join(parts, " · ") + ")"
			}
			out = append(out, ParseGap{What: what, Detail: strings.Join(details, "\n"),
				UnifiedLog: t.table == "unified_log_parse_summary"})
		}
	}
	return out
}

// ReportData is the full data model passed to the HTML template
type ReportData struct {
	// System profile
	Hostname       string
	OS             string
	OSVersion      string
	BuildVersion   string
	KernelVersion  string
	SerialNumber   string
	Architecture   string
	NumCPUs        string
	BootTime       string
	GeneratedAt    string
	TotalArtifacts int
	CollectorsRun  int
	Duration       string

	// IntegrityCheck is the parse-invariant verdict. It is on the header
	// card rather than left to the auto-generated parse_invariant_summary
	// table, which is collapsed, English-headed and alphabetical among a
	// hundred others: on the 2026-11-09 report the words "parse_invariant"
	// appeared once in 17.8 MB of HTML. A report that says nothing about
	// its own integrity reads the same whether the checks passed or never
	// ran, which is the state the mail epoch bug lived in for months.
	IntegrityCheck *IntegrityCheck
	ParseGaps      []ParseGap

	// Findings count
	FindingsCount int

	// Findings, split three ways for the 안티포렌식 관련 box: a real
	// chronological timeline (has a resolved EventTime), everything with no
	// resolvable time, and fs_event separately since reviewing FSEvents
	// hits (see fs_event_context) still needs its own dedicated UI.
	FindingsTimeline    []FindingRow
	FindingsUnknownTime []FindingRow
	FindingsFSEvent     []FindingRow

	// FileIDHistory surfaces fs_event file renames/moves that a path-only
	// view can't show (see buildFileIDHistory).
	FileIDHistory []FileIDHistoryGroup

	// ArtifactSections holds one entry per artifact_type table present in
	// artifacts.db that isn't already shown in one of the other boxes, split
	// three ways by classifyArtifactScope: 유저 (verified user-home-scoped),
	// 시스템 (verified system-wide), 통합 (verified to mix both scopes under
	// the same artifact_type, or whose scope this project's own code gives
	// no way to confirm either way -- see classifyArtifactScope's doc comment).
	UserArtifactSections   []ArtifactTypeSection
	SystemArtifactSections []ArtifactTypeSection
	MixedArtifactSections  []ArtifactTypeSection

	// PCStatus is split into the PC 정보 box's security-posture grids:
	// PCStatusExecution (Gatekeeper/SIP/방화벽/XProtect -- block something
	// from running or getting in), PCStatusEncryption (FileVault/APFS
	// 암호화 -- protect data already at rest; on modern macOS these two
	// checks largely reflect the same underlying state via two different
	// commands, so they're grouped together), and PCStatusRetention, which
	// is neither: Spotlight indexing does not defend the Mac, it decides
	// whether evidence about deleted files survives at all.
	PCStatusExecution  []PCStatusItem
	PCStatusEncryption []PCStatusItem
	PCStatusRetention  []PCStatusItem

	// NetworkSections holds every network-related artifact type in full
	// (see networkInfoArtifactTypes) -- one collapsible table per type inside
	// the 네트워크 정보 box, so none of it is duplicated in the Artifacts menu.
	NetworkSections []ArtifactTypeSection

	// BrowserSections/SSHSections/LogSections mirror NetworkSections: every
	// artifact type in that group, in full, inside its own box, excluded
	// from the Artifacts menu (see browserInfoArtifactTypes/
	// sshInfoArtifactTypes/isLogArtifactType).
	BrowserSections []ArtifactTypeSection
	SSHSections     []ArtifactTypeSection
	LogSections     []ArtifactTypeSection

	CollectorStats []CollectorStat

	// AFOverview is the box at the very top: what anti-forensic activity this
	// machine shows and what the evidence cannot tell you. Anti-forensic only
	// -- everything else is an artifact listing below it, and answering more
	// than the one question an examiner opens with would dilute it.
	AFOverview *AFOverview

	// Spotlight is the Spotlight tab: indexing state per volume, what of the
	// index store was captured, and -- the part that is easy to misread --
	// that the store's contents are preserved but not searchable from here.
	Spotlight *SpotlightInfo

	// ICloudActivity is the iCloud box's summary: one line each for what the
	// account holds and what failed, then every file grouped by what happened
	// to it. It sits above ICloudSections because the raw tables answer
	// "what fields are there" and this answers "what happened".
	ICloudActivity *ICloudActivity

	// ICloudSections is the iCloud box (see icloudSectionOrder): Photos and
	// iCloud Drive together, since both can hold evidence that exists in the
	// account but not on this disk.
	ICloudSections []ArtifactTypeSection

	// DiagnosticSections is the Appendix's 진단 box: this run's own
	// parse/collect records (see diagnosticArtifactTypes), kept out of the
	// evidence sections.
	DiagnosticSections []ArtifactTypeSection

	// DB Explorer: runs real SQL queries against artifacts.db client-side
	// (see sqlJSGlue/sqlJSWasm above), so every artifact type -- including
	// ones with no dedicated section above, and high-volume ones like
	// fs_event/install_log that would bloat this file if rendered inline --
	// stays fully queryable without truncating or omitting anything.
	SQLJSGlue    template.JS
	SQLJSWasmB64 string
}

// GenerateHTMLReport creates an HTML report by querying artifacts.db
// directly, section by section, rather than requiring every artifact to
// already be sitting in memory as a []models.Artifact. On a large
// collection (fsevents alone can run into the millions of rows) that
// in-memory-slice approach meant peak memory during report generation
// scaled with total artifact count; querying per-section instead bounds
// it to roughly the largest single section's result set.
func GenerateHTMLReport(
	outputPath string,
	db *sql.DB,
	results []models.CollectionResult,
	duration time.Duration,
) error {
	tmplData, err := templateFS.ReadFile("report_template.html")
	if err != nil {
		return fmt.Errorf("reading template: %w", err)
	}

	tmpl, err := template.New("report").Parse(string(tmplData))
	if err != nil {
		return fmt.Errorf("parsing template: %w", err)
	}

	data := buildReportData(db, results, duration)

	f, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("creating report file: %w", err)
	}
	defer f.Close()

	return tmpl.Execute(f, data)
}

func buildReportData(db *sql.DB, results []models.CollectionResult, duration time.Duration) ReportData {
	hostname := ""
	osName := "macOS"
	osVersion := ""
	buildVersion := ""
	kernelVersion := ""
	serialNumber := ""
	architecture := ""
	numCPUs := ""
	bootTime := ""

	// Extract system profile
	if sysInfo, err := output.QueryArtifactsByType(db, "system_info"); err == nil && len(sysInfo) > 0 {
		a := sysInfo[0]
		hostname = a.Hostname
		osName = getStr(a.Data, "platform")
		osVersion = getStr(a.Data, "platform_version")
		buildVersion = getStr(a.Data, "build_version")
		kernelVersion = getStr(a.Data, "kernel_version")
		serialNumber = getStr(a.Data, "serial_number")
		architecture = getStr(a.Data, "architecture")
		numCPUs = getStr(a.Data, "num_cpus")
		// The Mac's own rendering of kern.boottime, kept as collected: an
		// elapsed uptime worked out here would count from report time, which
		// can be days later and in another timezone.
		bootTime = getStr(a.Data, "boot_time")
	}
	// Never this machine's name: the report is about the Mac that was
	// collected, and the analyzer may be running anywhere.
	if hostname == "" {
		hostname = "호스트명 확인 불가"
	}
	// Replace "darwin" with human-readable macOS marketing name
	if osName == "darwin" || osName == "" {
		osName = macOSMarketingName(osVersion)
	}

	totalArtifacts, _ := output.CountArtifacts(db, "")

	data := ReportData{
		Hostname:       hostname,
		OS:             osName,
		OSVersion:      osVersion,
		BuildVersion:   buildVersion,
		KernelVersion:  kernelVersion,
		SerialNumber:   serialNumber,
		Architecture:   architecture,
		NumCPUs:        numCPUs,
		BootTime:       bootTime,
		GeneratedAt:    time.Now().Format("2006-01-02 15:04:05 MST"),
		TotalArtifacts: totalArtifacts,
		Duration:       duration.Round(time.Millisecond).String(),
	}

	data.IntegrityCheck = buildIntegrityCheck(db)
	data.ParseGaps = buildParseGaps(db)

	allFindings := buildFindings(db)
	data.FindingsCount = len(allFindings)
	data.FindingsTimeline, data.FindingsUnknownTime, data.FindingsFSEvent = splitFindings(allFindings)
	data.FileIDHistory = buildFileIDHistory(db)
	data.AFOverview = buildAFOverview(db, afToolNames(db))
	data.PCStatusExecution, data.PCStatusEncryption, data.PCStatusRetention = buildPCStatus(db)
	data.NetworkSections = buildNetworkSections(db)
	data.BrowserSections = buildFixedTypeSections(db, browserSectionOrder)
	data.SSHSections = buildFixedTypeSections(db, sshSectionOrder)
	data.LogSections = buildLogSections(db)
	data.Spotlight = buildSpotlight(db)
	data.ICloudActivity = buildICloudActivity(db)
	data.ICloudSections = buildICloudSections(db)

	// One section per artifact_type table actually present in artifacts.db,
	// in place of the old fixed thematic groupings -- see
	// buildArtifactTypeSections' doc comment for the row-count cap.
	data.UserArtifactSections, data.SystemArtifactSections, data.MixedArtifactSections = buildArtifactTypeSections(db)

	data.CollectorStats = buildCollectorStats(db, results)
	data.CollectorsRun = len(data.CollectorStats)
	data.DiagnosticSections = buildDiagnosticSections(db)

	data.SQLJSGlue = template.JS(sqlJSGlue)
	data.SQLJSWasmB64 = base64.StdEncoding.EncodeToString(sqlJSWasm)

	return data
}

func macOSMarketingName(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) == 0 {
		return "macOS"
	}
	switch parts[0] {
	case "26":
		return "macOS Tahoe"
	case "15":
		return "macOS Sequoia"
	case "14":
		return "macOS Sonoma"
	case "13":
		return "macOS Ventura"
	}
	return "macOS"
}

// afToolNames lists every tool the anti-forensic analyzer named, sorted by
// name ignoring case.
//
// A service's evidence is the client's evidence. VPN Gate is a relay
// Tunnelblick was configured to reach, not a second tool, so its name folds
// into Tunnelblick's rather than standing as its own line -- and the fold is
// only made where the collection can show the link (afServiceMergeMap).
func afToolNames(db *sql.DB) []string {
	mergeInto := afServiceMergeMap(db)
	seen := map[string]bool{}

	// The antiforensic analyzer stamps af_tool_name onto whichever artifact
	// types it recognizes, not a fixed set -- ask the schema which tables
	// actually have that column rather than hardcoding a type list.
	afTables, _ := output.TablesWithColumn(db, "af_tool_name")
	for _, t := range afTables {
		rows, err := db.Query(`SELECT DISTINCT af_tool_name FROM "` + strings.ReplaceAll(t, `"`, `""`) +
			`" WHERE af_tool_name IS NOT NULL AND af_tool_name != ''`)
		if err != nil {
			continue
		}
		for rows.Next() {
			var name string
			if rows.Scan(&name) != nil {
				continue
			}
			if client, ok := mergeInto[name]; ok {
				name = client
			}
			seen[name] = true
		}
		rows.Close()
	}

	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	return names
}

// buildPCStatus reads the security-posture tables (gatekeeper_status,
// sip_status, firewall_status, filevault_status, xprotect_version,
// apfs_encryption) for the PC 정보 box's two status grids: execution/
// integrity defenses (block something from running or getting in) and
// data-at-rest encryption.
func buildPCStatus(db *sql.DB) (execution, encryption, retention []PCStatusItem) {
	var spotlight []models.Artifact
	artifacts, _ := output.QueryArtifactsByType(db,
		"gatekeeper_status", "sip_status", "firewall_status", "filevault_status",
		"xprotect_version", "apfs_encryption", "spotlight_index_status")
	for _, a := range artifacts {
		switch a.ArtifactType {
		case "gatekeeper_status":
			execution = append(execution, pcStatus("Gatekeeper", a, "enabled"))
		case "sip_status":
			execution = append(execution, pcStatus("SIP (System Integrity Protection)", a, "enabled"))
		case "firewall_status":
			execution = append(execution, pcStatus("방화벽", a, "enabled"))
		case "xprotect_version":
			execution = append(execution, PCStatusItem{Name: "XProtect", Enabled: true, Detail: getStr(a.Data, "version")})
		case "filevault_status":
			encryption = append(encryption, pcStatus("FileVault", a, "enabled"))
		case "apfs_encryption":
			encryption = append(encryption, pcStatus("APFS 암호화", a, "encrypted"))
		case "spotlight_index_status":
			spotlight = append(spotlight, a)
		}
	}
	if it, ok := spotlightCard(spotlight); ok {
		retention = append(retention, it)
	}
	return execution, encryption, retention
}

// spotlightCard folds mdutil's per-volume lines into one card.
//
// mdutil -as reports every mounted volume, and each one used to get a card
// of its own: four on every verified collection, three of them the startup
// disk seen through APFS's split into /, the Data volume and Preboot.
//
// The badge speaks for the internal volumes -- / and /System/Volumes/* --
// which are where indexing keeps evidence about this Mac. Volumes mounted
// under /Volumes are named in the detail but do not colour the badge: a
// Permanent Eraser installer volume was mounted on all five collections
// from 2026-11-03 to 11-18 and reported "Indexing disabled." each time,
// and as a red card of its own it read as though someone had switched
// Spotlight off. Whether a /Volumes entry is a disk image, a USB disk or a
// share is not knowable from the path, so it is called a mounted volume and
// nothing more.
//
// A line mdutil printed that is neither on nor off (11-09 had "Index is
// read-only." for / and the Data volume) is shown verbatim, as before.
func spotlightCard(rows []models.Artifact) (PCStatusItem, bool) {
	if len(rows) == 0 {
		return PCStatusItem{}, false
	}
	var internal, mounted []models.Artifact
	for _, a := range rows {
		v := getStr(a.Data, "volume")
		if v == "/" || strings.HasPrefix(v, "/System/Volumes/") {
			internal = append(internal, a)
		} else {
			mounted = append(mounted, a)
		}
	}
	scope := "내장 볼륨"
	if len(internal) == 0 {
		// Nothing internal reported: let what there is decide, rather
		// than show a verdict about volumes that were not seen.
		internal, mounted, scope = mounted, nil, "볼륨"
	}

	in := spotlightStates(internal)
	item := PCStatusItem{Name: "Spotlight 인덱싱"}
	switch {
	case len(in.off) > 0:
		item.Enabled = false
	case len(in.unknown) > 0:
		item.Unknown = true
	default:
		item.Enabled = true
	}

	var d []string
	if len(in.off) == 0 && len(in.unknown) == 0 {
		d = append(d, fmt.Sprintf("%s %d개", scope, len(in.on)))
	} else {
		d = append(d, in.parts("")...)
	}
	if len(mounted) > 0 {
		d = append(d, spotlightStates(mounted).parts("마운트된 볼륨 ")...)
	}
	item.Detail = strings.Join(d, " · ")
	return item, true
}

type spotlightGroups struct {
	on, off []string
	unknown []string            // raw lines, in first-seen order
	byRaw   map[string][]string // raw line -> volumes that printed it
}

func spotlightStates(rows []models.Artifact) spotlightGroups {
	g := spotlightGroups{byRaw: map[string][]string{}}
	for _, a := range rows {
		v := getStr(a.Data, "volume")
		st := pcStatus("", a, "enabled")
		switch {
		case st.Unknown:
			raw := getStr(a.Data, "raw")
			if _, seen := g.byRaw[raw]; !seen {
				g.unknown = append(g.unknown, raw)
			}
			g.byRaw[raw] = append(g.byRaw[raw], v)
		case st.Enabled:
			g.on = append(g.on, v)
		default:
			g.off = append(g.off, v)
		}
	}
	return g
}

// parts renders each group as "꺼짐: a, b", "켜짐: c" and "d, e: <raw>".
func (g spotlightGroups) parts(prefix string) []string {
	var out []string
	if len(g.off) > 0 {
		out = append(out, prefix+"꺼짐: "+strings.Join(g.off, ", "))
	}
	if len(g.on) > 0 {
		out = append(out, prefix+"켜짐: "+strings.Join(g.on, ", "))
	}
	for _, raw := range g.unknown {
		out = append(out, prefix+strings.Join(g.byRaw[raw], ", ")+": "+raw)
	}
	return out
}

// pcStatus builds one posture item, honoring the parser's own "determined"
// flag so a control whose live command produced no output is shown as 확인
// 불가 instead of having its absent verdict key read back as false (which
// is how a failed csrutil ended up rendering as "SIP: 비활성").
func pcStatus(name string, a models.Artifact, key string) PCStatusItem {
	// Collections made before "determined" existed simply don't carry the
	// key; those keep reading exactly as they did before.
	if _, present := a.Data["determined"]; present && !getBool(a.Data, "determined") {
		return PCStatusItem{Name: name, Unknown: true}
	}
	return PCStatusItem{Name: name, Enabled: getBool(a.Data, key)}
}

// buildNetworkSections builds the same per-type table as
// buildArtifactTypeSections, but only for the network-related types shown
// inside the 네트워크 정보 box -- all of them, in full (see
// networkInfoArtifactTypes) -- so that box has everything and none of it is
// duplicated in the Artifacts menu.
// networkSectionOrder/browserSectionOrder/sshSectionOrder are fixed, sensible
// display orders (not alphabetical) for their box's buildFixedTypeSections
// call: static config before higher-volume live-state tables for network,
// history before the less common Safari-specific types for browser, keys
// before host/authorized-key line entries for SSH.
var networkSectionOrder = []string{
	"network_interface", "dns_config_scutil", "network_connection",
	"arp_entry", "routing_table_entry", "open_network_file", "dhcp_lease",
}

var browserSectionOrder = []string{
	"safari_history", "chrome_history", "safari_top_site", "safari_bookmark",
	"safari_bookmark_plist", "safari_cloud_tab", "safari_tab_snapshot", "safari_download",
}

var sshSectionOrder = []string{
	"ssh_private_key", "ssh_public_key", "ssh_config", "ssh_known_host", "ssh_authorized_key",
}

// icloudSectionOrder is the iCloud box, ordered as the question an examiner
// actually asks: is syncing on, what does the account hold, and which of it
// is physically on this disk. Photos and iCloud Drive share one box because
// they share the finding that matters -- an artifact can be present in the
// account and absent from the machine, so "not on this disk" must not be
// read as "did not exist".
var icloudSectionOrder = []string{
	"photos_cloudsync_state",  // sync on/off, counts, last sync
	"photos_asset",            // catalog: what the library holds
	"photos_library_original", // originals actually on this disk
	"photos_derivative",       // thumbnails -- the only images left when originals are evicted
	"photos_library_file",     // the library's own DB files
	"icloud_drive_file",       // Drive files, incl. .icloud placeholders
	"icloud_drive_record",     // Drive sync DB rows
}

var icloudInfoArtifactTypes = toSet(icloudSectionOrder)

func buildICloudSections(db *sql.DB) []ArtifactTypeSection {
	return buildFixedTypeSections(db, icloudSectionOrder)
}

func buildNetworkSections(db *sql.DB) []ArtifactTypeSection {
	return buildFixedTypeSections(db, networkSectionOrder)
}

// buildFixedTypeSections builds one ArtifactTypeSection per type in order
// (skipping types with no rows), for boxes whose member types are a fixed,
// known set (network/browser/SSH) rather than a dynamic pattern like logs.
func buildFixedTypeSections(db *sql.DB, order []string) []ArtifactTypeSection {
	counts, _ := output.TableCounts(db)
	var sections []ArtifactTypeSection
	for _, t := range order {
		if s, ok := buildOneArtifactTypeSection(db, t, counts); ok {
			sections = append(sections, s)
		}
	}
	return sections
}

// buildLogSections builds one ArtifactTypeSection per log-related type
// (install_log plus every dynamically-named var_log_* type -- see
// isLogArtifactType) for the 로그 box. Unlike the fixed-set boxes, the exact
// var_log_* type names depend on which /var/log/*.log files this specific
// Mac had, so this discovers them from what's actually in artifacts.db
// rather than a hardcoded list.
func buildLogSections(db *sql.DB) []ArtifactTypeSection {
	types, err := output.ListArtifactTypes(db)
	if err != nil {
		return nil
	}
	counts, _ := output.TableCounts(db)

	var sections []ArtifactTypeSection
	for _, t := range types {
		if !isLogArtifactType(t) {
			continue
		}
		if s, ok := buildOneArtifactTypeSection(db, t, counts); ok {
			sections = append(sections, s)
		}
	}
	sort.Slice(sections, func(i, j int) bool { return sections[i].ArtifactType < sections[j].ArtifactType })
	return sections
}

// isLogArtifactType matches install_log (parseInstallLog's fixed type name)
// and every var_log_* type varLogArtifactType generates (one per
// /var/log/*.log file this Mac had, e.g. "wifi.log" -> "var_log_wifi") --
// see var_logs.go.
func isLogArtifactType(t string) bool {
	return t == "install_log" || strings.HasPrefix(t, "var_log_")
}

func buildFindings(db *sql.DB) []FindingRow {
	var findings []FindingRow

	// fs_event rows never resolve a real EventTime (see fs_event_context's
	// doc comment), so without this they'd all show "시각 불명" -- this gives
	// them the same "~"-prefixed approximate time (from the containing
	// .fseventsd file's own creation time) already used elsewhere for the
	// same reason (buildFileIDHistory).
	approxTime := fsEventFileApproxTimes(db)

	// Anti-forensic rows are selected by their tag; the LIKE is only a
	// prefilter, and hasAntiForensicTag below is the exact test.
	// tags is a base column on every artifact table (see sqlite.go).
	artifacts, _ := output.QueryAllTypes(db, "WHERE tags LIKE '%antiforensic%'")

	// A service's rows are the client's, as in the summary (afToolNames).
	mergeInto := afServiceMergeMap(db)

	for _, a := range artifacts {
		if !hasAntiForensicTag(a.Tags) {
			continue
		}
		afCategory := afTagToCategory(a.Tags)
		afAction := afActionFromTags(a.Tags, afCategory)
		afToolType := afToolTypeLabel(getStr(a.Data, "af_tool_category"))
		toolName := getStr(a.Data, "af_tool_name")
		if client, ok := mergeInto[toolName]; ok {
			toolName = client
		}

		evidenceClass, _ := analysis.AFEvidenceClassOf(a)

		et, ok := resolveEventTime(a)
		eventTimeStr := "시각 불명"
		var eventTimeSec int64
		if ok {
			eventTimeStr = et.Local().Format("2006-01-02 15:04:05")
			eventTimeSec = et.Unix()
		} else if a.ArtifactType == "fs_event" {
			if t, ok := approxTime[getStr(a.Data, "source_file")]; ok {
				eventTimeStr = t
			}
		}

		dataJSON, _ := json.MarshalIndent(a.Data, "", "  ")
		findings = append(findings, FindingRow{
			ArtifactType:   a.ArtifactType,
			CollectorID:    a.CollectorID,
			Summary:        Summarize(a),
			EvidenceClass:  evidenceClass,
			EvidenceLabel:  analysis.AFClassLabel(evidenceClass),
			ClassOrder:     analysis.AFClassOrder(evidenceClass),
			Tags:           a.Tags,
			DataJSON:       string(dataJSON),
			IsAntiForensic: true,
			AFCategory:     afCategory,
			AFAction:       afAction,
			AFToolType:     afToolType,
			ToolName:       toolName,
			EventTime:      eventTimeStr,
			EventTimeSec:   eventTimeSec,
		})
	}

	// Most direct evidence class first, so the handful of rows that actually
	// evidence an act sit above the bulk that only matches a path -- on the
	// verified collection that is 9 execution rows against 2,133 traces.
	//
	// This orders the two tables (시각 불명, FS Event); splitFindings re-sorts
	// the timeline chronologically, which is what a timeline is for.
	sort.SliceStable(findings, func(i, j int) bool {
		return findings[i].ClassOrder > findings[j].ClassOrder
	})

	return findings
}

// splitFindings partitions buildFindings' flat list into the three groups
// the 안티포렌식 관련 box shows separately: fs_event first (it never has a
// resolved EventTime -- see fs_event_context's doc comment -- so it would
// otherwise all land in "시각 불명", and reviewing FSEvents hits still needs
// its own dedicated UI), then a real chronological timeline for everything
// else with a resolved time, then everything with none.
func splitFindings(findings []FindingRow) (timeline, unknownTime, fsEvent []FindingRow) {
	for _, f := range findings {
		switch {
		case f.ArtifactType == "fs_event":
			fsEvent = append(fsEvent, f)
		case f.EventTime != "시각 불명":
			timeline = append(timeline, f)
		default:
			unknownTime = append(unknownTime, f)
		}
	}
	sort.Slice(timeline, func(i, j int) bool {
		return timeline[i].EventTimeSec < timeline[j].EventTimeSec
	})
	return timeline, unknownTime, fsEvent
}

// fsEventFileApproxTimes maps every fsevents_file filename to an
// approximate ("~"-prefixed) display time, derived from that .fseventsd
// container file's own real creation time. fs_event records never carry a
// real per-record timestamp (see fsevents.go's fs_event_context doc
// comment), but joining on source_file/filename gives a usable
// approximation -- shared by buildFindings and buildFileIDHistory.
func fsEventFileApproxTimes(db *sql.DB) map[string]string {
	approxTime := map[string]string{}
	ftRows, err := db.Query(`SELECT filename, event_time FROM "fsevents_file" WHERE event_time IS NOT NULL`)
	if err != nil {
		return approxTime
	}
	defer ftRows.Close()
	for ftRows.Next() {
		var filename, et string
		if ftRows.Scan(&filename, &et) == nil {
			if t, err := time.Parse(output.DBTimeLayout, et); err == nil {
				approxTime[filename] = "~" + t.Local().Format("2006-01-02 15:04:05")
			}
		}
	}
	return approxTime
}

// fileIDHistoryGroupLimit caps how many distinct file_ids get a rendered
// history group, so a volume with a huge number of renamed/moved files
// doesn't blow up the report -- matches the spirit of
// artifactSectionPreviewLimit elsewhere in this file.
const fileIDHistoryGroupLimit = 200

// buildFileIDHistory finds fs_event file_ids that appear under more than one
// distinct path and builds one FileIDHistoryGroup per id -- a rename/move
// that a path-only view of fs_event can't show (see fsevents.go's file_id
// doc comment). Returns nil if this collection has no fs_event table or it
// has no file_id column (older FSEvents record format, or nothing parsed).
func buildFileIDHistory(db *sql.DB) []FileIDHistoryGroup {
	tables, err := output.TablesWithColumn(db, "file_id")
	if err != nil {
		return nil
	}
	hasFileID := false
	for _, t := range tables {
		if t == "fs_event" {
			hasFileID = true
		}
	}
	if !hasFileID {
		return nil
	}

	// Mirrors fsevents.go's writeFSEventContext: file_id isn't auto-indexed
	// (it's a dynamic Data column, not one of baseColumns), so a GROUP BY
	// over a real collection's fs_event table (can be hundreds of thousands
	// of rows) would otherwise be a full scan every time this runs.
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_fs_event_file_id ON "fs_event"(file_id)`) //nolint:errcheck

	approxTime := fsEventFileApproxTimes(db)

	idRows, err := db.Query(`SELECT file_id FROM "fs_event" WHERE file_id IS NOT NULL GROUP BY file_id HAVING COUNT(DISTINCT path) > 1 LIMIT ?`, fileIDHistoryGroupLimit)
	if err != nil {
		return nil
	}
	var fileIDs []int64
	for idRows.Next() {
		var id int64
		if idRows.Scan(&id) == nil {
			fileIDs = append(fileIDs, id)
		}
	}
	idRows.Close()

	var groups []FileIDHistoryGroup
	for _, fid := range fileIDs {
		// log_id is a volume-wide monotonically increasing sequence number
		// (unlike event_time, which fs_event never has), so it's the correct
		// chronological order across records even from different source files.
		rows, err := db.Query(`SELECT path, flags, source_file FROM "fs_event" WHERE file_id = ? ORDER BY log_id`, fid)
		if err != nil {
			continue
		}
		var entries []FileIDHistoryEntry
		for rows.Next() {
			var path, flags, sourceFile sql.NullString
			if rows.Scan(&path, &flags, &sourceFile) != nil {
				continue
			}
			entries = append(entries, FileIDHistoryEntry{
				Path:       path.String,
				EventTime:  approxTime[sourceFile.String],
				Flags:      flags.String,
				SourceFile: sourceFile.String,
				Renamed:    hasFlagToken(flags.String, "RenamedOrMoved"),
				Removed:    hasFlagToken(flags.String, "Removed"),
			})
		}
		rows.Close()

		// Split at every Removed event -- the id may be reused by an
		// unrelated later file, so entries after a delete start a fresh
		// group even though FileID is numerically the same.
		var chain []FileIDHistoryEntry
		flush := func() {
			distinct := map[string]bool{}
			for _, e := range chain {
				distinct[e.Path] = true
			}
			if len(distinct) > 1 {
				groups = append(groups, FileIDHistoryGroup{FileID: fid, Entries: chain})
			}
			chain = nil
		}
		for _, e := range entries {
			chain = append(chain, e)
			if e.Removed {
				flush()
			}
		}
		flush()
	}
	return groups
}

// hasFlagToken checks for an exact "|"-separated token within an
// fseFlagsString result (e.g. "Removed|File") -- a plain substring check
// would false-positive "Removed" against "LastHardLinkRemoved"/"XAttrRemoved".
func hasFlagToken(flags, token string) bool {
	for _, part := range strings.Split(flags, "|") {
		if part == token {
			return true
		}
	}
	return false
}

// hasAntiForensicTag must accept the bare "antiforensic" tag as well as the
// prefixed ones, because analysis.hasAFTag does and the two deciding
// differently is a silent trapdoor: a row this said no to got no evidence
// class and no anti-forensic badge, and is dropped from the findings
// outright. Two tunnelblick_vpn_config rows -- the VPN profile a machine was
// set up with -- once landed in exactly that gap.
func hasAntiForensicTag(tags []string) bool {
	for _, t := range tags {
		if t == "antiforensic" || strings.HasPrefix(t, "antiforensic:") {
			return true
		}
	}
	return false
}

// afTagToCategory classifies anti-forensic tags into 삭제/변조/은닉/검색/다운로드/실행/설치.
func afTagToCategory(tags []string) string {
	for _, t := range tags {
		switch t {
		// 삭제
		case "antiforensic:secure_delete",
			"antiforensic:history_clear",
			"antiforensic:history_deletion_inferred":
			return "삭제"
		// 변조
		case "antiforensic:log_disable",
			"antiforensic:time_change",
			"antiforensic:timestamp_backward_jump",
			"antiforensic:sip_disable",
			"antiforensic:sip_disabled",
			"antiforensic:gatekeeper_disable",
			"antiforensic:gatekeeper_disabled",
			"antiforensic:gatekeeper_bypass":
			return "변조"
		// 다운로드 / 그 주변. None of these map to 삭제·변조·은닉, so like
		// tool_downloaded they leave the row unhighlighted -- which is the
		// point: neither a page visit nor a path match is an act.
		case "antiforensic:tool_downloaded":
			return "다운로드"
		case "antiforensic:tool_download_page":
			return "방문"
		case "antiforensic:tool_name_in_path":
			return "흔적"
		// 실행 (TCC 권한 허가 = 실행 증거, knowledgec)
		case "antiforensic:tool_executed",
			"antiforensic:network_obfuscation":
			return "실행"
		}
		if strings.HasPrefix(t, "antiforensic:tool_tcc_granted") ||
			strings.HasPrefix(t, "antiforensic:tool_tcc_prompted") {
			return "실행"
		}
		if strings.HasPrefix(t, "antiforensic:tool_executed") {
			return "실행"
		}
		if strings.HasPrefix(t, "antiforensic:tool_daemon") {
			return "실행"
		}
		if strings.HasPrefix(t, "antiforensic:tool_btm") {
			return "실행"
		}
		if strings.HasPrefix(t, "antiforensic:tool_installed:secure") ||
			strings.HasPrefix(t, "antiforensic:tool_installed:privacy") {
			return "삭제"
		}
		if strings.HasPrefix(t, "antiforensic:tool_installed:network") ||
			strings.HasPrefix(t, "antiforensic:tool_installed:encryption") {
			return "은닉"
		}
		if strings.HasPrefix(t, "antiforensic:tool_installed") {
			return "설치"
		}
	}
	return "변조"
}

// afActionFromTags returns the action badge text (행위) for an AF finding.
// Tool-related tags return 설치/다운로드/실행; others fall back to the category.
func afActionFromTags(tags []string, category string) string {
	for _, t := range tags {
		switch {
		case strings.HasPrefix(t, "antiforensic:tool_installed"):
			return "설치"
		// 다운로드 means a record of the file arriving: a quarantine event, a
		// browser download entry, or an installer sitting in ~/Downloads.
		case t == "antiforensic:tool_downloaded":
			return "다운로드"
		// The download PAGE was open. Not the same claim -- and on the
		// verified collection this is the vpngate.net visit that anchored a
		// 56-second acquisition chain, so it is worth its own badge.
		case t == "antiforensic:tool_download_page":
			return "방문"
		// The tool's name appeared in a recently-used file's path, outside
		// ~/Downloads. A path match, like fs_event.
		case t == "antiforensic:tool_name_in_path":
			return "흔적"
		// 실행 covers records that show the tool RAN: knowledgeC app_usage,
		// Tunnelblick's own launch/quit events, and a TCC row for a service
		// only the app itself can request -- asking requires running.
		case strings.HasPrefix(t, "antiforensic:tool_executed"),
			strings.HasPrefix(t, "antiforensic:tool_tcc_prompted"):
			return "실행"
		// A permission the user could have granted from System Settings
		// without ever launching the app (Full Disk Access and the other
		// drag-in panes). The row's existence proves the decision, not a run.
		case strings.HasPrefix(t, "antiforensic:tool_tcc_granted"):
			return "권한"
		// Set up to be launched. Whether it ever was is a different record.
		case strings.HasPrefix(t, "antiforensic:tool_btm"),
			strings.HasPrefix(t, "antiforensic:tool_daemon"):
			return "등록"
		// One of the tool's own files on disk (preferences plist, profile,
		// log file) -- its existence, size and mtime.
		case strings.HasPrefix(t, "antiforensic:tool_file"):
			return "파일"
		// A VPN profile the machine was set up with. Configured, not run --
		// the profile existing says nothing about a connection being made.
		case strings.HasPrefix(t, "antiforensic:tool_configured"):
			return "설정"
		// fs_event is a path match and nothing more. It used to carry
		// antiforensic:tool_executed and so displayed as 실행 -- 1,233 rows
		// asserting a tool ran because its name appeared in a path. The tag
		// is gone (see fsevents.go); this labels what the record actually is.
		case strings.HasPrefix(t, "antiforensic:tool_fsevent"):
			return "흔적"
		}
	}
	return category
}

// afToolTypeLabel maps an af_tool_category to a label used in the findings table.
func afToolTypeLabel(category string) string {
	switch category {
	case "secure_delete":
		return "삭제 도구"
	case "privacy_cleaner":
		return "삭제 도구"
	case "network_obfuscation":
		return "익명화 도구"
	case "encryption_hiding":
		return "은닉 도구"
	case "antiforensic_guard":
		return "안티포렌식"
	case "data_manipulation":
		return "변조 도구"
	}
	return ""
}

// afToolCategoryLabel maps an af_tool_category to a short Korean label for the tool summary table.
func afToolCategoryLabel(category string) string {
	switch category {
	case "secure_delete":
		return "삭제"
	case "privacy_cleaner":
		return "삭제"
	case "network_obfuscation":
		return "익명화"
	case "encryption_hiding":
		return "은닉"
	case "antiforensic_guard":
		return "안티포렌식"
	case "data_manipulation":
		return "변조"
	}
	return category
}

// resolveEventTime returns the artifact's best-known real-world event time.
// The second return value is false when no genuine time could be found in
// EventTime or any of the type-specific/generic Data fields -- callers must
// not fall back to the collection/parse timestamp in that case. A row with
// an unknown event time rendered as "just happened" is a specific, false
// claim (this install_log continuation line has no timestamp of its own,
// but showing it as parsed-a-moment-ago made an entire burst of lines look
// like they all just occurred), not merely an absent one.
func resolveEventTime(a models.Artifact) (time.Time, bool) {
	if a.EventTime != nil {
		return *a.EventTime, true
	}
	// Use artifact-type specific fields before generic ones
	var typeSpecific []string
	switch a.ArtifactType {
	case "system_application", "user_application":
		typeSpecific = []string{"install_time"}
	case "recent_file":
		typeSpecific = []string{"date_added"}
	case "app_usage":
		typeSpecific = []string{"start_time"}
	}
	// "timestamp"/"event_time" (not "_field"-suffixed) can never appear here:
	// dataColumnName (sqlite.go) renames any Data key that collides with a
	// base column by appending "_field" before it's ever written, so a
	// parser that names its own field literally "timestamp" -- e.g.
	// quarantine.go before its EventTime fix -- ends up stored as
	// "timestamp_field", not "timestamp". Checking the un-suffixed name here
	// would silently never match.
	timeFields := append(typeSpecific, "visit_time", "last_visit_time", "mod_time", "timestamp_field", "event_time_field", "last_modified")
	for _, field := range timeFields {
		if v, ok := a.Data[field]; ok {
			if s, ok := v.(string); ok {
				for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.000Z", "2006-01-02 15:04:05"} {
					if t, err := time.Parse(layout, s); err == nil {
						return t, true
					}
				}
			}
		}
	}
	return time.Time{}, false
}

// artifactSectionPreviewLimit matches the LIMIT 200 per-type convention this
// file already used (the old buildNetwork/buildFindings-adjacent sections)
// for static previews; artifacts.db and the DB Explorer always have every
// row for every type regardless of this cap.
const artifactSectionPreviewLimit = 200

// buildArtifactTypeSections builds one section per artifact_type table that
// actually exists in artifacts.db (output.ListArtifactTypes reads this
// straight off sqlite_master, so it can never drift out of sync with what
// parsers actually produced). Each row's real-world time comes from
// resolveEventTime -- "시각 불명" rather than a fabricated one when
// unknown -- and its columns are the union of that type's Data keys across
// the previewed rows, since every artifact_type has different fields and
// there is no fixed schema to hardcode here.
// pcInfoArtifactTypes are the tables already summarized in the PC 정보 box
// (see buildPCStatus) -- excluded here so they don't also get a duplicate
// standalone section/nav entry under Artifacts.
var pcInfoArtifactTypes = map[string]bool{
	"system_info":       true,
	"gatekeeper_status": true,
	"sip_status":        true,
	"firewall_status":   true,
	"filevault_status":  true,
	"xprotect_version":  true,
	"apfs_encryption":   true,

	"spotlight_index_status": true,
}

// networkInfoArtifactTypes/browserInfoArtifactTypes/sshInfoArtifactTypes are
// the tables shown in full inside their respective box (see
// buildNetworkSections and buildFixedTypeSections) -- derived from the same
// order slice used to build that box, so the exclusion list can never drift
// out of sync with what's actually rendered there. Excluded here for the
// same reason as pcInfoArtifactTypes, so nothing is duplicated between those
// boxes and the Artifacts menu.
var networkInfoArtifactTypes = toSet(networkSectionOrder)
var browserInfoArtifactTypes = toSet(browserSectionOrder)
var sshInfoArtifactTypes = toSet(sshSectionOrder)

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

// userArtifactTypes are leftover Artifacts-menu types verified -- by reading
// the parser's actual collection path, not by name -- to be scoped to one
// macOS account's home directory (built via userPath, e.g. ~/Library/...)
// and never system-wide.
var userArtifactTypes = map[string]bool{
	"address_book_contact":                 true,
	"af_tool_config":                       true,
	"daemon_container":                     true,
	"text_replacement":                     true,
	"mail_message":                         true,
	"mail_message_body":                    true,
	"mail_parse_summary":                   true,
	"quarantine_event":                     true,
	"quarantine_parse_summary":             true,
	"shared_file_list_item":                true,
	"spelling_dictionary_word":             true,
	"spotlight_indexed_app":                true,
	"stocks_cache_row":                     true,
	"user_preference_domain":               true,
	"keychain_decrypted_generic_password":  true,
	"keychain_decrypted_internet_password": true,
	"keychain_decrypted_private_key":       true,
	"keychain_decrypted_certificate":       true,
	"keychain_decrypt_summary":             true,
	"bash_history":                         true,
	"zsh_history":                          true,
	"zsh_rc":                               true,
	"user_launch_agent":                    true, // launch_agents.go walks every /Users/<name>/Library/LaunchAgents it finds
}

// mixedScopeArtifactTypes are leftover Artifacts-menu types shown in the 통합
// group instead of 유저/시스템, for two distinct verified reasons:
//
//   - tcc_permission, app_usage, and keychain_generic_password/
//     keychain_internet_password/keychain_certificate each have two call
//     sites writing the same artifact_type -- one userPath-based, one a
//     fixed system path (tcc.go, knowledgec.go, keychains.go's shared
//     walkKeychainDBs) -- so a single table genuinely holds both user- and
//     system-scoped rows.
//   - recent_file, user_crontab, user_crash_report, env_variable, and
//     env_variable_suspicious are backed by live commands
//     (configs/live_commands.json) that either use "~" or read the running
//     process's own environment, both of which resolve to whichever account
//     the collector process itself runs as, not a specific target account
//     via userPath -- this project's own code has no way to confirm whether
//     that ends up being the investigated user's data or not. login_item_btm
//     is grouped here for the same "can't confirm from the code" reason,
//     even though its command (sfltool dumpbtm) doesn't use "~".
//   - system_application is live_apps.go's catch-all for every app
//     system_profiler reports that ISN'T at /Applications/ -- which can be
//     /System/Applications (system), ~/Applications (user), or anywhere
//     else a .app bundle sits, so it's genuinely mixed the same way the
//     types above are. (user_application, confusingly, is the OPPOSITE: it's
//     apps found AT /Applications/, macOS's shared system-wide folder --
//     that one is real system-wide data despite its name, so it's correctly
//     left to default to 시스템 below rather than added here.)
var mixedScopeArtifactTypes = map[string]bool{
	"tcc_permission":             true,
	"app_usage":                  true,
	"keychain_generic_password":  true,
	"keychain_internet_password": true,
	"keychain_certificate":       true,
	"recent_file":                true,
	"user_crontab":               true,
	"login_item_btm":             true,
	"user_crash_report":          true,
	"env_variable":               true,
	"env_variable_suspicious":    true,
	"system_application":         true,
}

// classifyArtifactScope buckets a leftover Artifacts-menu type into 유저,
// 시스템, or 통합 (see mixedScopeArtifactTypes' doc comment). Every type not
// explicitly listed in userArtifactTypes/mixedScopeArtifactTypes defaults to
// 시스템 -- every such type in this codebase's current parser set has been
// verified as system-wide (fixed /Library, /private, /System path, or a
// system-wide live command); a newly added parser's artifact_type would need
// adding to one of the two sets above, or it silently defaults to 시스템.
func classifyArtifactScope(t string) string {
	switch {
	case mixedScopeArtifactTypes[t]:
		return "통합"
	case userArtifactTypes[t]:
		return "유저"
	default:
		return "시스템"
	}
}

// diagnosticArtifactTypes record how this tool itself behaved during the
// run -- which parsers ran and what they yielded, which live commands
// succeeded, what each stream filter excluded -- rather than anything found
// on the examined Mac. They belong with Collector Stats under Appendix, not
// mixed in among the evidence tables in 시스템 아티팩트, where an examiner
// browsing artifacts has to step over them.
//
// Inventories like fsevents_file/var_log_file/photos_library_file are NOT
// here: those describe collected evidence (fsevents_file's per-container
// birth time is what the FS Event 시각(추정) column is derived from), so
// they stay with the artifacts.
var diagnosticArtifactTypes = map[string]bool{
	"parse_summary":             true,
	"parser_run":                true,
	"live_command":              true,
	"unified_log_parse_summary": true,
	"fsevents_parse_summary":    true,
	"mail_parse_summary":        true,
	"quarantine_parse_summary":  true,
	"keychain_decrypt_summary":  true,
}

// buildDiagnosticSections builds the Appendix's 진단 box: one table per
// diagnosticArtifactTypes entry actually present in artifacts.db.
func buildDiagnosticSections(db *sql.DB) []ArtifactTypeSection {
	types, err := output.ListArtifactTypes(db)
	if err != nil {
		return nil
	}
	counts, _ := output.TableCounts(db)

	var sections []ArtifactTypeSection
	for _, t := range types {
		if !diagnosticArtifactTypes[t] {
			continue
		}
		if s, ok := buildOneArtifactTypeSection(db, t, counts); ok {
			sections = append(sections, s)
		}
	}
	sort.Slice(sections, func(i, j int) bool { return sections[i].ArtifactType < sections[j].ArtifactType })
	return sections
}

func buildArtifactTypeSections(db *sql.DB) (user, system, mixed []ArtifactTypeSection) {
	types, err := output.ListArtifactTypes(db)
	if err != nil {
		return nil, nil, nil
	}
	counts, _ := output.TableCounts(db)

	for _, t := range types {
		if pcInfoArtifactTypes[t] || networkInfoArtifactTypes[t] || browserInfoArtifactTypes[t] || sshInfoArtifactTypes[t] || isLogArtifactType(t) || diagnosticArtifactTypes[t] || icloudInfoArtifactTypes[t] {
			continue
		}
		s, ok := buildOneArtifactTypeSection(db, t, counts)
		if !ok {
			continue
		}
		switch classifyArtifactScope(t) {
		case "유저":
			user = append(user, s)
		case "통합":
			mixed = append(mixed, s)
		default:
			system = append(system, s)
		}
	}
	sort.Slice(user, func(i, j int) bool { return user[i].ArtifactType < user[j].ArtifactType })
	sort.Slice(system, func(i, j int) bool { return system[i].ArtifactType < system[j].ArtifactType })
	sort.Slice(mixed, func(i, j int) bool { return mixed[i].ArtifactType < mixed[j].ArtifactType })
	return user, system, mixed
}

// buildOneArtifactTypeSection builds the preview table (columns + up to
// artifactSectionPreviewLimit rows) for a single artifact_type table --
// shared by buildArtifactTypeSections (the generic Artifacts menu) and
// buildNetworkSections (the 네트워크 정보 box), so both render identically.
func buildOneArtifactTypeSection(db *sql.DB, t string, counts map[string]int) (ArtifactTypeSection, bool) {
	artifacts, _ := output.QueryType(db, t, "ORDER BY id DESC LIMIT ?", artifactSectionPreviewLimit)
	if len(artifacts) == 0 {
		return ArtifactTypeSection{}, false
	}

	var cols []string
	if fixed, ok := fixedColumnOrder[t]; ok {
		cols = fixed
	} else {
		seen := map[string]bool{}
		for _, a := range artifacts {
			for k := range a.Data {
				if !seen[k] {
					seen[k] = true
					cols = append(cols, k)
				}
			}
		}
		sort.Strings(cols)
	}

	rows := make([]ArtifactTypeRow, len(artifacts))
	for i, a := range artifacts {
		et, ok := resolveEventTime(a)
		eventTimeStr := "시각 불명"
		if ok {
			eventTimeStr = et.Local().Format("2006-01-02 15:04:05")
		}
		values := make(map[string]string, len(cols))
		for _, c := range cols {
			if v, ok := a.Data[c]; ok && v != nil {
				values[c] = safeText(fmt.Sprintf("%v", v))
			}
		}
		link, renderable, ext := "", false, ""
		if mediaLinkArtifactTypes[t] {
			link = mediaFileLink(values["path"])
			if link != "" {
				ext = strings.ToLower(filepath.Ext(values["path"]))
				renderable = browserRenderableImageExts[ext]
				if ext == "" {
					ext = "(확장자 없음)"
				}
			}
		}
		rows[i] = ArtifactTypeRow{
			EventTime:  eventTimeStr,
			Values:     values,
			Link:       link,
			Renderable: renderable,
			LinkExt:    ext,
		}
	}

	return ArtifactTypeSection{
		ArtifactType: t,
		RowCount:     counts[t],
		Truncated:    counts[t] > len(artifacts),
		Note:         artifactTypeNotes[t],
		Columns:      cols,
		Rows:         rows,
	}, true
}

func buildCollectorStats(db *sql.DB, results []models.CollectionResult) []CollectorStat {
	if len(results) > 0 {
		stats := make([]CollectorStat, 0, len(results))
		for _, r := range results {
			stats = append(stats, CollectorStat{
				ID:       r.CollectorID,
				Count:    len(r.Artifacts),
				Duration: r.Duration.Round(time.Millisecond).String(),
				Success:  r.Error == nil,
			})
		}
		return stats
	}

	// Reconstruct from the DB when no runtime results are available (e.g.
	// report-from-DB mode): one GROUP BY per artifact_type table, merged
	// across tables -- there's no single table left to run one aggregate
	// query against.
	counts, err := output.CollectorCounts(db)
	if err != nil {
		return nil
	}
	stats := make([]CollectorStat, 0, len(counts))
	for id, cnt := range counts {
		stats = append(stats, CollectorStat{ID: id, Count: cnt, Duration: "—", Success: true})
	}
	return stats
}

func getStr(d map[string]interface{}, key string) string {
	if v, ok := d[key]; ok {
		return safeText(fmt.Sprintf("%v", v))
	}
	return ""
}

// safeText makes a collected string safe to put in an HTML file without
// altering what was collected.
//
// Evidence is not always valid UTF-8. A real ~/.zsh_history held 24 commands
// whose Gmail mailbox paths carried raw non-UTF-8 bytes, and the parser
// preserves them byte for byte -- which is right, and which also put an
// invalid byte sequence into report.html, breaking any tool that reads the
// report as text and rendering as garbage for anyone who opens it.
//
// The substitution happens HERE, at the display boundary, and nowhere else:
// artifacts.db keeps the original bytes, so the record stays faithful and the
// report stays readable. U+FFFD is the standard marker for exactly this, so a
// reader can see that a byte was unrepresentable rather than silently absent.
func safeText(s string) string {
	return strings.ToValidUTF8(s, "\uFFFD")
}

// FormatRawJSON returns a pretty-printed JSON representation of artifacts (limited)
func FormatRawJSON(artifacts []models.Artifact) string {
	// Limit to first 50 artifacts for display
	limit := artifacts
	if len(limit) > 50 {
		limit = limit[:50]
	}

	data, err := json.MarshalIndent(limit, "", "  ")
	if err != nil {
		return "Error formatting JSON"
	}

	result := string(data)
	// Escape HTML
	result = strings.ReplaceAll(result, "<", "&lt;")
	result = strings.ReplaceAll(result, ">", "&gt;")
	return result
}
