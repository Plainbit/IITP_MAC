package parsers

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/analysis"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
)

// fsEventTypeValues and fsEventFlagValues are the FSEvents item-type and
// event-flag bit values. Apple's own published enum
// (developer.apple.com/.../FSEvents_Ref) does NOT match what's actually on
// disk -- this is a known, documented discrepancy (see Nicole Ibrahim's
// OSDFCon 2017 talk, and dlcowen/FSEventsParser). These values are taken
// from the verified, widely-used mac_apt parser
// (github.com/ydkhatri/mac_apt/blob/master/plugins/fsevents.py), not
// re-derived here.
var fsEventTypeValues = map[uint32]string{
	0x00800000: "File",
	0x01000000: "Folder",
	0x00100000: "HardLink",
	0x00400000: "SymbolicLink",
}

var fsEventFlagValues = map[uint32]string{
	0x00000001: "Created",
	0x00000002: "Removed",
	0x00000004: "InodeMetaMod",
	0x00000008: "RenamedOrMoved",
	0x00000010: "Modified",
	0x00000020: "Exchange",
	0x00000040: "FinderInfoMod",
	0x00000080: "FolderCreated",
	0x00000100: "PermissionChange",
	0x00000200: "XAttrModified",
	0x00000400: "XAttrRemoved",
	0x00001000: "DocumentRevision",
	0x00004000: "ItemCloned",
	0x00080000: "LastHardLinkRemoved",
	0x02000000: "Mount",
	0x04000000: "Unmount",
	0x20000000: "EndOfTransaction",
}

// fseFlagOrder is the item type, then each flag, in ascending bit order.
//
// fseFlagsString ranged over the maps above, and Go randomises map order on
// every range, so one flag set came out in different orders on different
// rows of the same database -- "File|Created|Modified" next to
// "File|Modified|Created". DISTINCT, GROUP BY and the report's evidence
// cells then treated one combination as several; two analyses of the same
// collection differed on 85,009 fs_event_context rows for this alone.
var fseFlagOrder = func() []fseBit {
	var out []fseBit
	for _, m := range []map[uint32]string{fsEventTypeValues, fsEventFlagValues} {
		start := len(out)
		for bit, name := range m {
			out = append(out, fseBit{bit, name})
		}
		group := out[start:]
		sort.Slice(group, func(i, j int) bool { return group[i].bit < group[j].bit })
	}
	return out
}()

type fseBit struct {
	bit  uint32
	name string
}

type fsEventRecord struct {
	Path      string
	LogID     uint64
	Flags     uint32
	FileID    int64
	HasFileID bool
}

// pastCollectionDirRe matches this tool's own collection output directory
// naming convention -- "<hostname>-YYYYMMDD-HHMMSS/files/..." -- wherever it
// happens to sit (a configured output folder, .Trash after being deleted,
// the Desktop, nested inside an even older collection's own output, etc.),
// rather than assuming one specific parent folder name.
var pastCollectionDirRe = regexp.MustCompile(`-\d{8}-\d{6}/files/`)

// fromPastCollection reports whether a record's path runs through this
// tool's own earlier output.
//
// This is the only path filter left. It used to sit in front of a
// thirteen-prefix allow-list, and the allow-list was the mistake: measured
// against the test Mac's own .fseventsd it discarded 1,735,701 records, and
// 1,761 of those matched an anti-forensic tool name -- against 3,068 kept,
// so most of what the tool exists to find was being dropped before anything
// looked at it. What it hid was not noise: /Library/Application Support/
// Tunnelblick (the system-wide install, 1,410 records), temporary staging
// under /private/var/folders, /private/var/log/Tunnelblick/tunnelblickd.log,
// the live /private/var/run daemon socket, a /private/var/db/oah Rosetta
// cache entry proving the binary ran, and OnyX.app and Permanent Eraser
// 2.app under "Previous System", which is the only record left that those
// two were on the machine before its OS upgrade. An allow-list is the wrong
// shape for a tool whose job is to show what is on the disk: it fails
// closed on everything nobody thought of.
//
// Excluding past output stays, and for the opposite reason: it is
// measured to add nothing. A machine collected with this tool before
// accumulates copies of whatever it found, each copy under a "Users/" path
// and so itself a match. On a real collection that produced 15,773
// fs_event keyword matches, every one of them through a nested copy of
// earlier output and none a distinct real event -- re-running the match
// with this exclusion alone dropped it to 0. A machine actually under
// investigation has no prior output of ours sitting on it.
func fromPastCollection(path string) bool {
	return pastCollectionDirRe.MatchString(strings.TrimPrefix(path, "/"))
}

func fseFlagsString(flags uint32) string {
	var parts []string
	for _, b := range fseFlagOrder {
		if flags&b.bit != 0 {
			parts = append(parts, b.name)
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%08x", flags)
	}
	return strings.Join(parts, "|")
}

// OnFSEventProgress, when set by report_cmd.go/app.go, is called with a
// short human-readable message periodically during StreamFSEvents -- see
// parsers.OnParserStart/analysis.OnProgress for the same pattern elsewhere.
var OnFSEventProgress func(message string)

type fsEventFileInfo struct {
	name  string
	birth time.Time
}

type fsEventTrigger struct {
	sourceFile string
	path       string
	afToolName string
}

// afFSEventClass is the evidence class every fs_event keyword hit gets: a
// path match says a tool's name appeared in a path, not that it ran.
const afFSEventClass = "filesystem_trace"

// fsEventBatchSize bounds how many artifacts StreamFSEvents holds in memory
// at once before flushing to SQLite.
const fsEventBatchSize = 5000

// StreamFSEvents parses every .fseventsd container file and writes
// fs_event/fsevents_file/fsevents_parse_summary/fs_event_context rows
// straight to SQLite as it goes, instead of returning them as one big slice
// like every other parser (see ParseAll). fs_event alone can run into the
// millions of rows on a real collection (heavy disk activity -- e.g.
// building a macOS installer image -- floods the fsevents journal); holding
// that many models.Artifact values in memory through parsing, then
// analysis.RunAll, then the final SQLite write, was the direct cause of a
// real OOM kill on a large collection. This is called separately from
// ParseAll/analysis.RunAll -- report_cmd.go/app.go call it after the main
// parse+analyze+write pipeline, once the SQLite writer already exists.
//
// The AF keyword match (analysis.MatchFSEventPath) that analyzeOne's old
// "fs_event" case used to run in memory is applied inline per record here
// instead. The neighbor-file context expansion (writeFSEventContext, below)
// that the old detectFSEventContext pass did over an in-memory
// recordsByFile map covering every fs_event row is done via a targeted DB
// query per neighbor file instead -- only that one file's rows are ever in
// memory at a time, not the whole dataset.
func StreamFSEvents(collectionDir string, writer *output.SQLiteWriter) (err error) {
	// Same reasoning as parsers.runParser: this decodes attacker-influenced
	// binary containers with manual offset math, and it runs after
	// artifacts.db already holds every other parser's output. A panic here
	// must not discard that -- it's recorded and returned as an ordinary
	// error so the caller can carry on to the report.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("fsevents 파싱이 panic으로 중단됨: %v\n%s", r, debug.Stack())
		}
	}()

	// The examined Mac's name, not this machine's -- see CollectedHostname.
	hostname := CollectedHostname(collectionDir)
	filesDir := filepath.Join(collectionDir, "files")
	fseDir := filepath.Join(filesDir, "System", "Volumes", "Data", ".fseventsd")
	entries, err := os.ReadDir(fseDir)
	if err != nil {
		return nil
	}

	manifest := loadFileManifest(filesDir)

	var files []fsEventFileInfo
	var triggers []fsEventTrigger

	filesAttempted := 0
	filesFailed := 0
	failureSamples := make(map[string]int) // error message -> count, so an
	// unexpected format shows up as data instead of a silent zero.
	totalRecordsBeforeFilter := 0
	totalRecordsAfterFilter := 0

	var batch []models.Artifact
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := writer.WriteMany(batch); err != nil {
			return err
		}
		batch = batch[:0]
		return nil
	}

	for idx, e := range entries {
		if e.IsDir() || e.Name() == "fseventsd-uuid" {
			continue
		}
		path := filepath.Join(fseDir, e.Name())
		filesAttempted++
		records, err := parseFSEventsFile(path)
		if err != nil {
			filesFailed++
			if len(failureSamples) < 20 {
				failureSamples[err.Error()]++
			}
			continue
		}
		totalRecordsBeforeFilter += len(records)

		// The container file's own real creation time -- via the manifest,
		// never a re-stat of the copy (filecopy.CopyOne's os.Create gives the
		// copy a fresh mtime at collection time, same reason install_log.go's
		// baseYear uses fileTimes instead of os.Stat directly). Real, not
		// fabricated, but only an approximation of when the file's own
		// records happened -- kept on its own "fsevents_file" artifact
		// rather than smeared onto every fs_event record, so it's never
		// confused with a genuine per-record timestamp (fs_event has none).
		var birthTime time.Time
		var haveBirthTime bool
		if info, statErr := os.Stat(path); statErr == nil {
			_, birthTime = fileTimes(manifest, filesDir, path, info)
			haveBirthTime = true
		}
		if haveBirthTime {
			files = append(files, fsEventFileInfo{name: e.Name(), birth: birthTime})
		}

		kept := 0
		for _, rec := range records {
			if fromPastCollection(rec.Path) {
				continue
			}
			kept++
			recPath := "/" + strings.TrimPrefix(rec.Path, "/")
			data := map[string]interface{}{
				"path":        recPath,
				"flags":       fseFlagsString(rec.Flags),
				"log_id":      rec.LogID,
				"source_file": e.Name(),
			}
			if rec.HasFileID {
				data["file_id"] = rec.FileID
			}

			art := models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "fsevents",
				ArtifactType: "fs_event",
				Hostname:     hostname,
				Data:         data,
				Metadata: models.ArtifactMetadata{
					Success:     true,
					SourcePath:  path,
					CollectedAt: nowStr(),
				},
			}

			if toolName, category, ok := analysis.MatchFSEventPath(recPath); ok {
				// A path match is a filesystem trace and nothing more: this
				// record says a name appeared in a path, not that anything
				// ran.
				art.Tags = []string{
					fmt.Sprintf("antiforensic:tool_fsevent:%s", category),
					"antiforensic",
				}
				// Recorded here too, not just by the analyzer's classification pass:
				// these rows never reach that pass, and without it the column
				// was null on 1,288 of the 1,502 anti-forensic rows in a real
				// collection -- the majority -- so any query grouping by
				// evidence class silently missed most of the data.
				art.Data["af_evidence_class"] = afFSEventClass
				art.Data["af_tool_name"] = toolName
				art.Data["af_tool_category"] = category
				triggers = append(triggers, fsEventTrigger{sourceFile: e.Name(), path: recPath, afToolName: toolName})
			}

			batch = append(batch, art)
			if len(batch) >= fsEventBatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		totalRecordsAfterFilter += kept

		fileArtifact := models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "fsevents",
			ArtifactType: "fsevents_file",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"filename":                 e.Name(),
				"record_count":             len(records),
				"kept_record_count":       kept,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		}
		if haveBirthTime {
			fileArtifact.EventTime = &birthTime
		}
		batch = append(batch, fileArtifact)
		if len(batch) >= fsEventBatchSize {
			if err := flush(); err != nil {
				return err
			}
		}

		if OnFSEventProgress != nil && (idx+1)%500 == 0 {
			OnFSEventProgress(fmt.Sprintf("fseventsd 파싱: %d / %d 파일 (지금까지 %d건)", idx+1, len(entries), totalRecordsAfterFilter))
		}
	}

	if err := flush(); err != nil {
		return err
	}

	// A diagnostic summary is always emitted, not just on total failure --
	// so it's visible whether files parsed but every record got filtered
	// out, vs files never parsed at all (wrong container format for this
	// macOS version), instead of both cases looking identical as a silent
	// zero. The two record counts now differ by exactly one thing, named
	// in path_filter so the gap cannot be read as something else.
	if err := writer.Write(models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "fsevents",
		ArtifactType: "fsevents_parse_summary",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"files_attempted":            filesAttempted,
			"files_failed_to_parse":      filesFailed,
			"records_before_path_filter": totalRecordsBeforeFilter,
			"records_after_path_filter":  totalRecordsAfterFilter,
			"path_filter":                "이 도구의 과거 수집 산출물 경로만 제외했습니다. 그 밖의 경로는 거르지 않습니다.",
			"failure_reasons_sample":     failureSamples,
		},
		Metadata: models.ArtifactMetadata{Success: true, SourcePath: fseDir, CollectedAt: nowStr()},
	}); err != nil {
		return err
	}

	if OnFSEventProgress != nil {
		OnFSEventProgress(fmt.Sprintf("FSEvents 컨텍스트 확장: %d건 매칭됨", len(triggers)))
	}
	return writeFSEventContext(writer, hostname, files, triggers)
}

// writeFSEventContext pulls in the events from the fseventsd container files
// whose real creation time (fsEventFileInfo.birth) is nearest to each
// trigger's own file -- up to 2 files before and 2 after -- as new
// fs_event_context rows, so an analyst reviewing a keyword hit can see what
// else happened in the surrounding time window without hand-correlating
// dozens of fseventsd files. Same ±2-nearest-by-time algorithm the old
// in-memory detectFSEventContext used; the difference is that only one
// neighbor file's rows are ever queried/held in memory at a time (via
// output.QueryType), never the whole fs_event table.
func writeFSEventContext(writer *output.SQLiteWriter, hostname string, files []fsEventFileInfo, triggers []fsEventTrigger) error {
	if len(files) == 0 || len(triggers) == 0 {
		return nil
	}
	sort.Slice(files, func(i, j int) bool { return files[i].birth.Before(files[j].birth) })
	rankOf := make(map[string]int, len(files))
	for idx, f := range files {
		rankOf[f.name] = idx
	}

	db := writer.DB()

	// Every query below filters fs_event by source_file. Without an index,
	// each one is a full table scan -- fine at hundreds of triggers, but
	// fs_event itself is exactly the artifact type that can run into the
	// millions of rows, and a real collection has produced tens of thousands
	// of triggers before. That's this loop doing tens of thousands of full
	// scans over a multi-million-row table -- the actual cause of a run that
	// looked stuck for minutes with no progress after this point.
	//
	// Building this index over a multi-million-row fs_event table is itself
	// a real, one-time cost that can take a couple of minutes -- reported
	// explicitly so it isn't silently indistinguishable from the loop below
	// being stuck, since the per-1000-trigger progress message can't fire
	// until the index (and thus every query in the loop) is already fast.
	if OnFSEventProgress != nil {
		OnFSEventProgress("FSEvents 컨텍스트 확장: source_file 인덱스 생성 중...")
	}
	db.Exec(`CREATE INDEX IF NOT EXISTS idx_fs_event_source_file ON "fs_event"(source_file)`) //nolint:errcheck

	// One shared buffer flushed every fsEventBatchSize rows -- NOT a
	// WriteMany call per (trigger, neighbor) pair. SQLite commits fsync by
	// default, so with tens of thousands of triggers × up to 4 neighbors
	// each, a transaction per pair meant tens of thousands of individual
	// fsync'd commits -- the actual cause of a run that had barely
	// progressed after 20+ minutes, even with the index above already in
	// place (the index made each SELECT fast; it did nothing for the
	// per-pair INSERT transaction overhead, which was the real cost here).
	var batch []models.Artifact
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := writer.WriteMany(batch); err != nil {
			return err
		}
		batch = batch[:0]
		return nil
	}

	// Group triggers by source_file: a neighbor file's ±2 window only
	// depends on rankOf[trig.sourceFile], so every trigger that shares a
	// source file has an IDENTICAL neighbor set. Expanding it once per
	// unique source file -- not once per individual trigger hit -- avoids
	// redundant duplicate work. Confirmed on a real collection: 1,233
	// individual trigger hits spanned only 8 distinct source files (the
	// worst one alone had 644 hits), so the old per-trigger loop was
	// recomputing and rewriting the same neighbor files' full content up to
	// 644 times over for that one source file -- the actual cause of a
	// fs_event_context table with over 7 million rows.
	type sourceGroup struct {
		afTools []string // distinct af_tool_name values seen at this source file
		paths   []string // distinct trigger paths (capped), for reference
		hits    int
	}
	groups := make(map[string]*sourceGroup)
	var groupOrder []string
	for _, trig := range triggers {
		g, ok := groups[trig.sourceFile]
		if !ok {
			g = &sourceGroup{}
			groups[trig.sourceFile] = g
			groupOrder = append(groupOrder, trig.sourceFile)
		}
		g.hits++
		if !containsString(g.afTools, trig.afToolName) {
			g.afTools = append(g.afTools, trig.afToolName)
		}
		if len(g.paths) < fsEventContextPathSample && !containsString(g.paths, trig.path) {
			g.paths = append(g.paths, trig.path)
		}
	}

	for gi, sourceFile := range groupOrder {
		if OnFSEventProgress != nil && (gi+1)%1000 == 0 {
			OnFSEventProgress(fmt.Sprintf("FSEvents 컨텍스트 확장: %d / %d개 소스 파일 처리", gi+1, len(groupOrder)))
		}
		rank, ok := rankOf[sourceFile]
		if !ok {
			continue
		}
		g := groups[sourceFile]
		sort.Strings(g.afTools)

		var neighbors []string
		for d := 1; d <= 2; d++ {
			if rank-d >= 0 {
				neighbors = append(neighbors, files[rank-d].name)
			}
			if rank+d < len(files) {
				neighbors = append(neighbors, files[rank+d].name)
			}
		}

		seen := map[string]bool{}
		for _, nf := range neighbors {
			if seen[nf] {
				continue
			}
			seen[nf] = true

			// The neighbour container file's own creation time. It says
			// when the OS flushed that file to disk, not when any record
			// inside it happened, so it is carried as its own named field
			// and never as the row's EventTime -- the same call fs_event
			// already makes above. Handing it over as an event time put
			// 124,475 context rows on 66 distinct timestamps, 8,072 of
			// them sharing one, which reads as "these all happened at
			// once" when it only means "these were written out together".
			var containerWritten string
			if idx, ok := rankOf[nf]; ok {
				containerWritten = files[idx].birth.Format(time.RFC3339)
			}

			records, err := output.QueryType(db, "fs_event", "WHERE source_file = ?", nf)
			if err != nil {
				return err
			}

			for _, rec := range records {
				data := map[string]interface{}{
					"path":                rec.Data["path"],
					"flags":               rec.Data["flags"],
					"log_id":              rec.Data["log_id"],
					"source_file":         nf,
					"trigger_source_file": sourceFile,
					"trigger_af_tools":    strings.Join(g.afTools, ", "),
					"trigger_hit_count":   g.hits,
					"trigger_paths":       strings.Join(g.paths, "; "),
					"container_written":   containerWritten,
				}
				if fid, ok := rec.Data["file_id"]; ok {
					data["file_id"] = fid
				}
				// Metadata as on every other row here. Without it all of
				// these rows were stored success=0 -- 262,211 of them on a
				// real collection -- so a search for failed rows found them
				// and nothing else.
				batch = append(batch, models.Artifact{
					Timestamp:    time.Now(),
					CollectorID:  "fsevents",
					ArtifactType: "fs_event_context",
					Hostname:     hostname,
					Data:         data,
					Metadata: models.ArtifactMetadata{
						Success:     true,
						SourcePath:  rec.Metadata.SourcePath,
						CollectedAt: nowStr(),
					},
				})
			}
			if len(batch) >= fsEventBatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	return flush()
}

// fsEventContextPathSample caps how many distinct trigger paths get listed
// per source-file group in fs_event_context's trigger_paths field -- a
// reference sample, not an exhaustive list, since a single source file can
// have hundreds of trigger hits.
const fsEventContextPathSample = 10

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// readFSEventCString reads a null-terminated string starting at pos, and
// returns the string plus the position right after the terminator (or after
// the last byte, if unterminated at buffer end).
func readFSEventCString(data []byte, pos int) (string, int) {
	end := bytes.IndexByte(data[pos:], 0x00)
	if end < 0 {
		return string(data[pos:]), len(data)
	}
	return string(data[pos : pos+end]), pos + end + 1
}

// parseFSEventsFile reads a single .fseventsd binary file and returns all
// records. The file is gzip-compressed; Go's gzip.Reader transparently
// concatenates multiple gzip members if present (matching how the OS writes
// these), so a single io.ReadAll gives one flat decompressed buffer.
//
// That buffer is a sequence of one or more blocks, each:
//
//	[4-byte magic: "1SLD"/"2SLD"/"3SLD"][4-byte LE "unknown"][4-byte LE block length]
//	repeating records until the block length is reached:
//	  [null-terminated path]
//	  [8-byte LE log_id][4-byte LE event_flags]           -- 1SLD
//	  [8-byte LE log_id][4-byte LE event_flags][8-byte LE signed file_id]           -- 2SLD
//	  [8-byte LE log_id][4-byte LE event_flags][8-byte LE signed file_id][4-byte LE signed "unknown"] -- 3SLD
//
// Verified against a real collected file and cross-checked field-for-field
// against mac_apt's fsevents plugin (github.com/ydkhatri/mac_apt) rather
// than reverse-engineered from scratch.
func parseFSEventsFile(filePath string) ([]fsEventRecord, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	if len(raw) < 4 {
		return nil, fmt.Errorf("file too short")
	}

	data := raw
	if raw[0] == 0x1f && raw[1] == 0x8b {
		r, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("gzip open: %w", err)
		}
		defer r.Close()
		data, err = io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("gzip read: %w", err)
		}
	}

	var records []fsEventRecord
	pos := 0
	for pos+12 <= len(data) {
		magic := string(data[pos : pos+4])
		blockLen := int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
		var suffixLen int
		switch magic {
		case "1SLD":
			suffixLen = 12 // log_id(8) + flags(4)
		case "2SLD":
			suffixLen = 20 // + file_id(8)
		case "3SLD":
			suffixLen = 24 // + unknown(4)
		default:
			if pos == 0 {
				return nil, fmt.Errorf("unknown magic %q (hex %x)", magic, data[pos:pos+4])
			}
			// A later block with a bad magic means our block-length math
			// drifted -- stop instead of reading garbage as records.
			return records, nil
		}
		if blockLen <= 0 {
			break
		}
		blockEnd := pos + blockLen
		if blockEnd > len(data) {
			blockEnd = len(data)
		}

		rpos := pos + 12
		for rpos < blockEnd {
			var path string
			path, rpos = readFSEventCString(data, rpos)
			if rpos+suffixLen > len(data) {
				break
			}
			logID := binary.LittleEndian.Uint64(data[rpos:])
			flags := binary.LittleEndian.Uint32(data[rpos+8:])
			rec := fsEventRecord{Path: path, LogID: logID, Flags: flags}
			if suffixLen >= 20 {
				rec.FileID = int64(binary.LittleEndian.Uint64(data[rpos+12:]))
				rec.HasFileID = true
			}
			rpos += suffixLen
			if path != "" {
				records = append(records, rec)
			}
		}
		pos += blockLen
	}
	return records, nil
}
