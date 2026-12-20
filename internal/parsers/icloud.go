package parsers

import (
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// This file parses the iCloud artifacts added as collection targets in
// f80fd7a. The formats are undocumented by Apple, so the rule here is that
// nothing is assumed: each parser records every key/column the file actually
// contains, under its real name, and only adds an interpretation once that
// specific interpretation has been checked against a real collected copy.
// stocks.go takes the same approach to another undocumented Apple format.
//
// A real server.db/client.db has since been collected and examined, which is
// where the three interpretations in parseOneCloudDocsDB come from. The rest
// of the 174 columns those DBs carry stay raw, deliberately: several that
// look meaningful (shared_children_count, item_sharing_options,
// item_user_visible) were constant or null across every row in that sample,
// so there was nothing to confirm their meaning against.

// parsePhotosCloudSyncState reads the plists under the Photos library's
// resources/cpl/cloudsync.noindex directory.
//
// Why these matter: a real collection reported a Photos library as 비어 있음
// because every original had been evicted to iCloud, and establishing that
// required reading Photos.sqlite's resource availability flags by hand.
// syncstatus.plist and DownloadCounts.plist are documented in DFIR reference
// material as recording, respectively, whether iCloud Photo Library is on
// with sync counts and first/last sync times, and how many images and videos
// are actually downloaded locally -- i.e. the same conclusion stated
// directly. That reference has NOT been verified against a real file here,
// so the keys are not hardcoded: every key/value pair found is recorded
// as-is, and parsePhotosCatalog's independently verified counts remain the
// authoritative source until these are confirmed.
func parsePhotosCloudSyncState(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dir := userPath(filesDir, username, "Pictures", "Photos Library.photoslibrary",
		"resources", "cpl", "cloudsync.noindex")
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("photos_cloudsync", hostname, dir, 0, 0, "stat: "+err.Error()))
	}

	failed := 0
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			failed++
			return nil
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".plist") {
			return nil
		}
		root, decodeErr := decodePlist(path)
		if decodeErr != nil {
			artifacts = append(artifacts, parseSummary("photos_cloudsync", hostname, path, 0, 0,
				"plist decode: "+decodeErr.Error()))
			return nil
		}
		data := map[string]interface{}{"name": d.Name()}
		if m, ok := root.(map[string]interface{}); ok {
			// Recorded flat and verbatim: no key is assumed to exist and none
			// is renamed, so whatever this macOS version writes survives into
			// the report even if it isn't what the reference describes.
			for k, v := range m {
				data[k] = plistScalar(v)
			}
			data["key_count"] = len(m)
		} else {
			data["note"] = "plist 최상위가 dictionary가 아님 -- 원본 구조 그대로 보존됨"
		}
		var eventTime *time.Time
		if info, statErr := d.Info(); statErr == nil {
			t, _ := fileTimes(loadFileManifest(filesDir), filesDir, path, info)
			eventTime = &t
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "photos",
			ArtifactType: "photos_cloudsync_state",
			Hostname:     hostname,
			EventTime:    eventTime,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		return nil
	})

	if failed > 0 {
		artifacts = append(artifacts, parseSummary("photos_cloudsync", hostname, dir, len(artifacts), failed,
			fmt.Sprintf("%d개 경로를 열거하지 못함", failed)))
	}
	return artifacts
}

// plistScalar flattens a decoded plist value for storage in a Data map.
// Nested containers are kept but rendered as text rather than dropped, since
// dropping them would silently lose whatever structure the file actually has.
func plistScalar(v interface{}) interface{} {
	switch t := v.(type) {
	case nil, bool, string, int, int64, float64:
		return t
	case []byte:
		// Same reasoning as the column walker: a plist <data> value is bytes,
		// and collapsing it to a placeholder throws them away.
		return blobValue(t)
	case time.Time:
		return t.Format(time.RFC3339)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// parseICloudDriveSessionDB reads CloudDocs/session/db/*.db -- server.db
// (what the account holds, its share state, and which devices synced it) and
// client.db (what synced onto this machine).
//
// Relevant beyond completeness on the machine this was built against: its
// iCloud Drive holds Tunnelblick configuration and OVPN files, meaning an
// anti-forensic-flagged tool's configuration left the machine, and nothing
// in this tool recorded when or to which device.
//
// Walks whatever tables exist and emits each row as a generic key/value map,
// the same way parseStocksCache handles the Stocks cache. On a real pair
// these were 22 tables and 174 distinct columns.
//
// Checking the DFIR reference material that prompted collecting these against
// that real copy corrected it in one place: the sharing column is
// shared_children_count, not share_children_count, and the device reference
// is version_device (singular) pointing at a devices table keyed on rowid.
func parseICloudDriveSessionDB(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbDir := userPath(filesDir, username, "Library", "Application Support", "CloudDocs", "session", "db")
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("icloud_drive", hostname, dbDir, 0, 0, "readdir: "+err.Error()))
	}

	sessionDevices := cloudDocsSessionDevices(dbDir, entries)

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		artifacts = append(artifacts,
			parseOneCloudDocsDB(filepath.Join(dbDir, e.Name()), e.Name(), hostname, sessionDevices)...)
	}
	return artifacts
}

// cloudDocsSessionDevices reads the device-id -> name map for the whole
// session directory rather than for one database at a time.
//
// Only server.db carries the devices table, but client.db's rows reference
// the same ids, so a per-file map left every client.db row unresolved: on
// the test Mac 17,087 rows that could name the machine which last wrote a
// file said nothing instead, while the server.db half resolved fine.
//
// Smallest file first only avoids copying the largest database before
// finding the table in a small one -- client.db is 130 MB against
// server.db's 9 MB there. The loop stops at the first database that has
// the table, so the order changes the cost and not the result.
func cloudDocsSessionDevices(dbDir string, entries []os.DirEntry) map[string]string {
	type cand struct {
		name string
		size int64
	}
	var cands []cand
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		cands = append(cands, cand{e.Name(), info.Size()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].size < cands[j].size })

	for _, c := range cands {
		if devices := cloudDocsDevicesFromFile(filepath.Join(dbDir, c.name)); len(devices) > 0 {
			return devices
		}
	}
	return map[string]string{}
}

// cloudDocsDevicesFromFile returns one database's devices table, or nothing
// if it has none.
func cloudDocsDevicesFromFile(dbPath string) map[string]string {
	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return nil
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return nil
	}
	defer db.Close()
	return cloudDocsDeviceNames(db, []string{"devices"})
}

func parseOneCloudDocsDB(dbPath, name, hostname string, sessionDevices map[string]string) []models.Artifact {
	var artifacts []models.Artifact

	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("icloud_drive", hostname, dbPath, 0, 0, "openCopiedDBWithWAL: "+err.Error()))
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, parseSummary("icloud_drive", hostname, dbPath, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	tableRows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return append(artifacts, parseSummary("icloud_drive", hostname, dbPath, 0, 0, "table list: "+err.Error()))
	}
	var tables []string
	for tableRows.Next() {
		var t string
		if tableRows.Scan(&t) == nil {
			tables = append(tables, t)
		}
	}
	listErr := tableRows.Err()
	tableRows.Close()
	if listErr != nil {
		return append(artifacts, parseSummary("icloud_drive", hostname, dbPath, 0, 0, "table list iteration: "+listErr.Error()))
	}

	var problems []string
	dropped := 0
	rowCounts := map[string]int{}

	// server_items.version_device is a reference into the devices table, and
	// resolving it is the whole point of that column: it says WHICH machine
	// put a file into the account. The generic "SELECT *" missed it, because
	// devices keys on SQLite's implicit rowid and SELECT * does not return
	// rowid -- so on a real collection every devices row came back with a
	// name and nothing to join to. Read first so items can be resolved.
	devices := cloudDocsDeviceNames(db, tables)
	// client.db has no devices table of its own; fall back to the one read
	// from elsewhere in the same session directory.
	for k, v := range sessionDevices {
		if _, ok := devices[k]; !ok {
			devices[k] = v
		}
	}

	for _, table := range tables {
		// rowid is selected explicitly for the same reason; it is what the
		// cross-table references point at. WITHOUT ROWID tables reject it, so
		// fall back rather than losing the table.
		// No row cap. There was one, at 5,000, and on a real collection it
		// truncated five tables -- including server_items, which is the
		// record of what the account actually holds, so the report showed a
		// prefix of the account and could not say how much was missing. The
		// rest of this tool does not cap either: fs_event runs to millions of
		// rows and unified_log_* reached 7.19 million on that same run.
		rows, err := db.Query(fmt.Sprintf("SELECT rowid AS _rowid_, * FROM [%s]", table))
		if err != nil {
			rows, err = db.Query(fmt.Sprintf("SELECT * FROM [%s]", table))
		}
		if err != nil {
			problems = append(problems, table+": "+err.Error())
			continue
		}
		cols, err := rows.Columns()
		if err != nil {
			problems = append(problems, table+" columns: "+err.Error())
			rows.Close()
			continue
		}

		// Built per table, since item_id is only unique within one.
		paths := newCloudDocsPathIndex(db, table)

		n := 0
		for rows.Next() {
			vals := make([]interface{}, len(cols))
			ptrs := make([]interface{}, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				dropped++
				continue
			}
			data := map[string]interface{}{"db_file": name, "table": table}
			for i, c := range cols {
				switch v := vals[i].(type) {
				case []byte:
					data[c] = blobValue(v)
				case time.Time:
					// go-sqlite3 decodes a column DECLARED as TIMESTAMP /
					// DATETIME / DATE into a time.Time by itself, reading the
					// stored text as UTC. Left as a time.Time it reaches the
					// writer as JSON and lands in the column quoted:
					// item_errors.error_timestamp (declared TIMESTAMP, stored
					// "2026-06-23 02:32:55") came out as the literal text
					// "2026-06-23T02:32:55Z" with the quotes included, which
					// no query can compare or sort. Formatting it here keeps
					// exactly what the driver decoded and drops the quotes.
					// The UTC reading is the driver's; SQLite's own
					// CURRENT_TIMESTAMP default is UTC, but whether CloudDocs
					// ever writes this column explicitly in local time is not
					// answerable from a collection -- client.db holds the
					// errors and server.db the item times, so nothing here
					// pairs them.
					data[c] = v.Format(time.RFC3339)
				default:
					data[c] = vals[i]
				}
			}

			// Only these three interpretations are added, and only because
			// each was checked against a real collected copy. Everything else
			// stays as the raw column it came from: shared_children_count and
			// item_sharing_options were 0 on every row in that data and
			// item_user_visible was null, so there was nothing to confirm
			// their meaning against and nothing is claimed about them.
			var eventTime *time.Time
			if t, ok := cloudDocsUnixTime(data["item_birthtime"]); ok {
				data["birthtime"] = t.Format(time.RFC3339)
				eventTime = &t
			}
			if t, ok := cloudDocsUnixTime(data["version_mtime"]); ok {
				data["modified_time"] = t.Format(time.RFC3339)
				if eventTime == nil {
					eventTime = &t
				}
			}
			if dev := cloudDocsRefKey(data["version_device"]); dev != "" {
				if n, ok := devices[dev]; ok {
					data["device_name"] = n
				}
			}
			if id, ok := data["item_id"].(string); ok && id != "" {
				if p := paths.resolve(id); p != "" {
					data["reconstructed_path"] = p
				}
			}

			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "icloud_drive",
				ArtifactType: "icloud_drive_record",
				Hostname:     hostname,
				EventTime:    eventTime,
				Data:         data,
				Metadata:     models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
			})
			n++
		}
		if err := rows.Err(); err != nil {
			problems = append(problems, table+" iteration aborted (partial): "+err.Error())
		}
		rows.Close()
		rowCounts[table] = n
	}

	summary := parseSummary("icloud_drive", hostname, dbPath, len(artifacts), dropped, strings.Join(problems, " / "))
	summary.Data["db_file"] = name
	summary.Data["table_count"] = len(tables)
	summary.Data["tables"] = strings.Join(tables, ",")
	// Per-table counts, so "this table was empty" is distinguishable from
	// "this table was not read" without going back to the source DB.
	var counts []string
	for _, t := range tables {
		counts = append(counts, fmt.Sprintf("%s=%d", t, rowCounts[t]))
	}
	summary.Data["table_rows"] = strings.Join(counts, ",")

	// Derived BEFORE the summary rows are appended, so the verdict pass sees
	// only real records. Finding "what failed to upload" in the raw type means
	// knowing to filter "table"='client_items' AND item_localsyncupstate=3 --
	// nothing in the database says that, so these give it a name instead.
	verdicts := icloudVerdictArtifacts(artifacts, hostname, dbPath)

	artifacts = append(artifacts, summary)
	if errSummary, ok := cloudDocsErrorSummary(db, tables, dbPath, name, hostname); ok {
		artifacts = append(artifacts, errSummary)
	}
	return append(artifacts, verdicts...)
}

// cloudDocsErrorSummary condenses client.db's item_errors table, which is a
// per-item record of sync failures.
//
// Without it these are just undifferentiated rows -- on a real collection,
// 16,416 of them, every one carrying the same error, with nothing saying so.
// The condensed form is what an examiner can act on: how many items failed,
// which errors, and over what period. It matters here because a file that
// failed to upload is a file whose only copy is still on this disk, while a
// file that uploaded may have been evicted from it -- the same
// local-versus-account distinction the Photos catalog forced.
//
// The error code is recorded, not interpreted. CloudKit's numeric codes are
// Apple's and this has not been verified against their documentation, so the
// summary reports "CKErrorDomain 25, 16,416 times" and leaves the meaning to
// the examiner rather than asserting one.
func cloudDocsErrorSummary(db *sql.DB, tables []string, dbPath, name, hostname string) (models.Artifact, bool) {
	const table = "item_errors"
	found := false
	for _, t := range tables {
		if t == table {
			found = true
		}
	}
	if !found {
		return models.Artifact{}, false
	}

	rows, err := db.Query(`SELECT error_domain, error_code, COUNT(*), MIN(error_timestamp), MAX(error_timestamp) FROM item_errors GROUP BY 1, 2 ORDER BY 3 DESC`)
	if err != nil {
		// The table exists but doesn't have these columns on this macOS
		// version; the raw rows are still recorded, so this is a missing
		// summary rather than missing data.
		return models.Artifact{}, false
	}
	defer rows.Close()

	var parts []string
	total := 0
	var first, last string
	for rows.Next() {
		var domain, minTS, maxTS sql.NullString
		var code sql.NullFloat64
		var n int
		if rows.Scan(&domain, &code, &n, &minTS, &maxTS) != nil {
			continue
		}
		total += n
		parts = append(parts, fmt.Sprintf("%s %d: %d건", domain.String, int64(code.Float64), n))
		if minTS.Valid && (first == "" || minTS.String < first) {
			first = minTS.String
		}
		if maxTS.Valid && maxTS.String > last {
			last = maxTS.String
		}
	}
	if total == 0 {
		return models.Artifact{}, false
	}

	a := parseScopeNote("icloud_drive_errors", hostname, dbPath, total, 0, fmt.Sprintf(
		"iCloud Drive 동기화 실패 %d건 (%s). 기간: %s ~ %s. 업로드에 실패한 파일은 계정에 사본이 없으므로 이 디스크가 유일한 소재지일 수 있습니다.",
		total, strings.Join(parts, ", "), strings.Trim(first, `"`), strings.Trim(last, `"`)))
	a.Data["db_file"] = name
	a.Data["error_breakdown"] = strings.Join(parts, ", ")
	a.Data["first_error"] = strings.Trim(first, `"`)
	a.Data["last_error"] = strings.Trim(last, `"`)
	return a, true
}

// cloudDocsPathEntry is one item's parent link and name.
type cloudDocsPathEntry struct {
	parent string
	name   string
}

// cloudDocsPathIndex is the id -> (parent, name) map for one items table.
type cloudDocsPathIndex map[string]cloudDocsPathEntry

// cloudDocsMaxPathDepth bounds the parent walk. Real data went 7 levels
// deep; this is a guard against a corrupt or hostile DB, not a limit anyone
// should hit.
const cloudDocsMaxPathDepth = 64

// cloudDocsPathIndex builds the parent map for a table that has the three
// columns needed to reconstruct a path. Tables without them get an empty
// index and no path, rather than an error.
func newCloudDocsPathIndex(db *sql.DB, table string) cloudDocsPathIndex {
	idx := cloudDocsPathIndex{}
	rows, err := db.Query(fmt.Sprintf(
		"SELECT item_id, item_parent_id, item_filename FROM [%s] WHERE item_id IS NOT NULL", table))
	if err != nil {
		return idx
	}
	defer rows.Close()
	for rows.Next() {
		var id, parent, name []byte
		if rows.Scan(&id, &parent, &name) != nil {
			continue
		}
		idx[blobValue(id)] = cloudDocsPathEntry{parent: blobValue(parent), name: blobValue(name)}
	}
	return idx
}

// resolve walks an item up to its root and returns the path.
//
// Only possible at all since binary ids stopped being flattened to a single
// placeholder string: before that every id was identical, so a walk went
// nowhere. Verified against a real server.db/client.db -- 17,609 and 34,039
// items resolved with no cycles and a maximum real depth of 7.
//
// A chain that leaves the table (a parent whose row was not collected) stops
// there and returns what it has, which is a partial path rather than a wrong
// one; the leading component simply isn't a root.
func (idx cloudDocsPathIndex) resolve(id string) string {
	e, ok := idx[id]
	if !ok {
		return ""
	}
	parts := []string{e.name}
	seen := map[string]bool{id: true}
	for p := e.parent; p != "" && len(parts) < cloudDocsMaxPathDepth; {
		if seen[p] {
			break // cycle; none seen in real data, but a DB can be corrupt
		}
		seen[p] = true
		pe, ok := idx[p]
		if !ok {
			break
		}
		if pe.name != "" {
			parts = append(parts, pe.name)
		}
		p = pe.parent
	}
	// Collected leaf-first; reverse into root-first order.
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/")
}

// cloudDocsDeviceNames maps a devices row's rowid to its name, so
// server_items.version_device can be resolved to the machine that put a file
// into the account.
//
// Verified against a real collected server.db: the devices table held
// "iCloud" and "PLAINBIT의 MacBook Air", and server_items.version_device
// carried "1"/"2" against them.
func cloudDocsDeviceNames(db *sql.DB, tables []string) map[string]string {
	out := map[string]string{}
	for _, t := range tables {
		if t != "devices" {
			continue
		}
		rows, err := db.Query("SELECT rowid, name FROM devices")
		if err != nil {
			return out
		}
		for rows.Next() {
			var id sql.NullInt64
			var name sql.NullString
			if rows.Scan(&id, &name) == nil && id.Valid && name.Valid {
				out[strconv.FormatInt(id.Int64, 10)] = name.String
			}
		}
		rows.Close()
	}
	return out
}

// cloudDocsRefKey normalises a cross-table reference to its decimal string,
// since these columns come back as int64, float64 or text depending on how
// SQLite typed the cell.
func cloudDocsRefKey(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case string:
		return strings.TrimSpace(t)
	default:
		return ""
	}
}

// cloudDocsUnixTime converts item_birthtime / version_mtime.
//
// These are Unix epoch seconds, confirmed rather than assumed: on a real
// collected server.db a row whose item_filename was
// "스크린샷 2026-06-17 145508.png" carried 1781675718, which decodes to
// 2026-06-17 -- the filename and the value agree. Zero and negative are
// treated as unset rather than as 1970.
func cloudDocsUnixTime(v interface{}) (time.Time, bool) {
	var sec int64
	switch t := v.(type) {
	case int64:
		sec = t
	case float64:
		sec = int64(t)
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		if err != nil {
			return time.Time{}, false
		}
		sec = int64(n)
	default:
		return time.Time{}, false
	}
	if sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

// parseICloudDriveFiles records the files synced into
// ~/Library/Mobile Documents/com~apple~CloudDocs. A ".icloud" name is
// macOS's placeholder for a file whose contents are NOT on this disk, which
// is the same local-vs-cloud distinction parsePhotosCatalog makes for
// photos: the name is evidence the file exists in the account, while its
// bytes are not here to collect.
func parseICloudDriveFiles(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	root := userPath(filesDir, username, "Library", "Mobile Documents", "com~apple~CloudDocs")
	if _, err := os.Stat(root); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("icloud_drive", hostname, root, 0, 0, "stat: "+err.Error()))
	}

	manifest := loadFileManifest(filesDir)
	placeholders, failed := 0, 0

	dirs := 0
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			failed++
			return nil
		}
		if d.IsDir() {
			// Folders were skipped outright, so the account's structure was
			// invisible from this side -- and a folder name is itself
			// evidence of what was kept there. Recorded with the same fields
			// as a file so the two sit in one ordered listing; size is
			// meaningless for a directory and is left off rather than
			// reported as the directory entry's own byte count.
			if path == root {
				return nil // the container itself, not content
			}
			dirs++
			info, infoErr := d.Info()
			if infoErr != nil {
				failed++
				return nil
			}
			modTime, _ := fileTimes(manifest, filesDir, path, info)
			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "icloud_drive",
				ArtifactType: "icloud_drive_file",
				Hostname:     hostname,
				EventTime:    &modTime,
				Data: map[string]interface{}{
					"name":          d.Name(),
					"path":          originalPath(filesDir, path),
					"is_directory":  true,
					"content_local": true,
				},
				Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
			})
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			failed++
			return nil
		}
		modTime, _ := fileTimes(manifest, filesDir, path, info)
		name := d.Name()
		// ".<name>.icloud" is the eviction placeholder; the real name is
		// recovered so the record isn't filed under a dotfile.
		isPlaceholder := strings.HasSuffix(name, ".icloud") && strings.HasPrefix(name, ".")
		realName := name
		if isPlaceholder {
			realName = strings.TrimSuffix(strings.TrimPrefix(name, "."), ".icloud")
			placeholders++
		}
		data := map[string]interface{}{
			"name":          realName,
			"path":          originalPath(filesDir, path),
			"size":          info.Size(),
			"mod_time":      modTime.Format(time.RFC3339),
			"content_local": !isPlaceholder,
		}
		if isPlaceholder {
			data["placeholder_name"] = name
			data["note"] = "내용이 이 디스크에 없음 (iCloud 전용) -- 파일 존재는 확인되나 내용은 iCloud에서 별도 확보 필요"
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "icloud_drive",
			ArtifactType: "icloud_drive_file",
			Hostname:     hostname,
			EventTime:    &modTime,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		return nil
	})

	files := len(artifacts) - dirs
	summary := parseSummary("icloud_drive_files", hostname, root, len(artifacts), failed, "")
	summary.Data["file_count"] = files
	summary.Data["directory_count"] = dirs
	summary.Data["cloud_only_count"] = placeholders

	// Says what this listing does and does not cover. It is the LOCAL view:
	// what the account holds is server_items in the CloudDocs session DB,
	// which on a real collection was 17,609 items against the 3 files
	// present here. Reading this table alone would badly understate the
	// account.
	note := fmt.Sprintf("기기에 존재하는 항목 %d개 (파일 %d, 폴더 %d). 이 목록은 이 디스크에 실제로 있는 것만이며, "+
		"계정 전체 내용은 icloud_drive_record 의 server_items 를 봐야 합니다.", len(artifacts), files, dirs)
	if placeholders > 0 {
		note += fmt.Sprintf(" 그중 %d개는 내용이 이 디스크에 없습니다 (.icloud 플레이스홀더) -- 존재는 확인되나 내용은 iCloud에서 별도 확보해야 합니다.", placeholders)
	}
	summary.Data["note"] = note

	// An empty source folder never reaches the collection at all: the
	// collector copies files, and a directory only materialises under
	// files/ because something inside it was copied. So a folder that
	// existed but held nothing is absent here and cannot be recovered from
	// this side -- server_items is where it would show up.
	summary.Data["scope_note"] = "빈 폴더는 수집물에 존재하지 않으므로 이 목록에 나타나지 않습니다 (수집은 파일 단위 복사)."
	return append(artifacts, summary)
}
