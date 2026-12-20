package parsers

import (
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parsePhotosLibrary records presence/metadata for files under the Photos
// app's library database directory. Photos.sqlite's schema is large,
// undocumented, and changes across macOS versions -- rather than guess at
// table/column names, or blindly dump every table (which could be enormous
// on a real library and mostly low forensic value), this only records what
// exists and how big it is. A real content parse would need a dedicated,
// version-aware effort.
func parsePhotosLibrary(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbDir := userPath(filesDir, username, "Pictures", "Photos Library.photoslibrary", "database")
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		path := filepath.Join(dbDir, e.Name())
		modTime, _ := fileTimes(manifest, filesDir, path, info)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "photos",
			ArtifactType: "photos_library_file",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"name":     e.Name(),
				"size":     info.Size(),
				"mod_time": modTime.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

// firstExistingTable returns the first of names that exists in db, or "".
func firstExistingTable(db *sql.DB, names ...string) string {
	for _, n := range names {
		var got string
		if db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, n).Scan(&got) == nil {
			return got
		}
	}
	return ""
}

// tableColumns returns the column names of a table as a set. Used to build
// queries against a schema that changes between macOS versions without
// assuming any particular column is present.
func tableColumns(db *sql.DB, table string) map[string]bool {
	out := map[string]bool{}
	rows, err := db.Query(fmt.Sprintf(`SELECT name FROM pragma_table_info('%s')`, table))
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

// assetStringMap reads one string column keyed by ZASSET from a side table,
// returning an empty map when the table or column isn't in this schema.
func assetStringMap(db *sql.DB, table, column string) map[int64]string {
	out := map[int64]string{}
	if firstExistingTable(db, table) == "" || !tableColumns(db, table)[column] {
		return out
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT ZASSET, %s FROM %s WHERE ZASSET IS NOT NULL`, column, table))
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id sql.NullInt64
		var v sql.NullString
		if rows.Scan(&id, &v) == nil && id.Valid && v.Valid {
			out[id.Int64] = v.String
		}
	}
	return out
}

// assetCameraMap reads capture-device fields from ZEXTENDEDATTRIBUTES. Only
// non-empty values are returned, so a library of downloaded images (which
// carry no EXIF, as the verified library did) adds no fields at all rather
// than a row of blanks.
func assetCameraMap(db *sql.DB) map[int64]map[string]interface{} {
	out := map[int64]map[string]interface{}{}
	const table = "ZEXTENDEDATTRIBUTES"
	if firstExistingTable(db, table) == "" {
		return out
	}
	cols := tableColumns(db, table)
	want := map[string]string{"ZCAMERAMAKE": "camera_make", "ZCAMERAMODEL": "camera_model", "ZLENSMODEL": "lens_model"}
	var sel []string
	var keys []string
	for c, label := range want {
		if cols[c] {
			sel = append(sel, c)
			keys = append(keys, label)
		}
	}
	if len(sel) == 0 {
		return out
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT ZASSET, %s FROM %s WHERE ZASSET IS NOT NULL`, strings.Join(sel, ", "), table))
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		vals := make([]sql.NullString, len(sel))
		ptrs := []interface{}{new(sql.NullInt64)}
		for i := range vals {
			ptrs = append(ptrs, &vals[i])
		}
		if rows.Scan(ptrs...) != nil {
			continue
		}
		id := ptrs[0].(*sql.NullInt64)
		if !id.Valid {
			continue
		}
		m := map[string]interface{}{}
		for i, v := range vals {
			if v.Valid && v.String != "" {
				m[keys[i]] = v.String
			}
		}
		if len(m) > 0 {
			out[id.Int64] = m
		}
	}
	return out
}

// assetResourceAvailability is the per-asset rollup of ZINTERNALRESOURCE.
// local/remote are the maximum seen across that asset's resources: an asset
// counts as locally present if ANY of its resources is.
type assetResourceAvailability struct {
	count  int
	local  int64
	remote int64
}

func assetAvailability(db *sql.DB) map[int64]assetResourceAvailability {
	out := map[int64]assetResourceAvailability{}
	const table = "ZINTERNALRESOURCE"
	if firstExistingTable(db, table) == "" {
		return out
	}
	cols := tableColumns(db, table)
	if !cols["ZLOCALAVAILABILITY"] || !cols["ZREMOTEAVAILABILITY"] {
		return out
	}
	rows, err := db.Query(fmt.Sprintf(
		`SELECT ZASSET, COUNT(*), MAX(ZLOCALAVAILABILITY), MAX(ZREMOTEAVAILABILITY) FROM %s WHERE ZASSET IS NOT NULL GROUP BY ZASSET`, table))
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id sql.NullInt64
		var n int
		var loc, rem sql.NullInt64
		if rows.Scan(&id, &n, &loc, &rem) == nil && id.Valid {
			out[id.Int64] = assetResourceAvailability{count: n, local: loc.Int64, remote: rem.Int64}
		}
	}
	return out
}

// parsePhotosCatalog reads the asset catalog out of Photos.sqlite.
//
// This exists because "originals/ is empty" is ambiguous and the ambiguity is
// forensically decisive: on a real collection this tool reported a Photos
// library as 비어 있음, and only reading the catalog showed the library still
// held 19 assets whose originals had been evicted to iCloud -- present in the
// account, absent from the disk, and NOT deleted (every ZTRASHEDSTATE was 0).
// A report that says only "empty" invites the conclusion that there were no
// photos, when the correct conclusion is that the photos exist and have to be
// obtained from iCloud by separate process.
//
// Every table and column read here was verified against a real macOS Tahoe
// 26.5 library before being used, and each is checked for existence at
// runtime rather than assumed: Apple renamed the asset table between macOS
// versions (ZGENERICASSET/ZASSET) and this schema is undocumented, so a
// version that doesn't match is reported as such instead of silently
// yielding nothing.
func parsePhotosCatalog(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbPath := userPath(filesDir, username, "Pictures", "Photos Library.photoslibrary", "database", "Photos.sqlite")
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("photos_catalog", hostname, dbPath, 0, 0, "stat: "+err.Error()))
	}

	// WAL matters more than usual here: on the verified library the -wal was
	// 4.6MB against a 2.8MB main DB, and the eviction that emptied originals/
	// was recorded in it. Reading the main file alone shows a stale catalog.
	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("photos_catalog", hostname, dbPath, 0, 0, "openCopiedDBWithWAL: "+err.Error()))
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, parseSummary("photos_catalog", hostname, dbPath, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	assetTable := firstExistingTable(db, "ZASSET", "ZGENERICASSET")
	if assetTable == "" {
		return append(artifacts, parseSummary("photos_catalog", hostname, dbPath, 0, 0,
			"자산 테이블(ZASSET/ZGENERICASSET)이 없음 -- 이 macOS 버전의 Photos 스키마가 다를 수 있음"))
	}
	cols := tableColumns(db, assetTable)

	// Built from whatever this version actually has; a column that isn't
	// present is selected as NULL rather than failing the whole query.
	sel := func(name string) string {
		if cols[name] {
			return name
		}
		return "NULL"
	}
	query := fmt.Sprintf(`SELECT Z_PK, %s, %s, %s, %s, %s, %s FROM %s`,
		sel("ZDIRECTORY"), sel("ZFILENAME"), sel("ZTRASHEDSTATE"),
		sel("ZTRASHEDDATE"), sel("ZCLOUDLOCALSTATE"), sel("ZDATECREATED"), assetTable)

	rows, err := db.Query(query)
	if err != nil {
		return append(artifacts, parseSummary("photos_catalog", hostname, dbPath, 0, 0, "asset query: "+err.Error()))
	}
	defer rows.Close()

	origName := assetStringMap(db, "ZADDITIONALASSETATTRIBUTES", "ZORIGINALFILENAME")
	cameras := assetCameraMap(db)
	avail := assetAvailability(db)

	trashed, localOriginals, cloudOnly, dropped := 0, 0, 0, 0
	for rows.Next() {
		var pk sql.NullInt64
		var dir, filename sql.NullString
		var trashState, cloudLocal sql.NullInt64
		var trashDate, created sql.NullFloat64
		if err := rows.Scan(&pk, &dir, &filename, &trashState, &trashDate, &cloudLocal, &created); err != nil {
			dropped++
			continue
		}

		data := map[string]interface{}{
			"asset_id":         pk.Int64,
			"directory":        dir.String,
			"filename":         filename.String,
			"trashed":          trashState.Int64 != 0,
			"cloud_local_state": cloudLocal.Int64,
		}
		// originals/<ZDIRECTORY>/<ZFILENAME> is where the original would sit;
		// recorded so it can be matched against what was actually collected.
		if dir.Valid && filename.Valid {
			data["expected_original_path"] = "originals/" + dir.String + "/" + filename.String
		}
		if s := formatMacTime(created.Float64); s != "" {
			data["date_created"] = s
		}
		if trashState.Int64 != 0 {
			trashed++
			if s := formatMacTime(trashDate.Float64); s != "" {
				data["trashed_date"] = s
			}
		}
		if n, ok := origName[pk.Int64]; ok && n != "" {
			// The user-facing name; originals/ stores UUID filenames only.
			data["original_filename"] = n
		}
		if c, ok := cameras[pk.Int64]; ok {
			for k, v := range c {
				data[k] = v
			}
		}

		var eventTime *time.Time
		if t := macAbsoluteTime(created.Float64); !t.IsZero() {
			eventTime = &t
		}

		if a, ok := avail[pk.Int64]; ok {
			data["resource_count"] = a.count
			data["local_availability"] = a.local
			data["remote_availability"] = a.remote
			// Reported as the observation, not as a claim about Apple's
			// encoding: only local_availability == 1 was seen paired with a
			// file actually present, so anything else is recorded as "not
			// confirmed present" rather than asserted to mean evicted.
			switch {
			case a.local == 1:
				data["original_local"] = true
				localOriginals++
			case a.remote == 1:
				data["original_local"] = false
				data["original_note"] = "원본이 로컬에 없고 iCloud에 있음 -- 이 디스크에서는 확보 불가, iCloud에서 별도 확보 필요"
				cloudOnly++
			default:
				data["original_local"] = false
			}
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "photos",
			ArtifactType: "photos_asset",
			Hostname:     hostname,
			EventTime:    eventTime,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "iteration aborted -- result is partial: " + err.Error()
	}
	summary := parseSummary("photos_catalog", hostname, dbPath, len(artifacts), dropped, errStr)
	summary.Data["asset_table"] = assetTable
	summary.Data["asset_count"] = len(artifacts)
	summary.Data["trashed_count"] = trashed
	summary.Data["original_local_count"] = localOriginals
	summary.Data["original_cloud_only_count"] = cloudOnly
	if cloudOnly > 0 {
		summary.Data["note"] = fmt.Sprintf(
			"카탈로그 %d개 중 %d개는 원본이 로컬에 없고 iCloud에만 있습니다. 이 Mac의 디스크 이미지에는 해당 원본이 존재하지 않으므로 iCloud에서 별도 확보해야 합니다 (삭제된 것이 아님: 휴지통 %d개).",
			len(artifacts), cloudOnly, trashed)
	}
	// Split by where the ORIGINAL is, before the summary row joins the slice.
	verdicts := photosVerdictArtifacts(artifacts, hostname)
	return append(append(artifacts, summary), verdicts...)
}

// uuidInName matches a UUID-shaped token anywhere in a filename. Whether a
// given derivative's name embeds its asset's UUID is an interpretation this
// has not verified against a real derivatives tree, so the match is recorded
// as an observation about the filename and nothing is joined on it yet.
var uuidInName = regexp.MustCompile(`[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`)

// parsePhotosDerivatives inventories resources/derivatives -- the thumbnails
// and previews Photos keeps locally.
//
// These are copied by the photos_derivatives collection target but produced
// no artifacts at all until now, which made them invisible: present on disk,
// absent from artifacts.db and from the report, so an analyst had no way to
// know they existed. That matters most in exactly the situation that
// prompted collecting them -- when the originals have been evicted to
// iCloud, these are the ONLY images left on the disk, and the report was
// simultaneously saying the library was empty.
//
// Each file is recorded with a link so the report can display it, the same
// way photos_library_original does, so an examiner can actually look at what
// the missing originals depicted.
func parsePhotosDerivatives(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	root := userPath(filesDir, username, "Pictures", "Photos Library.photoslibrary", "resources", "derivatives")
	if _, err := os.Stat(root); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("photos_derivatives", hostname, root, 0, 0, "stat: "+err.Error()))
	}

	manifest := loadFileManifest(filesDir)
	failed := 0
	var totalBytes int64

	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			failed++
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			failed++
			return nil
		}
		modTime, _ := fileTimes(manifest, filesDir, path, info)
		totalBytes += info.Size()

		orig := originalPath(filesDir, path)
		data := map[string]interface{}{
			"name":     d.Name(),
			"path":     orig,
			"size":     info.Size(),
			"mod_time": modTime.Format(time.RFC3339),
		}
		// Recorded because derivatives sit in hashed subdirectories and the
		// folder alone tells an examiner nothing about which asset a file
		// belongs to.
		if rel, relErr := filepath.Rel(root, path); relErr == nil {
			data["relative_path"] = filepath.ToSlash(rel)
		}
		if u := uuidInName.FindString(d.Name()); u != "" {
			data["uuid_in_filename"] = u
			data["uuid_note"] = "파일명에 포함된 UUID -- 자산과의 연결은 실제 derivatives 구조 확인 후 확정 필요"
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "photos",
			ArtifactType: "photos_derivative",
			Hostname:     hostname,
			EventTime:    &modTime,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		return nil
	})

	summary := parseSummary("photos_derivatives", hostname, root, len(artifacts), failed, "")
	summary.Data["derivative_count"] = len(artifacts)
	summary.Data["total_bytes"] = totalBytes
	if len(artifacts) > 0 {
		summary.Data["note"] = fmt.Sprintf(
			"파생본(썸네일/미리보기) %d개, 합계 %d바이트. 원본이 iCloud로 제거된 자산의 경우 이 파일들이 디스크에 남은 유일한 이미지 증거입니다.",
			len(artifacts), totalBytes)
	}
	return append(artifacts, summary)
}

// parsePhotosOriginals reads `find .../originals .../Masters -type f -exec
// stat -f "%z %m %N" {} +` output: each line is "<size> <mtime_epoch>
// <path>". originals/ (modern macOS) and Masters/ (older Photos.app
// versions) are both real, documented folder names, not a guess. The actual
// media bytes are collected separately and in full by the photos_originals
// collection target (collection_targets.json) -- this listing exists
// independently of that so the report can show every indexed file's
// name/size/mtime even if a particular file's copy failed or was skipped.
func parsePhotosOriginals(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "photos_originals_list")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			continue
		}
		size, sizeErr := strconv.ParseInt(parts[0], 10, 64)
		epoch, epochErr := strconv.ParseInt(parts[1], 10, 64)
		if sizeErr != nil || epochErr != nil {
			continue
		}
		path := parts[2]
		filename := path
		if idx := strings.LastIndex(path, "/"); idx >= 0 {
			filename = path[idx+1:]
		}
		modTime := time.Unix(epoch, 0)
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "photos",
			ArtifactType: "photos_library_original",
			Hostname:     hostname,
			EventTime:    &modTime,
			Data: map[string]interface{}{
				"name":     filename,
				"path":     path,
				"size":     size,
				"mod_time": modTime.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}
