package report

import (
	"database/sql"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// iCloudActivityTopN is how many files each verdict group lists. The group
// header carries the full count and total size, so the cut hides no fact --
// and the raw tables below it stay in the report untouched.
const iCloudActivityTopN = 20

// ICloudFile is one file and what happened to it.
type ICloudFile struct {
	Name string
	Path string
	Size string
	When string

	bytes float64 // for ordering; the displayed value is Size
}

// Verdict names. Constants because each one is used in four places -- the
// add() call, the rank map that orders the groups, and (for the photo ones)
// icloudHeadline's list and its equality test. Renaming them as literals
// silently broke the ordering and zeroed the photo count in the headline.
const (
	vdUploadFailed = "업로드 실패"
	vdUploading    = "업로드 중"
	vdSynced       = "클라우드에 동기화된 목록"
	vdPhotoTrashed = "사진 — 휴지통"
	vdPhotoCloud   = "원본이 클라우드에만 있는 사진"
	vdPhotoLocal   = "원본이 로컬에 있는 사진"
)

// ICloudGroup is every file that met the same fate.
type ICloudGroup struct {
	Verdict string // 업로드 실패, 클라우드에 동기화된 목록, …
	Detail  string // why, in the words an examiner would write
	Count   int
	Total   string // sum of the group's sizes, human-readable
	Files   []ICloudFile
	More    int // files beyond the ones listed

	// Table/Query say where this group came from. Only the largest few files
	// are listed and the raw section below caps at 200 rows, so for a group
	// of 17,088 the report is a sample -- and on a multi-GB collection the
	// in-browser DB Explorer cannot open the file either. Carrying the exact
	// query means the rest is still reachable, by hand, with no guessing
	// about which of icloud_drive_record's 20 internal tables held it.
	Table string
	Query string

	sum float64
}

// ICloudActivity is the iCloud box's summary: what the account holds, what is
// physically on this disk, and what happened to each file.
type ICloudActivity struct {
	Headline []string
	Groups   []ICloudGroup
}

// buildICloudActivity turns the iCloud tables into per-file verdicts.
//
// The raw dump this sits above is unreadable on its own: icloud_drive_record
// was 101,666 rows across 150 columns on a real collection, and the finding
// inside it -- 16,417 files totalling 11 GB that had been failing to upload
// for over two months -- was not visible at any point while scrolling it.
//
// Every verdict is read from a field, never inferred. client_items'
// item_localsyncupstate carries the whole story, and its values line up
// exactly with the other tables on that collection: 17,609 synced against
// 17,609 server_items, 16,417 not uploaded against 16,417 item_errors, and 14
// in flight against 14 client_sync_up rows.
func buildICloudActivity(db *sql.DB) *ICloudActivity {
	groups := map[string]*ICloudGroup{}
	var order []string
	add := func(verdict, detail, name, path string, size float64, when string) {
		g, ok := groups[verdict]
		if !ok {
			g = &ICloudGroup{Verdict: verdict, Detail: detail}
			g.Table, g.Query = icloudGroupSource(verdict)
			groups[verdict] = g
			order = append(order, verdict)
		}
		g.Count++
		g.sum += size
		g.Files = append(g.Files, ICloudFile{
			Name: name, Path: path, Size: humanBytes(size), When: when, bytes: size,
		})
	}

	// iCloud Drive -- client_items records what this Mac tried to do with
	// each item, which is a different question from what the account holds.
	uploadErr := icloudUploadErrorSummary(db)
	if rows, err := db.Query(`
		SELECT item_filename, reconstructed_path, item_localsyncupstate, version_size, item_type
		FROM icloud_drive_record
		WHERE "table" = 'client_items' AND item_filename IS NOT NULL AND item_filename != ''`); err == nil {
		defer rows.Close()
		for rows.Next() {
			// version_size is stored as TEXT ("3875924") on every non-null row
			// of a real collection. Scanning it as a number works only while
			// every value happens to parse; one that does not would fail the
			// whole Scan and drop the file from the report over a size field.
			var name, path, size sql.NullString
			var state, itemType sql.NullFloat64
			if rows.Scan(&name, &path, &state, &size, &itemType) != nil {
				continue
			}
			if itemType.Valid && itemType.Float64 == 0 {
				continue // a folder, not a file
			}
			bytes, _ := strconv.ParseFloat(strings.TrimSpace(size.String), 64)
			switch int(state.Float64) {
			case 3:
				add(vdUploadFailed, uploadErr, name.String, path.String, bytes, "")
			case 4:
				add(vdUploading, "이 기기가 올리는 중이었고 아직 끝나지 않음", name.String, path.String, bytes, "")
			case 0:
				add(vdSynced, "이 기기에 올릴 것이 남아 있지 않음 — 계정과 동기화된 상태", name.String, path.String, bytes, "")
			}
		}
	}

	// Photos -- an evicted original leaves only a thumbnail on the disk, and
	// that distinction is the whole reason this box exists.
	if rows, err := db.Query(`
		SELECT original_filename, filename, trashed, original_local, date_created
		FROM photos_asset`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var orig, fn, when sql.NullString
			var trashed, origLocal sql.NullFloat64
			if rows.Scan(&orig, &fn, &trashed, &origLocal, &when) != nil {
				continue
			}
			name := orig.String
			if name == "" {
				name = fn.String
			}
			switch {
			case trashed.Valid && trashed.Float64 != 0:
				add(vdPhotoTrashed, "휴지통으로 옮겨짐. 30일 뒤 계정에서도 사라짐", name, "", 0, when.String)
			case origLocal.Valid && origLocal.Float64 == 0:
				add(vdPhotoCloud,
					"원본이 이 디스크에서 제거되고 iCloud에만 있음. 로컬에 남은 것은 썸네일뿐이며 원본은 iCloud에서 별도로 확보해야 함",
					name, "", 0, when.String)
			default:
				add(vdPhotoLocal, "원본이 이 디스크에 있음", name, "", 0, when.String)
			}
		}
	}

	if len(groups) == 0 {
		return nil
	}

	// Strongest first. This box is read to find what is NOT on the disk, so
	// failures and cloud-only items come before everything that is simply fine.
	rank := map[string]int{
		vdUploadFailed: 0, vdPhotoCloud: 1, vdPhotoTrashed: 2,
		vdUploading: 3, vdSynced: 4, vdPhotoLocal: 5,
	}
	sort.SliceStable(order, func(i, j int) bool { return rank[order[i]] < rank[order[j]] })

	a := &ICloudActivity{Headline: icloudHeadline(db, groups)}
	for _, v := range order {
		g := groups[v]
		sort.SliceStable(g.Files, func(i, j int) bool { return g.Files[i].bytes > g.Files[j].bytes })
		g.Total = humanBytes(g.sum)
		if len(g.Files) > iCloudActivityTopN {
			g.More = len(g.Files) - iCloudActivityTopN
			g.Files = g.Files[:iCloudActivityTopN]
		}
		a.Groups = append(a.Groups, *g)
	}
	return a
}

// icloudGroupSource gives the table and the exact query behind one verdict,
// so a group the report can only sample stays reachable in full.
//
// The iCloud Drive groups all come out of ONE artifact table.
// icloud_drive_record is CloudDocs' client.db/server.db flattened -- about 20
// internal tables poured into one, told apart by the "table" column -- so
// naming the artifact table alone would not be enough to find anything.
func icloudGroupSource(verdict string) (table, query string) {
	const drive = "icloud_drive_record"
	driveQuery := func(state int) string {
		return fmt.Sprintf(`SELECT item_filename, version_size, reconstructed_path, birthtime, modified_time
FROM %s
WHERE "table" = 'client_items'
  AND item_localsyncupstate = %d
  AND item_filename IS NOT NULL AND item_filename != ''
  AND (item_type IS NULL OR item_type != 0)   -- 폴더 제외
ORDER BY CAST(version_size AS REAL) DESC;`, drive, state)
	}
	switch verdict {
	case vdUploadFailed:
		return drive, driveQuery(3) + `

-- 실패 사유는 같은 테이블의 item_errors 쪽에 있습니다
SELECT error_domain, error_code, COUNT(*), MIN(error_timestamp), MAX(error_timestamp)
FROM ` + drive + ` WHERE "table" = 'item_errors' GROUP BY 1, 2;`
	case vdUploading:
		return drive, driveQuery(4)
	case vdSynced:
		return drive, driveQuery(0)
	case vdPhotoCloud:
		return "photos_asset", `SELECT original_filename, filename, date_created, local_availability, remote_availability
FROM photos_asset
WHERE (trashed IS NULL OR trashed = 0) AND original_local = 0;`
	case vdPhotoLocal:
		return "photos_asset", `SELECT original_filename, filename, date_created
FROM photos_asset
WHERE (trashed IS NULL OR trashed = 0)
  AND NOT (original_local IS NOT NULL AND original_local = 0);`
	case vdPhotoTrashed:
		return "photos_asset", `SELECT original_filename, filename, date_created
FROM photos_asset WHERE trashed IS NOT NULL AND trashed != 0;`
	}
	return "", ""
}

// icloudUploadErrorSummary names why uploads failed, from the error rows
// themselves. The raw domain and code travel with the reading so a wrong
// reading stays checkable against the source.
func icloudUploadErrorSummary(db *sql.DB) string {
	var domain, first, last sql.NullString
	var code sql.NullFloat64
	var n int
	err := db.QueryRow(`
		SELECT error_domain, error_code, COUNT(*), MIN(error_timestamp), MAX(error_timestamp)
		FROM icloud_drive_record WHERE "table" = 'item_errors'
		GROUP BY error_domain, error_code ORDER BY COUNT(*) DESC LIMIT 1`).
		Scan(&domain, &code, &n, &first, &last)
	if err != nil || n == 0 {
		return "이 기기에서 올리려 했으나 계정에 올라가지 않음"
	}
	return fmt.Sprintf("%s (%s %d) · %d건 · %s ~ %s",
		icloudErrorReason(domain.String, int(code.Float64)),
		domain.String, int(code.Float64), n, trimStamp(first.String), trimStamp(last.String))
}

// icloudErrorReason reads a CloudKit error code. An unrecognised code is
// reported as unrecognised rather than guessed; the number is printed either
// way, so the reader can look it up.
func icloudErrorReason(domain string, code int) string {
	if domain != "CKErrorDomain" {
		return "업로드 실패"
	}
	switch code {
	case 4:
		return "네트워크 오류"
	case 6:
		return "서버가 요청을 거부함"
	case 7:
		return "요청 한도 초과"
	case 25:
		return "iCloud 저장 공간 부족"
	}
	return "업로드 실패 (코드 미상)"
}

// trimStamp shortens 2026-06-23T02:32:55Z to 2026-06-23 02:32 for display.
func trimStamp(s string) string {
	s = strings.Trim(s, `"`)
	if i := strings.IndexByte(s, 'T'); i > 0 && len(s) >= i+6 {
		return s[:i] + " " + s[i+1:i+6]
	}
	return s
}

func humanBytes(b float64) string {
	switch {
	case b <= 0:
		return ""
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", b/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", b/(1<<10))
	}
	return fmt.Sprintf("%.0f B", b)
}

// icloudHeadline is the three lines an examiner needs before any table: what
// the account holds, how much of it is physically here, and what failed.
func icloudHeadline(db *sql.DB, groups map[string]*ICloudGroup) []string {
	var out []string

	var serverItems int
	_ = db.QueryRow(`SELECT COUNT(*) FROM icloud_drive_record WHERE "table" = 'server_items'`).Scan(&serverItems)
	local, cloudOnly := 0, 0
	if rows, err := db.Query(`SELECT content_local FROM icloud_drive_file`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var c sql.NullBool
			if rows.Scan(&c) == nil && c.Bool {
				local++
			} else {
				cloudOnly++
			}
		}
	}
	if serverItems > 0 || local+cloudOnly > 0 {
		out = append(out, fmt.Sprintf(
			"iCloud Drive — 계정에 %d개 항목. 이 디스크에 내용이 있는 것 %d개, 이름만 있는 것(.icloud 플레이스홀더) %d개",
			serverItems, local, cloudOnly))
	}

	// Counted from the groups themselves, not re-queried, so the headline can
	// never disagree with the tables printed directly below it.
	photos, evicted := 0, 0
	for _, v := range []string{vdPhotoCloud, vdPhotoLocal, vdPhotoTrashed} {
		if g, ok := groups[v]; ok {
			photos += g.Count
			if v == vdPhotoCloud {
				evicted = g.Count
			}
		}
	}
	if photos > 0 {
		out = append(out, fmt.Sprintf(
			"사진 — 자산 %d개. 그중 %d개는 원본이 이 디스크에 없고 iCloud에만 있음", photos, evicted))
	}

	if g, ok := groups[vdUploadFailed]; ok {
		out = append(out, fmt.Sprintf(
			"동기화 실패 — %d개 / %s 가 계정에 올라가지 못함. %s", g.Count, humanBytes(g.sum), g.Detail))
	}
	return out
}
