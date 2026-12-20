package parsers

import (
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

func parseBrowserHistory(filesDir, username, hostname string) []models.Artifact {
	var all []models.Artifact
	if username == "" {
		return all
	}
	safariDB := userPath(filesDir, username, "Library", "Safari", "History.db")
	all = append(all, parseSafariHistory(safariDB, hostname)...)

	// Chrome keeps one History per profile directory and the names are
	// arbitrary ("Default", "Profile 1", ...), so the profile is discovered
	// rather than assumed. Hardcoding "Default" left every other profile's
	// entire browsing and download history unparsed.
	chromeRoot := userPath(filesDir, username, "Library", "Application Support", "Google", "Chrome")
	profiles, _ := filepath.Glob(filepath.Join(chromeRoot, "*", "History"))
	for _, chromeDB := range profiles {
		profile := filepath.Base(filepath.Dir(chromeDB))
		all = append(all, parseChromeHistory(chromeDB, hostname)...)
		all = append(all, parseChromeVisits(chromeDB, profile, hostname)...)
		all = append(all, parseChromeDownloads(chromeDB, profile, hostname)...)
	}
	return all
}

func parseSafariHistory(dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "stat: "+err.Error()))
	}

	tmp, err := openCopiedDB(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "openCopiedDB: "+err.Error()))
	}
	defer func() {
		os.Remove(tmp)
		os.Remove(tmp + "-wal")
		os.Remove(tmp + "-shm")
	}()

	// Copy WAL/SHM if present
	for _, suf := range []string{"-wal", "-shm"} {
		if data, err := os.ReadFile(dbPath + suf); err == nil {
			os.WriteFile(tmp+suf, data, 0600) //nolint:errcheck
		}
	}

	db, err := sql.Open("sqlite3", tmp+"?immutable=1")
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT url, title, visit_time, visit_count
		FROM history_visits
		JOIN history_items ON history_visits.history_item = history_items.id
		ORDER BY visit_time DESC
	`)
	if err != nil {
		// Safari's schema has changed before; without this the report would
		// simply show no browsing history at all.
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "query: "+err.Error()))
	}
	defer rows.Close()

	macEpoch := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	dropped := 0
	for rows.Next() {
		// Every column is scanned as Null*: `title` is routinely NULL (a
		// visit to a page whose title was never recorded), and scanning SQL
		// NULL into a plain string/float64/int always errors in
		// database/sql -- which silently dropped every such visit. Same
		// trap quarantine.go documents for its own columns.
		var url, title sql.NullString
		var visitTime sql.NullFloat64
		var visitCount sql.NullInt64
		if err := rows.Scan(&url, &title, &visitTime, &visitCount); err != nil {
			dropped++
			continue
		}
		visitDT := macEpoch.Add(time.Duration(visitTime.Float64) * time.Second)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "browser_history",
			ArtifactType: "safari_history",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"url":         url.String,
				"title":       title.String,
				"visit_time":  visitDT.Format(time.RFC3339),
				"visit_count": visitCount.Int64,
			},
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  dbPath,
				CollectedAt: nowStr(),
			},
		})
	}

	// rows.Next() returns false on error just as it does at end-of-rows;
	// without Err() a read that died a third of the way through is reported
	// as a complete history.
	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "iteration aborted -- result is partial: " + err.Error()
	}
	return append(artifacts, parseSummary("browser_history", hostname, dbPath, len(artifacts), dropped, errStr))
}

func parseChromeHistory(dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "stat: "+err.Error()))
	}

	tmp, err := openCopiedDB(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "openCopiedDB: "+err.Error()))
	}
	defer func() {
		os.Remove(tmp)
		os.Remove(tmp + "-wal")
		os.Remove(tmp + "-shm")
	}()

	for _, suf := range []string{"-wal", "-shm"} {
		walPath := filepath.Dir(dbPath) + "/" + filepath.Base(dbPath) + suf
		if data, err := os.ReadFile(walPath); err == nil {
			os.WriteFile(tmp+suf, data, 0600) //nolint:errcheck
		}
	}

	db, err := sql.Open("sqlite3", tmp+"?immutable=1")
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT url, title, visit_count, last_visit_time
		FROM urls
		ORDER BY last_visit_time DESC
	`)
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "query: "+err.Error()))
	}
	defer rows.Close()

	const chromeToUnixDelta int64 = 11644473600
	dropped := 0
	for rows.Next() {
		// Null* for the same reason as Safari above: a NULL title otherwise
		// errors the Scan and drops the whole visit.
		var url, title sql.NullString
		var visitCount, lastVisitTime sql.NullInt64
		if err := rows.Scan(&url, &title, &visitCount, &lastVisitTime); err != nil {
			dropped++
			continue
		}
		unixSec := lastVisitTime.Int64/1000000 - chromeToUnixDelta
		visitDT := time.Unix(unixSec, (lastVisitTime.Int64%1000000)*1000)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "browser_history",
			ArtifactType: "chrome_history",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"url":             url.String,
				"title":           title.String,
				"visit_count":     visitCount.Int64,
				"last_visit_time": visitDT.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  dbPath,
				CollectedAt: nowStr(),
			},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "iteration aborted -- result is partial: " + err.Error()
	}
	return append(artifacts, parseSummary("browser_history", hostname, dbPath, len(artifacts), dropped, errStr))
}

// parseChromeDownloads reads Chrome's download history, which lives in the
// same History DB as browsing but in its own tables and is not reachable from
// `urls` at all: a link that returns an attachment is turned into a download
// rather than a page visit, so it never becomes a row there.
//
// That is not a corner case. On a real collection the machine's only
// anti-forensic tool arrived through Chrome, and the acquisition left:
//
//	quarantine_event  agent "Chrome", data_url and origin_url both empty --
//	                  recent macOS does not fill them in for Chrome
//	urls              five rows, none of them the download
//	recent_file       the .dmg sitting in ~/Downloads, matched by filename
//
// Nothing said where the file came from. Safari's download list was already
// parsed; Chrome's was the asymmetry.
func parseChromeDownloads(dbPath, profile, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "downloads stat: "+err.Error()))
	}

	tmp, err := openCopiedDB(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "downloads openCopiedDB: "+err.Error()))
	}
	defer func() {
		os.Remove(tmp)
		os.Remove(tmp + "-wal")
		os.Remove(tmp + "-shm")
	}()
	for _, suf := range []string{"-wal", "-shm"} {
		if data, rerr := os.ReadFile(dbPath + suf); rerr == nil {
			os.WriteFile(tmp+suf, data, 0600) //nolint:errcheck
		}
	}

	db, err := sql.Open("sqlite3", tmp+"?immutable=1")
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "downloads sql.Open: "+err.Error()))
	}
	defer db.Close()

	if firstExistingTable(db, "downloads") == "" {
		// No downloads table at all means a schema this parser does not know,
		// not "nothing was ever downloaded" -- the difference has to be visible.
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0,
			"History DB에 downloads 테이블이 없음 -- Chrome 스키마가 예상과 다름"))
	}

	chains := chromeDownloadChains(db)

	// Chrome has added columns to `downloads` over the years, so each optional
	// one is selected only if the schema actually has it.
	cols := tableColumns(db, "downloads")
	sel := []string{"id", "target_path", "start_time"}
	for _, c := range []string{"end_time", "received_bytes", "total_bytes", "state", "opened", "referrer", "tab_url", "mime_type"} {
		if cols[c] {
			sel = append(sel, c)
		}
	}
	rows, err := db.Query("SELECT " + strings.Join(sel, ", ") + " FROM downloads ORDER BY start_time DESC")
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "downloads query: "+err.Error()))
	}
	defer rows.Close()

	dropped := 0
	for rows.Next() {
		vals := make([]sql.NullString, len(sel))
		ptrs := make([]interface{}, len(sel))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			dropped++
			continue
		}
		got := map[string]string{}
		for i, c := range sel {
			if vals[i].Valid {
				got[c] = vals[i].String
			}
		}

		data := map[string]interface{}{
			"profile": profile,
			"path":    got["target_path"],
		}
		for _, c := range []string{"referrer", "tab_url", "mime_type", "received_bytes", "total_bytes", "state", "opened"} {
			if got[c] != "" {
				data[c] = got[c]
			}
		}
		// The chain is every URL the download passed through. The last is the
		// file actually fetched; earlier ones are the redirects that led there,
		// and both matter when the question is where a file came from.
		if chain := chains[got["id"]]; len(chain) > 0 {
			data["url"] = chain[len(chain)-1]
			if len(chain) > 1 {
				data["url_chain"] = strings.Join(chain, " -> ")
			}
		}
		var when *time.Time
		if t, ok := chromeTime(got["start_time"]); ok {
			when = &t
			data["date_added"] = t.Format(time.RFC3339)
		}
		if t, ok := chromeTime(got["end_time"]); ok {
			data["date_finished"] = t.Format(time.RFC3339)
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			EventTime:    when,
			CollectorID:  "browser_history",
			ArtifactType: "chrome_download",
			Hostname:     hostname,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "downloads iteration aborted -- result is partial: " + err.Error()
	}
	return append(artifacts, parseSummary("browser_history", hostname, dbPath, len(artifacts), dropped, errStr))
}

// chromeDownloadChains maps a download id to its redirect chain, in order.
// The table is "downloads_url_chains" in current Chrome; the singular is
// accepted too rather than betting the whole chain on one spelling.
func chromeDownloadChains(db *sql.DB) map[string][]string {
	out := map[string][]string{}
	table := firstExistingTable(db, "downloads_url_chains", "downloads_url_chain")
	if table == "" {
		return out
	}
	rows, err := db.Query("SELECT id, url FROM " + table + " ORDER BY id, chain_index")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, url sql.NullString
		if rows.Scan(&id, &url) != nil || !url.Valid {
			continue
		}
		out[id.String] = append(out[id.String], url.String)
	}
	return out
}

// chromeTime converts Chrome's microseconds-since-1601 stamp. Zero means "not
// set" (an unfinished download has no end_time) rather than the year 1601.
func chromeTime(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	const chromeToUnixDelta int64 = 11644473600
	sec := n/1000000 - chromeToUnixDelta
	if sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

// chromeTransitionCore maps the low byte of Chrome's transition bitfield.
// Values are Chromium's page_transition_types.h. The raw integer is recorded
// alongside the label on every row, so a mapping that drifts against a future
// Chrome can still be re-read from the stored value rather than being lost.
var chromeTransitionCore = map[int64]string{
	0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe",
	4: "manual_subframe", 5: "generated", 6: "start_page", 7: "form_submit",
	8: "reload", 9: "keyword", 10: "keyword_generated",
}

// chromeTransitionFlags are the qualifier bits above the core type.
var chromeTransitionFlags = []struct {
	bit   int64
	label string
}{
	{0x00800000, "forward_back"},
	{0x01000000, "from_address_bar"},
	{0x02000000, "home_page"},
	{0x04000000, "from_api"},
	{0x10000000, "chain_start"},
	{0x20000000, "chain_end"},
	{0x40000000, "client_redirect"},
	{0x80000000, "server_redirect"},
}

func chromeTransition(v int64) (core, flags string) {
	core = chromeTransitionCore[v&0xFF]
	var out []string
	for _, f := range chromeTransitionFlags {
		if v&f.bit != 0 {
			out = append(out, f.label)
		}
	}
	return core, strings.Join(out, ",")
}

// parseChromeVisits reads one row per visit. The `urls` table parsed above is
// aggregated -- one row per unique URL carrying a total count and only the
// LAST visit time -- so every earlier visit to a page has no timestamp of its
// own there, and a page visited once a month ago and once this morning is
// indistinguishable from one visited twice this morning.
//
// `visits` also carries the transition, which says HOW the page was reached:
// "typed" is the user entering an address, "link" is a click, and the redirect
// qualifiers mark navigation the user never chose. Safari's history was
// already parsed per visit; Chrome was again the aggregate one.
func parseChromeVisits(dbPath, profile, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "visits stat: "+err.Error()))
	}

	tmp, err := openCopiedDB(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "visits openCopiedDB: "+err.Error()))
	}
	defer func() {
		os.Remove(tmp)
		os.Remove(tmp + "-wal")
		os.Remove(tmp + "-shm")
	}()
	for _, suf := range []string{"-wal", "-shm"} {
		if data, rerr := os.ReadFile(dbPath + suf); rerr == nil {
			os.WriteFile(tmp+suf, data, 0600) //nolint:errcheck
		}
	}

	db, err := sql.Open("sqlite3", tmp+"?immutable=1")
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "visits sql.Open: "+err.Error()))
	}
	defer db.Close()

	if firstExistingTable(db, "visits") == "" {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0,
			"History DB에 visits 테이블이 없음 -- Chrome 스키마가 예상과 다름"))
	}

	// LEFT JOIN, not JOIN: a visit whose urls row has been deleted still
	// happened, and dropping it would quietly shrink the timeline.
	cols := tableColumns(db, "visits")
	sel := []string{"v.id", "v.visit_time", "v.transition"}
	names := []string{"id", "visit_time", "transition"}
	for _, c := range []string{"from_visit", "visit_duration", "opener_visit"} {
		if cols[c] {
			sel = append(sel, "v."+c)
			names = append(names, c)
		}
	}
	sel = append(sel, "u.url", "u.title")
	names = append(names, "url", "title")

	rows, err := db.Query("SELECT " + strings.Join(sel, ", ") +
		" FROM visits v LEFT JOIN urls u ON u.id = v.url ORDER BY v.visit_time DESC")
	if err != nil {
		return append(artifacts, parseSummary("browser_history", hostname, dbPath, 0, 0, "visits query: "+err.Error()))
	}
	defer rows.Close()

	dropped := 0
	for rows.Next() {
		vals := make([]sql.NullString, len(sel))
		ptrs := make([]interface{}, len(sel))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			dropped++
			continue
		}
		got := map[string]string{}
		for i, n := range names {
			if vals[i].Valid {
				got[n] = vals[i].String
			}
		}

		data := map[string]interface{}{
			"profile":  profile,
			"url":      got["url"],
			"title":    got["title"],
			"visit_id": got["id"],
		}
		if raw, err := strconv.ParseInt(got["transition"], 10, 64); err == nil {
			core, flags := chromeTransition(raw)
			data["transition_raw"] = raw
			if core != "" {
				data["transition"] = core
			}
			if flags != "" {
				data["transition_flags"] = flags
			}
		}
		for _, c := range []string{"from_visit", "visit_duration", "opener_visit"} {
			if got[c] != "" && got[c] != "0" {
				data[c] = got[c]
			}
		}
		var when *time.Time
		if t, ok := chromeTime(got["visit_time"]); ok {
			when = &t
			data["visit_time"] = t.Format(time.RFC3339)
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			EventTime:    when,
			CollectorID:  "browser_history",
			ArtifactType: "chrome_visit",
			Hostname:     hostname,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "visits iteration aborted -- result is partial: " + err.Error()
	}
	return append(artifacts, parseSummary("browser_history", hostname, dbPath, len(artifacts), dropped, errStr))
}
