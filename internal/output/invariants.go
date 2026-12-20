package output

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// An Invariant is a property every finished artifacts.db must have, phrased
// as a query that returns the rows breaking it.
//
// These exist because of how the defects they look for were found: by hand,
// months after they started, by someone querying raw values and comparing
// them with the artifact they came from. Every mail_message row had been
// dated 31 years into the future and carried a row id where its subject
// belonged, and nothing said so -- the report rendered 2,083 rows that
// looked like rows. None of this is about parsing better. It is about the
// output being able to say when it is wrong.
//
// What belongs here is a property that is true by construction, not a
// guess at what the data should look like. "No event can postdate the
// collection that captured it" is the former. "Mail subjects are rarely
// numeric" is the latter, and would start crying wolf the first time
// someone's subject line was a number.
type Invariant struct {
	Name  string
	Means string // what a violation tells the reader
	Query string // must select exactly one column: the violating row count
	Args  []interface{}
}

// An InvariantResult is one invariant's verdict on one database.
type InvariantResult struct {
	Invariant
	Count int
	Err   error
}

// Violated reports whether this invariant found anything, which is also
// the only state worth putting in front of a reader.
func (r InvariantResult) Violated() bool { return r.Err == nil && r.Count > 0 }

// buildInvariants assembles the checks for one collection. They need the
// collection's own directory and the time it was read, so they are built
// per run rather than declared as a package-level table.
func buildInvariants(db *sql.DB, collectionDir string, readAt time.Time) []Invariant {
	var inv []Invariant

	// Nothing in a collection can have happened after the collection read
	// it. This is what catches a timestamp parsed against the wrong epoch
	// or the wrong zone, and it is the check that would have caught the
	// mail epoch bug (2,083 rows in the 2050s), install.log's year
	// anchoring (241 rows a month out) and syslog local time read as UTC
	// (1,992 rows nine hours out) on the day each was introduced.
	ceiling := readAt.UTC().Format(DBTimeLayout)
	for _, t := range tablesWithColumn(db, "event_time") {
		inv = append(inv, Invariant{
			Name:  t + ".event_time 이 수집 시각 이후",
			Means: "시각 해석이 틀렸습니다 (에폭·타임존·연도 중 하나). 수집물이 담을 수 없는 미래입니다",
			Query: fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE event_time <> '' AND event_time > ?`, quoteIdent(t)),
			Args:  []interface{}{ceiling},
		})
	}

	// event_time is not where every parser puts its evidence time. Plenty
	// of tables name theirs for what it is -- visit_time, last_visit_time,
	// start_time, end_time, last_modified, mod_time, date_added, birthtime,
	// modified_time -- and the loop above cannot see any of them. On the
	// 2026-11-09 collection that left 140 checks passing while
	// chrome_history, chrome_visit, safari_history, app_usage,
	// tcc_permission, recent_file, spotlight_store_file, af_tool_config and
	// both iCloud tables were covered by nothing at all. The mail epoch bug
	// would have survived in any one of them.
	//
	// The value guard is what makes matching on the name safe. GLOB keeps
	// the comparison to values that begin with a four-digit year, so a
	// column holding raw epochs -- icloud_drive_record.item_birthtime and
	// its neighbours, kept raw on purpose -- contributes no rows rather than
	// false ones, and a name that turns out to hold something else costs
	// nothing. strftime then normalizes the offset: compared as text,
	// "2026-11-09T07:50:46+09:00" sorts after a "2026-11-09T00:04:02Z"
	// ceiling when it is in fact nine hours before it.
	for _, tc := range timeLikeColumns(db) {
		inv = append(inv, Invariant{
			Name:  tc.table + "." + tc.column + " 이 수집 시각 이후",
			Means: "시각 해석이 틀렸습니다 (에폭·타임존·연도 중 하나). 수집물이 담을 수 없는 미래입니다",
			Query: fmt.Sprintf(
				`SELECT COUNT(*) FROM %s WHERE %s GLOB '[12][0-9][0-9][0-9]-*' AND strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ', %s) > ?`,
				quoteIdent(tc.table), quoteIdent(tc.column), quoteIdent(tc.column)),
			Args: []interface{}{ceiling},
		})
	}

	// A path column names where something lived on the examined machine.
	// source_path is the exception by design -- it says where inside the
	// collection the evidence was read from -- so only the others are
	// checked. mail_message_body.path stored the collection-internal copy
	// path for all 2,082 of its rows, a location that exists on no
	// machine under examination and changes with every run's folder name.
	if collectionDir != "" {
		prefix := strings.TrimRight(strings.ReplaceAll(collectionDir, `\`, "/"), "/") + "/files/%"
		for _, col := range []string{"path", "file_path", "original_path"} {
			for _, t := range tablesWithColumn(db, col) {
				inv = append(inv, Invariant{
					Name:  t + "." + col + " 가 수집물 내부 경로",
					Means: "대상 머신에 존재하지 않는 경로입니다. originalPath() 를 거치지 않았습니다",
					Query: fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE %s LIKE ?`,
						quoteIdent(t), quoteIdent(col)),
					Args: []interface{}{prefix},
				})
			}
		}
	}

	return inv
}

// CheckInvariants runs every invariant against a finished artifacts.db and
// returns one result per check, violations and all. collectionDir is the
// run's own output directory and readAt is when it was collected; both come
// from the caller because the database does not reliably know either.
func CheckInvariants(db *sql.DB, collectionDir string, readAt time.Time) []InvariantResult {
	invs := buildInvariants(db, collectionDir, readAt)
	results := make([]InvariantResult, 0, len(invs))
	for _, iv := range invs {
		r := InvariantResult{Invariant: iv}
		if err := db.QueryRow(iv.Query, iv.Args...).Scan(&r.Count); err != nil {
			r.Err = err
		}
		results = append(results, r)
	}
	return results
}

// tablesWithColumn lists the artifact tables carrying a given column, so an
// invariant covers whatever the parsers actually produced rather than a
// hand-kept list that drifts the moment someone adds a table.
func tablesWithColumn(db *sql.DB, column string) []string {
	types, err := ListArtifactTypes(db)
	if err != nil {
		return nil
	}
	var out []string
	for _, t := range types {
		rows, err := db.Query(`SELECT 1 FROM pragma_table_info(?) WHERE name = ?`, t, column)
		if err != nil {
			continue
		}
		if rows.Next() {
			out = append(out, t)
		}
		rows.Close()
	}
	return out
}

// A tableColumn is one column to check, named by its table.
type tableColumn struct{ table, column string }

// timeLikeColumns finds the evidence-time columns that are not called
// event_time, matching on the column name because that is the thing a
// parser author chooses. The three columns every artifact carries are
// excluded: timestamp and collected_at are when this tool wrote the row,
// not when anything happened on the examined machine, and event_time is
// already covered.
func timeLikeColumns(db *sql.DB) []tableColumn {
	types, err := ListArtifactTypes(db)
	if err != nil {
		return nil
	}
	var out []tableColumn
	for _, t := range types {
		rows, err := db.Query(`
			SELECT name FROM pragma_table_info(?)
			WHERE name NOT IN ('event_time', 'timestamp', 'collected_at')
			  AND (name LIKE '%time%' OR name LIKE '%date%' OR name LIKE '%modified%')
			ORDER BY name`, t)
		if err != nil {
			continue
		}
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err == nil {
				out = append(out, tableColumn{table: t, column: c})
			}
		}
		rows.Close()
	}
	return out
}

// InvariantArtifacts turns the verdicts into rows for artifacts.db: one per
// violation, plus a summary that is written whether or not anything failed.
//
// The summary is the point of the whole exercise. A report that says
// nothing about its own integrity reads the same whether the checks passed
// or never ran, which is the state the mail bug lived in for months.
func InvariantArtifacts(hostname string, results []InvariantResult) []models.Artifact {
	var arts []models.Artifact
	violated, failed, rows := 0, 0, 0
	for _, r := range results {
		if r.Err != nil {
			failed++
			continue
		}
		if !r.Violated() {
			continue
		}
		violated++
		rows += r.Count
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "invariants",
			ArtifactType: "parse_invariant_violation",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"invariant": r.Name,
				"means":     r.Means,
				"row_count": r.Count,
				"query":     r.Query,
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: time.Now().Format(time.RFC3339)},
		})
	}
	arts = append(arts, models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "invariants",
		ArtifactType: "parse_invariant_summary",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"checks_run":     len(results),
			"violated":       violated,
			"rows_affected":  rows,
			"checks_errored": failed,
		},
		Metadata: models.ArtifactMetadata{Success: true, CollectedAt: time.Now().Format(time.RFC3339)},
	})
	return arts
}
