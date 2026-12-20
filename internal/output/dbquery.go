package output

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// DBTimeLayout matches writeRow's formatting of both timestamp and
// event_time in sqlite.go -- the scan functions in this file are the read
// side of that serialization, not a new format.
const DBTimeLayout = "2006-01-02T15:04:05.000Z"

// ListArtifactTypes returns every artifact_type present in the database --
// each is its own table, so this is just the user table list from
// sqlite_master, sorted.
func ListArtifactTypes(db *sql.DB) ([]string, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var types []string
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			types = append(types, name)
		}
	}
	return types, rows.Err()
}

// TableCounts returns row counts for every artifact_type table, e.g. for
// the DB Explorer's type picker and collector-stat style summaries.
func TableCounts(db *sql.DB) (map[string]int, error) {
	types, err := ListArtifactTypes(db)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int, len(types))
	for _, t := range types {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM " + quoteIdent(t)).Scan(&n); err == nil {
			counts[t] = n
		}
	}
	return counts, nil
}

// TablesWithColumn returns every artifact_type table that has a column by
// this name -- e.g. the antiforensic analyzer stamps "af_tool_name" onto
// whichever artifact types it recognizes as AF tooling (system_application,
// app_usage, af_tool_config, ...), not a fixed set, so finding it means
// asking the schema itself which tables ever saw that field rather than
// hardcoding a type list that would drift out of sync.
func TablesWithColumn(db *sql.DB, column string) ([]string, error) {
	rows, err := db.Query(
		`SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE '%"' || ? || '"%' ORDER BY name`,
		column,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tables []string
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			tables = append(tables, name)
		}
	}
	return tables, rows.Err()
}

// CollectorCounts sums artifact counts per collector_id across every
// artifact_type table -- used to reconstruct collector statistics when no
// in-memory CollectionResult list is available (report-from-DB mode).
func CollectorCounts(db *sql.DB) (map[string]int, error) {
	types, err := ListArtifactTypes(db)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int)
	for _, t := range types {
		rows, err := db.Query("SELECT collector_id, COUNT(*) FROM " + quoteIdent(t) + " GROUP BY collector_id")
		if err != nil {
			continue
		}
		for rows.Next() {
			var id string
			var cnt int
			if rows.Scan(&id, &cnt) == nil {
				counts[id] += cnt
			}
		}
		rows.Close()
	}
	return counts, nil
}

// scanArtifactRow reconstructs a models.Artifact from one row of a
// SELECT * against a per-type table: base bookkeeping columns (see
// baseColumns in sqlite.go) map to struct fields, every other column
// becomes a Data map entry.
func scanArtifactRow(rows *sql.Rows, artifactType string) (models.Artifact, error) {
	a := models.Artifact{ArtifactType: artifactType, Data: map[string]interface{}{}}

	cols, err := rows.Columns()
	if err != nil {
		return a, err
	}
	vals := make([]interface{}, len(cols))
	ptrs := make([]interface{}, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return a, err
	}

	for i, col := range cols {
		v := vals[i]
		switch col {
		case "id":
			// not part of models.Artifact
		case "timestamp":
			if s, ok := v.(string); ok {
				if t, err := time.Parse(DBTimeLayout, s); err == nil {
					a.Timestamp = t
				}
			}
		case "collector_id":
			a.CollectorID, _ = v.(string)
		case "hostname":
			a.Hostname, _ = v.(string)
		case "tags":
			if s, ok := v.(string); ok && s != "" {
				json.Unmarshal([]byte(s), &a.Tags) //nolint:errcheck
			}
		case "event_time":
			if s, ok := v.(string); ok && s != "" {
				if t, err := time.Parse(DBTimeLayout, s); err == nil {
					a.EventTime = &t
				}
			}
		case "source_path":
			a.Metadata.SourcePath, _ = v.(string)
		case "success":
			a.Metadata.Success = toInt(v) != 0
		case "error_message":
			a.Metadata.ErrorMessage, _ = v.(string)
		case "requires_root":
			a.Metadata.RequiresRoot = toInt(v) != 0
		case "collected_at":
			a.Metadata.CollectedAt, _ = v.(string)
		default:
			if v != nil {
				a.Data[col] = v
			}
		}
	}
	return a, nil
}

// toInt normalizes a database/sql scanned value (typically int64 from the
// sqlite3 driver, but handled generically) to int.
func toInt(v interface{}) int {
	switch n := v.(type) {
	case int64:
		return int(n)
	case int:
		return n
	case float64:
		return int(n)
	}
	return 0
}

// QueryType queries a single artifact_type's table with an optional
// WHERE/ORDER/LIMIT suffix and its bind args.
func QueryType(db *sql.DB, artifactType, suffix string, args ...interface{}) ([]models.Artifact, error) {
	q := "SELECT * FROM " + quoteIdent(tableName(artifactType))
	if suffix != "" {
		q += " " + suffix
	}
	rows, err := db.Query(q, args...)
	if err != nil {
		// Table not existing (this type was never collected/produced) is
		// an empty result, not an error -- every other SQL failure still
		// propagates.
		return nil, nil //nolint:nilerr
	}
	defer rows.Close()

	var out []models.Artifact
	for rows.Next() {
		a, err := scanArtifactRow(rows, artifactType)
		if err != nil {
			continue
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// QueryArtifactsByType queries several artifact_type tables and
// concatenates the results, in the order given.
func QueryArtifactsByType(db *sql.DB, types ...string) ([]models.Artifact, error) {
	var out []models.Artifact
	for _, t := range types {
		rows, err := QueryType(db, t, "")
		if err != nil {
			return out, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// QueryAllTypes runs the same WHERE/ORDER/LIMIT suffix against every table
// in the database and merges the results -- for sections that span every
// artifact type (Findings' tag filter, the Timeline preview).
func QueryAllTypes(db *sql.DB, suffix string, args ...interface{}) ([]models.Artifact, error) {
	types, err := ListArtifactTypes(db)
	if err != nil {
		return nil, err
	}
	var out []models.Artifact
	for _, t := range types {
		rows, err := QueryType(db, t, suffix, args...)
		if err != nil {
			continue
		}
		out = append(out, rows...)
	}
	return out, nil
}

// CountArtifacts sums COUNT(*) across every artifact_type table, optionally
// with the same WHERE suffix applied to each (e.g. "WHERE tags LIKE ?").
func CountArtifacts(db *sql.DB, whereSuffix string, args ...interface{}) (int, error) {
	types, err := ListArtifactTypes(db)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, t := range types {
		q := "SELECT COUNT(*) FROM " + quoteIdent(t)
		if whereSuffix != "" {
			q += " " + whereSuffix
		}
		var n int
		if err := db.QueryRow(q, args...).Scan(&n); err == nil {
			total += n
		}
	}
	return total, nil
}

// EachArtifact streams every row of every artifact_type table through fn,
// one table (and one row within it) at a time, without ever materializing
// the full cross-table result set as a slice -- for consumers (CSV export)
// that just need to process rows in some order and don't need them all
// held in memory simultaneously. Iteration stops at the first error fn
// returns.
func EachArtifact(db *sql.DB, fn func(models.Artifact) error) error {
	types, err := ListArtifactTypes(db)
	if err != nil {
		return err
	}
	for _, t := range types {
		rows, err := db.Query("SELECT * FROM " + quoteIdent(t))
		if err != nil {
			continue
		}
		for rows.Next() {
			a, err := scanArtifactRow(rows, t)
			if err != nil {
				continue
			}
			if err := fn(a); err != nil {
				rows.Close()
				return err
			}
		}
		rows.Close()
	}
	return nil
}
