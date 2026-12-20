package parsers

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parseStocksCache reads the Stocks app's cache database
// (~/Library/Group Containers/group.com.apple.stocks/Library/Caches/shared-database).
//
// This is an undocumented, internal Apple cache format with no stable public
// schema (on a real collection this file was a valid but table-less SQLite
// database, presumably because Stocks had never been opened by that user).
// Rather than hardcode column names that could be wrong on a different macOS
// version, this walks whatever tables/columns actually exist and reports each
// row as a generic key-value map — same idea as FormatRawJSON, but per row so
// it is still individually searchable/taggable like other artifacts.
func parseStocksCache(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbPath := userPath(filesDir, username, "Library", "Group Containers", "group.com.apple.stocks", "Library", "Caches", "shared-database")
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("stocks_cache", hostname, dbPath, 0, 0, "stat: "+err.Error()))
	}

	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("stocks_cache", hostname, dbPath, 0, 0, "openCopiedDBWithWAL: "+err.Error()))
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, parseSummary("stocks_cache", hostname, dbPath, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	tableRows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name != 'sqlite_sequence'`)
	if err != nil {
		return append(artifacts, parseSummary("stocks_cache", hostname, dbPath, 0, 0, "table list: "+err.Error()))
	}
	var tables []string
	for tableRows.Next() {
		var name string
		if tableRows.Scan(&name) == nil {
			tables = append(tables, name)
		}
	}
	tableErr := tableRows.Err()
	tableRows.Close()
	if tableErr != nil {
		return append(artifacts, parseSummary("stocks_cache", hostname, dbPath, 0, 0, "table list iteration: "+tableErr.Error()))
	}

	// Recorded because this parser produced 0 artifacts on a real run with
	// the file present and collected, and every path above returned the
	// same empty slice -- there was no way to tell an unreadable DB from an
	// empty one.
	problems := []string{}
	dropped := 0
	for _, table := range tables {
		rows, err := db.Query(fmt.Sprintf("SELECT * FROM [%s]", table))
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

			data := map[string]interface{}{"table": table}
			for i, col := range cols {
				if b, ok := vals[i].([]byte); ok {
					data[col] = blobValue(b)
				} else {
					data[col] = vals[i]
				}
			}

			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "user_data",
				ArtifactType: "stocks_cache_row",
				Hostname:     hostname,
				Data:         data,
				Metadata:     models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
			})
		}
		if err := rows.Err(); err != nil {
			problems = append(problems, table+" iteration aborted (partial): "+err.Error())
		}
		rows.Close()
	}

	errStr := ""
	if len(problems) > 0 {
		errStr = strings.Join(problems, " / ")
	}
	summary := parseSummary("stocks_cache", hostname, dbPath, len(artifacts), dropped, errStr)
	summary.Data["table_count"] = len(tables)
	summary.Data["tables"] = strings.Join(tables, ",")
	return append(artifacts, summary)
}
