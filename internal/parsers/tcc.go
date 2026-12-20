package parsers

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parseTCCUser and parseTCCSystem are split because ParseAll now runs
// user-scoped parsers once per collected account: leaving the system TCC.db
// in the same function would re-parse and duplicate it for every user.
func parseTCCUser(filesDir, username, hostname string) []models.Artifact {
	if username == "" {
		return nil
	}
	userDB := userPath(filesDir, username, "Library", "Application Support", "com.apple.TCC", "TCC.db")
	return parseTCCDatabase(userDB, "user", hostname)
}

func parseTCCSystem(filesDir, hostname string) []models.Artifact {
	systemDB := filepath.Join(filesDir, "Library", "Application Support", "com.apple.TCC", "TCC.db")
	return parseTCCDatabase(systemDB, "system", hostname)
}

func parseTCCDatabase(dbPath, dbType, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("tcc_permissions", hostname, dbPath, 0, 0, dbType+" stat: "+err.Error()))
	}

	tmp := fmt.Sprintf("%s/tcc_%s_parser.db", os.TempDir(), dbType)
	data, err := os.ReadFile(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("tcc_permissions", hostname, dbPath, 0, 0, dbType+" read: "+err.Error()))
	}
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return append(artifacts, parseSummary("tcc_permissions", hostname, dbPath, 0, 0, dbType+" temp write: "+err.Error()))
	}
	defer os.Remove(tmp)
	// TCC.db is written to constantly (every permission grant/revoke); the
	// most recent grants can be sitting only in the WAL file until it's
	// checkpointed. See openCopiedDBWithWAL's doc comment.
	for _, suf := range []string{"-wal", "-shm"} {
		if walData, err := os.ReadFile(dbPath + suf); err == nil {
			os.WriteFile(tmp+suf, walData, 0600) //nolint:errcheck
			defer os.Remove(tmp + suf)
		}
	}

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, parseSummary("tcc_permissions", hostname, dbPath, 0, 0, dbType+" sql.Open: "+err.Error()))
	}
	defer db.Close()

	queries := []string{
		`SELECT service, client, client_type, auth_value, auth_reason, indirect_object_identifier, last_modified FROM access`,
		`SELECT service, client, client_type, allowed, prompt_count, last_modified FROM access`,
	}

	var rows *sql.Rows
	for _, q := range queries {
		rows, err = db.Query(q)
		if err == nil {
			break
		}
	}
	if err != nil || rows == nil {
		// Apple has changed TCC's schema more than once -- which is why
		// there are two queries here at all. When a future version matches
		// neither, "no app holds camera/mic/full-disk access" and "we could
		// not read TCC.db" have to be distinguishable.
		return append(artifacts, parseSummary("tcc_permissions", hostname, dbPath, 0, 0,
			dbType+" 알려진 TCC 스키마 2종 모두 실패 (macOS 버전 변경 가능성): "+err.Error()))
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return append(artifacts, parseSummary("tcc_permissions", hostname, dbPath, 0, 0, dbType+" columns: "+err.Error()))
	}
	dropped := 0
	for rows.Next() {
		values := make([]interface{}, len(columns))
		ptrs := make([]interface{}, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			dropped++
			continue
		}
		record := map[string]interface{}{"database_type": dbType}
		for i, col := range columns {
			switch v := values[i].(type) {
			case []byte:
				record[col] = string(v)
			case int64:
				if col == "last_modified" {
					record[col] = time.Unix(v, 0).Format(time.RFC3339)
				} else {
					record[col] = v
				}
			default:
				record[col] = v
			}
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "tcc_permissions",
			ArtifactType: "tcc_permission",
			Hostname:     hostname,
			Data:         record,
			Metadata: models.ArtifactMetadata{
				Success:      true,
				RequiresRoot: dbType == "system",
				SourcePath:   dbPath,
				CollectedAt:  nowStr(),
			},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = dbType + " iteration aborted -- result is partial: " + err.Error()
	}
	return append(artifacts, parseSummary("tcc_permissions", hostname, dbPath, len(artifacts), dropped, errStr))
}
