package parsers

import (
	"database/sql"
	"os"
	"path/filepath"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// Split for the same reason as parseTCCUser/parseTCCSystem: the system
// CoreDuet DB must be parsed once per collection, not once per account.
func parseKnowledgeCUser(filesDir, username, hostname string) []models.Artifact {
	if username == "" {
		return nil
	}
	return parseKnowledgeCDB(userPath(filesDir, username, "Library", "Application Support", "Knowledge", "knowledgeC.db"), hostname)
}

// parseKnowledgeCSystem reads the system-level CoreDuet DB (requires root +
// SIP disabled).
func parseKnowledgeCSystem(filesDir, hostname string) []models.Artifact {
	return parseKnowledgeCDB(filepath.Join(filesDir, "private", "var", "db", "CoreDuet", "Knowledge", "knowledgeC.db"), hostname)
}

func parseKnowledgeCDB(dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("knowledgec", hostname, dbPath, 0, 0, "stat: "+err.Error()))
	}

	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("knowledgec", hostname, dbPath, 0, 0, "openCopiedDBWithWAL: "+err.Error()))
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, parseSummary("knowledgec", hostname, dbPath, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT
			ZOBJECT.ZVALUESTRING,
			CAST(ZOBJECT.ZSTARTDATE AS INTEGER),
			CAST(ZOBJECT.ZENDDATE AS INTEGER),
			CAST((ZOBJECT.ZENDDATE - ZOBJECT.ZSTARTDATE) AS INTEGER)
		FROM ZOBJECT
		WHERE ZOBJECT.ZSTREAMNAME = "/app/usage"
			AND ZOBJECT.ZVALUESTRING IS NOT NULL
		ORDER BY ZOBJECT.ZSTARTDATE DESC
	`)
	if err != nil {
		return append(artifacts, parseSummary("knowledgec", hostname, dbPath, 0, 0, "query: "+err.Error()))
	}
	defer rows.Close()

	macEpoch := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	dropped := 0
	for rows.Next() {
		var appName sql.NullString
		var startDate, endDate, duration interface{}
		if err := rows.Scan(&appName, &startDate, &endDate, &duration); err != nil {
			dropped++
			continue
		}
		if !appName.Valid || appName.String == "" {
			continue
		}
		data := map[string]interface{}{"app_name": appName.String}
		if sd, ok := toSeconds(startDate); ok {
			data["start_time"] = macEpoch.Add(time.Duration(sd) * time.Second).Format(time.RFC3339)
		}
		if ed, ok := toSeconds(endDate); ok {
			data["end_time"] = macEpoch.Add(time.Duration(ed) * time.Second).Format(time.RFC3339)
		}
		if dur, ok := toSeconds(duration); ok && dur > 0 {
			data["duration_seconds"] = dur
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "knowledgec",
			ArtifactType: "app_usage",
			Hostname:     hostname,
			Data:         data,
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
	summary := parseSummary("knowledgec", hostname, dbPath, len(artifacts), dropped, errStr)
	// This parser reads only the /app/usage stream; the collected DB holds
	// many others (device lock, focus, Safari, notifications). Recorded so
	// the gap between "what knowledgeC.db contains" and "what is in
	// artifacts.db" is explicit rather than assumed.
	summary.Data["stream_filter"] = "/app/usage"
	summary.Data["note"] = "app_usage 테이블은 knowledgeC.db의 /app/usage 스트림만 파싱한 결과입니다. 원본 DB는 수집물에 그대로 보존되어 있습니다."
	return append(artifacts, summary)
}

func toSeconds(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case []byte:
		var i int64
		for _, b := range n {
			if b < '0' || b > '9' {
				return 0, false
			}
			i = i*10 + int64(b-'0')
		}
		return i, len(n) > 0
	}
	return 0, false
}
