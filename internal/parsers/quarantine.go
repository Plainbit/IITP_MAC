package parsers

import (
	"database/sql"
	"os"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

func parseQuarantine(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbPath := userPath(filesDir, username, "Library", "Preferences", "com.apple.LaunchServices.QuarantineEventsV2")
	if _, err := os.Stat(dbPath); err != nil {
		return artifacts
	}
	_, walErr := os.Stat(dbPath + "-wal")
	walPresent := walErr == nil

	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return append(artifacts, quarantineDiagnostic(hostname, dbPath, walPresent, 0, "openCopiedDBWithWAL: "+err.Error()))
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, quarantineDiagnostic(hostname, dbPath, walPresent, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT
			LSQuarantineEventIdentifier,
			LSQuarantineTimeStamp,
			LSQuarantineAgentName,
			LSQuarantineAgentBundleIdentifier,
			LSQuarantineDataURLString,
			LSQuarantineOriginURLString
		FROM LSQuarantineEvent
		ORDER BY LSQuarantineTimeStamp DESC
	`)
	if err != nil {
		return append(artifacts, quarantineDiagnostic(hostname, dbPath, walPresent, 0, "query: "+err.Error()))
	}
	defer rows.Close()

	rowCount := 0
	scanErrors := 0
	for rows.Next() {
		rowCount++
		var eventID, agentName, agentBundle, dataURL, originURL sql.NullString
		var timestamp sql.NullFloat64
		// Every column here is scanned as Null* -- e.g. LSQuarantineAgentBundleIdentifier
		// is routinely NULL (an agent without a bundle ID), and scanning SQL
		// NULL into a plain string/float64 always errors in database/sql, which
		// would silently drop every row that has so much as one NULL column.
		if err := rows.Scan(&eventID, &timestamp, &agentName, &agentBundle, &dataURL, &originURL); err != nil {
			scanErrors++
			continue
		}
		eventTime := macAbsoluteTime(timestamp.Float64)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "quarantine_events",
			ArtifactType: "quarantine_event",
			Hostname:     hostname,
			EventTime:    ptrTime(eventTime),
			Data: map[string]interface{}{
				"event_id":     eventID.String,
				"timestamp":    eventTime.Format(time.RFC3339),
				"agent_name":   agentName.String,
				"agent_bundle": agentBundle.String,
				"data_url":     dataURL.String,
				"origin_url":   originURL.String,
			},
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  dbPath,
				CollectedAt: nowStr(),
			},
		})
	}

	// Always emitted, including when rowCount is legitimately 0 (this Mac
	// simply has no quarantine history) -- so that case is distinguishable
	// from a query/open failure further up, instead of both looking like a
	// silent empty result.
	summary := quarantineDiagnostic(hostname, dbPath, walPresent, rowCount, "")
	summary.Data["scan_errors"] = scanErrors
	artifacts = append(artifacts, summary)
	return artifacts
}

func quarantineDiagnostic(hostname, dbPath string, walPresent bool, rowCount int, errStr string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "quarantine_events",
		ArtifactType: "quarantine_parse_summary",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"wal_file_present": walPresent,
			"row_count":        rowCount,
			"error":            errStr,
		},
		Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
	}
}
