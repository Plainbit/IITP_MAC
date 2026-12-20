package parsers

import (
	"database/sql"
	"os"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parseMail reads Apple Mail's Envelope Index
// (~/Library/Mail/V10/MailData/Envelope Index), listing indexed messages
// (sender, subject, mailbox, timestamps). Message bodies live in separate
// .emlx files under the same V10 tree -- see parseMailMessages in
// mail_emlx.go, which decodes those directly.
func parseMail(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbPath := userPath(filesDir, username, "Library", "Mail", "V10", "MailData", "Envelope Index")
	if _, err := os.Stat(dbPath); err != nil {
		return artifacts
	}
	_, walErr := os.Stat(dbPath + "-wal")
	walPresent := walErr == nil

	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return append(artifacts, mailDiagnostic(hostname, dbPath, walPresent, 0, 0, "openCopiedDBWithWAL: "+err.Error()))
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, mailDiagnostic(hostname, dbPath, walPresent, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT m.ROWID, a.address, s.subject, m.date_sent, m.date_received,
		       mb.url, m.read, m.flagged, m.deleted, m.size
		FROM messages m
		LEFT JOIN addresses a ON a.ROWID = m.sender
		LEFT JOIN mailboxes mb ON mb.ROWID = m.mailbox
		LEFT JOIN subjects s ON s.ROWID = m.subject
	`)
	if err != nil {
		return append(artifacts, mailDiagnostic(hostname, dbPath, walPresent, 0, 0, "query: "+err.Error()))
	}
	defer rows.Close()

	rowCount := 0
	scanErrors := 0
	for rows.Next() {
		var rowID int64
		var sender, subject, mailboxURL sql.NullString
		var dateSent, dateReceived sql.NullFloat64
		var read, flagged, deleted sql.NullInt64
		var size sql.NullInt64
		if err := rows.Scan(&rowID, &sender, &subject, &dateSent, &dateReceived, &mailboxURL, &read, &flagged, &deleted, &size); err != nil {
			scanErrors++
			continue
		}
		rowCount++

		var eventTime *time.Time
		if dateReceived.Valid {
			if t := mailTime(dateReceived.Float64); !t.IsZero() {
				eventTime = &t
			}
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "mail",
			ArtifactType: "mail_message",
			Hostname:     hostname,
			EventTime:    eventTime,
			Data: map[string]interface{}{
				"row_id":        rowID,
				"sender":        sender.String,
				"subject":       subject.String,
				"mailbox":       mailboxURL.String,
				"date_sent":     formatMailTime(dateSent.Float64),
				"date_received": formatMailTime(dateReceived.Float64),
				"read":          read.Int64 != 0,
				"flagged":       flagged.Int64 != 0,
				"deleted":       deleted.Int64 != 0,
				"size":          size.Int64,
			},
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  dbPath,
				CollectedAt: nowStr(),
			},
		})
	}

	// Always emitted, including when rowCount is legitimately 0 (no mail
	// account ever indexed messages here) -- so that case is distinguishable
	// from a query/scan failure further up, instead of both looking like a
	// silent empty result.
	artifacts = append(artifacts, mailDiagnostic(hostname, dbPath, walPresent, rowCount, scanErrors, ""))
	return artifacts
}

func mailDiagnostic(hostname, dbPath string, walPresent bool, rowCount, scanErrors int, errStr string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "mail",
		ArtifactType: "mail_parse_summary",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"wal_file_present": walPresent,
			"row_count":        rowCount,
			"scan_errors":      scanErrors,
			"error":            errStr,
		},
		Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
	}
}

// mailTime converts an Envelope Index timestamp to a time.Time.
//
// These columns are Unix epoch seconds, not Mac absolute time. Reading them
// through macAbsoluteTime added 31 years to every message: on the test Mac
// messages.date_sent = 1786488317, which is 2026-08-11, came out as
// 2057-08-11, and all 2,083 messages landed in the 2050s. Checked against
// the collected Envelope Index itself, not inferred from the column name.
func mailTime(seconds float64) time.Time {
	if seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(seconds), 0).UTC()
}

// formatMailTime formats a mail timestamp for storage, returning "" rather
// than 0001-01-01 when the column was unset -- same reason as formatMacTime.
func formatMailTime(seconds float64) string {
	t := mailTime(seconds)
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}
