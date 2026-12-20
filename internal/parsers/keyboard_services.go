package parsers

import (
	"database/sql"
	"os"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parseKeyboardServices reads macOS Text Replacement entries
// (~/Library/KeyboardServices/TextReplacements.db), the user-defined
// shortcut -> phrase expansions (e.g. "omw" -> "on my way").
func parseKeyboardServices(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbPath := userPath(filesDir, username, "Library", "KeyboardServices", "TextReplacements.db")
	if _, err := os.Stat(dbPath); err != nil {
		return artifacts
	}

	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return artifacts
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return artifacts
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT ZPHRASE, ZSHORTCUT, ZTIMESTAMP, ZWASDELETED
		FROM ZTEXTREPLACEMENTENTRY
	`)
	if err != nil {
		return artifacts
	}
	defer rows.Close()

	for rows.Next() {
		var phrase, shortcut sql.NullString
		var timestamp sql.NullFloat64
		var deleted sql.NullInt64
		if err := rows.Scan(&phrase, &shortcut, &timestamp, &deleted); err != nil {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keyboard_services",
			ArtifactType: "text_replacement",
			Hostname:     hostname,
			EventTime:    ptrTime(macAbsoluteTime(timestamp.Float64)),
			Data: map[string]interface{}{
				"phrase":    phrase.String,
				"shortcut":  shortcut.String,
				"timestamp": macAbsoluteTime(timestamp.Float64).Format(time.RFC3339),
				"deleted":   deleted.Int64 != 0,
			},
			Metadata: models.ArtifactMetadata{
				Success:     true,
				SourcePath:  dbPath,
				CollectedAt: nowStr(),
			},
		})
	}
	return artifacts
}
