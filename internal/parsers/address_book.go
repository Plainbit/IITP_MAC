package parsers

import (
	"database/sql"
	"os"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parseAddressBook reads the Contacts/AddressBook Core Data store
// (~/Library/Application Support/AddressBook/AddressBook-v22.abcddb).
func parseAddressBook(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	dbPath := userPath(filesDir, username, "Library", "Application Support", "AddressBook", "AddressBook-v22.abcddb")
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
		SELECT ZFIRSTNAME, ZLASTNAME, ZORGANIZATION, ZNICKNAME, ZJOBTITLE, ZDEPARTMENT,
		       ZCREATIONDATE, ZMODIFICATIONDATE
		FROM ZABCDRECORD
	`)
	if err != nil {
		return artifacts
	}
	defer rows.Close()

	for rows.Next() {
		var first, last, org, nickname, job, dept sql.NullString
		var created, modified sql.NullFloat64
		if err := rows.Scan(&first, &last, &org, &nickname, &job, &dept, &created, &modified); err != nil {
			continue
		}

		var eventTime *time.Time
		if created.Valid {
			t := macAbsoluteTime(created.Float64)
			if !t.IsZero() {
				eventTime = &t
			}
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "address_book",
			ArtifactType: "address_book_contact",
			Hostname:     hostname,
			EventTime:    eventTime,
			Data: map[string]interface{}{
				"first_name":    first.String,
				"last_name":     last.String,
				"organization":  org.String,
				"nickname":      nickname.String,
				"job_title":     job.String,
				"department":    dept.String,
				"created":       formatMacTime(created.Float64),
				"last_modified": formatMacTime(modified.Float64),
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
