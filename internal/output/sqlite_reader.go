package output

import (
	"database/sql"
	"encoding/json"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// ReadArtifacts reads all raw artifacts from an existing SQLite database.
// The returned artifacts have no analysis applied (tags are as stored).
func ReadArtifacts(dbPath string) ([]models.Artifact, error) {
	db, err := sql.Open("sqlite3", "file:"+dbPath+"?mode=ro")
	if err != nil {
		return nil, err
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT timestamp, collector_id, artifact_type, hostname,
		       data, metadata, tags, event_time
		FROM artifacts
		ORDER BY id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var artifacts []models.Artifact
	for rows.Next() {
		var (
			tsStr        string
			collectorID  string
			artifactType string
			hostname     string
			dataJSON     string
			metaJSON     string
			tagsJSON     string
			eventTimeStr sql.NullString
		)
		if err := rows.Scan(
			&tsStr, &collectorID, &artifactType, &hostname,
			&dataJSON, &metaJSON, &tagsJSON, &eventTimeStr,
		); err != nil {
			continue
		}

		ts, _ := time.Parse("2006-01-02T15:04:05.000Z", tsStr)

		var data map[string]interface{}
		json.Unmarshal([]byte(dataJSON), &data) //nolint:errcheck

		var meta models.ArtifactMetadata
		json.Unmarshal([]byte(metaJSON), &meta) //nolint:errcheck

		var tags []string
		json.Unmarshal([]byte(tagsJSON), &tags) //nolint:errcheck

		var eventTime *time.Time
		if eventTimeStr.Valid && eventTimeStr.String != "" {
			if t, err := time.Parse("2006-01-02T15:04:05.000Z", eventTimeStr.String); err == nil {
				eventTime = &t
			}
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    ts,
			CollectorID:  collectorID,
			ArtifactType: artifactType,
			Hostname:     hostname,
			Data:         data,
			Metadata:     meta,
			Tags:         tags,
			EventTime:    eventTime,
		})
	}

	return artifacts, rows.Err()
}
