package output

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"os"

	"github.com/plonxyz/triagectl/internal/models"
)

// CSVWriter writes artifacts to a CSV file
type CSVWriter struct {
	file   *os.File
	writer *csv.Writer
}

// compile-time interface check
var _ Writer = (*CSVWriter)(nil)

// NewCSVWriter creates a new CSV writer
func NewCSVWriter(outputPath string) (*CSVWriter, error) {
	file, err := os.Create(outputPath)
	if err != nil {
		return nil, err
	}

	w := csv.NewWriter(file)

	// Write header
	header := []string{
		"timestamp", "collector_id", "artifact_type", "hostname",
		"event_time", "data_json",
	}
	if err := w.Write(header); err != nil {
		file.Close()
		return nil, err
	}

	return &CSVWriter{
		file:   file,
		writer: w,
	}, nil
}

// Write writes an artifact to the CSV file
func (cw *CSVWriter) Write(artifact models.Artifact) error {
	dataJSON, err := json.Marshal(artifact.Data)
	if err != nil {
		return err
	}

	var eventTime string
	if artifact.EventTime != nil {
		// .UTC() first: this "Z" is a literal character, not the "Z07:00"
		// verb, so it never converts anything on its own -- without .UTC()
		// it would stamp a false "this is UTC" label onto whatever Local
		// wall-clock digits EventTime already has (see sqlite.go's writeRow
		// for the full read-back consequence of getting this wrong).
		eventTime = artifact.EventTime.UTC().Format("2006-01-02T15:04:05.000Z")
	}

	record := []string{
		artifact.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z"),
		artifact.CollectorID,
		artifact.ArtifactType,
		artifact.Hostname,
		eventTime,
		string(dataJSON),
	}

	return cw.writer.Write(record)
}

// WriteMany writes multiple artifacts to the CSV file
func (cw *CSVWriter) WriteMany(artifacts []models.Artifact) error {
	for _, artifact := range artifacts {
		if err := cw.Write(artifact); err != nil {
			return err
		}
	}
	return nil
}

// WriteFromDB streams every artifact in artifacts.db straight to the CSV
// file, one row at a time via EachArtifact, without ever holding the full
// result set in memory as a slice -- CSV export doesn't need any particular
// row order, so there's nothing to gain from loading everything up front.
func (cw *CSVWriter) WriteFromDB(db *sql.DB) error {
	return EachArtifact(db, cw.Write)
}

// Close flushes and closes the CSV writer
func (cw *CSVWriter) Close() error {
	cw.writer.Flush()
	if err := cw.writer.Error(); err != nil {
		cw.file.Close()
		return err
	}
	return cw.file.Close()
}
