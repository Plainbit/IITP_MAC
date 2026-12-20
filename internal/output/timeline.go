package output

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// TimelineEntry represents a single event in Timesketch-conformant format.
// The four mandatory Timesketch fields are message, datetime, timestamp, and timestamp_desc.
type TimelineEntry struct {
	Message       string                 `json:"message"`
	Datetime      string                 `json:"datetime"`
	Timestamp     int64                  `json:"timestamp"`
	TimestampDesc string                 `json:"timestamp_desc"`
	CollectorID   string                 `json:"collector_id"`
	ArtifactType  string                 `json:"artifact_type"`
	Hostname      string                 `json:"hostname"`
	Data          map[string]interface{} `json:"data"`
}

// GenerateTimeline creates a timeline.csv from artifacts.db in Timesketch
// CSV format. Unlike CSV export, this needs every artifact's resolved event
// time before it can write anything (the output must be chronologically
// sorted), so it queries the full table up front rather than streaming --
// there's no way around holding it all in memory for the sort itself, but
// this at least avoids that data ALSO sitting in a second in-memory copy
// held by the caller (which the report_cmd.go/app.go pipeline no longer
// keeps around once artifacts.db is written).
func GenerateTimeline(db *sql.DB, outputPath string, summarize func(models.Artifact) string) error {
	artifacts, err := QueryAllTypes(db, "")
	if err != nil {
		return err
	}

	var entries []TimelineEntry

	for _, a := range artifacts {
		et, ok := resolveEventTime(a)
		if !ok {
			// Timesketch's format is inherently chronological -- every row
			// needs a real datetime to sort by. An artifact with no
			// resolvable time has no honest place in it: stamping it with
			// the zero time would make it sort as the very first event in
			// history, which is a fabrication this timeline shouldn't make.
			continue
		}
		msg := ""
		if summarize != nil {
			msg = summarize(a)
		}

		entries = append(entries, TimelineEntry{
			Message:       msg,
			Datetime:      et.UTC().Format(time.RFC3339),
			Timestamp:     et.UnixMicro(),
			TimestampDesc: timestampDesc(a.ArtifactType),
			CollectorID:   a.CollectorID,
			ArtifactType:  a.ArtifactType,
			Hostname:      a.Hostname,
			Data:          a.Data,
		})
	}

	// Sort chronologically by timestamp (microsecond epoch)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Timestamp < entries[j].Timestamp
	})

	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	w := csv.NewWriter(file)
	defer w.Flush()

	// Write header row — Timesketch mandatory fields first
	header := []string{"message", "datetime", "timestamp", "timestamp_desc", "collector_id", "artifact_type", "hostname", "data"}
	if err := w.Write(header); err != nil {
		return err
	}

	for _, e := range entries {
		dataJSON, _ := json.Marshal(e.Data)
		row := []string{
			e.Message,
			e.Datetime,
			fmt.Sprintf("%d", e.Timestamp),
			e.TimestampDesc,
			e.CollectorID,
			e.ArtifactType,
			e.Hostname,
			string(dataJSON),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}

	return nil
}

// timestampDesc maps artifact types to Timesketch timestamp descriptions.
func timestampDesc(artifactType string) string {
	at := strings.ToLower(artifactType)
	switch {
	case at == "safari_history" || at == "chrome_history":
		return "Browser Visit"
	case strings.HasSuffix(at, "launch_agent") || strings.HasSuffix(at, "launch_daemon"):
		return "Persistence Modified"
	case at == "running_process":
		return "Process Running"
	case at == "network_connection" || at == "open_network_file":
		return "Network Connection"
	case at == "recent_file":
		return "File Accessed"
	case at == "bash_history" || at == "zsh_history":
		return "Command Executed"
	case at == "quarantine_event":
		return "File Downloaded"
	case strings.HasPrefix(at, "unified_log_"):
		return "Log Entry"
	case at == "user_crash_report" || at == "system_crash_report":
		return "Crash Report"
	case at == "install_log":
		return "Software Installed"
	case strings.HasSuffix(at, "_status"):
		return "Security Status Collected"
	default:
		return "Event Logged"
	}
}

// resolveEventTime determines the best-known real-world event time for an
// artifact. The second return value is false when no genuine time could be
// found -- callers must not fall back to the collection timestamp in that
// case (see the report package's resolveEventTime, which this mirrors, for
// why: a row with an unknown time rendered as "just happened" is a
// specific, false claim, not merely an absent one).
func resolveEventTime(a models.Artifact) (time.Time, bool) {
	// Priority 1: explicit EventTime
	if a.EventTime != nil {
		return *a.EventTime, true
	}

	// Priority 2: artifact-type specific fields before generic ones
	var typeSpecific []string
	switch a.ArtifactType {
	case "system_application", "user_application":
		typeSpecific = []string{"install_time"}
	case "recent_file":
		typeSpecific = []string{"date_added"}
	case "app_usage":
		typeSpecific = []string{"start_time"}
	}
	// "timestamp"/"event_time" (not "_field"-suffixed) can never appear in
	// a.Data here: these artifacts came back from the DB (QueryAllTypes),
	// and dataColumnName (sqlite.go) renames any Data key colliding with a
	// base column to "..._field" before it's ever written.
	timeFields := append(typeSpecific, "visit_time", "last_visit_time", "mod_time", "timestamp_field", "event_time_field", "last_modified", "modified", "created")
	for _, field := range timeFields {
		if v, ok := a.Data[field]; ok {
			if s, ok := v.(string); ok {
				for _, layout := range []string{
					time.RFC3339,
					"2006-01-02T15:04:05.000Z",
					"2006-01-02 15:04:05",
					time.RFC3339Nano,
				} {
					if t, err := time.Parse(layout, s); err == nil {
						return t, true
					}
				}
			}
		}
	}

	return time.Time{}, false
}
