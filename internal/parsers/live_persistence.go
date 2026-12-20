package parsers

import (
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func parseLivePersistence(liveDir, hostname string) []models.Artifact {
	var all []models.Artifact
	all = append(all, parseUserCrontab(liveDir, hostname)...)
	all = append(all, parseLoginItemsBTM(liveDir, hostname)...)
	return all
}

func parseUserCrontab(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "user_crontab")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "scheduled_tasks",
			ArtifactType: "user_crontab",
			Hostname:     hostname,
			Data:         map[string]interface{}{"entry": line},
			Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}

func parseLoginItemsBTM(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "login_items_btm")
	var arts []models.Artifact

	// sfltool dumpbtm outputs "key: value" per item, separated by blank lines.
	// Splitting on " : " instead matched no line this format ever produces, so
	// every item came out with Name, URL and Type all empty -- on the test Mac
	// that discarded twelve items, among them a Tunnelblick legacy daemon
	// registered and enabled at login. Split on the first colon only: a URL
	// value contains colons of its own.
	var current map[string]string
	flush := func() {
		if current == nil || len(current) == 0 {
			return
		}
		name := current["Name"]
		if name == "" {
			name = current["URL"]
		}
		// dumpbtm's per-UID header ("Records for UID -2 : <uuid>") parses
		// into keys like any other line but describes no item, so it used
		// to flush a row with nothing in it. Three such rows per run.
		if name == "" && current["Type"] == "" {
			return
		}
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "login_items",
			ArtifactType: "login_item_btm",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"Name": name,
				"path": current["URL"],
				"type": current["Type"],
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			current = nil
			continue
		}
		if current == nil {
			current = make(map[string]string)
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			current[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	flush()
	return arts
}
