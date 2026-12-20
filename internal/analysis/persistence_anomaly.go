package analysis

import (
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// PersistenceAnomalyAnalyzer detects suspicious persistence mechanisms
type PersistenceAnomalyAnalyzer struct{}

func (a *PersistenceAnomalyAnalyzer) Name() string { return "persistence_anomaly" }

func (a *PersistenceAnomalyAnalyzer) Analyze(artifacts []models.Artifact) []models.Artifact {
	now := time.Now()

	for i, art := range artifacts {
		var tags []string

		switch art.ArtifactType {
		case "user_launch_agent", "system_launch_agent", "system_launch_daemon":
			tags = a.analyzeLaunchAgent(art, now)
		case "user_crontab", "system_cron":
			tags = a.analyzeCron(art)
		case "login_item_btm", "login_item_backgrounditems":
			tags = a.analyzeLoginItem(art)
		case "library_extension":
			tags = a.analyzeExtension(art, now)
		}

		if len(tags) > 0 {
			artifacts[i].Tags = appendUnique(artifacts[i].Tags, tags...)
		}
	}

	return artifacts
}

func (a *PersistenceAnomalyAnalyzer) analyzeLaunchAgent(art models.Artifact, now time.Time) []string {
	var tags []string

	path := getString(art.Data, "path")
	modTimeStr := getString(art.Data, "mod_time")

	// Modified in last 24h
	if modTimeStr != "" {
		if modTime, err := time.Parse(time.RFC3339, modTimeStr); err == nil {
			if now.Sub(modTime) < 24*time.Hour {
				tags = append(tags, "recently_modified")
			}
		}
	}

	// Binary target in /tmp or user-writable path
	if strings.Contains(path, "/tmp/") || strings.Contains(path, "/var/tmp/") ||
		strings.Contains(path, "/private/tmp/") {
		tags = append(tags, "plist_in_tmp")
	}

	// Program/ProgramArguments pointing at a /tmp executable -- the actual
	// payload, regardless of where the plist itself lives.
	program := getString(art.Data, "program") + " " + getString(art.Data, "program_arguments")
	if strings.Contains(program, "/tmp/") || strings.Contains(program, "/var/tmp/") ||
		strings.Contains(program, "/private/tmp/") {
		tags = append(tags, "program_in_tmp")
	}

	// Non-Apple plist in system directories
	name := getString(art.Data, "name")
	if (art.ArtifactType == "system_launch_agent" || art.ArtifactType == "system_launch_daemon") &&
		!strings.HasPrefix(name, "com.apple.") {
		tags = append(tags, "non_apple_system_plist")
	}

	return tags
}

func (a *PersistenceAnomalyAnalyzer) analyzeCron(art models.Artifact) []string {
	var tags []string

	entry := getString(art.Data, "entry")

	// curl|sh or wget patterns
	entryLower := strings.ToLower(entry)
	if (strings.Contains(entryLower, "curl") || strings.Contains(entryLower, "wget")) &&
		(strings.Contains(entryLower, "| sh") || strings.Contains(entryLower, "|sh") ||
			strings.Contains(entryLower, "| bash") || strings.Contains(entryLower, "|bash")) {
		tags = append(tags, "cron_curl_pipe_sh")
	}

	// Cron pointing to /tmp
	if strings.Contains(entry, "/tmp/") || strings.Contains(entry, "/var/tmp/") {
		tags = append(tags, "cron_tmp_path")
	}

	return tags
}

func (a *PersistenceAnomalyAnalyzer) analyzeLoginItem(art models.Artifact) []string {
	var tags []string

	path := getString(art.Data, "path")
	content := getString(art.Data, "content")

	if strings.Contains(path, "/tmp/") || strings.Contains(content, "/tmp/") {
		tags = append(tags, "login_item_tmp_path")
	}

	return tags
}

func (a *PersistenceAnomalyAnalyzer) analyzeExtension(art models.Artifact, now time.Time) []string {
	var tags []string

	modTimeStr := getString(art.Data, "mod_time")
	if modTimeStr != "" {
		if modTime, err := time.Parse(time.RFC3339, modTimeStr); err == nil {
			if now.Sub(modTime) < 24*time.Hour {
				tags = append(tags, "recently_installed_extension")
			}
		}
	}

	return tags
}
