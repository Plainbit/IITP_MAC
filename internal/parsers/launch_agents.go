package parsers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func parseLaunchAgents(filesDir, hostname string) []models.Artifact {
	type loc struct {
		rel      string
		itemType string
		root     bool
	}
	locations := []loc{
		{"Library/LaunchAgents", "system_launch_agent", false},
		{"Library/LaunchDaemons", "system_launch_daemon", true},
		{"System/Library/LaunchAgents", "system_launch_agent", false},
		{"System/Library/LaunchDaemons", "system_launch_daemon", false},
	}

	// Add user-specific LaunchAgents from files/Users/<username>/Library/LaunchAgents
	usersDir := filepath.Join(filesDir, "Users")
	var artifacts []models.Artifact
	userEntries, err := os.ReadDir(usersDir)
	if err != nil && !os.IsNotExist(err) {
		// Losing this listing means no per-user LaunchAgents are examined at
		// all -- a whole class of persistence going unreported.
		artifacts = append(artifacts, parseSummary("launch_agents", hostname, usersDir, 0, 0, "readdir: "+err.Error()))
	}
	for _, e := range userEntries {
		if e.IsDir() && e.Name() != "Shared" {
			locations = append(locations, loc{
				filepath.Join("Users", e.Name(), "Library", "LaunchAgents"),
				"user_launch_agent",
				false,
			})
		}
	}

	manifest := loadFileManifest(filesDir)
	for _, l := range locations {
		dir := filepath.Join(filesDir, l.rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			// A launchd directory that exists but can't be listed must not
			// read as "this machine has no launch daemons".
			if !os.IsNotExist(err) {
				artifacts = append(artifacts, parseSummary("launch_agents", hostname, dir, 0, 0, "readdir: "+err.Error()))
			}
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			fullPath := filepath.Join(dir, entry.Name())
			info, err := entry.Info()
			if err != nil {
				continue
			}
			modTime, _ := fileTimes(manifest, filesDir, fullPath, info)
			data := map[string]interface{}{
				"name":      entry.Name(),
				"path":      "/" + filepath.ToSlash(l.rel) + "/" + entry.Name(),
				"size":      info.Size(),
				"mod_time":  modTime.Format(time.RFC3339),
				"directory": "/" + filepath.ToSlash(l.rel),
			}
			addLaunchdProgramFields(data, fullPath)
			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "launch_agents",
				ArtifactType: l.itemType,
				Hostname:     hostname,
				Data:         data,
				Metadata: models.ArtifactMetadata{
					Success:      true,
					RequiresRoot: l.root,
					SourcePath:   fullPath,
					CollectedAt:  nowStr(),
				},
			})
		}
	}
	return artifacts
}

// addLaunchdProgramFields decodes a launchd plist and pulls out the keys
// that describe what it actually launches (Program/ProgramArguments) and
// how (Label, RunAtLoad, KeepAlive, StartInterval), so persistence analysis
// can see the executed target rather than just the plist's own path. Errors
// (unreadable/malformed plist) are silently ignored; the artifact still
// carries its base filesystem metadata either way.
func addLaunchdProgramFields(data map[string]interface{}, path string) {
	root, err := decodePlist(path)
	if err != nil {
		return
	}
	m, ok := root.(map[string]interface{})
	if !ok {
		return
	}

	if label, ok := m["Label"].(string); ok {
		data["label"] = label
	}
	if program, ok := m["Program"].(string); ok {
		data["program"] = program
	}
	if args, ok := m["ProgramArguments"].([]interface{}); ok {
		var parts []string
		for _, a := range args {
			if s, ok := a.(string); ok {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			data["program_arguments"] = strings.Join(parts, " ")
		}
	}
	if runAtLoad, ok := m["RunAtLoad"].(bool); ok {
		data["run_at_load"] = runAtLoad
	}
	if _, ok := m["KeepAlive"]; ok {
		data["keep_alive"] = true
	}
	if interval, ok := m["StartInterval"]; ok {
		data["start_interval"] = fmt.Sprintf("%v", interval)
	}
}
