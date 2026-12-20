package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl"
	"github.com/plonxyz/triagectl/internal/models"
)

// LiveCommandOutputDir is set by collect.go / app.go before collecting.
var LiveCommandOutputDir = ""

// LiveCommand defines a single command to run at collection time.
type LiveCommand struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Args        []string `json:"args"`
	RequiresRoot bool    `json:"requires_root"`
	// OptionalPaths are args that may legitimately not exist. One that is
	// missing is left out of the command and recorded, instead of making
	// `find` exit 1 on every run: Photos' Masters/ exists only in a library
	// no Photos 5+ has opened, so photos_originals_list failed on every
	// collection while listing originals/ in full.
	OptionalPaths []string `json:"optional_paths,omitempty"`
}

type LiveCommands struct {
	Version  string        `json:"version"`
	Commands []LiveCommand `json:"commands"`
}

// CommandFilter, when non-nil, restricts execution to the command IDs whose key
// is true. Nil means run every command (default).
var CommandFilter map[string]bool

func commandSelected(id string) bool {
	return CommandFilter == nil || CommandFilter[id]
}

// LoadLiveCommands exposes the parsed live_commands.json for the UI to build a
// per-command selection list.
func LoadLiveCommands() (*LiveCommands, error) {
	return loadLiveCommands()
}

func loadLiveCommands() (*LiveCommands, error) {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "configs", "live_commands.json"))
	}
	candidates = append(candidates, filepath.Join("configs", "live_commands.json"))

	var data []byte
	var readErr error
	for _, p := range candidates {
		data, readErr = os.ReadFile(p)
		if readErr == nil {
			break
		}
	}
	// Fall back to the config embedded in the binary.
	if readErr != nil {
		data = triagectl.LiveCommandsJSON
	}
	var cmds LiveCommands
	if err := json.Unmarshal(data, &cmds); err != nil {
		return nil, err
	}
	return &cmds, nil
}

// CommandCollector runs all commands defined in live_commands.json and saves
// their raw stdout to files/live/<id>.txt in the collection directory.
type CommandCollector struct{}

func (c *CommandCollector) ID() string          { return "live_commands" }
func (c *CommandCollector) Name() string        { return "Live Commands (JSON-driven)" }
func (c *CommandCollector) Description() string { return "Runs commands defined in configs/live_commands.json" }
func (c *CommandCollector) RequiresRoot() bool  { return true }

func (c *CommandCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	if LiveCommandOutputDir == "" {
		return nil, nil
	}

	cmds, err := loadLiveCommands()
	if err != nil {
		return nil, err
	}

	liveDir := filepath.Join(LiveCommandOutputDir, "files", "live")
	if err := os.MkdirAll(liveDir, 0755); err != nil {
		return nil, err
	}

	homeDir, _ := os.UserHomeDir()
	hostname, _ := os.Hostname()
	var artifacts []models.Artifact

	for _, cmd := range cmds.Commands {
		if ctx.Err() != nil {
			break
		}
		if !commandSelected(cmd.ID) {
			continue
		}

		args := expandArgs(cmd.Args, homeDir)
		var missing []string
		if len(cmd.OptionalPaths) > 0 {
			optional := map[string]bool{}
			for _, p := range expandArgs(cmd.OptionalPaths, homeDir) {
				optional[p] = true
			}
			var kept []string
			for _, a := range args {
				// Only "does not exist" drops it: a permission error stays
				// in so the command reports it.
				if optional[a] {
					if _, err := os.Stat(a); errors.Is(err, os.ErrNotExist) {
						missing = append(missing, a)
						continue
					}
				}
				kept = append(kept, a)
			}
			args = kept
		}
		out, runErr := exec.CommandContext(ctx, args[0], args[1:]...).Output()

		// The output file is still written when the command fails, since a
		// command can legitimately print nothing -- but the failure itself
		// must be recorded, not dropped. Without it, a parser reading the
		// resulting empty file cannot tell "this security control is off"
		// from "the command never ran", and the security-posture parsers in
		// live_system.go were doing exactly that: reporting SIP/Gatekeeper/
		// firewall/FileVault as DISABLED on a failed command.
		outPath := filepath.Join(liveDir, cmd.ID+".txt")
		os.WriteFile(outPath, out, 0644) //nolint:errcheck

		data := map[string]interface{}{
			"id":          cmd.ID,
			"description": cmd.Description,
			"args":        strings.Join(args, " "),
			"output_size": len(out),
		}
		if len(missing) > 0 {
			data["missing_optional_paths"] = strings.Join(missing, ", ")
		}
		errMsg := ""
		if runErr != nil {
			errMsg = runErr.Error()
			// An ExitError carries the command's own stderr, which is
			// usually the only explanation of why it failed (permission
			// denied, unknown flag, missing binary).
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) {
				data["exit_code"] = exitErr.ExitCode()
				if stderr := strings.TrimSpace(string(exitErr.Stderr)); stderr != "" {
					data["stderr"] = stderr
				}
			}
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  c.ID(),
			ArtifactType: "live_command",
			Hostname:     hostname,
			Data:         data,
			Metadata: models.ArtifactMetadata{
				Success:      runErr == nil,
				ErrorMessage: errMsg,
				RequiresRoot: cmd.RequiresRoot,
				SourcePath:   outPath,
				CollectedAt:  time.Now().Format(time.RFC3339),
			},
		})
	}
	return artifacts, nil
}

// expandArgs replaces leading ~/ with the home directory in any arg.
//
// KNOWN LIMITATION: unlike file targets (see collectors.expandPaths), this
// still resolves against the running user's home only, so the three "~/"
// commands in live_commands.json cover just that one account. Fixing it
// means running those commands once per home and writing one output file
// per account, which also changes what the live_* parsers read; left as a
// separate change rather than folded into the file-target work.
func expandArgs(args []string, homeDir string) []string {
	expanded := make([]string, len(args))
	for i, a := range args {
		if strings.HasPrefix(a, "~/") {
			expanded[i] = filepath.Join(homeDir, a[2:])
		} else {
			expanded[i] = a
		}
	}
	return expanded
}
