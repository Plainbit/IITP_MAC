package collectors

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/plonxyz/triagectl"
)

// CollectionTarget defines a single file collection target from collection_targets.json.
type CollectionTarget struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Collector   string   `json:"collector"`
	Permission  string   `json:"permission"` // normal | fda | root | root_fda
	PathType    string   `json:"path_type"`  // file | db | dir
	Paths       []string `json:"paths"`
	Extensions  []string `json:"extensions"` // dir targets: only collect these extensions (e.g. ["plist"]); empty = all
}

// CollectionTargets is the top-level structure of collection_targets.json.
type CollectionTargets struct {
	Version string             `json:"version"`
	Targets []CollectionTarget `json:"targets"`
}

// LoadTargets reads collection_targets.json, then appends the collection
// targets embedded in each anti-forensic tool's entry in
// antiforensic_tools.json (see loadAFCollectTargets) — so a tool's collection
// paths and its detection signatures live in one place (antiforensic_tools.json)
// while every consumer of LoadTargets (collection, verification, the GUI's
// target list) sees one merged list.
//
// It looks next to the running binary first, then ./configs/, and finally
// falls back to the copy embedded in the binary.
func LoadTargets() (*CollectionTargets, error) {
	candidates := []string{}

	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "configs", "collection_targets.json"))
	}
	candidates = append(candidates, filepath.Join("configs", "collection_targets.json"))

	var data []byte
	var readErr error
	for _, path := range candidates {
		data, readErr = os.ReadFile(path)
		if readErr == nil {
			break
		}
	}
	// Fall back to the config embedded in the binary.
	if readErr != nil {
		data = triagectl.CollectionTargetsJSON
	}

	var targets CollectionTargets
	if err := json.Unmarshal(data, &targets); err != nil {
		return nil, err
	}

	targets.Targets = append(targets.Targets, loadAFCollectTargets()...)

	return &targets, nil
}

// loadAFCollectTargets reads configs/antiforensic_tools.json (external file
// first, then the embedded copy, same fallback order as above) and flattens
// every tool's "collect_targets" array into CollectionTargets. A read/parse
// error yields no extra targets rather than failing collection outright.
func loadAFCollectTargets() []CollectionTarget {
	data := triagectl.ReadConfig("antiforensic_tools.json", triagectl.AntiForensicToolsJSON)

	var parsed struct {
		Tools []struct {
			Disabled       bool               `json:"disabled"`
			CollectTargets []CollectionTarget `json:"collect_targets"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}

	var out []CollectionTarget
	for _, t := range parsed.Tools {
		// A tool the operator switched off contributes nothing: no paths
		// here, and no detection keywords in the analyzer (see
		// ensureAFConfig). Both halves read the same flag from the same
		// file, and a collection carries that file, so a disabled tool
		// stays disabled when the collection is analyzed elsewhere.
		if t.Disabled {
			continue
		}
		out = append(out, t.CollectTargets...)
	}
	return out
}
