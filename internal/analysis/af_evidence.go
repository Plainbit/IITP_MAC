package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/plonxyz/triagectl"
	"github.com/plonxyz/triagectl/internal/models"
)

// Anti-forensic evidence classes.
//
// Every anti-forensic record is put in exactly one evidence class: what kind
// of evidence it is -- the act itself ran, its result observed as a state,
// the tool installed or configured, the tool fetched, a path match, a mention.
// The report shows the class on each row and orders rows by it.
//
// Everything here is data-driven from configs/antiforensic_classes.json; see
// that file for the rule table.

// AFClassConfig is the parsed configs/antiforensic_classes.json.
type AFClassConfig struct {
	Version string        `json:"version"`
	Classes []AFClass     `json:"classes"`
	Rules   []AFClassRule `json:"rules"`
	Default string        `json:"default_class"`
}

// AFClass is one evidence class. Classes are listed most direct first, and
// that order is the display order.
type AFClass struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// AFClassRule maps a signal to an evidence class. Rules are evaluated in
// file order and the first match wins, which is how artifact_type is made to
// beat a tag: a recent_file whose name matches a download keyword is tagged
// antiforensic:tool_downloaded wherever it sits, but only one directly
// inside ~/Downloads is an acquisition -- 209 rows on a real collection are
// the tool's name appearing somewhere else entirely.
type AFClassRule struct {
	ArtifactType string `json:"artifact_type"`
	TagPrefix    string `json:"tag_prefix"`

	// PathDir narrows a rule to artifacts sitting DIRECTLY inside a directory
	// of this name, so one artifact type can mean different things in
	// different places: a tool's installer in ~/Downloads is an acquisition,
	// the identical filename inside another forensic tool's export directory
	// is a path match and nothing more.
	//
	// Directly, not anywhere beneath. A plain substring test was tried first
	// and immediately produced a false acquisition off
	// ~/Downloads/iitp_mac/internal/parsers/tunnelblick.go -- a source file in
	// a git checkout that happened to live under Downloads. A downloaded file
	// lands in Downloads itself; anything nested is a folder someone put there.
	PathDir string `json:"path_dir"`

	Class string `json:"class"`
	Note  string `json:"note"`
}

var (
	afClassOnce sync.Once
	afClassCfg  AFClassConfig
	afClassPos  map[string]int // class id -> position in afClassCfg.Classes
)

func ensureAFClasses() {
	afClassOnce.Do(func() {
		afClassCfg = loadAFClassConfig()
		if afClassCfg.Default == "" {
			afClassCfg.Default = "filesystem_trace"
		}
		afClassPos = make(map[string]int, len(afClassCfg.Classes))
		for i, c := range afClassCfg.Classes {
			afClassPos[c.ID] = i
		}
	})
}

func loadAFClassConfig() AFClassConfig {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "configs", "antiforensic_classes.json"))
	}
	candidates = append(candidates, filepath.Join("configs", "antiforensic_classes.json"))

	var data []byte
	var readErr error
	for _, p := range candidates {
		data, readErr = os.ReadFile(p)
		if readErr == nil {
			break
		}
	}
	if readErr != nil {
		data = triagectl.AntiForensicClassesJSON
	}

	var cfg AFClassConfig
	_ = json.Unmarshal(data, &cfg)
	return cfg
}

// AFEvidenceClassOf is AFEvidenceClass for a whole artifact, supplying the
// fields the rules are allowed to match on.
func AFEvidenceClassOf(a models.Artifact) (string, bool) {
	path, _ := a.Data["path"].(string)
	return AFEvidenceClass(a.ArtifactType, a.Tags, path)
}

// AFEvidenceClass returns the evidence class for one artifact, by the first
// matching rule. An artifact with no anti-forensic tag has no class at all.
func AFEvidenceClass(artifactType string, tags []string, path string) (string, bool) {
	ensureAFClasses()
	if !hasAFTag(tags) {
		return "", false
	}
	for _, r := range afClassCfg.Rules {
		// A path-scoped rule is skipped entirely when the path does not
		// match, so it can sit ahead of the broader rule for the same type
		// without swallowing it.
		if r.PathDir != "" && !fileSitsIn(path, r.PathDir) {
			continue
		}
		if r.ArtifactType != "" && r.ArtifactType == artifactType {
			return r.Class, true
		}
		if r.TagPrefix != "" {
			for _, t := range tags {
				if strings.HasPrefix(t, r.TagPrefix) {
					return r.Class, true
				}
			}
		}
	}
	return afClassCfg.Default, true
}

// fileSitsIn reports whether path names a file directly inside a directory
// called dir. Collected paths are always the Mac's own POSIX paths, so this
// splits on "/" rather than the host separator -- the report is routinely
// generated and read on Windows.
func fileSitsIn(path, dir string) bool {
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return false
	}
	return strings.HasSuffix(path[:i], "/"+dir)
}

func hasAFTag(tags []string) bool {
	for _, t := range tags {
		if t == "antiforensic" || strings.HasPrefix(t, "antiforensic:") {
			return true
		}
	}
	return false
}

// AFClassOrder places a class in the config's most-direct-first list:
// larger is more direct, 0 for a class the config does not list. It is an
// ordering only, for sorting rows.
func AFClassOrder(class string) int {
	ensureAFClasses()
	if i, ok := afClassPos[class]; ok {
		return len(afClassCfg.Classes) - i
	}
	return 0
}

// AFClassLabel is the human-readable name of a class, for the report.
func AFClassLabel(class string) string {
	ensureAFClasses()
	if i, ok := afClassPos[class]; ok && afClassCfg.Classes[i].Label != "" {
		return afClassCfg.Classes[i].Label
	}
	return class
}
