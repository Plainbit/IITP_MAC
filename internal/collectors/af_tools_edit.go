package collectors

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/plonxyz/triagectl"
)

// Editing anti-forensic tools from the collector.
//
// A tool is added whole -- name, category and the paths to collect -- the
// same shape the ten built-in ones have, because that is what makes the
// rest work without any extra wiring: LoadTargets already flattens every
// tool's collect_targets into the collection list, and the analyzer already
// turns every tool's name into a detection keyword. An added tool is
// therefore collected and classified by the paths already in place.
//
// The edited file is written to triagectl.UserConfigDir, which both the
// pre- and post-elevation processes can see, and the effective list is
// copied into the collection so the analyzer classifies by the rules the
// collection was actually taken under.

// afToolFile is the whole config, kept as raw messages for everything this
// does not need, so writing it back cannot drop fields a future version
// adds -- the file carries documentation keys and TCC lists this code has
// no opinion about.
type afToolFile struct {
	Rest  map[string]json.RawMessage
	Tools []afToolEntry
}

type afToolEntry struct {
	Name             string            `json:"name"`
	Category         string            `json:"category"`
	NameKeywords     []string          `json:"name_keywords"`
	BundleIDKeywords []string          `json:"bundle_id_keywords"`
	DownloadKeywords []string          `json:"download_keywords"`
	UserAdded        bool              `json:"user_added,omitempty"`

	// Disabled turns the whole tool off: its collect_targets leave the
	// collection list (see loadAFCollectTargets) and its keywords leave the
	// analyzer's lookup tables (see ensureAFConfig). Absent means enabled,
	// so the shipped file needs no change and an older build reading a
	// newer file simply ignores the flag.
	//
	// Written rather than deleting the entry because the difference matters
	// later: a collection carries its own copy of this file, so
	// "disabled": true records that the operator switched this tool off,
	// whereas a deleted entry is indistinguishable from one that never
	// existed.
	Disabled bool `json:"disabled,omitempty"`

	// Deleted appears only in a collection's configs-used/ copy: a built-in
	// tool the operator deleted, written back as disabled so the analyzer
	// does not restore it (see WriteConfigsUsed).
	Deleted bool `json:"deleted,omitempty"`

	CollectTargets []CollectionTarget `json:"collect_targets,omitempty"`
}

// AFTool is one tool as the collector lists it.
type AFTool struct {
	Name      string   `json:"name"`
	Category  string   `json:"category"`
	Paths     []string `json:"paths"`
	UserAdded bool     `json:"user_added"`
	Disabled  bool     `json:"disabled"`
}

const afToolsFileName = "antiforensic_tools.json"

func readAFToolFile() (*afToolFile, error) {
	data := triagectl.ReadConfig(afToolsFileName, triagectl.AntiForensicToolsJSON)
	var rest map[string]json.RawMessage
	if err := json.Unmarshal(data, &rest); err != nil {
		return nil, fmt.Errorf("%s 를 읽을 수 없습니다: %w", afToolsFileName, err)
	}
	f := &afToolFile{Rest: rest}
	if raw, ok := rest["tools"]; ok {
		if err := json.Unmarshal(raw, &f.Tools); err != nil {
			return nil, fmt.Errorf("%s 의 tools 를 읽을 수 없습니다: %w", afToolsFileName, err)
		}
	}
	delete(f.Rest, "tools")
	return f, nil
}

// bytes renders the file back, with tools in place.
func (f *afToolFile) bytes() ([]byte, error) {
	out := make(map[string]json.RawMessage, len(f.Rest)+1)
	for k, v := range f.Rest {
		out[k] = v
	}
	raw, err := json.Marshal(f.Tools)
	if err != nil {
		return nil, err
	}
	out["tools"] = raw
	return json.MarshalIndent(out, "", "  ")
}

func (f *afToolFile) write() error {
	b, err := f.bytes()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(triagectl.UserConfigDir, 0755); err != nil {
		return fmt.Errorf("%s 를 만들 수 없습니다 (관리자 권한이 필요합니다): %w", triagectl.UserConfigDir, err)
	}
	path := filepath.Join(triagectl.UserConfigDir, afToolsFileName)
	if err := os.WriteFile(path, b, 0644); err != nil {
		return fmt.Errorf("%s 에 쓸 수 없습니다: %w", path, err)
	}
	return nil
}

// ListAFTools returns every tool the next collection would use.
func ListAFTools() ([]AFTool, error) {
	f, err := readAFToolFile()
	if err != nil {
		return nil, err
	}
	out := make([]AFTool, 0, len(f.Tools))
	for _, t := range f.Tools {
		var paths []string
		for _, c := range t.CollectTargets {
			paths = append(paths, c.Paths...)
		}
		out = append(out, AFTool{
			Name:      t.Name,
			Category:  t.Category,
			Paths:     paths,
			UserAdded: t.UserAdded,
			Disabled:  t.Disabled,
		})
	}
	return out, nil
}

// AFCategories returns the categories already in use, for the picker.
func AFCategories() []string {
	f, err := readAFToolFile()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, t := range f.Tools {
		if t.Category != "" && !seen[t.Category] {
			seen[t.Category] = true
			out = append(out, t.Category)
		}
	}
	return out
}

// AddAFTool records a tool the operator named, with the paths to collect
// for it.
//
// The name becomes its detection keyword, which is what makes the rest
// follow: the analyzer matches tool names against downloads, app lists and
// FSEvents paths, so naming a tool here finds it in places this operator
// never listed a path for.
func AddAFTool(name, category string, paths []string) error {
	name = strings.TrimSpace(name)
	category = strings.TrimSpace(category)
	if name == "" {
		return fmt.Errorf("도구 이름을 입력하십시오")
	}
	if category == "" {
		return fmt.Errorf("분류를 선택하십시오")
	}

	var clean []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p != "" {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return fmt.Errorf("수집할 경로를 하나 이상 입력하십시오")
	}

	f, err := readAFToolFile()
	if err != nil {
		return err
	}
	for _, t := range f.Tools {
		if strings.EqualFold(t.Name, name) {
			return fmt.Errorf("%q 는 이미 등록되어 있습니다", t.Name)
		}
	}

	used := f.usedTargetIDs()
	targets := make([]CollectionTarget, 0, len(clean))
	for _, p := range clean {
		targets = append(targets, afNewTarget(used, name, p))
	}

	f.Tools = append(f.Tools, afToolEntry{
		Name:             name,
		Category:         category,
		NameKeywords:     []string{name},
		BundleIDKeywords: []string{},
		DownloadKeywords: []string{},
		UserAdded:        true,
		CollectTargets:   targets,
	})
	return f.write()
}

// RemoveAFTool drops a tool, built-in or added alike.
//
// Deleting a built-in definition turns off detection for a tool the operator
// is otherwise told this program looks for, and nothing in the report says
// which signatures were absent. SetAFToolEnabled does the same job
// reversibly and leaves "disabled": true in the collection's own copy of the
// config, so prefer it; this exists because an operator curating the list for
// a case asked to be able to remove entries outright, and RestoreAFTools puts
// the built-in set back.
func RemoveAFTool(name string) error {
	return editAFTool(name, func(f *afToolFile, i int) error {
		f.Tools = append(f.Tools[:i], f.Tools[i+1:]...)
		return nil
	})
}

// SetAFToolEnabled turns a whole tool on or off: both its collection paths
// and its detection keywords, which is the only reading that leaves the
// report consistent with itself -- collecting a tool's folders while
// refusing to recognise its name would produce evidence the analyzer then
// declines to classify.
func SetAFToolEnabled(name string, enabled bool) error {
	return editAFTool(name, func(f *afToolFile, i int) error {
		f.Tools[i].Disabled = !enabled
		return nil
	})
}

// AddAFToolPath adds one collection path to a tool that already exists.
//
// It appends a target rather than extending one of the tool's own, so a
// built-in's targets keep the ID, description and permission they were
// written with -- those are what the collection status page reports against.
func AddAFToolPath(name, path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("경로를 입력하십시오")
	}
	return editAFTool(name, func(f *afToolFile, i int) error {
		for _, c := range f.Tools[i].CollectTargets {
			for _, p := range c.Paths {
				if p == path {
					return fmt.Errorf("%q 는 이미 등록된 경로입니다", path)
				}
			}
		}
		f.Tools[i].CollectTargets = append(f.Tools[i].CollectTargets,
			afNewTarget(f.usedTargetIDs(), f.Tools[i].Name, path))
		return nil
	})
}

// RemoveAFToolPath drops one collection path. A target left with no paths
// goes with it, since an empty target collects nothing and would still be
// listed as a collection item.
func RemoveAFToolPath(name, path string) error {
	return editAFTool(name, func(f *afToolFile, i int) error {
		targets := f.Tools[i].CollectTargets
		for j := range targets {
			for k, p := range targets[j].Paths {
				if p != path {
					continue
				}
				targets[j].Paths = append(targets[j].Paths[:k], targets[j].Paths[k+1:]...)
				if len(targets[j].Paths) == 0 {
					targets = append(targets[:j], targets[j+1:]...)
				}
				f.Tools[i].CollectTargets = targets
				return nil
			}
		}
		return fmt.Errorf("%q 에 %q 경로가 없습니다", f.Tools[i].Name, path)
	})
}

// RestoreAFTools puts the built-in tool list back as it ships, keeping the
// tools this operator added.
//
// Only the "tools" array is replaced. The rest of the file -- the TCC
// service list, the shell command patterns, the documentation keys -- is
// left as found, because nothing in this editor can have changed it and a
// "restore" that silently reverted a hand edit elsewhere in the file would
// be a worse surprise than the one it fixes.
func RestoreAFTools() error {
	var shipped map[string]json.RawMessage
	if err := json.Unmarshal(triagectl.AntiForensicToolsJSON, &shipped); err != nil {
		return fmt.Errorf("내장된 %s 를 읽을 수 없습니다: %w", afToolsFileName, err)
	}
	var builtin []afToolEntry
	if raw, ok := shipped["tools"]; ok {
		if err := json.Unmarshal(raw, &builtin); err != nil {
			return fmt.Errorf("내장된 %s 의 tools 를 읽을 수 없습니다: %w", afToolsFileName, err)
		}
	}

	f, err := readAFToolFile()
	if err != nil {
		return err
	}
	isBuiltin := make(map[string]bool, len(builtin))
	for _, t := range builtin {
		isBuiltin[strings.ToLower(t.Name)] = true
	}
	// A tool the operator added under a built-in's name would otherwise
	// appear twice, and the two copies would disagree about what to collect.
	for _, t := range f.Tools {
		if t.UserAdded && !isBuiltin[strings.ToLower(t.Name)] {
			builtin = append(builtin, t)
		}
	}
	f.Tools = builtin
	return f.write()
}

// editAFTool finds a tool by name and applies edit to it, then writes the
// file. The five operations above differ only in that one step.
func editAFTool(name string, edit func(*afToolFile, int) error) error {
	f, err := readAFToolFile()
	if err != nil {
		return err
	}
	for i := range f.Tools {
		if !strings.EqualFold(f.Tools[i].Name, name) {
			continue
		}
		if err := edit(f, i); err != nil {
			return err
		}
		return f.write()
	}
	return fmt.Errorf("%q 를 찾을 수 없습니다", name)
}

// usedTargetIDs collects every collection-target ID in the file, so a new
// one cannot land on an existing target and quietly replace it in the
// operator's selection.
func (f *afToolFile) usedTargetIDs() map[string]bool {
	used := map[string]bool{}
	for _, t := range f.Tools {
		for _, c := range t.CollectTargets {
			used[c.ID] = true
		}
	}
	return used
}

// afNewTarget builds the collection target for one operator-supplied path
// and reserves its ID in used.
//
// Collector is "file_targets", not the "af_tool_configs" the built-in
// targets use: that one also feeds the displaced-file search, which keys off
// the target ID's first word, and for a generated ID that word is "user".
func afNewTarget(used map[string]bool, toolName, path string) CollectionTarget {
	base := "user_" + strings.ToLower(strings.NewReplacer(" ", "_", "/", "_", ".", "_").Replace(toolName))
	id := base
	for i := 2; used[id]; i++ {
		id = fmt.Sprintf("%s_%d", base, i)
	}
	used[id] = true
	return CollectionTarget{
		ID:          id,
		Description: toolName + " (사용자 추가)",
		Collector:   "file_targets",
		PathType:    afPathType(path),
		Permission:  "normal",
		Paths:       []string{path},
	}
}

// afPathType picks how a path is collected. A wildcard has to be globbed;
// anything else is walked, which yields the single file when the path names
// one (see collectDir).
func afPathType(p string) string {
	if strings.ContainsAny(p, "*?[") {
		return "glob"
	}
	return "dir"
}

// WriteConfigsUsed copies the configs this run actually used into the
// collection, so the analyzer classifies by the same rules -- including any
// tool the operator added here, which no other copy of the file knows
// about.
func WriteConfigsUsed(destDir string) error {
	dir := filepath.Join(destDir, triagectl.ConfigDirName)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for name, embedded := range map[string][]byte{
		"antiforensic_classes.json": triagectl.AntiForensicClassesJSON,
		"collection_targets.json":   triagectl.CollectionTargetsJSON,
		"live_commands.json":        triagectl.LiveCommandsJSON,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), triagectl.ReadConfig(name, embedded), 0644); err != nil {
			return err
		}
	}
	tools, err := afToolsUsed()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, afToolsFileName), tools, 0644)
}

// afToolsUsed is the tools file as this collection used it, plus a record
// of every built-in tool the operator deleted.
//
// The analyzer takes its own signatures as the base and lays the
// collection's choices over them (analysis.mergeAFTools), so a built-in
// simply absent from this file reads as "not known to this collector" and
// is applied. A deletion has to be written down to survive that: each
// deleted built-in goes back in as it shipped, switched off and marked
// deleted.
func afToolsUsed() ([]byte, error) {
	f, err := readAFToolFile()
	if err != nil {
		return nil, err
	}
	var shipped map[string]json.RawMessage
	if err := json.Unmarshal(triagectl.AntiForensicToolsJSON, &shipped); err != nil {
		return nil, err
	}
	var builtin []afToolEntry
	if raw, ok := shipped["tools"]; ok {
		if err := json.Unmarshal(raw, &builtin); err != nil {
			return nil, err
		}
	}
	present := make(map[string]bool, len(f.Tools))
	for _, t := range f.Tools {
		present[strings.ToLower(t.Name)] = true
	}
	for _, t := range builtin {
		if !present[strings.ToLower(t.Name)] {
			t.Disabled, t.Deleted = true, true
			f.Tools = append(f.Tools, t)
		}
	}
	return f.bytes()
}
