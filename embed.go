package triagectl

import (
	_ "embed"
	"os"
	"path/filepath"
)

// Embedded config files. These make the binary self-contained: if no external
// configs/ directory is present next to the binary or in the working directory,
// collectors fall back to these baked-in copies.

//go:embed configs/collection_targets.json
var CollectionTargetsJSON []byte

//go:embed configs/live_commands.json
var LiveCommandsJSON []byte

//go:embed configs/antiforensic_tools.json
var AntiForensicToolsJSON []byte

//go:embed configs/antiforensic_classes.json
var AntiForensicClassesJSON []byte

// UserConfigDir is where configuration the operator edits in the collector
// is kept.
//
// An absolute path, not something under the home directory, for the same
// reason as collectors.SelfGuardOffSentinel: the collector GUI reaches root
// by relaunching itself through AuthorizationExecuteWithPrivileges and
// exiting, so the process that shows the editor is already root and
// os.UserHomeDir() there is /var/root, not the operator's home. A fixed
// path is the only one both the pre- and post-elevation processes see.
const UserConfigDir = "/Library/Application Support/triagectl"

// collectionConfigDir is the collection the analyzer is working on, whose
// configs-used/ records the configuration it was collected under. Set by
// the analyzer before it classifies anything.
//
// It exists because the two halves are separate programs and need not even
// be on the same machine: tools the operator added or switched off in the
// collector would otherwise be collected under one set of rules and
// classified under another.
//
// It is read as the operator's choices, not as the whole rulebook. It used
// to win outright, which froze every collection at the detection it was
// taken with: the 2026-11-18 collection, made at 10:28, carried a tools file
// with no Gatekeeper patterns, so analyzing it again after Gatekeeper
// detection was added found 0 of the six xattr lines its own shell history
// held -- while the 11-09 collection, which predates configs-used, found
// all of them. The analyzer's own rules are the base now, and what the
// collection says the operator added or switched off is laid over them
// (analysis.loadAFConfig).
var collectionConfigDir string

// SetCollectionConfigDir points ReadCollectionConfig at a collection. Call
// it before anything reads a config.
func SetCollectionConfigDir(dir string) { collectionConfigDir = dir }

// ConfigPaths lists where name is looked for, most specific first: the
// collector's edit store, then what ships beside the binary.
func ConfigPaths(name string) []string {
	return append([]string{filepath.Join(UserConfigDir, name)}, shippedConfigPaths(name)...)
}

// shippedConfigPaths are the copies that come with the program -- next to
// the binary, then ./configs -- before the one embedded in it.
func shippedConfigPaths(name string) []string {
	var out []string
	if exe, err := os.Executable(); err == nil {
		out = append(out, filepath.Join(filepath.Dir(exe), "configs", name))
	}
	return append(out, filepath.Join("configs", name))
}

// ConfigDirName is the folder a collection keeps its copy of the configs in.
const ConfigDirName = "configs-used"

// ReadConfig returns the first readable candidate for name, falling back to
// the copy embedded in the binary. This is the collector's view: it
// includes the operator's edits.
func ReadConfig(name string, embedded []byte) []byte {
	return firstReadable(ConfigPaths(name), embedded)
}

// ReadAnalyzerConfig is the analyzer's own copy of name -- what ships with
// it, not the collector's edit store. On a Mac used for both, that store
// holds the operator's edits as they are today, which is not what any
// earlier collection was taken under; a collection's own edits come from
// ReadCollectionConfig instead.
func ReadAnalyzerConfig(name string, embedded []byte) []byte {
	return firstReadable(shippedConfigPaths(name), embedded)
}

// ReadCollectionConfig is the collection's record of name, if the analyzer
// has been pointed at one and it carries one.
func ReadCollectionConfig(name string) ([]byte, bool) {
	if collectionConfigDir == "" {
		return nil, false
	}
	b, err := os.ReadFile(filepath.Join(collectionConfigDir, ConfigDirName, name))
	return b, err == nil
}

func firstReadable(paths []string, embedded []byte) []byte {
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			return b
		}
	}
	return embedded
}
