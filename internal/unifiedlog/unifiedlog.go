// Package unifiedlog holds the two things the collector and the analyzer
// have to agree on about unified logs: which predicate-filtered categories
// exist, and where a collection keeps each category's extract.
//
// They have to agree because the collector now runs `log show` itself. The
// analyzer records the predicate on its per-category summary row as the
// stated scope of what the unified_log_* tables contain, so if the two
// halves kept their own copies of the list, a drifted predicate would be
// extracted under one filter and reported under another -- with nothing on
// screen to show it. One list, imported by both.
package unifiedlog

import "path/filepath"

// Predicate is one category of unified log and the `log show --predicate`
// expression that selects it.
type Predicate struct {
	Name      string
	Predicate string
}

// Predicates is the filter the unified_log_* tables are built from. It is
// not the whole archive, and the archive is collected in full regardless,
// so anything excluded here is still there to re-query directly.
var Predicates = []Predicate{
	// Excludes Metal shader-compile noise, which otherwise dominates this
	// predicate purely because its messages mention "loginwindow" (as a
	// parent process name or XPC service identity) -- a substring match on
	// "login" with nothing to do with an actual login/auth event. Filtering
	// by message content (not just process=="MTLCompilerService") also
	// catches other processes (e.g. runningboardd) relaying the same noise
	// when resolving MTLCompilerService's XPC identity.
	{"security", `(eventMessage CONTAINS "authentication" OR eventMessage CONTAINS "login" OR eventMessage CONTAINS "sudo") AND NOT eventMessage CONTAINS "MTLCompilerService"`},
	{"network", `eventMessage CONTAINS "connection" OR eventMessage CONTAINS "network" OR process == "mDNSResponder"`},
	{"process", `eventMessage CONTAINS "exec" OR eventMessage CONTAINS "spawn" OR process == "kernel"`},
	{"errors", `messageType == "error" OR messageType == "fault"`},
}

// ExtractDirName is the directory under files/ holding the collector's
// `log show` output, one file per category.
//
// It sits beside system.logarchive rather than inside it: the archive is
// what `log collect` produced and nothing of ours belongs in it.
const ExtractDirName = "unified_log"

// ExtractPath is where one category's extract lives.
//
// Gzipped because it is `log show --style json` verbatim, which is roughly
// four times the text that survives into the database -- JSON keys and a
// dozen fields per entry that the parser does not read. Compressed at write
// time it costs a fraction of the archive it was made from.
func ExtractPath(filesDir, category string) string {
	return filepath.Join(filesDir, ExtractDirName, category+".json.gz")
}

// ShowArgs is the exact `log show` invocation for one category, used by the
// collector to produce an extract and by the analyzer to fall back when a
// collection has none.
func ShowArgs(archivePath, predicate string) []string {
	return []string{"show", "--archive", archivePath, "--style", "json", "--predicate", predicate}
}
