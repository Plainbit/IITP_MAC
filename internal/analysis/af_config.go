package analysis

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"github.com/plonxyz/triagectl"
)

// AFTool is one anti-forensic tool signature, matched by app name, bundle ID,
// or download keyword depending on the artifact type.
type AFTool struct {
	Name             string   `json:"name"`
	Category         string   `json:"category"`
	NameKeywords     []string `json:"name_keywords"`      // matched against app display names
	BundleIDKeywords []string `json:"bundle_id_keywords"` // matched against bundle IDs / paths
	DownloadKeywords []string `json:"download_keywords"`  // matched against quarantine / download paths

	// Kind is "tool" (default) or "service". A service installs nothing on
	// the machine -- VPN Gate is a public relay a client connects TO, with no
	// binary, bundle or process of its own. Counting one as a tool inflates
	// the tool count and reports a single act twice: downloading Tunnelblick
	// and downloading a VPN Gate profile for it is one acquisition, not two.
	Kind string `json:"kind"`

	// Disabled is set by the collector's tool editor. The whole signature is
	// skipped: nothing here is indexed, so this tool's name is not looked for
	// in app lists, downloads, FSEvents or TCC. Absent means enabled.
	Disabled bool `json:"disabled"`

	// UserAdded marks a tool the operator added in the collector, which only
	// the collection's own copy of this file knows about.
	UserAdded bool `json:"user_added"`
}

// IsService reports whether this signature names a service rather than
// software installed on the machine.
func (t AFTool) IsService() bool { return t.Kind == "service" }

// AFCommandPattern is a shell-command signature.
type AFCommandPattern struct {
	Keywords []string `json:"keywords"`
	Tag      string   `json:"tag"`
}

// AFConfig is the parsed configs/antiforensic_tools.json.
type AFConfig struct {
	Version         string             `json:"version"`
	Tools           []AFTool           `json:"tools"`
	CommandPatterns []AFCommandPattern `json:"command_patterns"`

	// TCCUserGrantable lists the TCC services a user can grant from System
	// Settings without the app ever running. See the file's _tcc_doc.
	TCCUserGrantable []string `json:"tcc_user_grantable_services"`
}

// ── Lookup tables built from the config (see ensureAFConfig) ─────────────────

type afPattern struct {
	keywords []string
	tag      string
}

type afDownloadInfo struct{ name, category string }

type afAppInfo struct{ name, category string }

var (
	afOnce sync.Once

	shellPatterns []afPattern

	antiForensicAppNames         map[string]string         // name keyword → category
	antiForensicAppNamesExact    map[string]afAppInfo      // name keyword (exact case, as configured) → tool info -- precomputed once for hot paths (e.g. fs_event, which can run per-record over millions of rows). Case-SENSITIVE on purpose: fs_event paths include macOS-generated random temp filenames (e.g. Biome/tmp/.tmp.<random>), and a short mixed-case name like "OnyX" can appear by pure coincidence in a random string if compared case-insensitively -- confirmed on a real collection (path contained "...1OnYxWemBG...", which is NOT "OnyX" once case is respected).
	antiForensicBundleIDs        map[string]string         // bundle-id keyword → category
	antiForensicBundleIDNames    map[string]string         // bundle-id keyword → display name
	antiForensicDownloadTools    map[string]afDownloadInfo // download keyword → tool
	antiForensicDownloadKeywords []string                  // all download keywords
	afServiceNames               map[string][]string       // service name → its keywords, for callers that must not count a service as a tool
	afTCCUserGrantable           map[string]bool           // TCC service → grantable from System Settings without running the app
	afContentKeywords            []AFKeyword               // every tool keyword, for searching inside file content
)

// ensureAFConfig loads the anti-forensic signatures once and builds the lookup
// tables the analyzer uses. It is safe to call from every Analyze.
func ensureAFConfig() {
	afOnce.Do(func() {
		cfg := loadAFConfig()

		antiForensicAppNames = make(map[string]string)
		antiForensicBundleIDs = make(map[string]string)
		antiForensicBundleIDNames = make(map[string]string)
		antiForensicDownloadTools = make(map[string]afDownloadInfo)
		afServiceNames = make(map[string][]string)

		afTCCUserGrantable = make(map[string]bool, len(cfg.TCCUserGrantable))
		for _, s := range cfg.TCCUserGrantable {
			afTCCUserGrantable[strings.ToLower(s)] = true
		}

		for _, p := range cfg.CommandPatterns {
			shellPatterns = append(shellPatterns, afPattern{keywords: p.Keywords, tag: p.Tag})
		}

		for _, t := range cfg.Tools {
			// Switched off in the collector's tool editor. Skipped before
			// anything is indexed rather than filtered at match time, so
			// there is one place where "off" means off.
			if t.Disabled {
				continue
			}
			for _, group := range [][]string{t.NameKeywords, t.BundleIDKeywords, t.DownloadKeywords} {
				for _, k := range group {
					addContentKeyword(k, t.Name, t.Category)
				}
			}
			if t.IsService() {
				afServiceNames[t.Name] = append(append([]string{}, t.DownloadKeywords...), t.NameKeywords...)
			}
			for _, nk := range t.NameKeywords {
				antiForensicAppNames[nk] = t.Category
			}
			for _, bk := range t.BundleIDKeywords {
				antiForensicBundleIDs[bk] = t.Category
				antiForensicBundleIDNames[bk] = t.Name
			}
			for _, dk := range t.DownloadKeywords {
				antiForensicDownloadTools[dk] = afDownloadInfo{name: t.Name, category: t.Category}
				antiForensicDownloadKeywords = append(antiForensicDownloadKeywords, dk)
			}
		}

		antiForensicAppNamesExact = make(map[string]afAppInfo, len(antiForensicAppNames))
		for nk, cat := range antiForensicAppNames {
			antiForensicAppNamesExact[nk] = afAppInfo{name: nk, category: cat}
		}
	})
}

// loadAFConfig is the analyzer's own signatures with the operator's choices
// from the collection laid over them.
//
// Everything the operator cannot edit -- the shell command patterns, the
// TCC service list -- is the analyzer's, so a detection added since the
// collection was made applies to it. From the collection come only the
// operator's decisions: which tools were switched off, and which were
// added. See triagectl.collectionConfigDir for why the collection's copy no
// longer wins outright.
func loadAFConfig() AFConfig {
	var cfg AFConfig
	_ = json.Unmarshal(triagectl.ReadAnalyzerConfig("antiforensic_tools.json", triagectl.AntiForensicToolsJSON), &cfg)
	if b, ok := triagectl.ReadCollectionConfig("antiforensic_tools.json"); ok {
		var col AFConfig
		if json.Unmarshal(b, &col) == nil {
			cfg.Tools = mergeAFTools(cfg.Tools, col.Tools)
		}
	}
	return cfg
}

// mergeAFTools keeps the analyzer's tools, takes each one's on/off state
// from the collection where the collection names it, and adds the tools
// the operator added.
//
// A built-in tool the collection does not name is kept as the analyzer has
// it. That is either a tool added to the analyzer since, which should
// apply, or one the operator deleted -- and a deletion left no trace until
// the collector began recording it as switched off (WriteConfigsUsed), so
// for collections from before then the two cannot be told apart. A tool the
// collection names that the analyzer no longer ships, and the operator did
// not add, is dropped: the analyzer retired it.
func mergeAFTools(own, col []AFTool) []AFTool {
	fromCol := make(map[string]AFTool, len(col))
	for _, t := range col {
		fromCol[strings.ToLower(t.Name)] = t
	}
	out := make([]AFTool, 0, len(own)+len(col))
	shipped := make(map[string]bool, len(own))
	for _, t := range own {
		k := strings.ToLower(t.Name)
		shipped[k] = true
		if c, ok := fromCol[k]; ok {
			t.Disabled = c.Disabled
		}
		out = append(out, t)
	}
	for _, t := range col {
		if t.UserAdded && !shipped[strings.ToLower(t.Name)] {
			out = append(out, t)
		}
	}
	return out
}

// AFIsService reports whether a detected name is a service rather than
// software installed on the machine, so callers do not count it as a tool.
func AFIsService(name string) bool {
	ensureAFConfig()
	_, ok := afServiceNames[name]
	return ok
}

// AFServiceMatches reports whether text names this service -- used to tie a
// service to the client configured to reach it, e.g. a Tunnelblick profile
// whose `remote` line points at a VPN Gate relay.
func AFServiceMatches(service, text string) bool {
	ensureAFConfig()
	kws, ok := afServiceNames[service]
	if !ok || text == "" {
		return false
	}
	low := strings.ToLower(text)
	for _, k := range kws {
		if k != "" && strings.Contains(low, strings.ToLower(k)) {
			return true
		}
	}
	return false
}

// AFTCCNeedsAppToAsk reports whether a TCC permission row for this service
// could only have been created by the app itself requesting access -- which
// requires the app to have been running, making the row execution evidence.
//
// False for the services a user can grant from System Settings without ever
// launching the app (Full Disk Access and the other panes with an app list
// you drag into); see _tcc_doc in configs/antiforensic_tools.json for what
// is verified and what is judgement. An unknown/empty service returns false,
// so a service name this build has never heard of is never read as proof the
// tool ran.
func AFTCCNeedsAppToAsk(service string) bool {
	ensureAFConfig()
	if service == "" {
		return false
	}
	return !afTCCUserGrantable[strings.ToLower(service)]
}

// AFServiceNames lists every signature declared as a service rather than as
// software installed on the machine.
func AFServiceNames() []string {
	ensureAFConfig()
	out := make([]string, 0, len(afServiceNames))
	for n := range afServiceNames {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}


// AFKeyword is one anti-forensic tool keyword and the tool it belongs to.
type AFKeyword struct {
	Keyword  string // lower-case; callers match case-insensitively
	Tool     string
	Category string
}

func addContentKeyword(kw, tool, cat string) {
	kw = strings.ToLower(strings.TrimSpace(kw))
	if kw == "" {
		return
	}
	for _, e := range afContentKeywords {
		if e.Keyword == kw {
			return
		}
	}
	afContentKeywords = append(afContentKeywords, AFKeyword{Keyword: kw, Tool: tool, Category: cat})
}

// AFContentKeywords is every tool keyword, for searching inside collected
// file content rather than against a path.
//
// Nothing is dropped for being short or common. "onyx" will match text that
// has nothing to do with the tool, and that is for the caller to present
// rather than for this to hide -- the point of searching collected content
// is to show what is on the machine and let the examiner judge, the same
// call already made about third-party forensic output found on disk.
func AFContentKeywords() []AFKeyword {
	ensureAFConfig()
	out := append([]AFKeyword(nil), afContentKeywords...)
	sort.Slice(out, func(i, j int) bool { return out[i].Keyword < out[j].Keyword })
	return out
}
