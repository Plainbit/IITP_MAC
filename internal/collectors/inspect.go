package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// countExcludedByExtension counts the files under dirPath that a target's
// "extensions" allow-list would reject -- i.e. the evidence that target
// deliberately does not collect. Mirrors collectDir's own filter exactly so
// the two can't drift.
func countExcludedByExtension(ctx context.Context, dirPath string, extensions []string) int {
	exts := make(map[string]bool, len(extensions))
	for _, e := range extensions {
		exts[strings.ToLower(strings.TrimPrefix(e, "."))] = true
	}
	n := 0
	filepath.WalkDir(dirPath, func(path string, d os.DirEntry, err error) error { //nolint:errcheck
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != dirPath && isCollectionOutput(path) {
				return filepath.SkipDir
			}
			return nil
		}
		if !exts[strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))] {
			n++
		}
		return nil
	})
	return n
}

// TargetPathStatus is the per-path result of inspecting a collection target:
// whether the configured path exists and which source files it resolved to.
// It is used to build the post-collection status report.
type TargetPathStatus struct {
	TargetID    string
	Collector   string
	Description string
	Permission  string
	PathType    string
	RawPath      string   // path as written in the config (may contain ~)
	Path         string   // expanded absolute path
	Exists       bool     // configured path (or glob match) is present on disk
	AccessDenied bool     // path exists but could not be read (SIP / missing root or FDA)
	Files        []string // source files the target resolved to

	// ExcludedByExt counts files present under a "dir" target that its
	// "extensions" allow-list filtered out, and Extensions is that list.
	// Those files never enter Files, so without this count they are
	// invisible to BOTH the status report and VerifyCollection -- a target
	// that copies only *.plist out of a directory of thousands was being
	// reported as fully collected, because the verification pass
	// re-enumerates through the very same filter.
	ExcludedByExt int
	Extensions    []string
}

// InspectTargets walks every configured target/path and records whether it
// exists and which files it points to. Unlike collection, it never copies; it
// is a cheap stat-only pass used to explain, per target, why something was or
// was not collected (absent path vs. present-but-failed).
//
// ctx bounds the walk so a stuck/dead mount cannot hang the inspection.
func InspectTargets(ctx context.Context) []TargetPathStatus {
	homeDir, _ := os.UserHomeDir()
	// Must expand exactly the way FileTargetsCollector.Collect does, or the
	// extra user homes it now collects would be re-enumerated here as
	// unexpected -- or, worse, not enumerated at all and so never verified.
	homeDirs := userHomeDirs(homeDir)

	targets, err := LoadTargets()
	if err != nil {
		return nil
	}

	var out []TargetPathStatus
	for _, t := range targets.Targets {
		if ctx.Err() != nil {
			break
		}
		if !targetSelected(t.ID) {
			continue
		}
		for _, raw := range t.Paths {
			for _, p := range expandPaths(raw, homeDirs) {
				// copyNow=false: inspection only enumerates; the collection
				// pass already copied everything.
				var files []string
				for _, a := range collectTarget(ctx, t, p, "", false) {
					if a.Metadata.SourcePath != "" {
						files = append(files, a.Metadata.SourcePath)
					}
				}

				// Distinguish "not there" (ENOENT) from "cannot read"
				// (EPERM): a SIP-protected or privilege-gated path must not
				// be reported as a missing file.
				// A pattern has no single path to stat, so its existence is
				// whether anything matched. True for path_type "glob" and now
				// also for a "dir" target whose name is a pattern -- without
				// the second test those report as missing on every run.
				exists, denied := false, false
				if t.PathType == "glob" || strings.ContainsAny(p, "*?[") {
					exists = len(files) > 0
				} else if _, statErr := os.Stat(p); statErr == nil {
					exists = true
				} else if os.IsPermission(statErr) {
					denied = true
				}

				// Counted with a second walk rather than by instrumenting
				// collectDir, so the collection path itself is untouched.
				excluded := 0
				if t.PathType == "dir" && len(t.Extensions) > 0 {
					excluded = countExcludedByExtension(ctx, p, t.Extensions)
				}

				out = append(out, TargetPathStatus{
					TargetID:      t.ID,
					Collector:     t.Collector,
					Description:   t.Description,
					Permission:    t.Permission,
					PathType:      t.PathType,
					RawPath:       raw,
					Path:          p,
					Exists:        exists,
					AccessDenied:  denied,
					Files:         files,
					ExcludedByExt: excluded,
					Extensions:    t.Extensions,
				})
			}
		}
	}
	return out
}
