package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

// A copy of a tool's own file, made to a directory of someone's choosing, is
// the one thing a fixed path list can never name. On a verified collection all
// six of Tunnelblick's TBLogs files sat in ~/tmp2 and were visible only as
// fs_event records -- the copy was never collected, so it could not be
// compared against the original, which is the whole point of finding it.
//
// So: after the fixed targets have run, take the filenames they actually
// copied and look for those same names elsewhere. Self-configuring, the same
// way the report-side detector is -- the tool's own collected files define
// what counts as the tool's file, and nothing has to be listed twice.

// displacedSearchRoot is one place worth looking and how deep to go there.
//
// Depth is what keeps this affordable. A home directory holds millions of
// files and almost all of them are inside application containers; someone
// staging a copy puts it somewhere they can see. Two levels under the home
// reaches ~/tmp2/tunnelblick-log.txt, which is exactly the case this exists
// for, without descending into ~/Library at all.
type displacedSearchRoot struct {
	path    string
	perHome bool // expand once per user home
}

// displacedSearchRoots are walked in full. There used to be a per-root depth
// limit (home 2, Desktop/Documents/Downloads 6, the rest 4) and it was doing
// work nobody had accounted for: switching the collection-output skip off and
// diffing the two runs showed the depth cut was already hiding most of what
// the skip was supposed to catch, so neither mechanism's effect could be
// read. A file staged eight levels down in Documents is exactly the thing
// this search exists to find, and a limit that quietly stops short of it is
// evidence not searched -- the same bargain filecopy.CopyOne refuses to make
// about file size.
//
// What keeps this affordable is displacedSkipDirs, not depth: Library alone
// is most of a home directory's file count and is skipped outright. /Volumes
// is the one that can still be unbounded -- an external disk or a mounted
// image -- which is also precisely where a copy staged off-machine would be.
// The walk is ctx-bounded and records where it was cut short, so the cost is
// visible rather than silent.
var displacedSearchRoots = []displacedSearchRoot{
	{"", true}, // the home itself: ~/tmp2/x, ~/staging/x
	{"Desktop", true},
	{"Documents", true},
	{"Downloads", true},
	{"/tmp", false},
	{"/private/tmp", false},
	{"/private/var/tmp", false},
	{"/Volumes", false}, // external media -- staging a copy off-machine
}

// displacedSkipDirs are subtrees a staged copy is not in and that cost a great
// deal to walk. Library alone is most of a home directory's file count, and
// the tool's own files live there already -- that is where they came FROM.
var displacedSkipDirs = map[string]bool{
	"Library":      true,
	".Trash":       true, // collected whole by its own target
	"node_modules": true,
	".git":         true,
	".npm":         true,
	".cache":       true,
	"Applications": true, // an app bundle's interior is where its files belong
}

// collectDisplacedToolFiles searches for names already collected from the
// tools' own directories, and copies any found somewhere else.
//
// wanted maps a filename to the directory it was collected from, so a file
// found back in its own directory is not re-reported. Returns artifacts for
// the copies only.
func collectDisplacedToolFiles(ctx context.Context, hostname string, homeDirs []string, wanted map[string]string) []models.Artifact {
	if len(wanted) == 0 {
		return nil
	}
	target := CollectionTarget{
		ID:          "af_tool_files_displaced",
		Description: "도구 파일이 원래 위치 밖에 복사된 것",
		Collector:   "af_tool_configs",
		Permission:  "normal",
		PathType:    "file",
	}

	var roots []displacedSearchRoot
	for _, r := range displacedSearchRoots {
		if !r.perHome {
			roots = append(roots, r)
			continue
		}
		for _, home := range homeDirs {
			roots = append(roots, displacedSearchRoot{filepath.Join(home, r.path), false})
		}
	}

	var arts []models.Artifact
	seen := map[string]bool{}
	for _, root := range roots {
		base := strings.TrimRight(root.path, string(os.PathSeparator))
		// continue, not break: a root never reached is recorded too, so the
		// search says how far it got instead of just returning fewer rows.
		if ctx.Err() != nil {
			arts = append(arts, searchTruncatedArtifact(target.Collector, base, hostname, "시간이 다 되어 시작하지 못함"))
			continue
		}

		_ = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return nil // unreadable subtree: skip it, not the whole walk
			}
			if d.IsDir() {
				if p == base {
					return nil
				}
				if displacedSkipDirs[d.Name()] || strings.HasSuffix(d.Name(), ".app") {
					return filepath.SkipDir
				}
				// An earlier collection's output holds copies of the tools'
				// own files, so every one of them would be reported here as
				// a displaced copy.
				if isCollectionOutput(p) {
					arts = append(arts, skippedOutputArtifact(target.Collector, p, hostname))
					return filepath.SkipDir
				}
				return nil
			}
			from, ok := wanted[d.Name()]
			if !ok || seen[p] {
				return nil
			}
			// Its own directory is not a displacement. Compared with the
			// host separator because both sides are local paths here.
			if filepath.Clean(filepath.Dir(p)) == filepath.Clean(from) {
				return nil
			}
			seen[p] = true
			arts = append(arts, fileRefArtifact(target, p, hostname, true))
			return nil
		})

		if ctx.Err() != nil {
			arts = append(arts, searchTruncatedArtifact(target.Collector, base, hostname, "걷는 도중 시간 초과"))
		}
	}
	return arts
}
