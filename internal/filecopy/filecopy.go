// Package filecopy copies source files into the collection output, preserving
// the original absolute path layout and hashing each file for integrity.
//
// It sits below both collectors and output so the collectors can copy a file
// the moment they discover it (minimizing the window in which a volatile file
// can rotate away) while output still reports on the results.
package filecopy

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Result records the outcome of copying one source file.
type Result struct {
	SourcePath string
	DestPath   string
	SizeBytes  int64
	SHA256     string
	Skipped    bool
	SkipReason string
	NotFound   bool // source vanished before it could be copied (not a failure)
	Error      string

	// Dataless marks a source whose contents are not on this disk: an
	// iCloud placeholder that has been evicted, leaving the name, size and
	// timestamps but no data. Reading one makes macOS try to fetch it,
	// which can simply time out -- on a real collection
	// ~/Desktop/config.ovpn and two Tunnelblick .tar.gz exports failed with
	// ETIMEDOUT this way, having copied without trouble a few days earlier.
	//
	// It is recorded whether or not the copy then succeeded, because the
	// fact is about the source rather than the outcome: a file that had to
	// be downloaded to be collected is one whose only guaranteed copy lives
	// in an account, not on the disk being examined. Paired with an Error
	// it says the content was never here; on its own it says the content
	// was fetched to get it.
	Dataless bool

	// SourceModTime/SourceBirthTime are the ORIGINAL file's timestamps,
	// captured from src before it's copied. The copy itself (os.Create at a
	// new path) gets its own fresh mtime/birthtime at copy time, which is
	// "when we collected it", not "when the source was really last touched
	// or created" -- callers that need the real timestamp must use these,
	// not re-stat the copy under destDir later.
	SourceModTime   time.Time
	SourceBirthTime time.Time

	// LinkTarget is where a symbolic link pointed. The link is not followed,
	// so this is the only record that it existed and what it referenced --
	// and the target is frequently the finding. On a real collection
	// ~/Library/Mobile Documents/com~apple~CloudDocs/Desktop was a link to
	// /Users/plainbit/Desktop, which is what explains that machine's entire
	// Desktop having been uploaded to iCloud.
	LinkTarget string
}


// CopyOne copies src into destDir/files/<original absolute path>, computing a
// SHA-256 as it goes. It never returns an error: every outcome is described by
// the Result so the caller can report it. There is no size cap -- this is a
// forensic acquisition tool, and a source skipped for being large is
// evidence silently not collected, not a reasonable space-saving default.
func CopyOne(src, destDir string) Result {
	result := Result{SourcePath: src}

	// Lstat, not Stat: Stat follows symlinks, so a link pointing at a regular
	// file was copied as that file's contents, filed under the link's path,
	// with nothing recording that the source was a link at all. A forensic
	// copy must not silently substitute one object for another.
	info, err := os.Lstat(src)
	if err != nil {
		// A source that no longer exists (volatile dirs like fseventsd rotate
		// constantly) is "absent", not a copy failure.
		if os.IsNotExist(err) {
			result.NotFound = true
		} else {
			result.Error = err.Error()
		}
		return result
	}
	result.SourceModTime = info.ModTime()
	// Birth time and the dataless flag come off a macOS stat struct; see
	// stat_darwin.go, and stat_other.go for why they are simply absent
	// everywhere else.
	platformStat(info, &result)

	// Links are recorded, not followed. Following one would copy data from
	// outside the target's scope and file it under the wrong path; the target
	// is collected on its own if it is in scope. The link and where it
	// pointed are themselves evidence.
	if info.Mode()&os.ModeSymlink != 0 {
		result.Skipped = true
		result.SkipReason = "symbolic link"
		if target, rerr := os.Readlink(src); rerr == nil {
			result.LinkTarget = target
		}
		return result
	}

	if !info.Mode().IsRegular() {
		result.Skipped = true
		result.SkipReason = "not a regular file"
		return result
	}

	// strip leading "/" so /Users/foo/bar → destDir/files/Users/foo/bar
	rel := strings.TrimPrefix(src, "/")
	dest := filepath.Join(destDir, "files", filepath.FromSlash(rel))

	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		result.Error = err.Error()
		return result
	}

	hash, size, err := copyWithHash(src, dest)
	if err != nil {
		if os.IsNotExist(err) {
			result.NotFound = true
		} else {
			result.Error = err.Error()
		}
		return result
	}

	result.DestPath = dest
	result.SizeBytes = size
	result.SHA256 = hash
	return result
}

func copyWithHash(src, dest string) (sha256hex string, size int64, err error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()

	out, err := os.Create(dest)
	if err != nil {
		return "", 0, err
	}
	defer out.Close()

	h := sha256.New()
	w := io.MultiWriter(out, h)

	size, err = io.Copy(w, in)
	if err != nil {
		return "", 0, err
	}

	return hex.EncodeToString(h.Sum(nil)), size, nil
}
