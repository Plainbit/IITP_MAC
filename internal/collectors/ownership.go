package collectors

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// HandOverOwnership gives a finished collection to the user who asked for
// it, when the collector ran as root.
//
// The GUI collector elevates itself to read what only root can, so
// everything it writes is owned by root. That was invisible while one app
// both collected and analyzed, because the analysis ran in the same
// elevated process. Split apart, the analyzer runs as an ordinary user: it
// can read the collection, since the files are 0755/0644, and cannot
// create artifacts.db beside them. The failure arrives as "permission
// denied" on the first write.
//
// The owner is taken from the directory the user chose to collect into,
// which they already own. Nothing else is reliable here -- an elevated
// relaunch through Authorization Services carries no SUDO_USER and no
// environment at all.
//
// Failures are reported, never fatal. A collection that is complete but
// still owned by root is worth having; the examiner can chown it.
func HandOverOwnership(collectionDir string) (changed int, err error) {
	if os.Geteuid() != 0 {
		return 0, nil // already the user's
	}
	parent := filepath.Dir(collectionDir)
	info, statErr := os.Stat(parent)
	if statErr != nil {
		return 0, fmt.Errorf("상위 디렉터리를 읽을 수 없습니다 (%s): %w", parent, statErr)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("상위 디렉터리의 소유자를 알 수 없습니다 (%s)", parent)
	}
	uid, gid := int(st.Uid), int(st.Gid)
	if uid == 0 {
		// The chosen output directory is root's too, so there is no user to
		// hand it to and nothing to fix.
		return 0, nil
	}

	var firstErr error
	walkErr := filepath.WalkDir(collectionDir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		// Lchown, not Chown: a collected symlink must not have its target's
		// ownership changed, and the link itself is the evidence.
		if err := os.Lchown(path, uid, gid); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return nil
		}
		changed++
		return nil
	})
	if walkErr != nil && firstErr == nil {
		firstErr = walkErr
	}
	return changed, firstErr
}
