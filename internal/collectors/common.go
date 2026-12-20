package collectors

import "os"

// dbWithCompanions returns the DB path plus any existing WAL/SHM companion files.
func dbWithCompanions(dbPath string) []string {
	paths := []string{dbPath}
	for _, suffix := range []string{"-wal", "-shm", "-lock"} {
		companion := dbPath + suffix
		if _, err := os.Stat(companion); err == nil {
			paths = append(paths, companion)
		}
	}
	return paths
}
