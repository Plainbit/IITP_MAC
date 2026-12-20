//go:build !cgo

package sqlitedriver

import (
	"database/sql"

	"modernc.org/sqlite"
)

// Without cgo the driver is modernc.org/sqlite: SQLite's own C source
// mechanically translated to Go, so it is the same engine answering the
// same SQL, not a reimplementation. It needs no C toolchain, which is what
// lets the Windows analyzer ship as one .exe an examiner can run on a
// machine with nothing installed.
//
// It is registered under "sqlite3" -- the name it registers itself under is
// "sqlite" -- so every sql.Open call in this project stays as written and
// the two builds differ in this file and nowhere else.
func init() {
	sql.Register("sqlite3", &sqlite.Driver{})
}
