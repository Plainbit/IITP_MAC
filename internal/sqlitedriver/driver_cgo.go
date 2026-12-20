//go:build cgo

// Package sqlitedriver registers the "sqlite3" database/sql driver.
//
// It exists because the two builds cannot use the same one. The Mac release
// is a cgo build and uses mattn/go-sqlite3, which is SQLite itself; the
// Windows analyzer is built without a C toolchain, where that package
// compiles to a stub that returns no error from sql.Open and then fails on
// the first query:
//
//	sql.Open err: <nil>
//	query err: Binary was compiled with 'CGO_ENABLED=0', go-sqlite3 requires
//	cgo to work. This is a stub version.
//
// A binary that builds cleanly and dies at the first query is the worst of
// the available failures, so the choice is made by the cgo build tag rather
// than left to whoever runs the build: without cgo there is no way to get
// the stub.
//
// Every package that opens a database blank-imports this one instead of a
// driver directly, so the decision is made once.
package sqlitedriver

import _ "github.com/mattn/go-sqlite3"
