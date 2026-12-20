//go:build !darwin || !cgo

package main

// requestAdminAndRelaunch stands in for the cgo implementation (see
// auth_darwin.go) on any build that is not darwin-with-cgo.
//
// It exists so the GUI type-checks on a machine that cannot build cgo,
// which is where this project's buildcheck runs. Without it the package
// never compiles there, and for a while that meant app.go was not checked
// at all: a reference to a variable belonging to another function sat in
// it until someone built on a Mac.
//
// The real build has cgo on, so this is never what elevates anything. If
// it somehow runs, it reports failure rather than returning 0 and letting
// the caller believe a privileged relaunch happened.
func requestAdminAndRelaunch(string) int { return -1 }
