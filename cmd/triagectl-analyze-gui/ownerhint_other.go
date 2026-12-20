//go:build !darwin

package main

// rootOwnedHint has nothing to say off macOS: the Unix owner that makes a
// collector-produced directory unwritable is a macOS fact, and the chown it
// would recommend is not a command this examiner can run. The caller falls
// back to reporting what the filesystem actually said.
func rootOwnedHint(dir string) string { return "" }
