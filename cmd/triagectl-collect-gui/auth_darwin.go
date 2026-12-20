package main

// #cgo LDFLAGS: -framework Security
// #include <stdlib.h>
// int requestAdminAndRelaunch(const char* binaryPath);
import "C"

import "unsafe"

// requestAdminAndRelaunch re-launches binaryPath through macOS Authorization
// Services (see auth_darwin.c) and returns the C call's status.
//
// This lives apart from app.go for a build reason, not a tidiness one: a
// file with `import "C"` is dropped from the build entirely when cgo is
// off, so while this sat in app.go the whole GUI went untype-checked on
// any machine that cannot build cgo -- the project's own buildcheck.ps1
// runs on Windows and skipped it. A reference to a variable declared in
// another function survived that gap and only surfaced when someone built
// on a Mac. With the C surface isolated here, app.go is ordinary Go and
// gets checked like everything else.
func requestAdminAndRelaunch(binaryPath string) int {
	c := C.CString(binaryPath)
	defer C.free(unsafe.Pointer(c))
	return int(C.requestAdminAndRelaunch(c))
}
