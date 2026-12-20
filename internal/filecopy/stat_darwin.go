//go:build darwin

package filecopy

import (
	"os"
	"syscall"
	"time"
)

// sfDataless is SF_DATALESS from <sys/stat.h>: "file is dataless object".
// macOS sets it on an iCloud file whose contents have been evicted from
// local storage. Go's syscall package does not export it, so the value is
// spelled out here rather than guessed -- it is a published constant, not a
// layout read off a sample.
const sfDataless = 0x40000000

// platformStat fills in the fields that only a macOS stat struct carries.
//
// It is in its own file because syscall.Stat_t does not exist on Windows,
// and that one reference was enough to keep the whole analyzer -- which
// copies nothing and only wants this package's Result type -- from
// compiling there.
func platformStat(info os.FileInfo, result *Result) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	result.SourceBirthTime = time.Unix(st.Birthtimespec.Sec, st.Birthtimespec.Nsec)
	result.Dataless = st.Flags&sfDataless != 0
}
