//go:build darwin

package main

import (
	"os"
	"strconv"
	"syscall"
)

// rootOwnedHint explains an unwritable collection directory when the reason
// is that the collector ran as root and left the output owned by root.
// Empty when that is not the reason, so the caller falls back to the plain
// error.
func rootOwnedHint(dir string) string {
	st, err := os.Stat(dir)
	if err != nil {
		return ""
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 || os.Geteuid() == 0 {
		return ""
	}
	return "수집물이 root 소유라 보고서를 여기에 쓸 수 없습니다. 소유권을 옮기십시오:\n" +
		"    sudo chown -R $(id -un):$(id -gn) " + strconv.Quote(dir)
}
