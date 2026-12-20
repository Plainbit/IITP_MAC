package collectors

import (
	"os/exec"
	"strings"
)

// CheckSIP runs `csrutil status` directly, independent of the live_commands
// pipeline (whose own sip_status command only writes its result to disk once
// collection is already underway) -- so callers can warn the operator about
// SIP-dependent gaps before collection begins, not just after the fact in
// collection_status.html.
func CheckSIP() (enabled bool, raw string, err error) {
	out, err := exec.Command("csrutil", "status").Output()
	if err != nil {
		return false, "", err
	}
	raw = strings.TrimSpace(string(out))
	enabled = strings.Contains(strings.ToLower(raw), "enabled")
	return enabled, raw, nil
}
