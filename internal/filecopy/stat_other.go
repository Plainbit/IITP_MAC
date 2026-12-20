//go:build !darwin

package filecopy

import "os"

// platformStat does nothing off macOS.
//
// This package only ever copies on the machine being collected, which is a
// Mac. The analyzer links it for Result alone, so the fields left zero here
// are never read on this path -- and leaving them zero is the honest
// outcome anyway: a birth time this platform cannot read must not be
// invented from the modification time, and a Windows filesystem has no
// notion of an evicted iCloud placeholder to report.
func platformStat(info os.FileInfo, result *Result) {}
