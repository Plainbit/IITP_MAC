package parsers

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// utmpxRecordSize was 640 (natural-alignment sizeof(struct utmpx) per
// <utmpx.h>, cross-checked against a ctypes Structure calling libSystem's
// own getutxent() -- see git history), until a real collected utmpx file
// falsified it: its size (4396 bytes) isn't a multiple of 640, so
// parseUTMPXFields' own guard correctly refused to emit fields rather than
// trust a layout that didn't fit the real file.
//
// 4396 is exactly 628 * 7, so this now tries the unpadded 628-byte layout
// instead (no 8-byte alignment before the timestamp, ut_type/pid/timestamp
// all plain 4-byte fields, no separate 16-byte timeval):
//
//	char     ut_user[256];   // offset 0
//	uint32_t ut_id;          // offset 256
//	char     ut_line[32];    // offset 260
//	uint32_t ut_pid;         // offset 292
//	uint32_t ut_type;        // offset 296
//	uint32_t ut_tv_sec;      // offset 300
//	uint32_t ut_tv_usec;     // offset 304
//	char     ut_host[256];   // offset 308
//	uint32_t ut_pad[16];     // offset 564, 64 bytes
//	                         // total 628
//
// This is exactly the kind of "the number divides evenly" evidence that
// isn't yet a confirmed field-by-field match -- still pending: comparing
// real getutxent() output against this file's actual bytes. Kept behind
// the same plausibility guard as before, so a wrong guess here still falls
// back to file-level-only output instead of emitting fabricated fields.
const (
	utmpxRecordSize        = 628
	utmpxUserOffset        = 0
	utmpxUserSize          = 256
	utmpxLineOffset        = 260
	utmpxLineSize          = 32
	utmpxPidOffset         = 292
	utmpxTypeOffset        = 296
	utmpxTimestampOffset   = 300
	utmpxHostOffset        = 308
	utmpxHostSize          = 256
)

var utmpxTypeNames = map[int16]string{
	0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "OLD_TIME", 4: "NEW_TIME",
	5: "INIT_PROCESS", 6: "LOGIN_PROCESS", 7: "USER_PROCESS", 8: "DEAD_PROCESS",
	9: "ACCOUNTING", 10: "SIGNATURE", 11: "SHUTDOWN_TIME",
}

// parseUTMPXFields is the field-level utmpx decoder (see the package doc
// comment above for how its current 628-byte layout was arrived at). It still
// defends against a layout mismatch on a real file that doesn't look like
// this format: it refuses to emit fields (falling back to a file-level-only
// artifact) unless the file size divides evenly by the assumed record size
// AND a majority of records show a plausible ut_type. That catches an
// obviously wrong guess, though not a subtly wrong one -- if a real
// collected utmpx file starts producing implausible-looking usernames or
// hosts, that's the signal this layout needs re-checking, not silent trust.
func parseUTMPXFields(filesDir, hostname string) []models.Artifact {
	path := filepath.Join(filesDir, "private", "var", "run", "utmpx")
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil
	}

	if len(data)%utmpxRecordSize != 0 {
		return []models.Artifact{unparsedUTMPXArtifact(path, hostname, len(data), "file size is not a multiple of the assumed 628-byte record size")}
	}

	n := len(data) / utmpxRecordSize
	var records []struct {
		off  int
		typ  int16
		user string
		line string
		host string
	}
	validType := 0
	for i := 0; i < n; i++ {
		off := i * utmpxRecordSize
		typ := int16(binary.LittleEndian.Uint32(data[off+utmpxTypeOffset : off+utmpxTypeOffset+4]))
		if _, ok := utmpxTypeNames[typ]; ok {
			validType++
		}
		records = append(records, struct {
			off  int
			typ  int16
			user string
			line string
			host string
		}{
			off:  off,
			typ:  typ,
			user: cString(data[off+utmpxUserOffset : off+utmpxUserOffset+utmpxUserSize]),
			line: cString(data[off+utmpxLineOffset : off+utmpxLineOffset+utmpxLineSize]),
			host: cString(data[off+utmpxHostOffset : off+utmpxHostOffset+utmpxHostSize]),
		})
	}

	// If most records don't show a recognized ut_type, the offset guess is
	// probably wrong -- bail out rather than emit misaligned fields.
	if n > 0 && validType*2 < n {
		return []models.Artifact{unparsedUTMPXArtifact(path, hostname, len(data), "parsed ut_type values don't look plausible; record layout guess likely wrong")}
	}

	var artifacts []models.Artifact
	for i, rec := range records {
		off := rec.off
		pid := int32(binary.LittleEndian.Uint32(data[off+utmpxPidOffset : off+utmpxPidOffset+4]))
		sec := int64(binary.LittleEndian.Uint32(data[off+utmpxTimestampOffset : off+utmpxTimestampOffset+4]))
		var eventTime *time.Time
		if sec > 0 {
			t := time.Unix(sec, 0)
			eventTime = &t
		}

		typeName, known := utmpxTypeNames[rec.typ]
		if !known {
			typeName = "UNKNOWN"
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "user_sessions",
			ArtifactType: "utmpx_record",
			Hostname:     hostname,
			EventTime:    eventTime,
			Data: map[string]interface{}{
				"index":           i,
				"user":            rec.user,
				"line":            rec.line,
				"host":            rec.host,
				"pid":             pid,
				"type":            typeName,
				"fields_decoded":  true,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

func unparsedUTMPXArtifact(path, hostname string, size int, reason string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "user_sessions",
		ArtifactType: "utmpx_file",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"size":           size,
			"fields_decoded": false,
			"reason":         reason,
		},
		Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
	}
}

// cString trims a fixed-width byte slice at its first NUL byte.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
