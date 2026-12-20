package parsers

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// install.log mixes two prefix styles across macOS versions/subsystems:
//
//	Jul 22 10:15:00 MacBookAir installd[456]: PackageKit: Extracting file://...
//	2025-12-04 23:27:31-08 localhost Installer Progress[53]: Progress UI App Starting
//
// Unlike utmpx (a binary struct guessed from memory), this is plain text: a
// line that doesn't match either pattern just keeps its raw text with no
// fabricated fields, so a bad match is visibly a miss, never a silently
// wrong value.
var installLogLineReBSD = regexp.MustCompile(`^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+([^\[:]+?)(?:\[(\d+)\])?:\s*(.*)$`)
var installLogLineReISO = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[+-]\d{2})\s+\S+\s+([^\[:]+?)(?:\[(\d+)\])?:\s*(.*)$`)

// installLogLineReCtimeMs matches wifi.log's own format (written by
// airportd directly, not syslogd) -- verified against real collected data:
//
//	Tue Aug 11 14:25:03.012 [airport]/208 @[1749376.967245] (airportdMain.m:1902) dq:'...' Health check alive...
//
// Weekday+month+day+time-with-milliseconds (no year), then "[process]/pid",
// then the rest of the message verbatim -- its own internal @[...]/(...)
// structure isn't parsed further, only as far as confirmed real samples
// show.
var installLogLineReCtimeMs = regexp.MustCompile(`^(\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\[([^\]]+)\]/(\d+)\s+(.*)$`)

// installLogLineReCtimeMsBare is the same timestamp with no process field
// after it. wifi.log writes both shapes, interleaved -- verified against
// real collected data:
//
//	Mon Nov  9 00:35:32.040 [airport]/630 @[5808609.016771] (configdIO...
//	Mon Nov  9 00:35:32.174 Usb Host Notification Apple80211Set: seqNum...
//
// The pattern above requires "[process]/pid", so the second line matched
// nothing and lost a timestamp that is literally its first 23 characters.
// 144 of 1,664 wifi.log rows in the 2026-11-09 collection were undated for
// that reason alone, the USB host notifications among them. A line with no
// process field should lose its process field, not its time.
var installLogLineReCtimeMsBare = regexp.MustCompile(`^(\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+(.*)$`)

// bareProcessLineRe matches "<name> [<pid>]: <message>" with no timestamp in
// front of it. shutdown_monitor.log is written this way throughout -- the
// file carries no per-line time at all, so every one of its 54 rows in the
// 2026-11-09 collection was raw text and nothing else:
//
//	securityd [568]: Unable to spawn ddt: 2 (No such file or directory)
//	 [831]: Unable to spawn ddt: 3 (No such process)
//
// The space before the bracket is why the BSD pattern misses it, and the
// second line shows the name can be empty. No time is invented here: the
// upper bound for this file is its own mod_time, already recorded as a
// var_log_file row. This branch only recovers the attribution that is
// written on the line.
var bareProcessLineRe = regexp.MustCompile(`^(\S*)\s+\[(\d+)\]:\s*(.*)$`)

// fsckLineRe matches fsck_apfs/fsck_hfs's own "<device>: <message>" log
// format -- no timestamp prefix like the three patterns above; instead a
// completion message sometimes embeds a full "... at Www Mmm dd HH:MM:SS
// YYYY" phrase (with its own year, so no baseYear anchoring needed) at the
// end. Verified against real collected data:
//
//	/dev/rdisk3s3s1: fsck_apfs completed at Wed Jul 22 08:28:58 2026
//	/dev/rdisk3s3s1: ** QUICKCHECK ONLY; FILESYSTEM CLEAN
//
// A message without the embedded phrase (like the QUICKCHECK line) still
// gets device/message fields, just no EventTime.
var fsckLineRe = regexp.MustCompile(`^(/dev/\S+):\s+(.*)$`)
var fsckEmbeddedTimeRe = regexp.MustCompile(`\bat\s+(\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})$`)

// fsckBareDateRe matches an fsck line whose whole message is a ctime date
// and nothing else:
//
//	/dev/disk3s3s1: Mon Jun  1 18:04:05 2026
//
// This is how fsck_apfs brackets a live (-n) check, as against the
// "fsck_apfs started at ... / completed at ..." wording it uses for a
// device check. Measured in the collected fsck_apfs.log: four such lines,
// two per device, strictly paired -- open at line 100 close at 119, open
// at 120 close at 139 -- so the first one for a device opens its run and
// the next closes it. These are also the only runs in either fsck log that
// take longer than one second (18:04:05 -> 18:04:07), which is the case
// the recorded window exists for. fsck_hfs.log has none.
var fsckBareDateRe = regexp.MustCompile(`^\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}$`)

// parseInstallLog reads /var/log/install.log -- macOS's software
// installation history (pkg installs, Installer.app/softwareupdate/installd
// activity). One artifact per line.
func parseInstallLog(filesDir, hostname string) []models.Artifact {
	path := filepath.Join(filesDir, "private", "var", "log", "install.log")
	return parseSyslogStyleFile(filesDir, path, "system_logs", "install_log", hostname)
}

// parseSyslogStyleFile reads a text log file line by line, extracting a BSD
// or ISO syslog-style prefix when a line has one (see installLogLineReBSD/
// installLogLineReISO's doc comment) -- the same two formats install.log
// mixes, which many other /private/var/log/*.log files also use since
// they're written through the same syslogd/asl mechanism. A line matching
// neither pattern keeps only its raw text, never a fabricated timestamp.
func parseSyslogStyleFile(filesDir, path, collectorID, artifactType, hostname string) []models.Artifact {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	// Syslog lines have no year; anchor every line in this file to the
	// year the original was last written in, then let beforeCopyTime drop
	// the ones that anchoring put after this copy existed. A line in a log
	// that spans a New Year can still land on the wrong side of it -- that
	// part stays a known limitation, and near a boundary line_number and
	// raw_line ordering are worth more than the year.
	//
	// baseYear must come from the manifest, not a re-stat of the copy:
	// filecopy.CopyOne writes the copy via os.Create, which gets its own
	// fresh mtime at collection time -- re-stating it here would anchor
	// every undated line to "the year we happened to collect", not the
	// year the file was really last written. The copy's mtime is read too,
	// but for the opposite job: it is the one time nothing in this file can
	// postdate.
	baseYear := time.Now().Year()
	var copyTime time.Time
	if info, err := os.Stat(path); err == nil {
		origMod, _ := fileTimes(loadFileManifest(filesDir), filesDir, path, info)
		baseYear = origMod.Year()
		copyTime = info.ModTime()
	}

	// These lines carry no zone; they are the examined machine's local
	// time. Without this they were read as UTC -- see subjectLocation.
	loc := subjectLocation(filepath.Join(filesDir, "live"))

	var artifacts []models.Artifact
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNum := 0

	// A syslog message containing newlines is still ONE record: syslogd
	// writes the timestamp on the first line and tab-indents the rest. Read
	// line by line those continuations have no time, no process and no
	// message -- 12,543 of install.log's 52,885 rows in the 2026-11-09
	// collection, and the body of the 2025-12-04 record that lists the
	// install phases "Reset My Mac - prepare", "- system cleanup" and
	// "- system rebuild" sat in them while the row that carried the time
	// held only "IASGetCurrentInstallPhaseList: phases = (".
	//
	// The indent is the whole rule and it is exact in the collected data:
	// all 12,543 undated rows begin with a tab and not one dated row does.
	// ownerIdx is the last line that was not itself a continuation, so a
	// run of them all resolve to the record header rather than to each
	// other. Inheriting that record's time is not an inference about when
	// the line was written; it is the same write.
	ownerIdx := -1

	// fsck logs the opposite way: one line at a time per device, with
	// several devices checked at once, so one run's lines are interleaved
	// with another's and the owner of an undated line is its "/dev/..."
	// prefix, not the line above it. Verified in the collected data --
	// rdisk2s1, rdisk1s1 and rdisk3s1 all open in the same second and their
	// bodies alternate. Each run is bracketed by its own "started at" /
	// "completed at" lines, which carry real timestamps (fsck_apfs 111
	// pairs, fsck_hfs 68, none unmatched).
	//
	// A body line therefore gets the run's start as its event_time: the
	// earliest instant it can have been written, not a claim about the line
	// itself, which is why both ends of the window are written beside it.
	fsckRuns := map[string]*fsckRun{}

	for scanner.Scan() {
		line := scanner.Text()
		lineNum++
		if line == "" {
			continue
		}

		data := map[string]interface{}{
			"line_number": lineNum,
			"raw_line":    line,
		}
		var eventTime *time.Time
		continuation := false

		if strings.HasPrefix(line, "	") && ownerIdx >= 0 {
			continuation = true
			owner := artifacts[ownerIdx]
			if owner.EventTime != nil {
				t := *owner.EventTime
				eventTime = &t
			}
			for _, k := range []string{"process", "pid"} {
				if v, ok := owner.Data[k]; ok {
					data[k] = v
				}
			}
			data["continuation_of"] = owner.Data["line_number"]
			if n, ok := owner.Data["continuation_count"].(int); ok {
				owner.Data["continuation_count"] = n + 1
			} else {
				owner.Data["continuation_count"] = 1
			}
		} else if m := installLogLineReISO.FindStringSubmatch(line); m != nil {
			data["process"] = m[2]
			data["pid"] = m[3]
			data["message"] = m[4]
			if t, ok := parseISOSyslogTimestamp(m[1]); ok {
				eventTime = &t
			}
		} else if m := installLogLineReBSD.FindStringSubmatch(line); m != nil {
			data["process"] = m[2]
			data["pid"] = m[3]
			data["message"] = m[4]
			if t, ok := parseSyslogTimestamp(m[1], baseYear, loc); ok {
				t = beforeCopyTime(t, copyTime)
				eventTime = &t
			}
		} else if m := installLogLineReCtimeMs.FindStringSubmatch(line); m != nil {
			data["process"] = m[2]
			data["pid"] = m[3]
			data["message"] = m[4]
			if t, ok := parseCtimeMsSyslogTimestamp(m[1], baseYear, loc); ok {
				t = beforeCopyTime(t, copyTime)
				eventTime = &t
			}
		} else if m := installLogLineReCtimeMsBare.FindStringSubmatch(line); m != nil {
			data["message"] = m[2]
			if t, ok := parseCtimeMsSyslogTimestamp(m[1], baseYear, loc); ok {
				t = beforeCopyTime(t, copyTime)
				eventTime = &t
			}
		} else if m := fsckLineRe.FindStringSubmatch(line); m != nil {
			device, msg := m[1], m[2]
			data["device"] = device
			data["message"] = msg
			if tm := fsckEmbeddedTimeRe.FindStringSubmatch(msg); tm != nil {
				if t, ok := parseFsckEmbeddedTimestamp(tm[1], loc); ok {
					eventTime = &t
					switch {
					case strings.Contains(msg, "started at"):
						fsckRuns[device] = &fsckRun{start: t}
					case strings.Contains(msg, "completed at"):
						closeFsckRun(artifacts, fsckRuns, device, t)
					}
				}
			} else if fsckBareDateRe.MatchString(msg) {
				if t, ok := parseFsckEmbeddedTimestamp(msg, loc); ok {
					eventTime = &t
					if _, open := fsckRuns[device]; open {
						closeFsckRun(artifacts, fsckRuns, device, t)
					} else {
						fsckRuns[device] = &fsckRun{start: t}
					}
				}
			} else if run, open := fsckRuns[device]; open {
				t := run.start
				eventTime = &t
				data["fsck_run_started"] = t.Format(time.RFC3339)
				run.pending = append(run.pending, len(artifacts))
			}
		} else if m := bareProcessLineRe.FindStringSubmatch(line); m != nil {
			data["process"] = m[1]
			data["pid"] = m[2]
			data["message"] = m[3]
		} else if len(fsckRuns) == 1 {
			// fsck_hfs prints "QUICKCHECK ONLY; FILESYSTEM CLEAN" with no
			// device prefix -- 67 of its 369 lines. Its run is the open one
			// only while exactly one is open, which is the case throughout
			// that file (68 bracket pairs, strictly sequential). The moment
			// two devices are being checked at once this is ambiguous, so
			// the line keeps its raw text and nothing else rather than
			// being attached to a guess.
			for device, run := range fsckRuns {
				t := run.start
				eventTime = &t
				data["device"] = device
				data["fsck_run_started"] = t.Format(time.RFC3339)
				run.pending = append(run.pending, len(artifacts))
			}
		}

		if !continuation {
			ownerIdx = len(artifacts)
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  collectorID,
			ArtifactType: artifactType,
			Hostname:     hostname,
			EventTime:    eventTime,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}

	// The 1MB buffer above raises the ceiling but doesn't remove it: a line
	// past it, or an I/O error, still ends the loop. This function backs
	// install.log AND every /private/var/log/*.log, so a silent stop here
	// truncates a lot of evidence.
	if err := scanner.Err(); err != nil {
		artifacts = append(artifacts, parseSummary(collectorID, hostname, path, len(artifacts), 0,
			fmt.Sprintf("scan aborted at line %d -- file is only partially parsed: %v", lineNum, err)))
	}
	return artifacts
}

// An fsckRun is one device's check, open from its "started at" line until
// its "completed at" line, holding the indices of the body lines read in
// between so the far end of the window can be stamped onto them.
type fsckRun struct {
	start   time.Time
	pending []int
}

// closeFsckRun stamps the far end of a device's check window onto the body
// lines collected since it opened. Until the "completed at" line is read
// those rows carry only fsck_run_started, which is what a run truncated by
// log rotation leaves behind and is the honest state for it.
func closeFsckRun(artifacts []models.Artifact, runs map[string]*fsckRun, device string, end time.Time) {
	run, ok := runs[device]
	if !ok {
		return
	}
	for _, i := range run.pending {
		artifacts[i].Data["fsck_run_completed"] = end.Format(time.RFC3339)
	}
	delete(runs, device)
}

// parseSyslogTimestamp parses a "Mon _2 15:04:05" BSD syslog timestamp (no
// year) against baseYear. See the caller's comment on why no cross-year
// correction is attempted.
func parseSyslogTimestamp(s string, baseYear int, loc *time.Location) (time.Time, bool) {
	t, err := time.ParseInLocation("Jan _2 15:04:05 2006", fmt.Sprintf("%s %d", s, baseYear), loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// parseCtimeMsSyslogTimestamp parses a "Mon Jan _2 15:04:05.000" timestamp
// (weekday + month + day + time-with-milliseconds, no year) against
// baseYear -- same no-year caveat as parseSyslogTimestamp.
func parseCtimeMsSyslogTimestamp(s string, baseYear int, loc *time.Location) (time.Time, bool) {
	t, err := time.ParseInLocation("Mon Jan _2 15:04:05.000 2006", fmt.Sprintf("%s %d", s, baseYear), loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// parseFsckEmbeddedTimestamp parses the "Www Mmm dd HH:MM:SS YYYY" phrase
// fsck_apfs/fsck_hfs embed at the end of a completion message. It carries
// its own year, so unlike parseSyslogTimestamp/parseCtimeMsSyslogTimestamp
// it needs no baseYear guess.
func parseFsckEmbeddedTimestamp(s string, loc *time.Location) (time.Time, bool) {
	t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", s, loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// parseISOSyslogTimestamp parses the "2006-01-02 15:04:05-07" prefix used by
// the newer install.log entries. It carries its own year and hour-only UTC
// offset, so unlike parseSyslogTimestamp it needs no baseYear guess.
func parseISOSyslogTimestamp(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02 15:04:05-07", s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// beforeCopyTime pulls an undated syslog line back a year when anchoring
// it to baseYear placed it after this copy of the log was written.
//
// The ceiling is the collected copy's own mod time, not the original's.
// That is what makes it a fact rather than a guess: a line can only be in
// the copy if it was written before the copy finished, so a line dated
// after that cannot belong to the year it was anchored to. The original's
// mod time looked equivalent and was not -- wifi.log is still being
// appended while it is read, and its last line beat the recorded mod time
// by 0.2 seconds, which against that ceiling would have thrown the line a
// full year backwards. The install.log lines this exists for overshoot by
// 31.86 days.
//
// Both sides are compared at whole seconds, the coarsest resolution either
// timestamp is guaranteed to carry.
//
// This is not the wraparound heuristic the caller's comment warns about.
// That one decides which side of a New Year a line falls on; this only
// discards an impossible value, and a year is the whole of the ambiguity a
// syslog date leaves open. install.log on the test Mac runs from the
// machine's first boot one December through the following November, so its
// first 633 lines ("Dec  5 07:24:28", no year) came out as 2026-12-05 --
// a month into the future, across the OS-install section of the log.
func beforeCopyTime(t, copyTime time.Time) time.Time {
	if copyTime.IsZero() || !t.Truncate(time.Second).After(copyTime.Truncate(time.Second)) {
		return t
	}
	return t.AddDate(-1, 0, 0)
}
