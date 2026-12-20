package parsers

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func parseLiveApps(liveDir, hostname string) []models.Artifact {
	var all []models.Artifact
	all = append(all, parseInstalledApps(liveDir, hostname)...)
	all = append(all, parseCrashReports(liveDir, hostname)...)
	all = append(all, parseRecentFiles(liveDir, hostname)...)
	return all
}

// installedAppsCtime reads installed_apps_ctime's `stat -f "%c %N"` output
// into a path -> inode change time map. system_profiler's lastModified
// (mtime) is frequently just the developer's original build/packaging
// date, preserved through the DMG the app was distributed in -- confirmed
// on a real collection where a freshly-installed app's mtime read years
// before the actual install day. The filesystem creation date (birthtime,
// stat's %B) turned out NOT to be reliable either -- verified on the same
// real Mac that a Finder-copied app's birthtime was ALSO the preserved
// 2020 build date, not the actual 2026 install day; only ctime and atime
// showed the real install day. atime is meaningless here (updated by
// merely reading the file, e.g. by this very diagnostic command), but
// ctime (time of last inode metadata change) has no public API to set
// directly -- unlike mtime/birthtime, a copy tool can't just tell the
// kernel to preserve it, so a freshly-copied file's ctime reflects when its
// inode actually appeared on this Mac.
func installedAppsCtime(liveDir string) map[string]time.Time {
	out := readLive(liveDir, "installed_apps_ctime")
	times := make(map[string]time.Time)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			continue
		}
		epoch, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			continue
		}
		times[parts[1]] = time.Unix(epoch, 0)
	}
	return times
}

// parseInstalledApps parses `system_profiler -json SPApplicationsDataType`,
// recording per-app metadata (version, modified time, signature, source) —
// no app files are copied.
func parseInstalledApps(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "installed_apps")
	if strings.TrimSpace(out) == "" {
		// The installed-app inventory is core evidence; "system_profiler
		// produced nothing" must not read as "this Mac has no applications".
		return []models.Artifact{parseSummary("installed_apps", hostname, liveDir+"/installed_apps.txt", 0, 0,
			"system_profiler 출력이 비어 있음 (명령 실패 가능 -- live_command 아티팩트의 error_message 참조)")}
	}
	ctimes := installedAppsCtime(liveDir)

	var parsed struct {
		Apps []struct {
			Name         string   `json:"_name"`
			Version      string   `json:"version"`
			Path         string   `json:"path"`
			LastModified string   `json:"lastModified"`
			ObtainedFrom string   `json:"obtained_from"`
			SignedBy     []string `json:"signed_by"`
			ArchKind     string   `json:"arch_kind"`
		} `json:"SPApplicationsDataType"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		// Truncated or malformed JSON (a killed/timed-out system_profiler)
		// otherwise yielded zero applications with no indication at all.
		return []models.Artifact{parseSummary("installed_apps", hostname, liveDir+"/installed_apps.txt", 0, 0,
			"system_profiler JSON 파싱 실패 (출력이 잘렸을 가능성): "+err.Error())}
	}

	var arts []models.Artifact
	filtered := 0
	for _, app := range parsed.Apps {
		// system_profiler finds .app bundles wherever they physically sit on
		// disk, including copies left behind inside this tool's own past
		// output directories (never cleaned up between runs). Without this
		// filter, every prior collection's copied apps get re-reported as
		// "installed applications" on every subsequent run -- confirmed via a
		// real collection where a past run's copy of OnyX.app (under its own
		// output tree) was re-reported as a second, later "install" of the
		// same tool.
		//
		// TEMPORARY: "/triagectl-output/" never matches this project's actual
		// output folder name ("<hostname>-YYYYMMDD-HHMMSS/files/...", see
		// fsevents.go's pastCollectionDirRe) and so never filtered anything in
		// practice -- kept alongside the regex rather than replaced, since a
		// literal "triagectl-output" folder name is still expected to matter
		// later. Revisit both together once that's settled.
		if strings.Contains(app.Path, "/triagectl-output/") || pastCollectionDirRe.MatchString(app.Path) {
			filtered++
			continue
		}

		artifactType := "system_application"
		if strings.HasPrefix(app.Path, "/Applications/") {
			artifactType = "user_application"
		}

		signedBy := ""
		if len(app.SignedBy) > 0 {
			signedBy = app.SignedBy[0]
		}

		// ctime (inode change time on this Mac) takes priority over
		// system_profiler's lastModified (mtime) -- see
		// installedAppsCtime's doc comment.
		var evt *time.Time
		var installTime string
		if ct, ok := ctimes[app.Path]; ok {
			evt = &ct
			installTime = ct.Format(time.RFC3339)
		} else if app.LastModified != "" {
			for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05 -0700", "2006-01-02T15:04:05"} {
				if t, err := time.Parse(layout, app.LastModified); err == nil {
					evt = &t
					break
				}
			}
		}

		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "installed_apps",
			ArtifactType: artifactType,
			Hostname:     hostname,
			EventTime:    evt,
			Data: map[string]interface{}{
				"name":          app.Name,
				"path":          app.Path,
				"version":       app.Version,
				"install_time":  installTime,     // real inode ctime, when available -- consumed by the HTML report's AF tool summary in preference to mod_time
				"mod_time":      app.LastModified, // consumed by the HTML report's app table
				"last_modified": app.LastModified,
				"obtained_from": app.ObtainedFrom,
				"signed_by":     signedBy,
				"arch_kind":     app.ArchKind,
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}

	// The past-collection-output filter above is deliberate and justified,
	// but an examiner has to be able to see that N apps were excluded from
	// the inventory rather than discover a silently shorter list.
	if filtered > 0 {
		arts = append(arts, parseScopeNote("installed_apps", hostname, liveDir+"/installed_apps.txt", len(arts), filtered,
			fmt.Sprintf("과거 수집 산출물 경로에 있는 앱 %d개를 목록에서 제외함 (중복 재보고 방지)", filtered)))
	}
	return arts
}

// parseCrashReports reads `find ... -exec stat -f "%B %N" {} +` output for
// crash_reports_user/system: each line is "<birthtime_epoch> <path>". Crash
// logs are written once and never modified, so birthtime is effectively
// "when the crash happened" -- the same real-timestamp-from-the-live-Mac
// pattern parseRecentFiles below uses, since these files are only listed by
// path (never copied), so there's no collected-copy re-stat to get wrong.
func parseCrashReports(liveDir, hostname string) []models.Artifact {
	var arts []models.Artifact
	for _, id := range []string{"crash_reports_user", "crash_reports_system"} {
		out := readLive(liveDir, id)
		artifactType := "user_crash_report"
		if id == "crash_reports_system" {
			artifactType = "system_crash_report"
		}
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}

			data := map[string]interface{}{"raw_line": line}
			var eventTime *time.Time

			parts := strings.SplitN(line, " ", 2)
			path := line
			if len(parts) == 2 {
				if epoch, err := strconv.ParseInt(parts[0], 10, 64); err == nil {
					t := time.Unix(epoch, 0)
					eventTime = &t
					path = parts[1]
					data["created"] = t.Format(time.RFC3339)
				}
			}

			filename := path
			if idx := strings.LastIndex(path, "/"); idx >= 0 {
				filename = path[idx+1:]
			}
			data["filename"] = filename
			data["path"] = path

			arts = append(arts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "system_logs",
				ArtifactType: artifactType,
				Hostname:     hostname,
				EventTime:    eventTime,
				Data:         data,
				Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
			})
		}
	}
	return arts
}

// parseRecentFiles reads `find ... -exec stat -f "%c %m %N" {} +` output:
// each line is "<ctime_epoch> <mtime_epoch> <path>". "date_added"/EventTime
// use ctime, not mtime -- a file's mtime is frequently preserved from
// wherever it actually came from (a download tool honoring the server's
// Last-Modified date, an archive extractor restoring the original member
// timestamp, a synced/copied file keeping its source mtime), so on a real
// collection a Downloads-folder file's mtime read as the date the file was
// originally published elsewhere, not the date it showed up on this Mac --
// the same failure mode already confirmed for installed-app timestamps (see
// installedAppsCtime above). ctime has no public API for anything to
// preserve/override, so it reflects the true local inode-change time. mtime
// is still recorded separately (never discarded) since it remains genuine,
// useful information -- just not "when did this arrive here".
func parseRecentFiles(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "recent_files")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			continue
		}
		ctimeEpoch, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			continue
		}
		mtimeEpoch, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			continue
		}
		path := parts[2]
		// A Mac that's been collected with this tool before (this project's
		// own dev/test Mac, concretely) accumulates copies of Downloads/
		// Desktop/Documents inside its own past collection output folders
		// left sitting on the Desktop -- so a later run's recent_files scan
		// re-lists the same real file again (and again, nested, once for
		// every past run still sitting around) as if it were independent
		// activity. Same exclusion already applied to fs_event keyword
		// matching and installed_apps -- see pastCollectionDirRe's doc
		// comment in fsevents.go.
		if pastCollectionDirRe.MatchString(strings.TrimPrefix(path, "/")) {
			continue
		}
		filename := path
		if idx := strings.LastIndex(path, "/"); idx >= 0 {
			filename = path[idx+1:]
		}
		cTime := time.Unix(ctimeEpoch, 0)
		mTime := time.Unix(mtimeEpoch, 0)
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "recent_files",
			ArtifactType: "recent_file",
			Hostname:     hostname,
			EventTime:    &cTime,
			Data: map[string]interface{}{
				"name":       filename,
				"path":       path,
				"date_added": cTime.Format(time.RFC3339),
				"mtime":      mTime.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}
