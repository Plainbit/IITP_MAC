package parsers

import (
	"os"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseSafariPlists reads the plain (non-archived) plists under
// ~/Library/Safari/: Bookmarks.plist, Downloads.plist, and TopSites.plist.
// Unlike the container's SafariTabs.db (safari_container.go), these are the
// classic per-user plist stores; Bookmarks.plist in particular is a distinct,
// separate bookmark tree from the container database.
func parseSafariPlists(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	safariDir := userPath(filesDir, username, "Library", "Safari")

	artifacts = append(artifacts, parseSafariBookmarksPlist(filepath.Join(safariDir, "Bookmarks.plist"), hostname)...)
	artifacts = append(artifacts, parseSafariDownloadsPlist(filepath.Join(safariDir, "Downloads.plist"), hostname)...)
	artifacts = append(artifacts, parseSafariTopSitesPlist(filepath.Join(safariDir, "TopSites.plist"), hostname)...)
	return artifacts
}

func parseSafariBookmarksPlist(path, hostname string) []models.Artifact {
	root, err := decodePlist(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return []models.Artifact{parseSummary("safari_data", hostname, path, 0, 0, "Bookmarks.plist decode: "+err.Error())}
	}
	var artifacts []models.Artifact
	var walk func(node interface{})
	walk = func(node interface{}) {
		m, ok := node.(map[string]interface{})
		if !ok {
			return
		}
		if m["WebBookmarkType"] == "WebBookmarkTypeLeaf" {
			title, _ := m["URIDictionary"].(map[string]interface{})
			artifacts = append(artifacts, models.Artifact{
				Timestamp:    time.Now(),
				CollectorID:  "safari_data",
				ArtifactType: "safari_bookmark_plist",
				Hostname:     hostname,
				Data: map[string]interface{}{
					"title": title["title"],
					"url":   m["URLString"],
				},
				Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
			})
		}
		if children, ok := m["Children"].([]interface{}); ok {
			for _, c := range children {
				walk(c)
			}
		}
	}
	walk(root)
	return artifacts
}

func parseSafariDownloadsPlist(path, hostname string) []models.Artifact {
	root, err := decodePlist(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		// Download history is often the only record of how a file arrived
		// on the machine; losing it silently is not acceptable.
		return []models.Artifact{parseSummary("safari_data", hostname, path, 0, 0, "Downloads.plist decode: "+err.Error())}
	}
	m, ok := root.(map[string]interface{})
	if !ok {
		return []models.Artifact{parseSummary("safari_data", hostname, path, 0, 0, "Downloads.plist 최상위가 dictionary가 아님 -- 형식이 예상과 다름")}
	}
	history, ok := m["DownloadHistory"].([]interface{})
	if !ok {
		return []models.Artifact{parseSummary("safari_data", hostname, path, 0, 0, "Downloads.plist에 DownloadHistory 배열이 없음 -- 형식이 예상과 다름")}
	}

	var artifacts []models.Artifact
	for _, e := range history {
		entry, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "safari_data",
			ArtifactType: "safari_download",
			Hostname:     hostname,
			EventTime:    plistTimeField(entry["DownloadEntryDateAddedKey"]),
			Data: map[string]interface{}{
				"url":           entry["DownloadEntryURL"],
				"path":          entry["DownloadEntryPath"],
				"date_added":    fmtPlistTime(entry["DownloadEntryDateAddedKey"]),
				"date_finished": fmtPlistTime(entry["DownloadEntryDateFinishedKey"]),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

func parseSafariTopSitesPlist(path, hostname string) []models.Artifact {
	root, err := decodePlist(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return []models.Artifact{parseSummary("safari_data", hostname, path, 0, 0, "TopSites.plist decode: "+err.Error())}
	}
	m, ok := root.(map[string]interface{})
	if !ok {
		return []models.Artifact{parseSummary("safari_data", hostname, path, 0, 0, "TopSites.plist 최상위가 dictionary가 아님")}
	}
	sites, ok := m["TopSites"].([]interface{})
	if !ok {
		return []models.Artifact{parseSummary("safari_data", hostname, path, 0, 0, "TopSites.plist에 TopSites 배열이 없음")}
	}

	var artifacts []models.Artifact
	for _, s := range sites {
		site, ok := s.(map[string]interface{})
		if !ok {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "safari_data",
			ArtifactType: "safari_top_site",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"url":   site["TopSiteURLString"],
				"title": site["TopSiteTitle"],
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

// plistTimeField / fmtPlistTime handle a plist field that may decode as a
// native time.Time (plist "date" type) or as a pre-formatted string
// (observed in practice for Safari's Downloads.plist).
func plistTimeField(v interface{}) *time.Time {
	switch val := v.(type) {
	case time.Time:
		return &val
	case string:
		for _, layout := range []string{"2006-01-02 15:04:05.999999", time.RFC3339} {
			if t, err := time.Parse(layout, val); err == nil {
				return &t
			}
		}
	}
	return nil
}

func fmtPlistTime(v interface{}) string {
	if t := plistTimeField(v); t != nil {
		return t.Format(time.RFC3339)
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
