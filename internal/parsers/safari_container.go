package parsers

import (
	"database/sql"
	"os"
	"path/filepath"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parseSafariContainer reads the sandboxed Safari container's own SQLite
// stores under ~/Library/Containers/com.apple.Safari/Data/Library/ — distinct
// from ~/Library/Safari (browser_history.go / safari_plists.go):
//   - Caches/com.apple.Safari/TabSnapshots/Metadata.db: per-tab screenshot
//     metadata (which URL, when the snapshot was taken)
//   - Safari/SafariTabs.db: bookmarks + open/pinned tabs (modern Safari stores
//     both in one "bookmarks" table)
//   - Safari/CloudTabs.db: tabs synced from other devices via iCloud
func parseSafariContainer(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	base := userPath(filesDir, username, "Library", "Containers", "com.apple.Safari", "Data", "Library")

	artifacts = append(artifacts, parseTabSnapshots(filepath.Join(base, "Caches", "com.apple.Safari", "TabSnapshots", "Metadata.db"), hostname)...)
	artifacts = append(artifacts, parseSafariTabsDB(filepath.Join(base, "Safari", "SafariTabs.db"), hostname)...)
	artifacts = append(artifacts, parseCloudTabsDB(filepath.Join(base, "Safari", "CloudTabs.db"), hostname)...)
	return artifacts
}

func parseTabSnapshots(dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		return artifacts
	}
	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return artifacts
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return artifacts
	}
	defer db.Close()

	rows, err := db.Query(`SELECT uuid, date_created, filename, url FROM snapshot_metadata`)
	if err != nil {
		return artifacts
	}
	defer rows.Close()

	for rows.Next() {
		var uuid, filename, url sql.NullString
		var dateCreated sql.NullFloat64
		if err := rows.Scan(&uuid, &dateCreated, &filename, &url); err != nil {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "browser_history",
			ArtifactType: "safari_tab_snapshot",
			Hostname:     hostname,
			EventTime:    ptrTime(macAbsoluteTime(dateCreated.Float64)),
			Data: map[string]interface{}{
				"uuid":         uuid.String,
				"url":          url.String,
				"snapshot_file": filename.String,
				"date_created": macAbsoluteTime(dateCreated.Float64).Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

func parseSafariTabsDB(dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		return artifacts
	}
	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return artifacts
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return artifacts
	}
	defer db.Close()

	// type 0 = leaf bookmark/tab entry (has a URL); type 1 = folder/container.
	rows, err := db.Query(`
		SELECT id, parent, type, title, url, deleted
		FROM bookmarks
		WHERE url IS NOT NULL AND url != ''
	`)
	if err != nil {
		return artifacts
	}
	defer rows.Close()

	for rows.Next() {
		var id, parent sql.NullInt64
		var bookmarkType, deleted sql.NullInt64
		var title, url []byte
		if err := rows.Scan(&id, &parent, &bookmarkType, &title, &url, &deleted); err != nil {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "browser_history",
			ArtifactType: "safari_bookmark",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"id":      id.Int64,
				"parent":  parent.Int64,
				"title":   safeUTF8(title),
				"url":     safeUTF8(url),
				"deleted": deleted.Int64 != 0,
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

func parseCloudTabsDB(dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(dbPath); err != nil {
		return artifacts
	}
	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return artifacts
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return artifacts
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT ct.title, ct.url, ct.last_viewed_time, d.device_name
		FROM cloud_tabs ct
		LEFT JOIN cloud_tab_devices d ON d.device_uuid = ct.device_uuid
	`)
	if err != nil {
		return artifacts
	}
	defer rows.Close()

	for rows.Next() {
		var title, url, deviceName sql.NullString
		var lastViewed sql.NullFloat64
		if err := rows.Scan(&title, &url, &lastViewed, &deviceName); err != nil {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "browser_history",
			ArtifactType: "safari_cloud_tab",
			Hostname:     hostname,
			EventTime:    ptrTime(macAbsoluteTime(lastViewed.Float64)),
			Data: map[string]interface{}{
				"title":           title.String,
				"url":             url.String,
				"device_name":     deviceName.String,
				"last_viewed_time": macAbsoluteTime(lastViewed.Float64).Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}
	return artifacts
}
