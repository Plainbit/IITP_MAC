package parsers

import (
	"strconv"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// Per-file verdict tables.
//
// Everything here is already inside icloud_drive_record and photos_asset.
// The problem is getting at it: icloud_drive_record is CloudDocs' client.db
// and server.db flattened into one artifact type -- about twenty internal
// tables told apart by a column literally called "table", 175 columns wide
// and 101,666 rows on a real collection. Finding "what failed to upload"
// means knowing to filter "table"='client_items' AND item_localsyncupstate=3,
// which nothing in the database says.
//
// These tables say it. One artifact type per verdict, a handful of columns
// each, 33,525 rows in total -- so the DB Explorer's type list offers them
// directly and sqlite3 needs no WHERE clause at all. The raw table stays
// exactly as it is and remains the source of truth; the report prints the
// query these were derived from, so a verdict can always be checked against
// it.
const (
	atUploadFailed = "icloud_upload_failed"
	atUploading    = "icloud_uploading"
	atSynced       = "icloud_synced"
	atPhotoCloud   = "photos_cloud_only"
	atPhotoLocal   = "photos_local"
	atPhotoTrashed = "photos_trashed"
)

// icloudSyncUpState maps CloudDocs' client_items.item_localsyncupstate to a
// verdict. The values line up exactly with the other tables on a verified
// collection -- 17,088 synced, 16,418 not uploaded against 16,418 item_errors
// -- which is why they are read as upload state rather than guessed at.
//
// Only these three are mapped. An unrecognised state produces no verdict row
// rather than a wrong one; the raw record is in icloud_drive_record either way.
var icloudSyncUpState = map[int]string{
	0: atSynced,
	3: atUploadFailed,
	4: atUploading,
}

// icloudVerdictArtifacts derives the verdict tables from the records the
// CloudDocs parser just produced, so the file is read once.
//
// errByItem carries the upload error onto the failed rows: the error lives in
// a different internal table (item_errors) keyed by item, and joining it here
// means "why did this file fail" is answerable without a second query.
func icloudVerdictArtifacts(records []models.Artifact, hostname, dbPath string) []models.Artifact {
	errByItem := map[string][2]string{} // item_id -> {domain, code}
	for _, a := range records {
		if dataStr(a.Data, "table") != "item_errors" {
			continue
		}
		if id := dataStr(a.Data, "item_id"); id != "" {
			errByItem[id] = [2]string{dataStr(a.Data, "error_domain"), numText(a.Data["error_code"])}
		}
	}

	var out []models.Artifact
	for _, a := range records {
		if dataStr(a.Data, "table") != "client_items" {
			continue
		}
		name := dataStr(a.Data, "item_filename")
		if name == "" {
			continue
		}
		// item_type 0 is a folder. A folder has no upload state worth
		// reporting and would pad every count.
		if t, ok := numFloat(a.Data["item_type"]); ok && t == 0 {
			continue
		}
		state, ok := numFloat(a.Data["item_localsyncupstate"])
		if !ok {
			continue
		}
		artType, ok := icloudSyncUpState[int(state)]
		if !ok {
			continue
		}

		data := map[string]interface{}{
			"filename":      name,
			"path":          dataStr(a.Data, "reconstructed_path"),
			"size":          sizeBytes(a.Data["version_size"]),
			"item_id":       dataStr(a.Data, "item_id"),
			"birthtime":     dataStr(a.Data, "birthtime"),
			"modified_time": dataStr(a.Data, "modified_time"),
			"device_name":   dataStr(a.Data, "device_name"),
			// Kept so a verdict can be traced back to the exact raw rows it
			// came from without re-deriving the filter.
			"source_state": int(state),
		}
		if artType == atUploadFailed {
			if e, ok := errByItem[dataStr(a.Data, "item_id")]; ok {
				data["error_domain"], data["error_code"] = e[0], e[1]
			}
		}
		out = append(out, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "icloud_drive",
			ArtifactType: artType,
			Hostname:     hostname,
			EventTime:    a.EventTime,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}
	return out
}

// photosVerdictArtifacts splits photo assets by where the ORIGINAL is.
//
// Not by where the photo is: an evicted asset still has its row and a
// thumbnail on this disk, and only the original is gone. local_availability
// -1 with remote_availability 1 is that state, and original_local is the
// field the verdict reads.
func photosVerdictArtifacts(assets []models.Artifact, hostname string) []models.Artifact {
	var out []models.Artifact
	for _, a := range assets {
		if a.ArtifactType != "photos_asset" {
			continue
		}
		name := dataStr(a.Data, "original_filename")
		if name == "" {
			name = dataStr(a.Data, "filename")
		}
		artType := atPhotoLocal
		switch {
		case truthy(a.Data["trashed"]):
			artType = atPhotoTrashed
		case isZero(a.Data["original_local"]):
			artType = atPhotoCloud
		}
		out = append(out, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "photos",
			ArtifactType: artType,
			Hostname:     hostname,
			EventTime:    a.EventTime,
			Data: map[string]interface{}{
				"filename":            name,
				"date_created":        dataStr(a.Data, "date_created"),
				"local_availability":  a.Data["local_availability"],
				"remote_availability": a.Data["remote_availability"],
				"resource_count":      a.Data["resource_count"],
				"asset_id":              a.Data["asset_id"],
				"expected_original_path": dataStr(a.Data, "expected_original_path"),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: a.Metadata.SourcePath, CollectedAt: nowStr()},
		})
	}
	return out
}

// ── small readers, written against what these two parsers actually store ────
//
// These run at PARSE time, on Data as the parser built it -- not on Data read
// back out of SQLite. The two differ and it matters: photos_library.go stores
// trashed and original_local as Go bools, which only become 0/1 on the way
// into the database. Reading them as numbers alone put every photo in
// photos_local. CloudDocs' generic column scan is the other direction: its
// values arrive as whatever go-sqlite3 returned, which for TEXT is []byte.

func dataStr(d map[string]interface{}, key string) string {
	switch s := d[key].(type) {
	case string:
		return s
	case []byte:
		return string(s)
	}
	return ""
}

func numFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case bool:
		if n {
			return 1, true
		}
		return 0, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	case []byte:
		f, err := strconv.ParseFloat(strings.TrimSpace(string(n)), 64)
		return f, err == nil
	}
	return 0, false
}

func numText(v interface{}) string {
	if f, ok := numFloat(v); ok {
		return strconv.FormatInt(int64(f), 10)
	}
	return ""
}

// sizeBytes reads version_size, which CloudDocs stores as TEXT ("3875924")
// on every non-null row. Returned as a number so the column sorts.
func sizeBytes(v interface{}) int64 {
	if f, ok := numFloat(v); ok {
		return int64(f)
	}
	return 0
}

func isZero(v interface{}) bool {
	f, ok := numFloat(v)
	return ok && f == 0
}

func truthy(v interface{}) bool {
	f, ok := numFloat(v)
	return ok && f != 0
}
