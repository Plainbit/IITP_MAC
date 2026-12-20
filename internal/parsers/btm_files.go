package parsers

import (
	"os"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseBTMStorageV9 decodes the older BTM schema (seen in real collections as
// BackgroundItems-v9.btm, $top.version == 9) that nsArchivedItems cannot
// handle -- verified by hand against a real file's decoded $objects graph.
// Unlike the newer schema, this one's NSKeyedArchiver root is referenced by
// $top["store"] (not the usual $top["root"]), and points to a `Storage`
// object with exactly three dictionaries, each keyed by user-identifier UUID
// string:
//   - itemsByUserIdentifier: UUID -> NSMutableArray of login/background
//     items. Every real sample seen so far has an EMPTY array for every user,
//     so an individual item's own field schema is unverified -- if a real
//     collection ever surfaces a non-empty array, spot-check the fields
//     resolvedObjectFields recovers against the actual on-disk plist before
//     trusting them.
//   - mdmPaloadsByIdentifier (Apple's own field name, not a typo we
//     introduced): UUID -> MDM payload data, empty in every real sample seen.
//     Only its entry count is recorded, since no populated sample exists to
//     verify a value shape against.
//   - userSettingsByUserIdentifier: UUID -> BTMUserSettings (generation int,
//     serviceManagementLoginItemsMigrated bool, sharedFileListMigrated bool).
//
// Returns nil if root doesn't match this shape at all (e.g. it's the newer
// schema, or not a BTM storage plist), so callers can fall back cleanly.
func parseBTMStorageV9(root interface{}) map[string]interface{} {
	top, ok := root.(map[string]interface{})
	if !ok {
		return nil
	}
	objects, ok := top["$objects"].([]interface{})
	if !ok {
		return nil
	}
	topRefs, ok := top["$top"].(map[string]interface{})
	if !ok {
		return nil
	}
	storeRef, hasStore := topRefs["store"]
	if !hasStore {
		return nil
	}
	store, ok := resolveUID(objects, storeRef).(map[string]interface{})
	if !ok {
		return nil
	}

	result := map[string]interface{}{}
	if items := btmUserIdentifierArrays(objects, store["itemsByUserIdentifier"]); items != nil {
		result["items_by_user"] = items
	}
	if settings := btmUserIdentifierObjects(objects, store["userSettingsByUserIdentifier"]); settings != nil {
		result["user_settings_by_user"] = settings
	}
	if _, hasMDM := store["mdmPaloadsByIdentifier"]; hasMDM {
		result["mdm_payload_count"] = nsKeyCount(objects, store["mdmPaloadsByIdentifier"])
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

// btmUserIdentifierArrays resolves a UUID-string -> NSArray dictionary,
// returning UUID -> list of that array's items (each item's scalar fields
// resolved via resolvedObjectFields). An empty (non-nil) inner slice means a
// real, verified-empty array, not a decode failure.
func btmUserIdentifierArrays(objects []interface{}, ref interface{}) map[string][]map[string]interface{} {
	keys, vals, ok := nsKeyedPairs(objects, ref)
	if !ok {
		return nil
	}
	out := map[string][]map[string]interface{}{}
	for i, k := range keys {
		userID, ok := resolveUID(objects, k).(string)
		if !ok {
			continue
		}
		arr, ok := resolveUID(objects, vals[i]).(map[string]interface{})
		if !ok {
			continue
		}
		elems, _ := arr["NS.objects"].([]interface{})
		items := []map[string]interface{}{}
		for _, e := range elems {
			if fields := resolvedObjectFields(objects, e); len(fields) > 0 {
				items = append(items, fields)
			}
		}
		out[userID] = items
	}
	return out
}

// btmUserIdentifierObjects resolves a UUID-string -> object dictionary,
// returning UUID -> that object's own scalar fields.
func btmUserIdentifierObjects(objects []interface{}, ref interface{}) map[string]map[string]interface{} {
	keys, vals, ok := nsKeyedPairs(objects, ref)
	if !ok {
		return nil
	}
	out := map[string]map[string]interface{}{}
	for i, k := range keys {
		userID, ok := resolveUID(objects, k).(string)
		if !ok {
			continue
		}
		out[userID] = resolvedObjectFields(objects, vals[i])
	}
	return out
}

// nsKeyedPairs resolves ref to an NS.keys/NS.objects dictionary and returns
// its two parallel arrays.
func nsKeyedPairs(objects []interface{}, ref interface{}) (keys, vals []interface{}, ok bool) {
	dict, ok := resolveUID(objects, ref).(map[string]interface{})
	if !ok {
		return nil, nil, false
	}
	keys, ok1 := dict["NS.keys"].([]interface{})
	vals, ok2 := dict["NS.objects"].([]interface{})
	if !ok1 || !ok2 || len(keys) != len(vals) {
		return nil, nil, false
	}
	return keys, vals, true
}

// nsKeyCount returns how many keys a resolved NS.keys/NS.objects dictionary
// has, without attempting to decode its (unverified) value shape.
func nsKeyCount(objects []interface{}, ref interface{}) int {
	keys, _, ok := nsKeyedPairs(objects, ref)
	if !ok {
		return 0
	}
	return len(keys)
}

// parseBTMFiles reads *.btm files under
// /private/var/db/com.apple.backgroundtaskmanagement -- the system-wide
// Background Task Management persistence store (distinct from the
// sfltool-dumped login_item_btm live-command data, which already decodes
// this cleanly via Apple's own tool). The .btm on-disk format itself is
// undocumented; this makes a best effort (plain plist, then
// NSKeyedArchiver-style) and otherwise falls back to file metadata only, so
// the target is never silently empty even when the content can't be decoded.
func parseBTMFiles(filesDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	dir := filepath.Join(filesDir, "private", "var", "db", "com.apple.backgroundtaskmanagement")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return artifacts
	}
	manifest := loadFileManifest(filesDir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		modTime, _ := fileTimes(manifest, filesDir, path, info)

		data := map[string]interface{}{
			"name":     e.Name(),
			"size":     info.Size(),
			"mod_time": modTime.Format(time.RFC3339),
		}

		if root, decodeErr := decodePlist(path); decodeErr == nil {
			if storage := parseBTMStorageV9(root); storage != nil {
				for k, v := range storage {
					data[k] = v
				}
			} else if items := nsArchivedItems(root); len(items) > 0 {
				data["items"] = items
			} else if m, ok := root.(map[string]interface{}); ok && len(m) > 0 {
				// len(m) > 0 guards against decodePlist "succeeding" with an
				// empty map on a file that isn't actually a plist (e.g. a
				// stray lock/temp file in this directory) -- an empty
				// content dict would otherwise look like real (if boring)
				// data instead of "not decodable".
				data["content"] = m
			}
		}

		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "persistence",
			ArtifactType: "btm_file",
			Hostname:     hostname,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
	}
	return artifacts
}
