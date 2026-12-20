package parsers

import (
	"os"

	"howett.net/plist"
)

// decodePlist reads and decodes a (binary or XML) property list file into a
// generic Go value: map[string]interface{}, []interface{}, or a scalar.
func decodePlist(path string) (interface{}, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodePlistBytes(data)
}

// decodePlistBytes is decodePlist for plist data already in memory (e.g. a
// trailing plist embedded after other content in a file, like an .emlx's
// metadata trailer, rather than its own standalone file).
func decodePlistBytes(data []byte) (interface{}, error) {
	var v interface{}
	if _, err := plist.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// resolveUID follows a single NSKeyedArchiver UID reference into $objects.
// Values that are not a UID are returned unchanged.
func resolveUID(objects []interface{}, v interface{}) interface{} {
	uid, ok := v.(plist.UID)
	if !ok {
		return v
	}
	i := int(uid)
	if i < 0 || i >= len(objects) {
		return nil
	}
	return objects[i]
}

// nsMetaKeys are NSKeyedArchiver's own bookkeeping keys, never real data.
var nsMetaKeys = map[string]bool{"$class": true, "$classname": true, "$classes": true}

// nsArchivedItems performs a narrow, targeted walk of an NSKeyedArchiver plist
// (the format macOS uses for .sfl3/.sfl4 shared file lists, Spotlight's
// appList.dat, and many other serialized object graphs): it does not attempt
// full deserialization, only extracting the string-valued fields of every
// embedded object in $objects, covering both shapes NSKeyedArchiver uses for
// a keyed collection of fields:
//   - NSDictionary-style: {"NS.keys": [...], "NS.objects": [...]} parallel
//     arrays, zipped by position.
//   - Plain Objective-C object-style: the encoded property names are literal
//     map keys (e.g. {"displayName": UID(3), "bundleID": UID(4), ...}).
//
// In both cases only pairs whose UID-resolved value is itself a plain string
// are kept — this is enough to recover human-readable fields (a recent
// item's "Name"/"uuid", an app's "displayName"/"bundleID") without decoding
// accompanying opaque blobs (e.g. CFURLBookmarkData), a separate and far more
// involved binary format this parser does not attempt to resolve.
func nsArchivedItems(root interface{}) []map[string]string {
	var items []map[string]string
	for _, raw := range nsArchivedItemsAny(root) {
		fields := make(map[string]string)
		for k, v := range raw {
			if s, ok := v.(string); ok {
				fields[k] = s
			}
		}
		if len(fields) > 0 {
			items = append(items, fields)
		}
	}
	return items
}

// nsArchivedItemsAny is the same walk with the values left as they came out
// of the archive, for the one caller that needs a field nsArchivedItems
// drops: a shared-file-list entry's CFURLBookmarkData is a []byte, so an
// item whose only other field is a uuid came back looking empty and was
// skipped entirely. That silently discarded every per-application recent
// document on the test Mac -- seven entries, all of them pointing at files
// that no longer exist, which is the whole reason the artifact is worth
// reading.
func nsArchivedItemsAny(root interface{}) []map[string]interface{} {
	top, ok := root.(map[string]interface{})
	if !ok {
		return nil
	}
	objects, ok := top["$objects"].([]interface{})
	if !ok {
		return nil
	}

	var items []map[string]interface{}
	for _, obj := range objects {
		m, ok := obj.(map[string]interface{})
		if !ok {
			continue
		}

		fields := make(map[string]interface{})
		if keys, ok1 := m["NS.keys"].([]interface{}); ok1 {
			if vals, ok2 := m["NS.objects"].([]interface{}); ok2 && len(keys) == len(vals) {
				for i, k := range keys {
					if keyStr, ok := resolveUID(objects, k).(string); ok {
						fields[keyStr] = resolveUID(objects, vals[i])
					}
				}
			}
		} else {
			for k, v := range m {
				if nsMetaKeys[k] {
					continue
				}
				fields[k] = resolveUID(objects, v)
			}
		}
		if len(fields) > 0 {
			items = append(items, fields)
		}
	}
	return items
}

// resolvedScalar UID-resolves v and returns it only if it is itself a scalar
// (string/bool/number) rather than a nested dictionary, array, or object --
// used by resolvedObjectFields to also keep non-string fields that
// nsArchivedItems intentionally ignores (e.g. an int generation counter or a
// bool migration flag).
func resolvedScalar(objects []interface{}, v interface{}) (interface{}, bool) {
	switch val := resolveUID(objects, v).(type) {
	case string, bool, uint64, int64, float64:
		return val, true
	default:
		return nil, false
	}
}

// resolvedObjectFields walks a single, already-located NSKeyedArchiver object
// (either NS.keys/NS.objects dictionary style or plain Objective-C property
// style) and returns every scalar-valued (string/bool/number) field,
// UID-resolving each value. Unlike nsArchivedItems, which scans every object
// in $objects for string fields only, this resolves one specific object and
// also keeps booleans/numbers.
func resolvedObjectFields(objects []interface{}, ref interface{}) map[string]interface{} {
	m, ok := resolveUID(objects, ref).(map[string]interface{})
	if !ok {
		return nil
	}
	fields := map[string]interface{}{}
	if keys, ok1 := m["NS.keys"].([]interface{}); ok1 {
		if vals, ok2 := m["NS.objects"].([]interface{}); ok2 && len(keys) == len(vals) {
			for i, k := range keys {
				if keyStr, ok := resolveUID(objects, k).(string); ok {
					if val, ok := resolvedScalar(objects, vals[i]); ok {
						fields[keyStr] = val
					}
				}
			}
		}
		return fields
	}
	for k, v := range m {
		if nsMetaKeys[k] {
			continue
		}
		if val, ok := resolvedScalar(objects, v); ok {
			fields[k] = val
		}
	}
	return fields
}
