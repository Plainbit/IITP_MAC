package parsers

import (
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// parseKeychains reads every "keychain-2.db" under ~/Library/Keychains — the
// modern per-item SQLite keychain (used for the syncable/cloud keychain and
// similar contexts). It reports only attribute metadata (labels, accounts,
// servers, access groups, timestamps): the "data" column (the encrypted
// secret itself) is never read.
//
// login.keychain-db (the user's main keychain) is deliberately NOT parsed
// here: it uses Apple's legacy proprietary "kych" binary format, not SQLite,
// and would require reimplementing that format from scratch; it is still
// collected and hashed as raw evidence (see MANIFEST.txt).
//
// Even within keychain-2.db, several attribute columns (labl/svce/acct) are
// themselves encrypted for some item classes rather than stored in the
// clear — those come back as "[encrypted/binary]" (see safeUTF8) rather than
// corrupted bytes.
func parseKeychains(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	keychainsDir := userPath(filesDir, username, "Library", "Keychains")
	artifacts = append(artifacts, walkKeychainDBs(keychainsDir, hostname)...)
	return artifacts
}

// parseSystemKeychains scans /Library/Keychains -- the system-wide keychain
// directory. In practice this mostly holds System.keychain in the legacy
// "kych" binary format (same limitation noted above: not parsed, kept as
// raw evidence only), but any keychain-2.db-style store found here is
// parsed the same way as a user keychain.
func parseSystemKeychains(filesDir, hostname string) []models.Artifact {
	keychainsDir := filepath.Join(filesDir, "Library", "Keychains")
	return walkKeychainDBs(keychainsDir, hostname)
}

func walkKeychainDBs(keychainsDir, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if _, err := os.Stat(keychainsDir); err != nil {
		if os.IsNotExist(err) {
			return artifacts
		}
		return append(artifacts, parseSummary("keychains", hostname, keychainsDir, 0, 0, "stat: "+err.Error()))
	}

	walkErrs := 0
	unparsed := 0
	filepath.WalkDir(keychainsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// An unreadable subdirectory silently removed every keychain
			// under it from the results.
			walkErrs++
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Name() != "keychain-2.db" {
			// Every other keychain file present but not parsed here --
			// System.keychain, SystemCACertificates.keychain,
			// login.keychain-db. Counted rather than ignored: /Library/
			// Keychains contains none of the parsable form, so this parser
			// legitimately yields 0 there, and without this the roll-call
			// showed "7 files collected, 0 artifacts" with nothing saying
			// whether that was by design or a failure.
			unparsed++
			return nil
		}
		artifacts = append(artifacts, parseOneKeychainDB(path, hostname)...)
		return nil
	})

	// Two separate artifacts, because these are two different claims: a walk
	// error is a real failure, while an unparsed file is this parser's scope.
	// Merging them put a scope statement into the error field, where a
	// "did anything fail?" query picked it up as a failure.
	if walkErrs > 0 {
		artifacts = append(artifacts, parseSummary("keychains", hostname, keychainsDir, len(artifacts), walkErrs,
			fmt.Sprintf("%d개 경로를 열거하지 못함 -- 그 하위의 키체인은 결과에서 빠졌습니다", walkErrs)))
	}
	if unparsed > 0 {
		note := parseScopeNote("keychains", hostname, keychainsDir, len(artifacts), unparsed,
			fmt.Sprintf("%d개 키체인 파일은 이 파서가 해석하지 않는 형식입니다 (keychain-2.db 만 해석). "+
				"원본은 수집물에 그대로 보존되어 MANIFEST에 해시까지 기록되어 있으며, --decrypt-keychain 으로 별도 복호화할 수 있습니다", unparsed))
		note.Data["unparsed_file_count"] = unparsed
		artifacts = append(artifacts, note)
	}
	return artifacts
}

func parseOneKeychainDB(dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact

	tmp, err := openCopiedDBWithWAL(dbPath)
	if err != nil {
		return append(artifacts, parseSummary("keychains", hostname, dbPath, 0, 0, "openCopiedDBWithWAL: "+err.Error()))
	}
	defer removeCopiedDB(tmp)

	db, err := sql.Open("sqlite3", tmp+"?mode=ro")
	if err != nil {
		return append(artifacts, parseSummary("keychains", hostname, dbPath, 0, 0, "sql.Open: "+err.Error()))
	}
	defer db.Close()

	artifacts = append(artifacts, queryKeychainGenp(db, dbPath, hostname)...)
	artifacts = append(artifacts, queryKeychainInet(db, dbPath, hostname)...)
	artifacts = append(artifacts, queryKeychainCert(db, dbPath, hostname)...)
	return artifacts
}

func queryKeychainGenp(db *sql.DB, dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	rows, err := db.Query(`SELECT cdat, mdat, labl, svce, acct, agrp, desc FROM genp`)
	if err != nil {
		// One failed table must not leave the other two looking
		// like the whole keychain.
		return append(artifacts, parseSummary("keychains", hostname, dbPath, 0, 0, "genp query: "+err.Error()))
	}
	defer rows.Close()

	dropped := 0
	for rows.Next() {
		var cdat, mdat sql.NullFloat64
		var labl, svce, acct, desc []byte
		var agrp sql.NullString
		if err := rows.Scan(&cdat, &mdat, &labl, &svce, &acct, &agrp, &desc); err != nil {
			dropped++
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keychains",
			ArtifactType: "keychain_generic_password",
			Hostname:     hostname,
			EventTime:    ptrTime(macAbsoluteTime(cdat.Float64)),
			Data: map[string]interface{}{
				"label":         safeUTF8(labl),
				"service":       safeUTF8(svce),
				"account":       safeUTF8(acct),
				"access_group":  agrp.String,
				"description":   safeUTF8(desc),
				"created":       macAbsoluteTime(cdat.Float64).Format(time.RFC3339),
				"last_modified": macAbsoluteTime(mdat.Float64).Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "genp iteration aborted -- result is partial: " + err.Error()
	}
	if errStr != "" || dropped > 0 {
		artifacts = append(artifacts, parseSummary("keychains", hostname, dbPath, len(artifacts), dropped, errStr))
	}
	return artifacts
}

func queryKeychainInet(db *sql.DB, dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	rows, err := db.Query(`SELECT cdat, mdat, labl, acct, srvr, ptcl, port, agrp FROM inet`)
	if err != nil {
		// One failed table must not leave the other two looking
		// like the whole keychain.
		return append(artifacts, parseSummary("keychains", hostname, dbPath, 0, 0, "inet query: "+err.Error()))
	}
	defer rows.Close()

	dropped := 0
	for rows.Next() {
		var cdat, mdat sql.NullFloat64
		var labl, acct, srvr []byte
		var ptcl sql.NullString
		var port sql.NullInt64
		var agrp sql.NullString
		if err := rows.Scan(&cdat, &mdat, &labl, &acct, &srvr, &ptcl, &port, &agrp); err != nil {
			dropped++
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keychains",
			ArtifactType: "keychain_internet_password",
			Hostname:     hostname,
			EventTime:    ptrTime(macAbsoluteTime(cdat.Float64)),
			Data: map[string]interface{}{
				"label":         safeUTF8(labl),
				"account":       safeUTF8(acct),
				"server":        safeUTF8(srvr),
				"protocol":      ptcl.String,
				"port":          port.Int64,
				"access_group":  agrp.String,
				"created":       macAbsoluteTime(cdat.Float64).Format(time.RFC3339),
				"last_modified": macAbsoluteTime(mdat.Float64).Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "inet iteration aborted -- result is partial: " + err.Error()
	}
	if errStr != "" || dropped > 0 {
		artifacts = append(artifacts, parseSummary("keychains", hostname, dbPath, len(artifacts), dropped, errStr))
	}
	return artifacts
}

func queryKeychainCert(db *sql.DB, dbPath, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	rows, err := db.Query(`SELECT cdat, mdat, labl, subj, issr, agrp FROM cert`)
	if err != nil {
		// One failed table must not leave the other two looking
		// like the whole keychain.
		return append(artifacts, parseSummary("keychains", hostname, dbPath, 0, 0, "cert query: "+err.Error()))
	}
	defer rows.Close()

	dropped := 0
	for rows.Next() {
		var cdat, mdat sql.NullFloat64
		var labl, subj, issr []byte
		var agrp sql.NullString
		if err := rows.Scan(&cdat, &mdat, &labl, &subj, &issr, &agrp); err != nil {
			dropped++
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keychains",
			ArtifactType: "keychain_certificate",
			Hostname:     hostname,
			EventTime:    ptrTime(macAbsoluteTime(cdat.Float64)),
			Data: map[string]interface{}{
				"label":         safeUTF8(labl),
				"subject":       safeUTF8(subj),
				"issuer":        safeUTF8(issr),
				"access_group":  agrp.String,
				"created":       macAbsoluteTime(cdat.Float64).Format(time.RFC3339),
				"last_modified": macAbsoluteTime(mdat.Float64).Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: dbPath, CollectedAt: nowStr()},
		})
	}

	errStr := ""
	if err := rows.Err(); err != nil {
		errStr = "cert iteration aborted -- result is partial: " + err.Error()
	}
	if errStr != "" || dropped > 0 {
		artifacts = append(artifacts, parseSummary("keychains", hostname, dbPath, len(artifacts), dropped, errStr))
	}
	return artifacts
}

// ptrTime returns nil for a zero time.Time, otherwise a pointer to it — for
// models.Artifact.EventTime, which distinguishes "unknown" (nil) from a set time.
func ptrTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
