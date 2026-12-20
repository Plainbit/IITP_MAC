package output

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
	"github.com/plonxyz/triagectl/internal/models"
)

// SQLiteWriter writes artifacts to a SQLite database, one table per
// artifact_type -- rather than a single generic table with a JSON blob for
// everything -- so the exported data has real, typed columns per artifact
// kind and stays meaningful independent of whatever tool ends up reading
// it: a viewer/report format can change later without changing what's on
// disk. Each artifact's Data map becomes real columns; a value that's
// itself a nested object/array (e.g. user_preference_domain's whole
// "preferences" blob) is stored as its JSON text, since a SQL column can't
// hold arbitrary structure. Bookkeeping fields (timestamp, tags,
// event_time, ...) are identical columns in every table.
type SQLiteWriter struct {
	db *sql.DB
	// tableColumns tracks which columns each artifact_type's table already
	// has, so Write doesn't re-query sqlite_master on every call.
	//
	// Keyed by LOWER-CASE column name, because that is how SQLite compares
	// them: a table with a "path" column already has "Path", and treating
	// those as two columns is what let a Data key be written into a column
	// it did not name.
	tableColumns map[string]map[string]bool

	// dropped remembers which "table.key" pairs have already been reported,
	// so a key that cannot be stored is announced once instead of once per
	// row.
	dropped map[string]bool
}

// OnDroppedColumn, when set by the analyzer, is called the first time a
// Data key cannot be written under a column of its own.
//
// It exists so that losing a field is never silent. The parsers name a
// column per column of the source database, and those names come off the
// examined machine -- two of them differing only in case collide, because
// SQLite does not distinguish them. One value then has nowhere to go, and
// an examiner must be told which rather than left with a column that
// quietly holds the other one. Nil is a valid no-op default.
var OnDroppedColumn func(table, key, reason string)

func (w *SQLiteWriter) noteDropped(table, key, reason string) {
	id := table + "." + key
	if w.dropped[id] {
		return
	}
	w.dropped[id] = true
	if OnDroppedColumn != nil {
		OnDroppedColumn(table, key, reason)
	}
}

// sortedKeys returns a Data map's keys in a fixed order.
//
// Go randomises map iteration, which decided both the order columns were
// added to a table and, where two keys compete for one column, which of
// them won. Two analyses of the same collection could therefore produce
// databases that differed -- not in a way that changed an answer, but
// enough that they could not be compared byte for byte, which is a
// property a forensic output should have.
func sortedKeys(data map[string]interface{}) []string {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// compile-time interface check
var _ Writer = (*SQLiteWriter)(nil)

// sqlExecutor is the common subset of *sql.DB and *sql.Tx that writing a
// row needs, so the same code path handles a single Write (autocommit) and
// a WriteMany batch (one shared transaction) without duplicating logic.
type sqlExecutor interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
}

// baseColumns are present in every per-type table, independent of that
// type's own Data fields.
var baseColumns = []struct{ name, sqlType string }{
	{"id", "INTEGER PRIMARY KEY AUTOINCREMENT"},
	{"timestamp", "TEXT"},
	{"collector_id", "TEXT"},
	{"hostname", "TEXT"},
	{"tags", "TEXT DEFAULT '[]'"},
	{"event_time", "TEXT"},
	{"source_path", "TEXT"},
	{"success", "INTEGER"},
	{"error_message", "TEXT"},
	{"requires_root", "INTEGER"},
	{"collected_at", "TEXT"},
}

var baseColumnSet = func() map[string]bool {
	m := make(map[string]bool, len(baseColumns))
	for _, c := range baseColumns {
		m[c.name] = true
	}
	return m
}()

// NewSQLiteWriter creates a new SQLite writer. Tables are created lazily,
// per artifact_type, as artifacts are written -- there's no fixed schema
// to create up front.
func NewSQLiteWriter(outputPath string) (*SQLiteWriter, error) {
	db, err := sql.Open("sqlite3", outputPath)
	if err != nil {
		return nil, err
	}
	// sql.Open does not touch the file -- it only records the driver and
	// DSN. Without this ping a directory that cannot be written surfaces at
	// the first INSERT instead, as SQLite's own "unable to open database
	// file", by which point parsing has already run and the message reads
	// like a database fault rather than a path or permission one. Ping
	// opens it here, where the caller still knows which path it asked for.
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", outputPath, err)
	}
	return &SQLiteWriter{
		db:           db,
		tableColumns: make(map[string]map[string]bool),
		dropped:      make(map[string]bool),
	}, nil
}

// quoteIdent quotes a SQLite identifier (table or column name), doubling
// any embedded double quotes. Column names here come from artifact_type
// strings (fixed by our own parsers) and Data map keys -- mostly fixed too,
// but a few parsers (system preference domains, Stocks cache columns) pass
// through names taken from the examined system, which is not trusted
// input. Quoting makes any of those safe to use as an identifier regardless
// of content.
func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// tableName derives a table name from an artifact_type. Types are all
// produced by our own parsers (lowercase, underscore-separated), so this
// is normally a direct pass-through; the empty-string fallback only
// matters for a malformed artifact that skipped ArtifactType entirely.
func tableName(artifactType string) string {
	if artifactType == "" {
		return "unknown_type"
	}
	return artifactType
}

// sqlTypeFor picks a SQLite column type affinity from a JSON-decoded Go
// value. SQLite's type affinity is advisory, not enforced -- any column
// can still hold any value regardless of declared type -- so this only
// affects default sort/comparison behavior, never what can be stored.
func sqlTypeFor(v interface{}) string {
	switch v.(type) {
	case float64, int, int64:
		return "REAL"
	case bool:
		return "INTEGER"
	}
	// Unsigned integers are numeric too, and columnValue stores all but the
	// very largest as int64. Declared TEXT they would sort lexicographically,
	// which puts "9" after "10".
	if isUnsignedKind(v) {
		return "REAL"
	}
	return "TEXT"
}

func isUnsignedKind(v interface{}) bool {
	if v == nil {
		return false
	}
	switch reflect.ValueOf(v).Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return true
	}
	return false
}

// columnValue converts a Data value for storage: scalars pass through,
// booleans become 0/1 (consistent with the base "success"/"requires_root"
// columns), and anything structured is stored as its JSON text since a SQL
// column can't hold arbitrary nesting. "Structured" is checked by
// reflect.Kind (Map/Slice/Array/Struct), not a fixed type switch --
// map[string]interface{} and []interface{} are what json.Unmarshal
// produces, but a parser is free to put a concretely-typed value straight
// into Data (e.g. fsevents.go's diagnostic artifact stores a
// map[string]int), and the sqlite3 driver has no idea how to bind any
// composite type as a query argument regardless of what it's made of.
func columnValue(v interface{}) interface{} {
	if b, ok := v.(bool); ok {
		if b {
			return 1
		}
		return 0
	}
	if v == nil {
		return nil
	}
	if _, ok := v.([]byte); ok {
		// The driver already understands []byte natively (BLOB); JSON-
		// encoding it would silently rewrite it as a base64 string instead.
		return v
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Array, reflect.Struct:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)

	// database/sql binds integers as int64 and refuses a uint64 whose high
	// bit is set, because that value has no int64 to be converted to. The
	// whole artifact is rejected, so one such field loses the entire record:
	// fs_event's log_id is a uint64 read straight out of the .fseventsd
	// stream, and a single garbage or misparsed record killed the batch with
	// "converting argument #13 type: uint64 values with high bit set are not
	// supported".
	//
	// Values that fit become int64, which keeps them numeric and sortable.
	// The rest become their exact decimal text -- not int64(u), which would
	// silently store a negative number for a value the parser read as
	// positive, and not a float64, which starts losing integers above 2^53.
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		u := rv.Uint()
		if u <= math.MaxInt64 {
			return int64(u)
		}
		return strconv.FormatUint(u, 10)

	default:
		return v
	}
}

// dataColumnName maps a Data key to the column it's actually stored under.
// A handful of parsers use a field name that collides with one of our own
// base bookkeeping columns (quarantine.go's own "timestamp" -- the real
// quarantine event time -- being the sharpest example: colliding with the
// base "timestamp" column, which is parse time, not event time). SQLite
// silently accepts an INSERT column list with a repeated name and just
// keeps the first value, dropping the second with no error -- verified
// directly (INSERT INTO t (a,b,a) VALUES (1,2,3) leaves a=1, not 3) -- so
// without this rename, that field's real value is discarded with nothing
// in the logs to show it happened. Renaming instead of skipping means no
// parser can ever lose a field this way, including ones written later.
func dataColumnName(key string) string {
	// Case-insensitively, because SQLite resolves column names that way and
	// this rename exists to keep a Data key away from the bookkeeping
	// columns. Compared exactly, a source column spelled "ID" was not
	// renamed, its ALTER TABLE failed as a duplicate of the table's own
	// "id", and the INSERT then wrote it into the INTEGER PRIMARY KEY --
	// reproduced as "UNIQUE constraint failed: icloud_drive_record.id" on
	// the second row carrying the same source id.
	lc := strings.ToLower(key)
	if baseColumnSet[lc] || sqliteRowidAlias[lc] {
		return key + "_field"
	}
	return key
}

// sqliteRowidAlias are the three names that mean a table's own rowid, which
// here is the "id" INTEGER PRIMARY KEY.
//
// They have to be renamed for the same reason as the base columns, and the
// CloudDocs parser emits two of them: its tables are read with SELECT rowid,*
// so every icloud_drive_record row carries a "rowid" and a "_rowid_" key.
// Left alone they were a silent, platform-dependent data loss.
//
// SQLite 3.49 refuses `ALTER TABLE ... ADD COLUMN "rowid"` with "cannot add
// rowid alias", so on the Windows analyzer the column was never created and
// the INSERT wrote the value into the primary key instead -- which is the
// "UNIQUE constraint failed: icloud_drive_record.id" an examiner hit. The
// older SQLite in the Mac build accepts the ALTER, so there the column
// exists and holds real values: on a verified collection 34,101 of 101,669
// rows have a rowid different from their id and 67,568 have none at all,
// so it is a source field and not a restatement of the primary key.
//
// Renaming makes the two builds produce the same schema, which they did
// not before.
var sqliteRowidAlias = map[string]bool{"rowid": true, "oid": true, "_rowid_": true}

// ensureTable makes sure the table for artifactType exists (with the base
// columns) and has a column for every key in data, adding any missing ones
// via ALTER TABLE. All DDL goes through exec so a WriteMany batch runs it
// on the same transaction as the row inserts -- mixing a separate *sql.DB
// call in in the middle of an open *sql.Tx on SQLite risks a
// "database is locked" error if the pool hands that call a different
// underlying connection.
func (w *SQLiteWriter) ensureTable(exec sqlExecutor, artifactType string, data map[string]interface{}) error {
	table := tableName(artifactType)
	cols, ok := w.tableColumns[artifactType]
	if !ok {
		var defs []string
		for _, c := range baseColumns {
			defs = append(defs, quoteIdent(c.name)+" "+c.sqlType)
		}
		ddl := "CREATE TABLE IF NOT EXISTS " + quoteIdent(table) + " (" + strings.Join(defs, ", ") + ")"
		if _, err := exec.Exec(ddl); err != nil {
			return fmt.Errorf("create table %s: %w", table, err)
		}
		exec.Exec("CREATE INDEX IF NOT EXISTS " + quoteIdent("idx_"+table+"_event_time") + " ON " + quoteIdent(table) + "(event_time)") //nolint:errcheck
		cols = make(map[string]bool, len(baseColumnSet))
		for k := range baseColumnSet {
			cols[strings.ToLower(k)] = true
		}
		w.tableColumns[artifactType] = cols
	}

	// Sorted so the column order a table ends up with is the same on every
	// run; see sortedKeys.
	for _, key := range sortedKeys(data) {
		col := dataColumnName(key)
		lc := strings.ToLower(col)
		if cols[lc] {
			continue
		}
		ddl := "ALTER TABLE " + quoteIdent(table) + " ADD COLUMN " + quoteIdent(col) + " " + sqlTypeFor(data[key])
		if _, err := exec.Exec(ddl); err != nil {
			// Not a base-column collision -- the rename above handles those
			// now -- so this is a name SQLite will not take. Record it and
			// leave the column absent; writeRow checks cols and will not put
			// this key into the INSERT under someone else's name.
			w.noteDropped(table, key, "컬럼을 만들 수 없음: "+err.Error())
			continue
		}
		cols[lc] = true
	}
	return nil
}

// writeRow inserts one artifact into its type's table via exec, calling
// ensureTable first so every column it needs already exists.
func (w *SQLiteWriter) writeRow(exec sqlExecutor, artifact models.Artifact) error {
	if err := w.ensureTable(exec, artifact.ArtifactType, artifact.Data); err != nil {
		return err
	}

	// json.Marshal of no tags is the four-character string "null", which is
	// neither a tag nor an empty value: an examiner's "WHERE tags IS NULL"
	// finds nothing and "WHERE tags != ''" matches every untagged row. Almost
	// every artifact is untagged -- 6,683,318 of 6,685,579 rows in one
	// collection -- so write those as empty.
	tagsJSON := []byte{}
	if len(artifact.Tags) > 0 {
		tagsJSON, _ = json.Marshal(artifact.Tags)
	}
	var eventTimeStr string
	if artifact.EventTime != nil {
		// DBTimeLayout's "Z" is a literal character, not the "Z07:00" verb --
		// it doesn't convert anything, just labels whatever wall-clock digits
		// the time.Time already has as UTC. artifact.EventTime/Timestamp are
		// usually Local (time.Now(), time.Unix() default to the system zone,
		// e.g. KST), so formatting without .UTC() first stamped Local digits
		// with a false "this is UTC" label. Reading it back then trusted that
		// label, and a later .Local() display added the zone offset AGAIN --
		// e.g. a real 11:07 KST moment came back out the other end as 20:07
		// KST, a rewritten history of events that hadn't happened yet.
		eventTimeStr = artifact.EventTime.UTC().Format(DBTimeLayout)
	}

	colNames := []string{
		"timestamp", "collector_id", "hostname", "tags", "event_time",
		"source_path", "success", "error_message", "requires_root", "collected_at",
	}
	values := []interface{}{
		artifact.Timestamp.UTC().Format(DBTimeLayout),
		artifact.CollectorID,
		artifact.Hostname,
		string(tagsJSON),
		eventTimeStr,
		artifact.Metadata.SourcePath,
		artifact.Metadata.Success,
		artifact.Metadata.ErrorMessage,
		artifact.Metadata.RequiresRoot,
		artifact.Metadata.CollectedAt,
	}
	// Only keys that actually have a column of their own, and only one key
	// per column.
	//
	// This loop used to append every key unconditionally, which is what
	// turned a column that could not be created into a value written
	// somewhere else: ensureTable's comment said the key was "skipped just
	// for that row", and nothing here skipped it. With a source column
	// named "ID" that somewhere else was the table's INTEGER PRIMARY KEY.
	table := tableName(artifact.ArtifactType)
	cols := w.tableColumns[artifact.ArtifactType]
	taken := make(map[string]bool, len(colNames)+len(artifact.Data))
	for _, c := range colNames {
		taken[strings.ToLower(c)] = true
	}
	for _, key := range sortedKeys(artifact.Data) {
		col := dataColumnName(key)
		lc := strings.ToLower(col)
		if !cols[lc] {
			// ensureTable already reported why.
			continue
		}
		if taken[lc] {
			w.noteDropped(table, key, "다른 키가 같은 컬럼을 차지했습니다 (SQLite 는 컬럼명 대소문자를 구분하지 않습니다)")
			continue
		}
		taken[lc] = true
		colNames = append(colNames, col)
		values = append(values, columnValue(artifact.Data[key]))
	}

	quoted := make([]string, len(colNames))
	placeholders := make([]string, len(colNames))
	for i, c := range colNames {
		quoted[i] = quoteIdent(c)
		placeholders[i] = "?"
	}

	query := "INSERT INTO " + quoteIdent(table) + " (" + strings.Join(quoted, ", ") + ") VALUES (" + strings.Join(placeholders, ", ") + ")"
	_, err := exec.Exec(query, values...)
	return err
}

// Write writes a single artifact to the SQLite database.
func (w *SQLiteWriter) Write(artifact models.Artifact) error {
	return w.writeRow(w.db, artifact)
}

// WriteMany writes multiple artifacts inside one transaction. Unlike the
// old single-table schema, different rows can need different INSERT
// column lists (different type -> different table; even the same type can
// gain a new column mid-batch), so this can't use one prepared statement
// for everything the way a fixed schema could -- writeRow builds each
// row's statement dynamically, but all of them still run inside the same
// transaction for atomicity and to avoid a "database is locked" conflict
// between DDL and DML on separate connections.
func (w *SQLiteWriter) WriteMany(artifacts []models.Artifact) error {
	tx, err := w.db.Begin()
	if err != nil {
		return err
	}
	for _, artifact := range artifacts {
		if err := w.writeRow(tx, artifact); err != nil {
			tx.Rollback() //nolint:errcheck
			return err
		}
	}
	return tx.Commit()
}

// Close closes the SQLite writer
func (w *SQLiteWriter) Close() error {
	return w.db.Close()
}

// DB returns the underlying database for direct queries
func (w *SQLiteWriter) DB() *sql.DB {
	return w.db
}
