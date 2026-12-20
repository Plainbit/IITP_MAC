package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	_ "github.com/plonxyz/triagectl/internal/sqlitedriver"
)

// reportRoute is where the analyzer's webview reads a finished report from.
// Everything under it comes out of the collection directory of the run that
// produced it.
const reportRoute = "/report/"

// reportServer hands a finished collection's own files to the analyzer's
// webview, so the report can be read in the window that made it instead of
// being found again in Finder.
//
// It serves the whole collection directory rather than report.html alone,
// because the report links into it: a collected media file is written as an
// href relative to report.html's own directory (generator.go's
// mediaFileLink), and serving the single file would turn those into 404s.
// Nothing else is fetched -- sql.js and its wasm are inlined in the page,
// so the DB Explorer works with no requests at all.
//
// root is empty until a run finishes and every request before that is a
// 404. The webview must not be able to read a directory this process was
// never pointed at.
type reportServer struct {
	mu   sync.RWMutex
	root string
}

// serve makes dir readable under reportRoute. Called once a run has
// actually written a report there.
func (s *reportServer) serve(dir string) {
	s.mu.Lock()
	s.root = dir
	s.mu.Unlock()
}

// ServeHTTP is the AssetServer's fallback handler: Wails calls it for every
// GET the embedded frontend does not have.
//
// The lock is not theoretical. The asset server answers the webview on its
// own goroutine while GenerateReport runs on the one Wails bound the call
// to, and that is exactly when root changes.
func (s *reportServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	root := s.root
	s.mu.RUnlock()

	if root == "" {
		http.NotFound(w, r)
		return
	}
	// Re-running the analyzer on the same directory rewrites report.html in
	// place, so a cached copy would show the previous analysis under the
	// new one's banner.
	w.Header().Set("Cache-Control", "no-store")

	if r.URL.Path == queryRoute {
		s.query(w, r, root)
		return
	}
	// http.Dir resolves every name through path.Clean("/"+name), so "../"
	// in a URL cannot reach outside root.
	http.StripPrefix(reportRoute, http.FileServer(http.Dir(root))).ServeHTTP(w, r)
}

// queryRoute runs SQL against the collection's own artifacts.db and hands
// back rows. The report reaches it as "query", relative to its own URL.
//
// It exists because the report's DB Explorer is sql.js, which loads the
// whole database into WASM32 memory and therefore refuses anything over
// 3GB -- and a real collection's artifacts.db is past that: the
// 2026-11-09 one is 5.1GB, so in the browser the Explorer could not open
// the database the report was generated from. Inside the analyzer there is
// no reason to copy the file anywhere; the process is already sitting next
// to it with a SQLite driver linked in.
//
// The report still works as a file on its own. It asks for this endpoint
// once and falls back to sql.js when nothing answers, so a report opened
// in a browser, mailed, or archived behaves exactly as before.
const queryRoute = reportRoute + "query"

// queryRowLimit caps what one request will return. The Explorer pages at
// 100 rows, but the SQL box takes anything, and "SELECT * FROM fs_event"
// is three million rows on a normal collection. Truncation is reported
// rather than silent.
const queryRowLimit = 5000

type queryRequest struct {
	SQL  string        `json:"sql"`
	Args []interface{} `json:"args"`
}

type queryResponse struct {
	Columns   []string        `json:"columns"`
	Rows      [][]interface{} `json:"rows"`
	Truncated bool            `json:"truncated"`
	ElapsedMS int64           `json:"elapsed_ms"`
	Error     string          `json:"error,omitempty"`
}

// query answers one SQL request. A failing statement comes back as 200
// with an error field, not an HTTP error: a typo in the SQL box belongs
// next to the box, and the report uses the status code for something else
// -- whether this endpoint exists at all.
func (s *reportServer) query(w http.ResponseWriter, r *http.Request, root string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req queryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, queryResponse{Error: "요청을 읽지 못했습니다: " + err.Error()})
		return
	}

	start := time.Now()
	// mode=ro is the guard, not a check on the statement text. An examiner
	// may legitimately want EXPLAIN, PRAGMA or a CTE, and matching those
	// against a list of allowed verbs would both block real queries and
	// miss ways round it. SQLite refusing every write is the stronger and
	// simpler promise -- the evidence cannot be edited from the report.
	dsn := "file:" + filepath.ToSlash(filepath.Join(root, "artifacts.db")) + "?mode=ro"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		writeJSON(w, queryResponse{Error: "artifacts.db 를 열지 못했습니다: " + err.Error()})
		return
	}
	defer db.Close()

	rows, err := db.QueryContext(r.Context(), req.SQL, req.Args...)
	if err != nil {
		writeJSON(w, queryResponse{Error: err.Error()})
		return
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		writeJSON(w, queryResponse{Error: err.Error()})
		return
	}

	resp := queryResponse{Columns: cols, Rows: [][]interface{}{}}
	for rows.Next() {
		if len(resp.Rows) >= queryRowLimit {
			resp.Truncated = true
			break
		}
		vals := make([]interface{}, len(cols))
		ptrs := make([]interface{}, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			resp.Error = "행을 읽다 중단했습니다 -- 결과가 일부입니다: " + err.Error()
			break
		}
		for i := range vals {
			vals[i] = cell(vals[i])
		}
		resp.Rows = append(resp.Rows, vals)
	}
	if err := rows.Err(); err != nil && resp.Error == "" {
		resp.Error = "행을 읽다 중단했습니다 -- 결과가 일부입니다: " + err.Error()
	}
	resp.ElapsedMS = time.Since(start).Milliseconds()
	writeJSON(w, resp)
}

// cell turns one scanned value into something JSON can carry.
//
// go-sqlite3 hands back []byte for both TEXT and BLOB. Text is returned as
// text; a BLOB is described rather than transmitted, because the columns
// that hold one here are thumbnails, csreq blobs and bookmark data -- tens
// of megabytes an examiner cannot read in a table cell either way, and the
// original is in artifacts.db for anyone who wants the bytes.
func cell(v interface{}) interface{} {
	b, ok := v.([]byte)
	if !ok {
		return v
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return fmt.Sprintf("<BLOB %d bytes>", len(b))
}

func writeJSON(w http.ResponseWriter, v queryResponse) {
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}
