package report

import (
	"database/sql"
	"fmt"
	"path"
	"strings"
)

// Neither list below is capped, unlike the generic per-type sections.
//
// A cap was tried and was wrong here. The keyword table is ordered by tool
// name, so a 200-row cut was alphabetical: on the test Mac it kept 156 rows
// of "onyx" substring noise and dropped every one of Tunnelblick's 118 --
// the only one of these tools actually installed on that machine. The table
// also tells the reader "걸린 것은 거르지 않고 전부 싣습니다", which a cap
// made untrue. 511 rows is a quarter of a megabyte; the honesty is worth it.

// SpotlightVolume is one volume's indexing state as mdutil reported it.
type SpotlightVolume struct {
	Volume string
	State  string // 활성 / 비활성 / 확인 불가
	Raw    string // mdutil's own line, kept verbatim
	Off    bool   // drives the warning colour
}

// SpotlightFileGroup is one kind of file in the collected index store.
type SpotlightFileGroup struct {
	Kind  string // Cache 평문 (.txt), 인덱스 본체, …
	Count int
	Size  string
	Note  string
}

// SpotlightInfo is the Spotlight tab.
//
// Three separate things share the tab because an examiner asking about
// Spotlight wants all three at once: whether the index is still running,
// what of it was captured, and what is readable from here. The third matters
// most and is the easiest to get wrong -- the store is collected in full but
// its contents are not searchable from this report, and a tab that showed
// 53,095 rows without saying so would read as "searched and found nothing".
type SpotlightInfo struct {
	Headline []string
	Volumes  []SpotlightVolume
	Groups   []SpotlightFileGroup
	Files    int
	Size     string
	Apps     []SpotlightApp
	AppCount int
	Matches  []SpotlightMatch
	MatchN   int
	Scanned  int
	Query    string
}

// SpotlightMatch is one anti-forensic keyword found in the collected text
// cache. Tool is the tool the keyword belongs to, not a claim that the tool
// ran -- the cache has no provenance, so Context is what an examiner reads
// to decide what the text actually is.
type SpotlightMatch struct {
	Keyword string
	Tool    string
	Count   int
	Name    string // the Cache file, named by a number
	Context string
}

// SpotlightApp is one application Spotlight has indexed for search.
type SpotlightApp struct {
	Name     string
	BundleID string
}

func buildSpotlight(db *sql.DB) *SpotlightInfo {
	s := &SpotlightInfo{}

	// --- 볼륨별 인덱싱 상태 ---
	if rows, err := db.Query(
		`SELECT volume, determined, enabled, raw FROM spotlight_index_status ORDER BY volume`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var vol, raw sql.NullString
			var det, en sql.NullInt64
			if rows.Scan(&vol, &det, &en, &raw) != nil {
				continue
			}
			v := SpotlightVolume{Volume: vol.String, Raw: raw.String, State: "확인 불가"}
			if det.Int64 != 0 {
				if en.Int64 != 0 {
					v.State = "활성"
				} else {
					v.State, v.Off = "비활성", true
				}
			}
			s.Volumes = append(s.Volumes, v)
		}
	}

	// --- 수집된 저장소 ---
	// Cache holds the extracted plain text; everything else is the index
	// proper. Split because only the first is human-readable, and the tab
	// has to be clear that even that is not searchable from here.
	var cacheN, otherN int
	var cacheB, otherB float64
	if rows, err := db.Query(`SELECT path, name, size FROM spotlight_store_file`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var p, n sql.NullString
			var sz sql.NullFloat64
			if rows.Scan(&p, &n, &sz) != nil {
				continue
			}
			if strings.HasSuffix(strings.ToLower(n.String), ".txt") &&
				strings.Contains(p.String, "/Cache/") {
				cacheN++
				cacheB += sz.Float64
			} else {
				otherN++
				otherB += sz.Float64
			}
		}
	}
	s.Files = cacheN + otherN
	s.Size = humanBytes(cacheB + otherB)
	if cacheN > 0 {
		s.Groups = append(s.Groups, SpotlightFileGroup{
			Kind: "Cache 평문 (.txt)", Count: cacheN, Size: humanBytes(cacheB),
			Note: "인덱싱 과정에서 추출된 텍스트. 원본은 수집물에 보존돼 있으나 이 보고서에서는 내용 검색이 되지 않습니다",
		})
	}
	if otherN > 0 {
		s.Groups = append(s.Groups, SpotlightFileGroup{
			Kind: "인덱스 본체", Count: otherN, Size: humanBytes(otherB),
			Note: "store.db, 역색인 등. 비공개 형식이라 해석하지 않고 원본만 보존합니다",
		})
	}

	// --- 인덱싱된 앱 ---
	if rows, err := db.Query(
		`SELECT display_name, bundle_id FROM spotlight_indexed_app ORDER BY display_name`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var n, b sql.NullString
			if rows.Scan(&n, &b) != nil {
				continue
			}
			s.AppCount++
			s.Apps = append(s.Apps, SpotlightApp{Name: n.String, BundleID: b.String})
		}
	}

	// --- 캐시 본문에서 걸린 키워드 ---
	if rows, err := db.Query(
		`SELECT keyword, tool, match_count, name, context FROM spotlight_cache_match
		 ORDER BY tool, keyword, match_count DESC`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kw, tool, name, ctx sql.NullString
			var n sql.NullInt64
			if rows.Scan(&kw, &tool, &n, &name, &ctx) != nil {
				continue
			}
			s.MatchN++
			s.Matches = append(s.Matches, SpotlightMatch{
				Keyword: kw.String, Tool: tool.String, Count: int(n.Int64),
				Name: name.String, Context: ctx.String,
			})
		}
	}
	if r := db.QueryRow(
		`SELECT files_scanned FROM parse_summary WHERE parser = 'spotlight_cache' LIMIT 1`); r != nil {
		var n sql.NullInt64
		if r.Scan(&n) == nil {
			s.Scanned = int(n.Int64)
		}
	}

	if len(s.Volumes) == 0 && s.Files == 0 && s.AppCount == 0 {
		return nil
	}

	s.Headline = spotlightHeadline(s)
	s.Query = "SELECT path, size, mod_time FROM spotlight_store_file ORDER BY size DESC;"
	return s
}

// spotlightHeadline states the facts an examiner needs before reading the
// tables, including the one that is an absence rather than a finding.
func spotlightHeadline(s *SpotlightInfo) []string {
	var out []string

	// Split by where the volume is mounted. Indexing being off on a system
	// volume is a state someone put it in; off on something under /Volumes
	// is usually just macOS not indexing a mounted image or external disk.
	// Reporting both the same way would turn ordinary behaviour into a
	// finding -- on the test Mac the only disabled volume was a mounted
	// Permanent Eraser installer image.
	var offSystem, offMounted []string
	for _, v := range s.Volumes {
		if !v.Off {
			continue
		}
		if strings.HasPrefix(v.Volume, "/Volumes/") {
			offMounted = append(offMounted, path.Base(v.Volume))
		} else {
			offSystem = append(offSystem, v.Volume)
		}
	}
	switch {
	case len(offSystem) > 0:
		out = append(out, fmt.Sprintf(
			"시스템 볼륨 %s 에서 인덱싱이 꺼져 있습니다. 인덱싱이 꺼진 동안의 파일 흔적은 인덱스에 남지 않습니다.",
			strings.Join(offSystem, ", ")))
	case len(s.Volumes) > 0 && len(offMounted) == 0:
		out = append(out, fmt.Sprintf("볼륨 %d개 모두 인덱싱이 켜져 있습니다.", len(s.Volumes)))
	}
	if len(offMounted) > 0 {
		out = append(out, fmt.Sprintf(
			"마운트된 볼륨 %s 은 인덱싱이 꺼져 있습니다. 디스크 이미지나 외장 매체는 기본적으로 색인하지 않으므로, 그 자체로는 조작 정황이 아닙니다.",
			strings.Join(offMounted, ", ")))
	}

	if s.Files > 0 {
		out = append(out, fmt.Sprintf(
			"인덱스 저장소 %s개 파일 %s를 원본 그대로 수집했습니다.", comma(s.Files), s.Size))
		out = append(out, "파일이 삭제돼도 인덱스에서 즉시 제거되지 않는 경우가 있어, 삭제 전 문서의 본문이 캐시에 남아 있을 수 있습니다.")
	}
	if s.MatchN > 0 {
		out = append(out, fmt.Sprintf(
			"캐시 본문 %s개 파일에서 안티포렌식 도구 키워드가 %s건 걸렸습니다. "+
				"캐시 파일은 숫자로만 이름이 붙어 있어 어느 문서에서 추출된 글인지 알 수 없습니다 — "+
				"아래 문맥을 보고 판단하십시오. 도구가 실행됐다는 뜻이 아닙니다.",
			comma(s.Scanned), comma(s.MatchN)))
	}
	return out
}

// comma groups a count with thousands separators.
func comma(n int) string {
	s := fmt.Sprintf("%d", n)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	return b.String()
}
