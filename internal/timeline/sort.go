package timeline

import (
	"cmp"
	"slices"
	"strings"
)

// sortColumns are the columns of the Timeline by which it can be sorted, as
// SQL. Empty values are NULL, which goes last in either direction.
var sortColumns = map[string]string{
	"kind":     `kind`,
	"severity": `CASE severity WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2 WHEN 'high' THEN 3 WHEN 'critical' THEN 4 END`,
	"type":     `type COLLATE NOCASE`,
	"pid":      `nullif(pid, 0)`,
	"comm":     `nullif(comm, '') COLLATE NOCASE`,
	"summary":  `summary COLLATE NOCASE`,
}

func sqlOrder(expr string, asc bool) string {
	if asc {
		return expr + " ASC NULLS LAST"
	}
	return expr + " DESC NULLS LAST"
}

// orderBy is the SQL for the order of f, "" for newest first.
func (f *Filter) orderBy() string {
	switch expr := sortColumns[f.Sort]; {
	case f.order != "":
		return f.order
	case expr != "":
		return sqlOrder(expr, f.Asc)
	case f.Asc:
		return "seq ASC"
	}
	return ""
}

// compareRecords is the counterpart of sortColumns for the records in memory.
func compareRecords(key string, a, b *Record, asc bool) int {
	text := func(x, y string) int {
		if x == "" || y == "" { // last in either direction
			c := cmp.Compare(y, x)
			if !asc {
				c = -c
			}
			return c
		}
		return cmp.Compare(strings.ToLower(x), strings.ToLower(y))
	}
	c := 0
	switch key {
	case "kind":
		c = text(a.Kind, b.Kind)
	case "severity":
		if a.Severity == "" || b.Severity == "" {
			c = text(a.Severity, b.Severity)
		} else {
			c = cmp.Compare(sevRank[a.Severity], sevRank[b.Severity])
		}
	case "type":
		c = text(a.Type, b.Type)
	case "pid":
		c = cmp.Compare(a.PID, b.PID)
		if asc && c != 0 && (a.PID == 0 || b.PID == 0) {
			c = -c
		}
	case "comm":
		c = text(a.Comm, b.Comm)
	case "summary":
		c = text(a.Summary, b.Summary)
	default:
		c = cmp.Compare(a.Seq, b.Seq)
	}
	if !asc {
		c = -c
	}
	return cmp.Or(c, cmp.Compare(b.Seq, a.Seq))
}

// querySorted is Query in another order, without a database. s.mu is held.
func (s *Store) querySorted(f Filter, limit int) Result {
	var hits []*Record
	for i := range s.n {
		if r := &s.buf[(s.start+i)%s.max]; f.match(r) {
			hits = append(hits, r)
		}
	}
	slices.SortFunc(hits, func(a, b *Record) int { return compareRecords(f.Sort, a, b, f.Asc) })
	res := Result{Total: s.n, Matched: len(hits)}
	from := min(max(f.Offset, 0), len(hits))
	for _, r := range hits[from:min(from+limit, len(hits))] {
		cp := *r
		cp.search = ""
		res.Records = append(res.Records, cp)
	}
	return res
}

// matchStar reports whether s matches pat, in which * stands for anything.
func matchStar(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := len(parts) - 1
	for _, p := range parts[1:last] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[last])
}
