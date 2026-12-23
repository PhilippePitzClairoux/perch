package timeline

import (
	"database/sql"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	dnsStatus  = `json_extract(CAST(raw AS TEXT), '$.raw.status')`
	dnsAnswers = `json_extract(CAST(raw AS TEXT), '$.raw.answers')`
	dnsAskedBy = `json_extract(CAST(raw AS TEXT), '$.raw.asked_by')`
	dnsQuery   = `json_extract(CAST(raw AS TEXT), '$.raw.query')`
	dnsProgram = `coalesce(json_extract(CAST(raw AS TEXT), '$.raw.program'), comm)`
	dnsRepeats = `coalesce(json_extract(CAST(raw AS TEXT), '$.raw.repeats'), 0)`
)

// dnsColumns and dnsNameColumns are the columns of the two views by which they
// can be sorted, as SQL.
var dnsColumns = map[string]string{
	"program": dnsProgram + ` COLLATE NOCASE`,
	"pid":     `nullif(pid, 0)`,
	"type":    `json_extract(CAST(raw AS TEXT), '$.raw.record_type')`,
	"name":    dnsQuery,
	"answer":  `json_extract(CAST(raw AS TEXT), '$.raw.answers[0].data')`,
	"server":  `nullif(json_extract(CAST(raw AS TEXT), '$.raw.server'), '')`,
	"took":    `nullif(json_extract(CAST(raw AS TEXT), '$.raw.duration_ms'), 0)`,
}

var dnsNameColumns = map[string]string{
	"name": "name", "lookups": "lookups", "failed": "failed", "programs": "programs COLLATE NOCASE", "first": "first", "last": "last",
}

// DNSName sums up the lookups of one name.
type DNSName struct {
	Name     string    `json:"name"`
	Lookups  int64     `json:"lookups"`
	Failed   int64     `json:"failed"`
	Programs []string  `json:"programs"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

// maxDNSNames bounds the names listed at once.
const maxDNSNames = 1000

// dnsNames groups the DNS lookups in the live database by name, in the order
// f.order.
func (s *Store) dnsNames(f Filter) ([]DNSName, error) {
	out := []DNSName{}
	if s == nil || s.log == nil {
		return out, nil
	}
	where, args := f.where()
	err := s.log.Rows(func(r *sql.Rows) error {
		var n DNSName
		var first, last int64
		var programs sql.NullString
		if err := r.Scan(&n.Name, &n.Lookups, &n.Failed, &programs, &first, &last); err != nil {
			return err
		}
		n.Programs = strings.Split(programs.String, ",")
		slices.Sort(n.Programs)
		n.First, n.Last = time.Unix(0, first), time.Unix(0, last)
		out = append(out, n)
		return nil
	}, `SELECT coalesce(`+dnsQuery+`, '') AS name, sum(1 + `+dnsRepeats+`) AS lookups, sum(`+dnsStatus+` <> 'NOERROR') AS failed,
			group_concat(DISTINCT `+dnsProgram+`) AS programs, min(ts) AS first, max(ts) AS last
		FROM events WHERE `+where+` GROUP BY 1 ORDER BY `+f.order+`, last DESC LIMIT ?`, append(args, maxDNSNames+1)...)
	return out, err
}

// handleDNS lists what programs looked up in DNS: every lookup, or with
// view=names a line for each name.
func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := filterFromQuery(q, 200)
	f.Kinds, f.Types, f.MinSeverity = []string{KindEvent}, []string{"dns"}, ""
	switch q.Get("result") {
	case "answered":
		f.conds = append(f.conds, dnsAnswers+" IS NOT NULL")
	case "failed":
		f.conds = append(f.conds, dnsStatus+" <> 'NOERROR'")
	}
	if q.Get("relayed") != "1" { // counted for the program that asked
		f.conds = append(f.conds, dnsAskedBy+" IS NULL")
	}
	asc := q.Get("order") == "asc"
	if q.Get("view") != "names" {
		if expr, ok := dnsColumns[q.Get("sort")]; ok {
			f.order = sqlOrder(expr, asc)
		}
		f.Asc = asc
		res := s.store.Query(f)
		writeJSON(w, map[string]any{"enabled": s.opt.DNS, "matched": res.Matched, "more": res.More, "records": res.Records})
		return
	}
	expr, ok := dnsNameColumns[q.Get("sort")]
	if !ok {
		expr = "last"
	}
	f.order = sqlOrder(expr, asc)
	names, err := s.store.dnsNames(f)
	if err != nil {
		slog.Warn("timeline: DNS names", "err", err)
		http.Error(w, "the database query failed", http.StatusInternalServerError)
		return
	}
	more := len(names) > maxDNSNames
	writeJSON(w, map[string]any{"enabled": s.opt.DNS, "more": more, "names": names[:min(len(names), maxDNSNames)]})
}
