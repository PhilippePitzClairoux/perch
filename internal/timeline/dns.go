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

// dnsNames groups the DNS lookups in the live database by name, latest first.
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
	}, `SELECT coalesce(`+dnsQuery+`, ''), sum(1 + `+dnsRepeats+`), sum(`+dnsStatus+` <> 'NOERROR'), group_concat(DISTINCT `+dnsProgram+`), min(ts), max(ts)
		FROM events WHERE `+where+` GROUP BY 1 ORDER BY max(ts) DESC LIMIT ?`, append(args, maxDNSNames+1)...)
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
	if q.Get("view") != "names" {
		res := s.store.Query(f)
		writeJSON(w, map[string]any{"enabled": s.opt.DNS, "matched": res.Matched, "more": res.More, "records": res.Records})
		return
	}
	names, err := s.store.dnsNames(f)
	if err != nil {
		slog.Warn("timeline: DNS names", "err", err)
		http.Error(w, "the database query failed", http.StatusInternalServerError)
		return
	}
	more := len(names) > maxDNSNames
	writeJSON(w, map[string]any{"enabled": s.opt.DNS, "more": more, "names": names[:min(len(names), maxDNSNames)]})
}
