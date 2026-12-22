package timeline

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/perch/perch/internal/store"
)

// QuerySQL runs a read-only SQL query against the embedded database (events plus
// the inventory snapshot tables). It requires the database-backed store.
func (s *Store) QuerySQL(q string, max int) (*store.QueryResult, error) {
	if s == nil || s.log == nil {
		return nil, fmt.Errorf("SQL querying requires the database store (run the monitor with -timeline-dir)")
	}
	return s.log.QuerySQL(q, max)
}

// ReplaceTable atomically replaces a snapshot table in the embedded database.
func (s *Store) ReplaceTable(name string, cols []store.Col, rows [][]any) error {
	if s == nil || s.log == nil {
		return nil
	}
	return s.log.ReplaceTable(name, cols, rows)
}

const queryTablesTTL = 5 * time.Second

// cols builds a column list from name,type pairs.
func cols(pairs ...string) []store.Col {
	out := make([]store.Col, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, store.Col{Name: pairs[i], Type: pairs[i+1]})
	}
	return out
}

func tstr(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// syncQueryTables mirrors the current inventory snapshots (packages, images,
// hosts, vulnerabilities, browser visits) into SQLite tables so the SQL console
// can query them alongside events. It uses whatever is already cached — it never
// forces an expensive re-inventory — and is throttled so repeated queries do not
// thrash the writer. Events are already live in the database.
func (s *Server) syncQueryTables() {
	s.queryTablesMu.Lock()
	if !s.queryTablesAt.IsZero() && time.Since(s.queryTablesAt) < queryTablesTTL {
		s.queryTablesMu.Unlock()
		return
	}
	s.queryTablesAt = time.Now()
	s.queryTablesMu.Unlock()

	// packages + images
	s.depsMu.Lock()
	inv := s.depsCache
	s.depsMu.Unlock()
	pkgRows := make([][]any, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		pkgRows = append(pkgRows, []any{p.Name, p.Version, p.Arch, p.Manager, p.Source})
	}
	s.store.ReplaceTable("packages", cols(
		"name", "TEXT", "version", "TEXT", "arch", "TEXT", "manager", "TEXT", "source", "TEXT",
	), pkgRows)

	imgRows := make([][]any, 0, len(inv.Images))
	for _, im := range inv.Images {
		imgRows = append(imgRows, []any{im.Runtime, im.Namespace, im.Repository, im.Tag, im.ID, im.Digest, im.Size, int64(im.Containers), tstr(im.Created)})
	}
	s.store.ReplaceTable("images", cols(
		"runtime", "TEXT", "namespace", "TEXT", "repository", "TEXT", "tag", "TEXT", "id", "TEXT",
		"digest", "TEXT", "size", "INTEGER", "containers", "INTEGER", "created", "TEXT",
	), imgRows)

	// hosts
	if s.opt.Net != nil {
		snap := s.opt.Net.Snapshot()
		hostRows := make([][]any, 0, len(snap))
		for _, h := range snap {
			ports := intsToText(h.Ports)
			protos := strsToText(h.Protos)
			hostRows = append(hostRows, []any{h.IP, h.Hostname, boolInt(h.Foreign), boolInt(h.Private), int64(h.Count), ports, protos, tstr(h.First), tstr(h.Last)})
		}
		s.store.ReplaceTable("hosts", cols(
			"ip", "TEXT", "hostname", "TEXT", "foreign", "INTEGER", "private", "INTEGER",
			"count", "INTEGER", "ports", "TEXT", "protos", "TEXT", "first", "TEXT", "last", "TEXT",
		), hostRows)
	}

	// vulns
	s.vulnMu.Lock()
	rep := s.vulnRep
	s.vulnMu.Unlock()
	var vulnRows [][]any
	if rep != nil {
		for _, t := range rep.Targets {
			for _, v := range t.Vulns {
				vulnRows = append(vulnRows, []any{v.ID, v.Severity, v.Pkg, v.Installed, v.Fixed, v.Title, v.URL, v.Target, t.Kind})
			}
		}
	}
	s.store.ReplaceTable("vulns", cols(
		"id", "TEXT", "severity", "TEXT", "pkg", "TEXT", "installed", "TEXT", "fixed", "TEXT",
		"title", "TEXT", "url", "TEXT", "target", "TEXT", "kind", "TEXT",
	), vulnRows)

	// browser
	if s.opt.BrowserTrack {
		s.browserMu.Lock()
		brep := s.browserRep
		s.browserMu.Unlock()
		brRows := make([][]any, 0, len(brep.Visits))
		for _, v := range brep.Visits {
			brRows = append(brRows, []any{v.URL, v.Title, v.Host, int64(v.VisitCount), tstr(v.LastVisit), v.Browser, v.Profile, v.User})
		}
		s.store.ReplaceTable("browser", cols(
			"url", "TEXT", "title", "TEXT", "host", "TEXT", "visit_count", "INTEGER",
			"last_visit", "TEXT", "browser", "TEXT", "profile", "TEXT", "user", "TEXT",
		), brRows)
	}
}

// handleQuery runs a read-only SQL query and returns columns + rows. A query
// error is reported in the body (HTTP 200) so the console can display it.
func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	var q string
	max := 1000
	switch r.Method {
	case http.MethodGet:
		q = r.URL.Query().Get("q")
		max = atoiDefault(r.URL.Query().Get("max"), 1000)
	case http.MethodPost:
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var req struct {
			SQL string `json:"sql"`
			Max int    `json:"max"`
		}
		if json.Unmarshal(body, &req) == nil && req.SQL != "" {
			q, max = req.SQL, req.Max
		} else {
			q = string(body) // tolerate a raw SQL body
		}
		if max <= 0 {
			max = 1000
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if q == "" {
		writeJSON(w, map[string]any{"error": "empty query"})
		return
	}
	s.syncQueryTables()
	res, err := s.store.QuerySQL(q, max)
	if err != nil {
		writeJSON(w, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, res)
}

func intsToText(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, " ")
}

func strsToText(xs []string) string { return strings.Join(xs, " ") }

// loadVulnHist / saveVulnHist persist the vulnerability-count time series as a
// gzip JSON doc. They live here (package scope) so the store package is not
// shadowed by NewServer's `store` parameter.
func loadVulnHist(path string) ([]vulnHistPoint, bool) {
	var h []vulnHistPoint
	ok, _ := store.ReadJSONGz(path, &h)
	return h, ok && len(h) > 0
}

func saveVulnHist(path string, h []vulnHistPoint) error {
	return store.WriteJSONGz(path, h, 0)
}
