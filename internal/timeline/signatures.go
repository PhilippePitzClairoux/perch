package timeline

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/investigate"
	"github.com/perch/perch/internal/mitre"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/sigstatus"
)

// RuleHits counts the retained alerts of one rule.
type RuleHits struct {
	Alerts   int64     `json:"alerts"`   // not suppressed by an exclusion
	Excluded int64     `json:"excluded"` // suppressed by an exclusion
	Last     time.Time `json:"last"`
}

// HitCounts are alert counts by rule ID over the records still held: the live
// database, or the in-memory window when there is no database. Archived
// records are not included.
type HitCounts struct {
	Since    time.Time           `json:"since,omitzero"` // oldest record counted
	Database bool                `json:"database"`
	Rules    map[string]RuleHits `json:"rules"`
}

// ClamHit is one ClamAV alert.
type ClamHit struct {
	Time      time.Time `json:"time"`
	Signature string    `json:"signature"`
	Path      string    `json:"path"`
	Excluded  bool      `json:"excluded,omitempty"`
}

const maxClamHits = 20

// HitCounts counts the retained alerts per rule.
func (s *Store) HitCounts() (HitCounts, error) {
	h := HitCounts{Rules: map[string]RuleHits{}}
	if s == nil {
		return h, nil
	}
	if s.log != nil {
		h.Database = true
		res, err := s.log.QuerySQL(`SELECT min(ts) FROM events`, 1)
		if err != nil {
			return h, err
		}
		if len(res.Rows) == 1 {
			if ts, ok := res.Rows[0][0].(int64); ok {
				h.Since = time.Unix(0, ts)
			}
		}
		res, err = s.log.QuerySQL(`SELECT type, sum(excluded = 0), sum(excluded <> 0), max(ts)
			FROM events WHERE kind = 'alert' GROUP BY type`, 100000)
		if err != nil {
			return h, err
		}
		for _, row := range res.Rows {
			id, _ := row[0].(string)
			alerts, _ := row[1].(int64)
			excluded, _ := row[2].(int64)
			last, _ := row[3].(int64)
			h.Rules[id] = RuleHits{alerts, excluded, time.Unix(0, last)}
		}
		return h, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.n {
		r := &s.buf[(s.start+i)%s.max]
		if i == 0 {
			h.Since = r.Time
		}
		if r.Kind != KindAlert {
			continue
		}
		c := h.Rules[r.Type]
		if r.Excluded {
			c.Excluded++
		} else {
			c.Alerts++
		}
		if r.Time.After(c.Last) {
			c.Last = r.Time
		}
		h.Rules[r.Type] = c
	}
	return h, nil
}

// clamHits returns the newest ClamAV alerts.
func (s *Store) clamHits() ([]ClamHit, error) {
	out := []ClamHit{}
	if s == nil {
		return out, nil
	}
	var recs []Record
	if s.log != nil {
		res, err := s.log.QuerySQL(`SELECT raw FROM events WHERE kind = 'alert' AND type = '`+
			scan.MetaClamAV.ID+`' ORDER BY seq DESC`, maxClamHits)
		if err != nil {
			return out, err
		}
		for _, row := range res.Rows {
			var r Record
			if line, ok := row[0].(string); ok && json.Unmarshal([]byte(line), &r) == nil {
				recs = append(recs, r)
			}
		}
	} else {
		recs = s.Query(Filter{Kinds: []string{KindAlert}, Types: []string{scan.MetaClamAV.ID}, Limit: maxClamHits}).Records
	}
	for _, r := range recs {
		var a struct {
			Details struct {
				Signature string `json:"signature"`
				Path      string `json:"path"`
			} `json:"details"`
		}
		json.Unmarshal(r.Raw, &a)
		out = append(out, ClamHit{r.Time, a.Details.Signature, a.Details.Path, r.Excluded})
	}
	return out, nil
}

// handleSignatures reports the loaded detection signatures, their health and
// how often each rule has fired. It is read-only.
func (s *Server) handleSignatures(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp := struct {
		sigstatus.Report
		Hits     HitCounts `json:"hits"`
		ClamHits []ClamHit `json:"clam_hits"`
		// HitsError is set when the counts could not be read, so that the
		// console does not present missing counts as zero.
		HitsError bool `json:"hits_error,omitempty"`
	}{Report: s.opt.Signatures.Report()}
	var err, clamErr error
	resp.Hits, err = s.store.HitCounts()
	resp.ClamHits, clamErr = s.store.clamHits()
	if err != nil || clamErr != nil {
		slog.Warn("timeline: counting rule hits", "err", err, "clamav_err", clamErr)
		resp.HitsError = true
	}
	writeJSON(w, resp)
}

type technique struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// handleRule explains the rule with the given ID. Alerts do not carry the
// description, so this also works for old ones.
func (s *Server) handleRule(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rule, loaded := s.opt.Signatures.Rule(id)
	resp := struct {
		ID          string      `json:"id"`
		Name        string      `json:"name,omitempty"`
		Description string      `json:"description"`
		Why         string      `json:"why,omitempty"`      // for rules written elsewhere
		Harmless    []string    `json:"harmless,omitempty"` // known false positives
		Techniques  []technique `json:"techniques"`
		Investigate []string    `json:"investigate"` // see package investigate
	}{ID: id, Name: rule.Name, Description: strings.TrimSpace(rule.Description), Harmless: rule.Harmless}
	ids := rule.MITRE
	if !loaded { // built in, or gone: what the alert says
		ids = strings.FieldsFunc(r.URL.Query().Get("mitre"), func(c rune) bool { return c == ',' })
	}
	resp.Techniques = []technique{}
	for _, t := range ids {
		known, _ := mitre.Lookup(t)
		resp.Techniques = append(resp.Techniques, technique{t, known.Name})
	}
	if rule.Engine == sigstatus.Sigma || rule.Engine == sigstatus.Yara || resp.Description == "" {
		resp.Why = mitre.Purpose(tactics(rule))
	}
	if resp.Description == "" {
		resp.Description = detect.Describe(id)
	}
	if resp.Description == "" && loaded {
		resp.Description = "The author of this rule did not describe it."
	} else if resp.Description == "" {
		resp.Description = "The rule behind this alert is not loaded any more, so there is no description of it."
	}
	of := rule
	of.MITRE = ids
	resp.Investigate = investigate.Steps(id, ids, tactics(of))
	writeJSON(w, resp)
}

// tactics returns the ATT&CK tactics a rule is tagged with, or else those of
// its techniques.
func tactics(rule sigstatus.Rule) []string {
	var out []string
	for _, t := range rule.Tags {
		if t, ok := strings.CutPrefix(strings.ToLower(t), "attack."); ok && mitre.Purpose([]string{t}) != "" {
			out = append(out, t)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, id := range rule.MITRE {
		if t, ok := mitre.Lookup(id); ok {
			out = append(out, t.Tactics...)
		}
	}
	return out
}
