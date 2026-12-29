package timeline

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

// AlertHistory calls fn for the newest alerts in the database that were not
// excluded, up to max, the oldest first. since is when the timeline begins. Only
// what tells programs and rules apart is filled in.
func (s *Store) AlertHistory(max int, fn func(a *detect.Alert, since time.Time)) error {
	if s == nil || s.log == nil {
		return nil
	}
	first, err := s.log.QuerySQL(`SELECT ts FROM events ORDER BY seq`, 1)
	if err != nil || len(first.Rows) == 0 {
		return err
	}
	ts, _ := first.Rows[0][0].(int64)
	since := time.Unix(0, ts)
	res, err := s.log.QuerySQL(`SELECT ts, type, severity, pid, comm,
		json_extract(CAST(raw AS TEXT), '$.raw.exe'), json_extract(CAST(raw AS TEXT), '$.container.image'),
		json_extract(CAST(raw AS TEXT), '$.raw.ancestry_info')
		FROM events WHERE kind = 'alert' AND ifnull(excluded, 0) = 0 AND severity != 'info' ORDER BY seq DESC`, max)
	if err != nil {
		return err
	}
	for i := len(res.Rows) - 1; i >= 0; i-- {
		row := res.Rows[i]
		text := func(i int) string { s, _ := row[i].(string); return s }
		at, _ := row[0].(int64)
		pid, _ := row[3].(int64)
		sev, _ := detect.ParseSeverity(text(2))
		a := &detect.Alert{Time: time.Unix(0, at), Rule: detect.Meta{ID: text(1)}, Severity: sev, PID: uint32(pid), Comm: text(4), Exe: text(5)}
		if image := text(6); image != "" {
			a.Container = &event.Containment{Image: image}
		}
		json.Unmarshal([]byte(text(7)), &a.AncestryInfo)
		fn(a, since)
	}
	return nil
}

// RecentAlerts calls fn with the alerts since then, oldest first, as far as
// needed to combine them into incidents. It reads at most max of them.
func (s *Store) RecentAlerts(since time.Time, max int, fn func(*detect.Alert)) error {
	if s == nil || s.log == nil {
		return nil
	}
	var out []*detect.Alert
	err := s.Each(Filter{Kinds: []string{KindAlert}, Since: since, Limit: max}, func(r *Record) bool {
		var raw struct {
			Rule struct {
				Name string `json:"name"`
			} `json:"rule"`
			Exe          string            `json:"exe"`
			AncestryInfo []detect.ProcInfo `json:"ancestry_info"`
			Details      map[string]any    `json:"details"`
			Event        struct {
				Filename string `json:"filename"`
			} `json:"event"`
		}
		json.Unmarshal(r.Raw, &raw)
		sev, _ := detect.ParseSeverity(r.Severity)
		if _, ok := raw.Details["path"]; !ok && raw.Event.Filename != "" {
			raw.Details = map[string]any{"path": raw.Event.Filename}
		}
		out = append(out, &detect.Alert{Time: r.Time, Rule: detect.Meta{ID: r.Type, Name: raw.Rule.Name, MITRE: r.MITRE}, Severity: sev,
			Message: r.Summary, PID: r.PID, PPID: r.PPID, UID: r.UID, Comm: r.Comm, Exe: raw.Exe, AncestryInfo: raw.AncestryInfo,
			Details: raw.Details, Container: r.Container, Excluded: r.Excluded})
		return true
	})
	slices.SortStableFunc(out, func(a, b *detect.Alert) int { return a.Time.Compare(b.Time) })
	for _, a := range out {
		fn(a)
	}
	return err
}
