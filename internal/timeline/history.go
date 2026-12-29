package timeline

import (
	"encoding/json"
	"net/netip"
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
				Type     string     `json:"type"`
				Filename string     `json:"filename"`
				Path     string     `json:"path"`
				Path2    string     `json:"path2"`
				Op       string     `json:"op"`
				Modify   bool       `json:"modify"`
				Flags    int32      `json:"flags"`
				Query    string     `json:"query"`
				Dir      string     `json:"dir"`
				Dst      netip.Addr `json:"dst"`
				DstPort  uint16     `json:"dst_port"`
			} `json:"event"`
		}
		json.Unmarshal(r.Raw, &raw)
		sev, _ := detect.ParseSeverity(r.Severity)
		var ev event.Event
		switch e := raw.Event; e.Type {
		case "exec":
			ev = &event.Exec{Filename: e.Filename}
		case "file":
			ev = &event.File{Path: e.Path, Path2: e.Path2, Op: e.Op, Modify: e.Modify, Flags: e.Flags}
		case "dns":
			ev = &event.DNS{Query: e.Query}
		case "syscall":
			ev = &event.Syscall{}
		case "security":
			ev = &event.Security{}
		case "net":
			n := &event.Net{Dst: e.Dst, DstPort: e.DstPort}
			for _, d := range []event.NetDir{event.NetConnect, event.NetAccept, event.NetListen} {
				if d.String() == e.Dir {
					n.Dir = d
				}
			}
			ev = n
		}
		out = append(out, &detect.Alert{Time: r.Time, Rule: detect.Meta{ID: r.Type, Name: raw.Rule.Name, MITRE: r.MITRE}, Severity: sev,
			Message: r.Summary, PID: r.PID, PPID: r.PPID, UID: r.UID, Comm: r.Comm, Exe: raw.Exe, AncestryInfo: raw.AncestryInfo,
			Details: raw.Details, Event: ev, Container: r.Container, Excluded: r.Excluded})
		return true
	})
	slices.SortStableFunc(out, func(a, b *detect.Alert) int { return a.Time.Compare(b.Time) })
	for _, a := range out {
		fn(a)
	}
	return err
}
