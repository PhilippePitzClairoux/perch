package timeline

import (
	"database/sql"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/store"
)

// This file answers the console's questions from the database.

// countTo is how far matches are counted exactly.
const countTo = 10000

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// where translates all of the filter but Container to SQL.
func (f *Filter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(cond string, vs ...any) {
		conds = append(conds, cond)
		args = append(args, vs...)
	}
	in := func(col string, vs []string) {
		as := make([]any, len(vs))
		for i, v := range vs {
			as[i] = v
		}
		add(col+" IN (?"+strings.Repeat(",?", len(vs)-1)+")", as...)
	}
	if len(f.Kinds) > 0 {
		in("kind", f.Kinds)
	}
	if len(f.Types) > 0 {
		in("type", f.Types)
	}
	if f.MinSeverity != "" {
		var sevs []string
		for s, rank := range sevRank {
			if rank >= sevRank[f.MinSeverity] {
				sevs = append(sevs, s)
			}
		}
		in("severity", sevs)
	}
	if f.NoExcluded {
		add("ifnull(excluded, 0) = 0")
	}
	if f.HasPID {
		add("pid = ?", f.PID)
	}
	if f.Comm != "" {
		add(`comm LIKE ? ESCAPE '\'`, strings.ReplaceAll(likeEscaper.Replace(f.Comm), "*", "%"))
	}
	if f.Device != "" {
		add("json_extract(CAST(raw AS TEXT), '$.device') = ?", f.Device)
	}
	if !f.Since.IsZero() {
		add("ts >= ?", f.Since.UnixNano())
	}
	if !f.Until.IsZero() {
		add("ts <= ?", f.Until.UnixNano())
	}
	if f.Text != "" {
		pat := "%" + likeEscaper.Replace(f.Text) + "%"
		add(textSQL, pat, pat, pat)
	}
	for _, e := range f.exprs {
		cond, as := e.sql()
		add(cond, as...)
	}
	return strings.Join(append(conds, f.conds...), " AND "), args
}

func (f *Filter) query() store.Query {
	q := store.Query{Offset: max(f.Offset, 0), Limit: f.Limit, CountTo: countTo, Archives: f.Archives}
	q.Where, q.Args = f.where()
	q.Order = f.orderBy()
	if f.Container != "" {
		q.Container = func(raw string) bool {
			if f.Container == "host" || raw == "" {
				return f.Container == "host" && raw == ""
			}
			var c event.Containment
			return f.Container == "any" || json.Unmarshal([]byte(raw), &c) == nil && c.Matches(f.Container)
		}
	}
	return q
}

func (s *Store) queryDB(f Filter) Result {
	if f.Limit <= 0 || f.Limit > 2000 {
		f.Limit = 200
	}
	found, err := s.log.Find(f.query())
	if err != nil {
		slog.Warn("timeline: search failed", "err", err)
	}
	return Result{Total: int(s.log.Live()), Matched: found.Matched, More: found.More, Records: decode(found.Raw)}
}

func decode(raws [][]byte) []Record {
	out := make([]Record, 0, len(raws))
	for _, raw := range raws {
		var r Record
		if json.Unmarshal(raw, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// Each calls fn for up to f.Limit matching records, newest first, without
// holding them all in memory. fn returns false to stop.
func (s *Store) Each(f Filter, fn func(*Record) bool) error {
	if s == nil {
		return nil
	}
	const page = 1000
	left := f.Limit
	var before int64
	for left > 0 {
		var recs []Record
		n := min(left, page)
		if s.log != nil {
			q := f.query()
			q.Limit, q.CountTo, q.Before = n, 0, before
			found, err := s.log.Find(q)
			if err != nil {
				return err
			}
			recs, before = decode(found.Raw), found.LastSeq
			if len(found.Raw) < n {
				left = 0
			}
		} else {
			f.Limit = n
			recs = s.Query(f).Records
			if len(recs) < n {
				left = 0
			}
			f.Offset += n
		}
		for i := range recs {
			if !fn(&recs[i]) {
				return nil
			}
		}
		if s.log != nil {
			f.Offset = 0 // before continues from here
		}
		left -= n
	}
	return nil
}

func (s *Store) statsDB() Stats {
	st := Stats{Kinds: map[string]uint64{}, Severities: map[string]uint64{}, Archives: s.log.Archives()}
	types := map[string]uint64{}
	for g, c := range s.log.Counts() {
		n := uint64(c)
		st.Total += int(c)
		st.Kinds[g.Kind] += n
		types[g.Type] += n
		if g.Kind == KindAlert && g.Severity != "" {
			st.Severities[g.Severity] += n
		}
	}
	st.Types = sortTypes(types)
	if st.Total > 0 {
		o, n := s.span()
		st.Oldest, st.Newest = &o, &n
	}
	seen := map[string]int{} // ID to index
	err := s.log.Rows(func(r *sql.Rows) error {
		var raw string
		var last int64
		var ct event.Containment
		if err := r.Scan(&raw, &last); err != nil {
			return err
		}
		if json.Unmarshal([]byte(raw), &ct) != nil || ct.ID == "" {
			return nil
		}
		if i, ok := seen[ct.ID]; !ok {
			seen[ct.ID] = len(st.Containers)
			st.Containers = append(st.Containers, ct)
		} else if st.Containers[i].Name == "" {
			st.Containers[i] = ct
		}
		return nil
	}, `SELECT container, max(seq) FROM events WHERE container <> '' GROUP BY container ORDER BY 2 DESC LIMIT 200`)
	if err != nil {
		slog.Warn("timeline: counting failed", "err", err)
	}
	return st
}

// span returns the times of the oldest and newest record.
func (s *Store) span() (oldest, newest time.Time) {
	s.log.Rows(func(r *sql.Rows) error {
		var lo, hi sql.NullInt64
		err := r.Scan(&lo, &hi)
		if err == nil && lo.Valid && hi.Valid {
			oldest, newest = time.Unix(0, lo.Int64), time.Unix(0, hi.Int64)
		}
		return err
	}, `SELECT (SELECT min(ts) FROM events), (SELECT max(ts) FROM events)`)
	return
}

func (s *Store) seriesDB(window time.Duration, n int) SeriesResult {
	oldest, newest := s.span()
	if newest.IsZero() {
		newest = time.Now()
		oldest = newest
	}
	res := SeriesResult{End: newest}
	bucket := res.frame(oldest, window, n)
	err := s.log.Rows(func(r *sql.Rows) error {
		var i int
		var b SeriesBucket
		if err := r.Scan(&i, &b.Event, &b.Alert, &b.Response, &b.Exec, &b.Net, &b.Severe); err != nil {
			return err
		}
		b.T = res.Buckets[i].T
		res.Buckets[i] = b
		return nil
	}, `SELECT min((ts - ?) / ?, ?), sum(kind = 'event'), sum(kind = 'alert'), sum(kind = 'response'),
			sum(kind = 'event' AND type = 'exec'), sum(kind = 'event' AND type = 'net'),
			sum(kind = 'alert' AND severity IN ('high', 'critical'))
		FROM events WHERE ts BETWEEN ? AND ? GROUP BY 1`,
		res.Start.UnixNano(), int64(bucket), n-1, res.Start.UnixNano(), res.End.UnixNano())
	if err != nil {
		slog.Warn("timeline: chart query failed", "err", err)
	}
	return res
}

// alertsDB reports the alerts about the processes in started.
func (s *Store) alertsDB(started map[uint32]time.Time, count func(uint32, time.Time)) {
	err := s.log.Rows(func(r *sql.Rows) error {
		var pid uint32
		var ts int64
		if err := r.Scan(&pid, &ts); err != nil {
			return err
		}
		count(pid, time.Unix(0, ts))
		return nil
	}, `SELECT pid, ts FROM events WHERE kind = 'alert' AND pid <> 0`)
	if err != nil {
		slog.Warn("timeline: counting alerts failed", "err", err)
	}
}
