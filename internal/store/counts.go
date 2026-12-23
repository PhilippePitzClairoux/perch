package store

import (
	"database/sql"
	"encoding/json"
	"maps"
)

// Group is what live records are counted by.
type Group struct{ Kind, Severity, Type string }

// savedCounts is kept in the meta table while the log is closed.
type savedCounts struct {
	Seq    int64 // the newest record counted
	Groups []Group
	N      []int64
}

// loadCounts restores the counts of a cleanly closed log, or counts all.
func (l *Log) loadCounts() error {
	l.counts = map[Group]int64{}
	var last sql.NullInt64
	if err := l.db.QueryRow(`SELECT max(seq) FROM events`).Scan(&last); err != nil {
		return err
	}
	var raw string
	var c savedCounts
	if l.db.QueryRow(`SELECT v FROM meta WHERE k = 'counts'`).Scan(&raw) == nil {
		// They are wrong as soon as anything is written.
		if _, err := l.db.Exec(`DELETE FROM meta WHERE k = 'counts'`); err != nil {
			return err
		}
		if json.Unmarshal([]byte(raw), &c) == nil && c.Seq == last.Int64 && len(c.N) == len(c.Groups) {
			for i, g := range c.Groups {
				l.counts[g] = c.N[i]
			}
			return nil
		}
	}
	var err error
	l.counts, err = countWhere(l.db, "1")
	return err
}

func (l *Log) saveCounts() {
	var c savedCounts
	var last sql.NullInt64
	l.db.QueryRow(`SELECT max(seq) FROM events`).Scan(&last)
	c.Seq = last.Int64
	for g, n := range l.counts {
		c.Groups, c.N = append(c.Groups, g), append(c.N, n)
	}
	if b, err := json.Marshal(c); err == nil {
		l.setMeta("counts", string(b))
	}
}

func countWhere(db *sql.DB, pred string, args ...any) (map[Group]int64, error) {
	m := map[Group]int64{}
	err := eachRow(db, func(r *sql.Rows) error {
		var k, s, t sql.NullString
		var n int64
		err := r.Scan(&k, &s, &t, &n)
		m[Group{k.String, s.String, t.String}] += n
		return err
	}, `SELECT kind, severity, type, count(*) FROM events WHERE `+pred+` GROUP BY 1, 2, 3`, args...)
	return m, err
}

// Counts returns the number of live records of each group.
func (l *Log) Counts() map[Group]int64 {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flushLocked()
	return maps.Clone(l.counts)
}

// Live returns how many records the live database holds.
func (l *Log) Live() (n int64) {
	for _, c := range l.Counts() {
		n += c
	}
	return n
}
