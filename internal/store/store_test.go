package store

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// rec builds a JSON record line carrying a seq, as the timeline stores.
func rec(seq int) []byte {
	b, _ := json.Marshal(map[string]any{"seq": seq, "msg": fmt.Sprintf("record-%d", seq)})
	return b
}

func seqOf(t *testing.T, line []byte) int {
	t.Helper()
	var r struct {
		Seq int `json:"seq"`
	}
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatalf("bad line %q: %v", line, err)
	}
	return r.Seq
}

func mkEvent(seq int, ts time.Time) Event {
	return Event{Seq: uint64(seq), Time: ts, Kind: "event", Type: "T", Severity: "low",
		PID: uint32(seq), Comm: "c", Summary: "s", Raw: rec(seq)}
}

func openTestLog(t *testing.T, cfg LogConfig) *Log {
	t.Helper()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lg, err := db.Log("events", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	return lg
}

func TestLogAppendScanRoundTrip(t *testing.T) {
	lg := openTestLog(t, LogConfig{})
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 100; i++ {
		if err := lg.Append(mkEvent(i, base.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	var got []int
	lg.Scan(false, func(line []byte) bool { got = append(got, seqOf(t, line)); return true })
	if len(got) != 100 || got[0] != 1 || got[99] != 100 {
		t.Fatalf("oldest-first scan wrong: n=%d", len(got))
	}
	got = nil
	lg.Scan(true, func(line []byte) bool { got = append(got, seqOf(t, line)); return true })
	if got[0] != 100 || got[99] != 1 {
		t.Fatalf("newest-first scan wrong: first=%d last=%d", got[0], got[99])
	}
	// early stop after 5
	n := 0
	lg.Scan(true, func([]byte) bool { n++; return n < 5 })
	if n != 5 {
		t.Fatalf("early stop read %d, want 5", n)
	}
}

func TestLogAutoSeq(t *testing.T) {
	lg := openTestLog(t, LogConfig{})
	// Seq==0 auto-assigns; subsequent explicit seq must coexist.
	lg.Append(Event{Time: time.Now(), Kind: "attest", Raw: rec(0)})
	lg.Append(Event{Time: time.Now(), Kind: "attest", Raw: rec(0)})
	var count int
	lg.Scan(false, func([]byte) bool { count++; return true })
	if count != 2 {
		t.Fatalf("auto-seq rows = %d, want 2", count)
	}
}

func TestLogArchiveByAge(t *testing.T) {
	lg := openTestLog(t, LogConfig{MaxAge: time.Hour, Archive: true})
	old := time.Now().Add(-48 * time.Hour)
	for i := 1; i <= 50; i++ {
		lg.Append(mkEvent(i, old.Add(time.Duration(i)*time.Second)))
	}
	// Fresh rows that must survive.
	now := time.Now()
	for i := 51; i <= 60; i++ {
		lg.Append(mkEvent(i, now))
	}
	if err := lg.Rotate(); err != nil {
		t.Fatal(err)
	}
	st := lg.Stats()
	if st.Segments < 1 {
		t.Fatalf("expected at least one archive segment, got %d", st.Segments)
	}
	// Live database must no longer hold the aged rows.
	live := 0
	scanDBLive(t, lg, func(seq int) { live++ })
	if live != 10 {
		t.Fatalf("live rows = %d, want 10 (fresh only)", live)
	}
	// Full scan (live + archives) still sees everything.
	total := 0
	lg.Scan(false, func([]byte) bool { total++; return true })
	if total != 60 {
		t.Fatalf("full scan = %d, want 60", total)
	}
}

func TestLogArchiveDeleteWhenNotArchiving(t *testing.T) {
	lg := openTestLog(t, LogConfig{MaxAge: time.Hour, Archive: false})
	old := time.Now().Add(-48 * time.Hour)
	for i := 1; i <= 20; i++ {
		lg.Append(mkEvent(i, old))
	}
	lg.Rotate()
	total := 0
	lg.Scan(false, func([]byte) bool { total++; return true })
	if total != 0 {
		t.Fatalf("expected aged rows deleted, got %d", total)
	}
	if st := lg.Stats(); st.Segments != 0 {
		t.Fatalf("expected no archives, got %d", st.Segments)
	}
}

func TestQuerySQL(t *testing.T) {
	lg := openTestLog(t, LogConfig{})
	base := time.Now()
	for i := 1; i <= 30; i++ {
		e := mkEvent(i, base)
		if i%2 == 0 {
			e.Kind = "alert"
			e.Severity = "high"
		}
		lg.Append(e)
	}
	res, err := lg.QuerySQL("SELECT kind, count(*) c FROM events GROUP BY kind ORDER BY c DESC", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 2 || res.Columns[1] != "c" {
		t.Fatalf("columns = %v", res.Columns)
	}
	if len(res.Rows) != 2 {
		t.Fatalf("rows = %d, want 2 kinds", len(res.Rows))
	}
	// row cap
	res, _ = lg.QuerySQL("SELECT seq FROM events", 5)
	if res.RowsN != 5 {
		t.Fatalf("row cap: got %d, want 5", res.RowsN)
	}
	// non-SELECT rejected
	if _, err := lg.QuerySQL("DELETE FROM events", 10); err == nil {
		t.Fatal("expected non-SELECT to be rejected")
	}
	// writes are impossible even if they slip past the prefix check (read-only conn)
	if _, err := lg.QuerySQL("INSERT INTO events(seq,ts) VALUES(999,0)", 10); err == nil {
		t.Fatal("expected INSERT to be rejected")
	}
	// multi-statement rejected
	if _, err := lg.QuerySQL("SELECT 1; DROP TABLE events", 10); err == nil {
		t.Fatal("expected multi-statement to be rejected")
	}
}

func TestReplaceTable(t *testing.T) {
	lg := openTestLog(t, LogConfig{})
	cols := []Col{{"name", "TEXT"}, {"version", "TEXT"}, {"n", "INTEGER"}}
	rows := [][]any{{"openssl", "3.0.1", int64(1)}, {"zlib", "1.2.11", int64(2)}}
	if err := lg.ReplaceTable("packages", cols, rows); err != nil {
		t.Fatal(err)
	}
	// replace again (must not error, must overwrite)
	if err := lg.ReplaceTable("packages", cols, rows[:1]); err != nil {
		t.Fatal(err)
	}
	res, err := lg.QuerySQL("SELECT name FROM packages", 10)
	if err != nil {
		t.Fatal(err)
	}
	if res.RowsN != 1 || res.Rows[0][0] != "openssl" {
		t.Fatalf("packages after replace = %+v", res.Rows)
	}
	// invalid identifiers are rejected
	if err := lg.ReplaceTable("bad name", cols, nil); err == nil {
		t.Fatal("expected invalid table name to be rejected")
	}
}

// scanDBLive counts rows in the live database only (not archives).
func scanDBLive(t *testing.T, lg *Log, fn func(seq int)) {
	t.Helper()
	rows, err := lg.db.Query(`SELECT seq FROM events`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s int
		rows.Scan(&s)
		fn(s)
	}
}
