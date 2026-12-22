package store

import (
	"database/sql"
	"maps"
	"path/filepath"
	"testing"
	"time"
)

// Reaching the size cap must drop the oldest events only, not the history.
func TestSizeCapKeepsNewest(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const limit = 8 << 20
	l, err := db.Log("events", LogConfig{MaxTotalBytes: limit, SegmentBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	raw := make([]byte, 1000)
	low := int64(1 << 40)
	for i := 0; i < 20000; i++ {
		if err := l.Append(Event{Time: time.Now(), Kind: "event", Type: "exec", Raw: raw}); err != nil {
			t.Fatal(err)
		}
		if i > 10000 && i%50 == 0 {
			var n int64
			l.db.QueryRow(`SELECT count(*) FROM events`).Scan(&n)
			low = min(low, n)
		}
	}
	l.Rotate()
	st := l.Stats()
	t.Logf("fewest events kept %d, file %d bytes", low, st.ActiveBytes)
	counted, err := countWhere(l.db, "1")
	if err != nil || !maps.Equal(counted, l.Counts()) {
		t.Errorf("counts %v, really %v (%v)", l.Counts(), counted, err)
	}
	if low < 5000 {
		t.Errorf("only %d events left after rotating, want most of the %d MiB", low, limit>>20)
	}
	if st.ActiveBytes > limit*5/4 {
		t.Errorf("file is %d bytes, cap %d", st.ActiveBytes, limit)
	}
}

// Databases and archives of an older perch have no container column.
func TestOldSchema(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", writeDSN(filepath.Join(dir, logFileName)))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`CREATE TABLE events(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT, type TEXT, severity TEXT,
			pid INTEGER, ppid INTEGER, uid INTEGER, comm TEXT, summary TEXT, mitre TEXT, excluded INTEGER, raw BLOB)`,
		`CREATE INDEX idx_events_ts ON events(ts)`,
		`INSERT INTO events(seq, ts, raw) VALUES (1, 1, CAST('{"seq":1,"container":{"id":"a"}}' AS BLOB)), (2, 2, CAST('{"seq":2}' AS BLOB))`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	inContainer := Query{Limit: 10, CountTo: 10, Archives: true, Container: func(c string) bool { return c != "" }}
	var f Found
	if err := find(db, inContainer, &f); err != nil || f.Matched != 1 {
		t.Errorf("before the upgrade: %d matches, %v", f.Matched, err)
	}
	db.Close()
	l, err := openLog(dir, LogConfig{Archive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if f, err := l.Find(inContainer); err != nil || f.Matched != 1 || f.LastSeq != 1 {
		t.Errorf("after the upgrade: %+v, %v", f, err)
	}
	l.archiveWhere("seq > 0")
	if f, err := l.Find(inContainer); err != nil || f.Matched != 1 || l.MaxSeq() != 2 || l.Archives() != 1 {
		t.Errorf("archived: %+v, %v, max seq %d", f, err, l.MaxSeq())
	}
}

func TestCountsAfterReopen(t *testing.T) {
	dir := t.TempDir()
	for run := range 4 {
		l, err := openLog(dir, LogConfig{})
		if err != nil {
			t.Fatal(err)
		}
		for range 5 {
			l.Append(Event{Time: time.Now(), Kind: "event", Type: "exec"})
		}
		if got := l.Counts()[Group{"event", "", "exec"}]; got != int64(5*(run+1)) || got != l.Live() {
			t.Errorf("run %d: %d counted", run, got)
		}
		if run == 1 { // a crash
			l.db.Close()
			continue
		}
		l.Close()
	}
}
