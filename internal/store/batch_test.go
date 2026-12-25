package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// onDisk counts the records that another process would see.
func onDisk(t *testing.T, l *Log) (n int) {
	t.Helper()
	db, err := sql.Open("sqlite3", roDSN(filepath.Join(l.dir, logFileName)))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT count(*) FROM events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func appendN(t *testing.T, l *Log, n int, now bool) {
	t.Helper()
	for range n {
		if err := l.Append(Event{Time: time.Now(), Kind: "event", Type: "exec", Raw: []byte("{}"), Now: now}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBatch(t *testing.T) {
	l := openTestLog(t, LogConfig{BatchDelay: time.Hour})
	appendN(t, l, 3, false)
	if n := onDisk(t, l); n != 0 {
		t.Errorf("%d saved at once, want them held back", n)
	}
	appendN(t, l, 1, true)
	if n := onDisk(t, l); n != 4 {
		t.Errorf("%d saved after an urgent one, want it and the 3 before", n)
	}
	appendN(t, l, maxBatch-1, false)
	if n := onDisk(t, l); n != 4 {
		t.Errorf("%d saved, want 4 until the batch is full", n)
	}
	appendN(t, l, 1, false) // saved in the background, long before the delay is over
	waitOnDisk(t, l, 4+maxBatch)
}

func waitOnDisk(t *testing.T, l *Log, want int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); onDisk(t, l) != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d saved, want %d", onDisk(t, l), want)
		}
	}
}

// While the database is busy, records are taken without waiting, until the queue
// is full. Then Append waits, and nothing is lost or reordered.
func TestBatchBusy(t *testing.T) {
	l := openTestLog(t, LogConfig{BatchDelay: time.Hour})
	l.mu.Lock() // as evictLocked does, for long
	added := make(chan struct{})
	go func() {
		appendN(t, l, maxPending-1, false)
		close(added)
	}()
	select {
	case <-added:
	case <-time.After(10 * time.Second):
		l.mu.Unlock()
		t.Fatal("Append waits for the database")
	}
	full := make(chan struct{})
	go func() {
		appendN(t, l, 1, false)
		close(full)
	}()
	select {
	case <-full:
		t.Error("a full queue took one more without waiting")
	case <-time.After(50 * time.Millisecond):
	}
	l.mu.Unlock()
	<-full
	if err := l.Flush(); err != nil || l.Live() != maxPending || l.MaxSeq() != maxPending {
		t.Errorf("%v, %d saved up to %d, want %d", err, l.Live(), l.MaxSeq(), maxPending)
	}
}

func TestBatchDelay(t *testing.T) {
	l := openTestLog(t, LogConfig{BatchDelay: 20 * time.Millisecond})
	for want := 2; want <= 4; want += 2 { // the timer has to work again
		appendN(t, l, 2, false)
		waitOnDisk(t, l, want)
	}
}

// Whatever reads the log sees the records that are held back.
func TestBatchReads(t *testing.T) {
	for name, count := range map[string]func(*Log) int{
		"Find":   func(l *Log) int { f, _ := l.Find(Query{Limit: 10}); return f.Matched },
		"Live":   func(l *Log) int { return int(l.Live()) },
		"Stats":  func(l *Log) int { return int(l.Stats().Records) },
		"MaxSeq": func(l *Log) int { return int(l.MaxSeq()) },
		"Scan":   func(l *Log) (n int) { l.Scan(true, func([]byte) bool { n++; return true }); return n },
		"Rows": func(l *Log) (n int) {
			l.Rows(func(r *sql.Rows) error { return r.Scan(&n) }, `SELECT count(*) FROM events`)
			return n
		},
		"QuerySQL": func(l *Log) int { r, _ := l.QuerySQL(`SELECT seq FROM events`, 10); return r.RowsN },
	} {
		l := openTestLog(t, LogConfig{BatchDelay: time.Hour})
		appendN(t, l, 3, false)
		if n := count(l); n != 3 {
			t.Errorf("%s sees %d records, want 3", name, n)
		}
	}
}

func TestBatchClose(t *testing.T) {
	dir := t.TempDir()
	l, err := openLog(dir, LogConfig{BatchDelay: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, l, 3, false)
	l.Close()
	if n := onDisk(t, l); n != 3 {
		t.Errorf("%d saved on closing, want 3", n)
	}
}

// Records that cannot be saved are kept until they can, but not without end.
func TestBatchFailure(t *testing.T) {
	l := openTestLog(t, LogConfig{BatchDelay: time.Hour})
	if _, err := l.db.Exec(`ALTER TABLE events RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	ev := Event{Time: time.Now(), Kind: "event", Raw: []byte("{}")}
	l.Append(ev)
	if l.Flush() == nil {
		t.Fatal("no error")
	}
	for range maxPending - 1 {
		l.Append(ev)
	}
	if n := len(l.queue.pending); n != maxPending {
		t.Errorf("%d kept, want %d", n, maxPending)
	}
	if err := l.Append(ev); err == nil {
		t.Error("dropped records without an error")
	}
	if _, err := l.db.Exec(`ALTER TABLE away RENAME TO events`); err != nil {
		t.Fatal(err)
	}
	if err := l.Flush(); err != nil || onDisk(t, l) != 1 || l.Live() != 1 {
		t.Errorf("after the repair: %v, %d saved, %d counted", err, onDisk(t, l), l.Live())
	}
}
