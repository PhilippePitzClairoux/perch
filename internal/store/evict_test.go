package store

import (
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
	if low < 5000 {
		t.Errorf("only %d events left after rotating, want most of the %d MiB", low, limit>>20)
	}
	if st.ActiveBytes > limit*5/4 {
		t.Errorf("file is %d bytes, cap %d", st.ActiveBytes, limit)
	}
}
