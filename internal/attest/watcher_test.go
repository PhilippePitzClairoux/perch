package attest

import (
	"errors"
	"testing"
	"time"
)

func TestWatcherLivenessAndTamper(t *testing.T) {
	seed, err := NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewChain(seed, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	v, err := NewVerifier(seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	w := NewWatcher(v, time.Minute, 15*time.Second, start)

	// Before any entry: not yet silent, then silent once interval+grace passes.
	if w.Silent(start.Add(30 * time.Second)) {
		t.Error("should not be silent before interval+grace")
	}
	if !w.Silent(start.Add(90 * time.Second)) {
		t.Error("should be silent after interval+grace with no entries")
	}

	// A peer heartbeat arrives (stamped at ~now). Liveness is measured from the
	// entry's own timestamp, not when we read it.
	e1, _ := c.Append([]byte(`{"n":1}`))
	beat := time.Unix(0, e1.UnixNano)
	n, err := w.Observe([]Entry{e1})
	if err != nil || n != 1 {
		t.Fatalf("Observe e1 = %d, %v", n, err)
	}
	if w.Silent(beat.Add(30 * time.Second)) {
		t.Error("should not be silent 30s after the beat")
	}
	if !w.Silent(beat.Add(90 * time.Second)) {
		t.Error("should go silent 90s after the beat")
	}

	// Re-passing the whole chain must not double-count or error, and a stale
	// re-read must NOT reset liveness (the bug this guards against).
	e2, _ := c.Append([]byte(`{"n":2}`))
	beat2 := time.Unix(0, e2.UnixNano)
	n, err = w.Observe([]Entry{e1, e2})
	if err != nil || n != 1 {
		t.Fatalf("re-pass should verify only e2: n=%d err=%v", n, err)
	}
	if !w.Silent(beat2.Add(90 * time.Second)) {
		t.Error("liveness must track the entry timestamp, not read time")
	}

	// Tamper: a forged entry at the next sequence fails authentication.
	e3, _ := c.Append([]byte(`{"n":3}`))
	e3.Payload = []byte(`{"n":666}`)
	if _, err := w.Observe([]Entry{e3}); err == nil {
		t.Fatal("tampered entry must fail verification")
	} else if !errors.Is(err, ErrMAC) {
		t.Fatalf("expected ErrMAC, got %v", err)
	}
}

func TestWatcherSequenceGap(t *testing.T) {
	seed, _ := NewSeed()
	c, _ := NewChain(seed, Options{})
	defer c.Close()
	v, _ := NewVerifier(seed, nil)
	w := NewWatcher(v, time.Minute, 0, time.Now())

	_, _ = c.Append([]byte(`{"n":1}`)) // seq 0, withheld from the watcher
	e2, _ := c.Append([]byte(`{"n":2}`))
	if _, err := w.Observe([]Entry{e2}); !errors.Is(err, ErrSequence) {
		t.Fatalf("a missing entry should be ErrSequence, got %v", err)
	}
}
