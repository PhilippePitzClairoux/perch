package attest

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/store"
)

// A full producer → StoreSink → verifier loop authenticates every beat.
func TestProducerStoreSinkVerify(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	sink, err := NewStoreSink(db)
	if err != nil {
		t.Fatal(err)
	}
	seed := mustSeed(t)
	chain, _ := NewChain(seed, Options{})
	i := 0
	p := New(Config{Interval: time.Hour, Chain: chain, Sink: sink,
		State: func() (any, error) { i++; return map[string]any{"beat": i}, nil }}, nil)

	for n := 0; n < 5; n++ {
		p.beat(context.Background())
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}

	// Read the log back oldest-first and verify the chain.
	lg, err := db.Log("attest", store.LogConfig{})
	if err != nil {
		t.Fatal(err)
	}
	var entries []Entry
	if err := lg.Scan(false, func(rec []byte) bool {
		e, err := ParseEntry(rec)
		if err != nil {
			t.Errorf("parse: %v", err)
			return false
		}
		entries = append(entries, e)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 5 {
		t.Fatalf("expected 5 entries, got %d", len(entries))
	}
	v, _ := NewVerifier(seed, nil)
	for _, e := range entries {
		if err := v.Verify(e); err != nil {
			t.Fatalf("verify seq %d: %v", e.Seq, err)
		}
	}
}

func TestFileSinkRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain.ndjson")
	sink, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	seed := mustSeed(t)
	chain, _ := NewChain(seed, Options{})
	for i := 0; i < 3; i++ {
		e, _ := chain.Append(payload(i))
		if err := sink.Emit(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	sink.Close()

	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("chain file mode = %v, want 0600", fi.Mode().Perm())
	}
	f, _ := os.Open(path)
	defer f.Close()
	v, _ := NewVerifier(seed, nil)
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		e, err := ParseEntry(sc.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Verify(e); err != nil {
			t.Fatalf("verify: %v", err)
		}
		n++
	}
	if n != 3 {
		t.Fatalf("expected 3 lines, got %d", n)
	}
}

// failSink fails a fixed number of times, then succeeds.
type failSink struct {
	mu        sync.Mutex
	failsLeft int
	got       int
}

func (s *failSink) Emit(_ context.Context, _ Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failsLeft > 0 {
		s.failsLeft--
		return errors.New("sink down")
	}
	s.got++
	return nil
}
func (s *failSink) Close() error { return nil }

// A failing sink raises ATTEST_SINK_UNREACHABLE once, then ATTEST_SINK_RECOVERED
// when it comes back.
func TestProducerRaisesOnSinkFailure(t *testing.T) {
	var raised []string
	var mu sync.Mutex
	raise := func(m detect.Meta, _ *detect.Finding) {
		mu.Lock()
		raised = append(raised, m.ID)
		mu.Unlock()
	}
	sink := &failSink{failsLeft: 2}
	seed := mustSeed(t)
	chain, _ := NewChain(seed, Options{})
	p := New(Config{Interval: time.Hour, Chain: chain, Sink: sink,
		State: func() (any, error) { return map[string]any{"ok": true}, nil }}, raise)

	p.beat(context.Background()) // fail 1 -> down, raise SinkDown
	p.beat(context.Background()) // fail 2 -> still down, raise SinkDown (dedup is engine's job)
	p.beat(context.Background()) // success -> recovered

	mu.Lock()
	defer mu.Unlock()
	if len(raised) < 2 {
		t.Fatalf("expected at least 2 raises, got %v", raised)
	}
	if raised[0] != MetaSinkDown.ID {
		t.Fatalf("first raise = %s, want %s", raised[0], MetaSinkDown.ID)
	}
	if raised[len(raised)-1] != MetaSinkRecovered.ID {
		t.Fatalf("last raise = %s, want %s", raised[len(raised)-1], MetaSinkRecovered.ID)
	}
	if sink.got != 1 {
		t.Fatalf("expected 1 delivered entry, got %d", sink.got)
	}
}
