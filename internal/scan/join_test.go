package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/perch/perch/internal/event"
)

// A program started many times is scanned once, yet every process gets the
// verdict, and nothing is dropped.
func TestJoin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := New(Config{Workers: 2})
	submit := func(r Result) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r.Path = path
		s.submit(f, r)
	}
	const n = 3 * maxJobs
	for i := range n {
		submit(Result{PID: uint32(i + 1), Reason: "exec"})
	}
	if used, _ := s.Queue(); used != 1 {
		t.Errorf("%d files queued, want 1", used)
	}
	ct := &event.Containment{ID: "c1"}
	submit(Result{PID: n + 1, Reason: "exec", Container: ct}) // may have another package database
	if used, _ := s.Queue(); used != 2 {
		t.Errorf("%d files queued, want 2", used)
	}

	seen := make(chan Result, 2*n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx, func(r Result) { seen <- r })
	s.Drain()
	pids := map[uint32]bool{}
	for len(seen) > 0 {
		r := <-seen
		if r.Hashes == nil || (r.Container != nil) != (r.PID == n+1) {
			t.Fatalf("result %+v", r)
		}
		pids[r.PID] = true
	}
	if len(pids) != n+1 || s.Dropped.Load() != 0 {
		t.Errorf("%d processes got a verdict, want %d; %d dropped", len(pids), n+1, s.Dropped.Load())
	}
	if len(s.joined) != 0 || s.joiners != 0 {
		t.Errorf("left over: %v, %d", s.joined, s.joiners)
	}
}
