package dnsnames

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/state"
)

func TestFluxAcrossRestart(t *testing.T) {
	now := time.Now()
	reload := func(w *Watcher, at time.Time) *Watcher {
		raw, err := json.Marshal(w.SaveState())
		if err != nil {
			t.Fatal(err)
		}
		n := NewWatcher()
		if err := n.LoadState(func(v any) error { return json.Unmarshal(raw, v) }, state.Gap{Saved: now, Now: at}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ask := func(w *Watcher, from, to int, at time.Time) (n int) {
		for i := from; i < to; i++ {
			n += len(w.Add(&event.DNS{Query: "a.example.com", Status: event.NoError,
				Answers: []event.DNSRecord{{Type: "A", Data: fmt.Sprintf("%d.1.1.1", i), TTL: 60}}}, "x", at))
		}
		return
	}
	w := NewWatcher()
	if ask(w, 10, 10+fluxNets-2, now) != 0 {
		t.Fatal("too early")
	}
	if n := ask(reload(w, now.Add(time.Hour)), 40, 42, now.Add(time.Hour)); n != 0 {
		t.Error("counted across an expired window")
	}
	at := now.Add(5 * time.Minute)
	w = reload(w, at)
	if n := ask(w, 40, 42, at); n != 1 {
		t.Errorf("%d alerts, want 1", n)
	}
	if n := ask(reload(w, at), 50, 90, at); n != 0 {
		t.Error("reported again after a restart")
	}
}
