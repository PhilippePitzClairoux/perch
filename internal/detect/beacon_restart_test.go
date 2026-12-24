package detect

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/state"
)

// reboot returns a new rule with what the old one saved.
func reboot(t *testing.T, r *beaconRule, saved, now time.Time) *beaconRule {
	t.Helper()
	raw, err := json.Marshal(r.SaveState())
	if err != nil {
		t.Fatal(err)
	}
	n := newBeaconRule()
	if err := n.LoadState(func(v any) error { return json.Unmarshal(raw, v) }, state.Gap{Saved: saved, Now: now}); err != nil {
		t.Fatal(err)
	}
	return n
}

func connect(r *beaconRule, at time.Time) bool {
	return r.OnNet(&Ctx{Procs: proc.NewTable()}, &event.Net{Header: event.Header{PID: 9, Comm: "x", Time: at},
		Dir: event.NetConnect, Dst: netip.MustParseAddr("203.0.113.1"), DstPort: 443}) != nil
}

func TestBeaconAcrossReboots(t *testing.T) {
	// Four connections an hour apart per day, then the computer is off.
	now := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	r := newBeaconRule()
	var fired []int
	for day := 0; day < 5; day++ {
		at := now.AddDate(0, 0, day)
		for i := range 4 {
			if connect(r, at.Add(time.Duration(i)*time.Hour)) {
				fired = append(fired, day)
			}
		}
		off := at.Add(3*time.Hour + time.Minute)
		r.GC(off)
		on := now.AddDate(0, 0, day+1).Add(-time.Minute)
		r = reboot(t, r, off, on)
		r.GC(on)
	}
	// 3 intervals a day: the seventh is on the third day. Repeated once a day.
	if !slices.Equal(fired, []int{2, 3, 4}) {
		t.Errorf("alerts on days %v, want 2, 3 and 4", fired)
	}
}

func TestBeaconLongPause(t *testing.T) {
	start := time.Now()
	r := newBeaconRule()
	for i := range 5 {
		connect(r, start.Add(time.Duration(i)*time.Minute))
	}
	saved := start.Add(5 * time.Minute)
	on := saved.AddDate(0, 0, 20) // holidays
	r = reboot(t, r, saved, on)
	r.GC(on.Add(time.Minute))
	if len(r.state) != 1 {
		t.Fatal("forgotten because the computer was off")
	}
	n := 0
	for i := range 4 {
		if connect(r, on.Add(time.Duration(i+1)*time.Minute)) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d alerts, want 1", n)
	}
	// Just reported: a restart is no reason to do so again.
	at := on.Add(10 * time.Minute)
	r = reboot(t, r, at, at)
	for i := range 10 {
		if connect(r, at.Add(time.Duration(i+1)*time.Minute)) {
			t.Error("reported again after a restart")
		}
	}
}

// Computers without a battery-backed clock start in the past.
func TestBeaconClockSetBack(t *testing.T) {
	start := time.Now()
	r := newBeaconRule()
	for i := range 8 {
		connect(r, start.Add(time.Duration(i)*time.Minute))
	}
	past := start.AddDate(-1, 0, 0)
	r = reboot(t, r, start.Add(8*time.Minute), past)
	n := 0
	for i := range 60 * 25 {
		if connect(r, past.Add(time.Duration(i+1)*time.Minute)) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d alerts, want the one a day after the last", n)
	}
	// And while running.
	connect(r, start)
	connect(r, start.Add(-time.Hour))
	if s := r.state[beaconKey{"x", 0, netip.MustParseAddrPort("203.0.113.1:443")}]; !s.last.Equal(start.Add(-time.Hour)) {
		t.Error("waits for the old time to come back")
	}
}

func TestBeaconSavesNoSingleConnections(t *testing.T) {
	r := newBeaconRule()
	connect(r, time.Now())
	if s := r.SaveState().([]savedBeacon); len(s) != 0 {
		t.Errorf("saved %v", s)
	}
}
