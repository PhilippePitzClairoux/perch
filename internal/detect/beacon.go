package detect

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/state"
)

// beaconRule: a program that connects to the same public address again and
// again at nearly even intervals, the way implants ask for new commands. It is
// keyed by image, not PID, so a job that starts a new process each time counts
// as well.
type beaconRule struct {
	state map[beaconKey]*beaconState
}

type beaconKey struct {
	exe string
	uid uint32
	dst netip.AddrPort
}

type beaconState struct {
	last  time.Time
	gaps  []time.Duration // between the last beaconCount connections
	fired time.Time
	// resumed is set until the first connection after perch was restarted. The
	// time since the one before says nothing, as perch may have missed some and
	// the program may have been restarted too.
	resumed bool
}

const (
	beaconCount  = 8
	beaconMin    = 5 * time.Second // quicker ones are retries or busy clients
	beaconMax    = 6 * time.Hour
	beaconJitter = 0.2 // standard deviation as a share of the interval
	beaconRepeat = 24 * time.Hour
	beaconKeys   = 8192
)

func newBeaconRule() *beaconRule { return &beaconRule{state: map[beaconKey]*beaconState{}} }

func (*beaconRule) Meta() Meta {
	return Meta{ID: "BEACONING", Name: "Program connects to the same address at even intervals", Severity: SevLow,
		MITRE: []string{"T1071", "T1029"}}
}

func (r *beaconRule) OnNet(c *Ctx, e *event.Net) *Finding {
	if e.Dir != event.NetConnect || !e.Dst.IsGlobalUnicast() || e.Dst.IsPrivate() {
		return nil
	}
	p, _ := c.Procs.Get(e.PID)
	exe := p.Exe
	if exe == "" {
		exe = e.Comm
	}
	k := beaconKey{exe, e.UID, netip.AddrPortFrom(e.Dst, e.DstPort)}
	s := r.state[k]
	if s == nil {
		if len(r.state) >= beaconKeys {
			return nil
		}
		s = &beaconState{}
		r.state[k] = s
	}
	d := e.Time.Sub(s.last)
	if s.last.IsZero() || s.resumed || d < -time.Second { // the last: the clock was set back
		s.last, s.resumed = e.Time, false
		return nil
	}
	if d < time.Second {
		return nil // parallel connections are one visit
	}
	s.last = e.Time
	if len(s.gaps) == beaconCount-1 {
		s.gaps = append(s.gaps[:0], s.gaps[1:]...)
	}
	s.gaps = append(s.gaps, d)
	if len(s.gaps) < beaconCount-1 || !s.fired.IsZero() && e.Time.Sub(s.fired) < beaconRepeat {
		return nil
	}
	mean, dev := spread(s.gaps)
	if mean < beaconMin || mean > beaconMax || float64(dev) > beaconJitter*float64(mean) {
		return nil
	}
	s.fired = e.Time
	sev := SevLow
	name := imageName(exe)
	if isShell(exe) || isInterpreter(exe) || netTools[name] || inTmp(exe) || strings.Contains(exe, "/.") {
		sev = SevMedium
	}
	return &Finding{
		Message: fmt.Sprintf("%s connected to %s %d times, about every %s", name, k.dst, beaconCount, mean.Round(time.Second)),
		// The same program may do this with many addresses.
		Key: fmt.Sprintf("%s|%s", exe, k.dst), Severity: sev,
		Details: map[string]any{"interval": mean.Round(time.Second).String(), "deviation": dev.Round(100 * time.Millisecond).String()},
	}
}

func spread(gaps []time.Duration) (mean, dev time.Duration) {
	n := float64(len(gaps))
	var total time.Duration
	for _, g := range gaps {
		total += g
	}
	m := float64(total) / n
	var sum float64
	for _, g := range gaps {
		sum += (float64(g) - m) * (float64(g) - m)
	}
	return time.Duration(m), time.Duration(math.Sqrt(sum / n))
}

func (r *beaconRule) GC(now time.Time) {
	for k, s := range r.state {
		idle := now.Sub(s.last)
		// Forget one-off connections soon; most are.
		if idle > beaconRepeat || len(s.gaps) < 2 && idle > 2*beaconMax || len(r.state) > beaconKeys/2 && idle > time.Hour {
			delete(r.state, k)
		}
	}
}

type savedBeacon struct {
	Exe   string          `json:"exe"`
	UID   uint32          `json:"uid"`
	Dst   netip.AddrPort  `json:"dst"`
	Last  time.Time       `json:"last"`
	Gaps  []time.Duration `json:"gaps"`
	Fired time.Time       `json:"fired,omitzero"`
}

func (*beaconRule) StateName() string { return "beacons" }

func (r *beaconRule) SaveState() any {
	out := []savedBeacon{}
	for k, s := range r.state {
		// A single connection is of no use later: see resumed.
		if len(s.gaps) > 0 {
			out = append(out, savedBeacon{k.exe, k.uid, k.dst, s.last, s.gaps, s.fired})
		}
	}
	return out
}

func (r *beaconRule) LoadState(read func(any) error, g state.Gap) error {
	var in []savedBeacon
	if err := read(&in); err != nil {
		return err
	}
	for _, b := range in {
		if len(r.state) >= beaconKeys {
			break
		}
		if len(b.Gaps) == 0 || len(b.Gaps) >= beaconCount {
			continue
		}
		r.state[beaconKey{b.Exe, b.UID, b.Dst}] = &beaconState{
			// The time perch was away does not count as silence (see GC).
			last: b.Last.Add(g.Away()), gaps: b.Gaps, fired: g.Past(b.Fired), resumed: true,
		}
	}
	return nil
}
