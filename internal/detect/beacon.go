package detect

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/perch/perch/internal/event"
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
	times []time.Time // the last beaconCount connections
	fired time.Time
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
	if n := len(s.times); n > 0 && e.Time.Sub(s.times[n-1]) < time.Second {
		return nil // parallel connections are one visit
	}
	if len(s.times) == beaconCount {
		s.times = append(s.times[:0], s.times[1:]...)
	}
	s.times = append(s.times, e.Time)
	if len(s.times) < beaconCount || !s.fired.IsZero() && e.Time.Sub(s.fired) < beaconRepeat {
		return nil
	}
	mean, dev := intervals(s.times)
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

func intervals(t []time.Time) (mean, dev time.Duration) {
	n := float64(len(t) - 1)
	m := float64(t[len(t)-1].Sub(t[0])) / n
	var sum float64
	for i := 1; i < len(t); i++ {
		d := float64(t[i].Sub(t[i-1])) - m
		sum += d * d
	}
	return time.Duration(m), time.Duration(math.Sqrt(sum / n))
}

func (r *beaconRule) GC(now time.Time) {
	for k, s := range r.state {
		idle := now.Sub(s.times[len(s.times)-1])
		// Forget one-off connections soon; most are.
		if idle > beaconRepeat || len(s.times) < 3 && idle > 2*beaconMax || len(r.state) > beaconKeys/2 && idle > time.Hour {
			delete(r.state, k)
		}
	}
}
