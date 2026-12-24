package behavior

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/state"
)

// Rule metadata for the behavioural detectors.
var (
	MetaChild = detect.Meta{ID: "UNUSUAL_CHILD_PROCESS",
		Name:     "A program spawned a child it has never spawned in its learned baseline",
		Severity: detect.SevMedium, MITRE: []string{"T1059", "T1203"}}
	MetaConn = detect.Meta{ID: "UNUSUAL_OUTBOUND_CONNECTION",
		Name:     "A program connected to a destination port it has never used in its learned baseline",
		Severity: detect.SevMedium, MITRE: []string{"T1071", "T1571"}}
	MetaEvasion = detect.Meta{ID: "BASELINE_EVASION_SUSPECTED",
		Name:     "A program's activity sits just below the baseline maturity threshold over a long span, so novelty detection never engages (possible slow-and-low evasion)",
		Severity: detect.SevLow, MITRE: []string{"T1685"}}
)

// Metas lists the behavioural rules (for coverage/listing).
func Metas() []detect.Meta { return []detect.Meta{MetaChild, MetaConn, MetaEvasion} }

// Rules returns the behavioural rules bound to the profiler p.
func Rules(p *Profiler) []detect.Rule {
	ev := &evasionRule{p: p, alerted: map[string]bool{}}
	return []detect.Rule{childRule{p}, connRule{p}, ev}
}

// profKey names the baseline a process belongs to, or "" for none. In a
// container that is per image: the same path is another program there. Users can
// make up the image of a container they run without root, so those have
// baselines of their own.
func profKey(p proc.Process) string {
	if c := p.Container; c != nil && (c.Verified || c.Owner != 0) {
		if c.Image == "" || p.Exe == "" {
			return ""
		}
		if !c.Verified {
			return "user=" + strconv.FormatUint(uint64(c.Owner), 10) + ":image:" + c.Image + ":" + p.Exe
		}
		return "image:" + c.Image + ":" + p.Exe
	}
	if p.Exe != "" {
		return p.Exe
	}
	if p.Comm != "" {
		return "comm:" + p.Comm
	}
	return ""
}

func childName(e *event.Exec) string {
	if e.Filename != "" {
		return filepath.Base(e.Filename)
	}
	return e.Comm
}

// ---- unusual child process -------------------------------------------------

type childRule struct{ p *Profiler }

func (childRule) Meta() detect.Meta { return MetaChild }

func (r childRule) OnExec(c *detect.Ctx, e *event.Exec) *detect.Finding {
	parent, ok := c.Procs.Get(e.PPID)
	if !ok || parent.Container == nil && e.Container != nil && e.Container.Verified {
		return nil // or a runtime starting a container, which runs anything
	}
	key := profKey(parent)
	if key == "" {
		return nil
	}
	child := childName(e)
	if child == "" {
		return nil
	}
	obs := r.p.Record(key, DimChild, child, at(e.Time))
	if !obs.Novel() {
		return nil
	}
	return &detect.Finding{
		Key: key + "|" + child,
		Message: fmt.Sprintf("%s spawned %q — never seen in its baseline of %d prior child executions",
			parentName(parent), child, obs.DimTotal),
		Details: map[string]any{"path": e.Filename},
	}
}

// ---- unusual outbound connection -------------------------------------------

type connRule struct{ p *Profiler }

func (connRule) Meta() detect.Meta { return MetaConn }

func (r connRule) OnNet(c *detect.Ctx, e *event.Net) *detect.Finding {
	if e.Dir != event.NetConnect || e.DstPort == 0 {
		return nil
	}
	if !e.Dst.IsValid() || e.Dst.IsLoopback() || e.Dst.IsUnspecified() {
		return nil
	}
	pr, ok := c.Procs.Get(e.PID)
	if !ok {
		return nil
	}
	key := profKey(pr)
	if key == "" {
		return nil
	}
	proto := e.Protocol
	if proto == "" {
		proto = "tcp"
	}
	value := proto + "/" + strconv.Itoa(int(e.DstPort))
	obs := r.p.Record(key, DimConn, value, at(e.Time))
	if !obs.Novel() {
		return nil
	}
	return &detect.Finding{
		Key: key + "|" + value,
		Message: fmt.Sprintf("%s connected to %s (%s) — never used in its baseline of %d prior connections",
			parentName(pr), e.Dst, value, obs.DimTotal),
		Details: map[string]any{"path": pr.Exe},
	}
}

// ---- slow-and-low baseline evasion -----------------------------------------
//
// A ring-0-aware adversary who knows perch learns a per-exe baseline and only
// alerts on *novel* behaviour once that baseline matures can evade it by keeping
// a dimension's activity just under the maturity threshold: the baseline never
// matures, so a genuinely novel (malicious) child or connection is never judged
// novel. This rule watches for that plateau and raises a low-severity, advisory
// hint. It records nothing itself (childRule/connRule already did) and fires at
// most once per (exe, dimension).

type evasionRule struct {
	p       *Profiler
	mu      sync.Mutex
	alerted map[string]bool
}

func (*evasionRule) Meta() detect.Meta { return MetaEvasion }

func (r *evasionRule) once(key string, dim Dim) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := key + "|" + string(dim)
	if r.alerted[k] {
		return false
	}
	r.alerted[k] = true
	return true
}

// StateName implements state.Part.
func (*evasionRule) StateName() string { return "baseline-evasion" }

// SaveState implements state.Part: what was reported is not reported again.
func (r *evasionRule) SaveState() any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Sorted(maps.Keys(r.alerted))
}

// LoadState implements state.Part.
func (r *evasionRule) LoadState(read func(any) error, _ state.Gap) error {
	var in []string
	if err := read(&in); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range in {
		r.alerted[k] = true
	}
	return nil
}

func (r *evasionRule) finding(s Stalled, what string) *detect.Finding {
	span := s.Last.Sub(s.First).Round(time.Minute)
	return &detect.Finding{
		Key: s.Key + "|stalled|" + string(s.Dim),
		Message: fmt.Sprintf("%s has made only %d %s over %s and has plateaued just below the %d needed to mature its baseline — novelty detection never engages for it (possible slow-and-low evasion)",
			s.Key, s.Total, what, span, s.Need),
		Details: map[string]any{"dim": string(s.Dim), "total": s.Total, "need": s.Need},
	}
}

func (r *evasionRule) OnExec(c *detect.Ctx, e *event.Exec) *detect.Finding {
	parent, ok := c.Procs.Get(e.PPID)
	if !ok || parent.Container == nil && e.Container != nil && e.Container.Verified {
		return nil
	}
	key := profKey(parent)
	if key == "" {
		return nil
	}
	s, stalled := r.p.stalledDim(key, DimChild, at(e.Time))
	if !stalled || !r.once(key, DimChild) {
		return nil
	}
	return r.finding(s, "child executions")
}

func (r *evasionRule) OnNet(c *detect.Ctx, e *event.Net) *detect.Finding {
	if e.Dir != event.NetConnect {
		return nil
	}
	pr, ok := c.Procs.Get(e.PID)
	if !ok {
		return nil
	}
	key := profKey(pr)
	if key == "" {
		return nil
	}
	s, stalled := r.p.stalledDim(key, DimConn, at(e.Time))
	if !stalled || !r.once(key, DimConn) {
		return nil
	}
	return r.finding(s, "outbound connections")
}

// ---- helpers ---------------------------------------------------------------

func parentName(p proc.Process) string {
	name := p.Name()
	if p.Exe != "" {
		return fmt.Sprintf("%s(%s)", name, p.Exe)
	}
	return name
}

func at(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now()
	}
	return t
}
