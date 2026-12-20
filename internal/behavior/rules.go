package behavior

import (
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/philonitor/philonitor/internal/detect"
	"github.com/philonitor/philonitor/internal/event"
	"github.com/philonitor/philonitor/internal/proc"
)

// Rule metadata for the behavioural detectors.
var (
	MetaChild = detect.Meta{ID: "UNUSUAL_CHILD_PROCESS",
		Name:     "A program spawned a child it has never spawned in its learned baseline",
		Severity: detect.SevMedium, MITRE: []string{"T1059", "T1203"}}
	MetaConn = detect.Meta{ID: "UNUSUAL_OUTBOUND_CONNECTION",
		Name:     "A program connected to a destination port it has never used in its learned baseline",
		Severity: detect.SevMedium, MITRE: []string{"T1071", "T1571"}}
)

// Metas lists the behavioural rules (for coverage/listing).
func Metas() []detect.Meta { return []detect.Meta{MetaChild, MetaConn} }

// Rules returns the behavioural rules bound to the profiler p.
func Rules(p *Profiler) []detect.Rule {
	return []detect.Rule{childRule{p}, connRule{p}}
}

func profKey(p proc.Process) string {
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
	if !ok {
		return nil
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
