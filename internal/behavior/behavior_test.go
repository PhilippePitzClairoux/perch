package behavior

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestMaturityAndNovelty(t *testing.T) {
	p := New(Config{MinObs: 2, MinAge: -1})
	base := time.Now()
	// First two observations: dimension not yet mature.
	if o := p.Record("nginx", DimChild, "worker", base); o.Novel() {
		t.Fatal("obs1 must not be novel (immature)")
	}
	if o := p.Record("nginx", DimChild, "worker", base); o.Novel() {
		t.Fatal("obs2 must not be novel (immature / known value)")
	}
	// Now mature (DimTotal>=2). A known value is not novel.
	if o := p.Record("nginx", DimChild, "worker", base); o.Novel() {
		t.Fatal("known value must not be novel")
	}
	// A never-seen value on a mature profile is novel.
	o := p.Record("nginx", DimChild, "bash", base)
	if !o.Novel() {
		t.Fatalf("new value on mature profile must be novel: %+v", o)
	}
	// Once learned, the same value is no longer novel.
	if o := p.Record("nginx", DimChild, "bash", base); o.Novel() {
		t.Fatal("learned value must not re-fire")
	}
}

func TestMinAgeGate(t *testing.T) {
	p := New(Config{MinObs: 1, MinAge: time.Hour})
	start := time.Now()
	p.Record("app", DimConn, "tcp/443", start)
	// Enough observations but not enough elapsed time → immature.
	if o := p.Record("app", DimConn, "tcp/4444", start.Add(time.Minute)); o.Novel() {
		t.Fatal("must not be novel before MinAge elapses")
	}
	// After MinAge, a new value is novel.
	if o := p.Record("app", DimConn, "tcp/9999", start.Add(2*time.Hour)); !o.Novel() {
		t.Fatal("must be novel once MinAge elapsed")
	}
}

func TestValueCap(t *testing.T) {
	p := New(Config{MinObs: 1, MinAge: -1, MaxValues: 3})
	base := time.Now()
	for _, v := range []string{"a", "b", "c"} { // fill to cap, also makes it mature
		p.Record("x", DimChild, v, base)
	}
	o := p.Record("x", DimChild, "d", base) // cap reached, new key
	if !o.Capped {
		t.Fatal("expected capped observation")
	}
	if o.Novel() {
		t.Fatal("a capped observation must not be reported novel (unknown)")
	}
}

func TestEvictOldest(t *testing.T) {
	p := New(Config{MinObs: 1, MinAge: -1, MaxProfiles: 2})
	p.Record("old", DimChild, "a", time.Unix(100, 0))
	p.Record("mid", DimChild, "a", time.Unix(200, 0))
	p.Record("new", DimChild, "a", time.Unix(300, 0)) // evicts "old"
	if p.Len() != 2 {
		t.Fatalf("len=%d want 2", p.Len())
	}
	if _, ok := p.profiles["old"]; ok {
		t.Fatal("oldest profile should have been evicted")
	}
}

func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "behavior.json")
	p := New(Config{Path: path, MinObs: 1, MinAge: -1})
	base := time.Now()
	p.Record("daemon", DimChild, "worker", base)
	p.Record("daemon", DimChild, "worker", base)
	if err := p.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Re-open: the baseline and its counts survive.
	q := New(Config{Path: path, MinObs: 1, MinAge: -1})
	if q.Len() != 1 {
		t.Fatalf("reloaded len=%d want 1", q.Len())
	}
	o := q.Record("daemon", DimChild, "sh", base) // mature from reload, new value
	if !o.Novel() {
		t.Fatalf("reloaded profile should be mature and flag novelty: %+v", o)
	}
}

// drain reads all currently-queued alerts without blocking.
func drain(e *detect.Engine) []detect.Alert {
	var out []detect.Alert
	for {
		select {
		case a := <-e.Alerts():
			out = append(out, a)
		default:
			return out
		}
	}
}

func fired(as []detect.Alert, id string) bool {
	for _, a := range as {
		if a.Rule.ID == id {
			return true
		}
	}
	return false
}

func TestChildRuleViaEngine(t *testing.T) {
	prof := New(Config{MinObs: 1, MinAge: -1})
	e := detect.NewEngine(proc.NewTable(), detect.Options{NoBuiltin: true, Dedup: time.Minute, Extra: Rules(prof)})
	now := time.Now()
	ex := func(pid, ppid uint32, comm, path string) {
		e.Handle(&event.Exec{Header: event.Header{Type: event.TypeExec, PID: pid, PPID: ppid, Comm: comm, Time: now}, Filename: path})
	}
	ex(100, 1, "nginx", "/usr/sbin/nginx") // seed parent
	ex(101, 100, "worker", "/usr/sbin/worker")
	ex(102, 100, "worker", "/usr/sbin/worker") // matures the child dimension
	ex(103, 100, "bash", "/bin/bash")          // novel child
	as := drain(e)
	if !fired(as, MetaChild.ID) {
		t.Fatalf("want %s, got %+v", MetaChild.ID, as)
	}
}

func TestConnRuleViaEngine(t *testing.T) {
	prof := New(Config{MinObs: 1, MinAge: -1})
	e := detect.NewEngine(proc.NewTable(), detect.Options{NoBuiltin: true, Dedup: time.Minute, Extra: Rules(prof)})
	now := time.Now()
	e.Handle(&event.Exec{Header: event.Header{Type: event.TypeExec, PID: 200, PPID: 1, Comm: "curl", Time: now}, Filename: "/usr/bin/curl"})
	conn := func(ip string, port uint16) {
		e.Handle(&event.Net{Header: event.Header{Type: event.TypeNet, PID: 200, PPID: 1, Comm: "curl", Time: now},
			Dir: event.NetConnect, Protocol: "tcp", Dst: netip.MustParseAddr(ip), DstPort: port})
	}
	conn("1.2.3.4", 443)
	conn("1.2.3.4", 443)  // matures the conn dimension
	conn("5.6.7.8", 4444) // novel port
	as := drain(e)
	if !fired(as, MetaConn.ID) {
		t.Fatalf("want %s, got %+v", MetaConn.ID, as)
	}
}

func TestStalledDimDirect(t *testing.T) {
	prof := New(Config{MinObs: 20, MinAge: -1, StallSpan: time.Hour})
	t0 := time.Now().Add(-3 * time.Hour)
	// 18 observations spread over 2h → Total in [15,20), span 2h >= StallSpan.
	for i := 0; i < 18; i++ {
		prof.Record("exe", DimChild, "worker", t0.Add(time.Duration(i)*7*time.Minute))
	}
	if s, ok := prof.stalledDim("exe", DimChild, time.Now()); !ok || s.Total != 18 || s.Need != 20 {
		t.Fatalf("expected stalled Total=18 Need=20, got %+v ok=%v", s, ok)
	}
	// Push it to maturity → no longer stalled.
	for i := 0; i < 3; i++ {
		prof.Record("exe", DimChild, "worker", t0.Add(3*time.Hour))
	}
	if _, ok := prof.stalledDim("exe", DimChild, time.Now()); ok {
		t.Fatal("a matured dimension must not be reported as stalled")
	}
}

func TestStalledDimNeedsLongSpan(t *testing.T) {
	prof := New(Config{MinObs: 20, MinAge: -1, StallSpan: time.Hour})
	burst := time.Now()
	for i := 0; i < 18; i++ {
		prof.Record("exe", DimChild, "worker", burst) // all at once → zero span
	}
	if _, ok := prof.stalledDim("exe", DimChild, time.Now()); ok {
		t.Fatal("a same-instant burst is not slow-and-low and must not flag")
	}
}

func TestEvasionRuleViaEngine(t *testing.T) {
	prof := New(Config{MinObs: 4, MinAge: -1, StallSpan: time.Millisecond})
	e := detect.NewEngine(proc.NewTable(), detect.Options{NoBuiltin: true, Dedup: time.Minute, Extra: Rules(prof)})
	t0 := time.Now()
	e.Handle(&event.Exec{Header: event.Header{Type: event.TypeExec, PID: 100, PPID: 1, Comm: "svc", Time: t0}, Filename: "/usr/bin/svc"})
	child := func(n int) {
		e.Handle(&event.Exec{Header: event.Header{Type: event.TypeExec, PID: uint32(200 + n), PPID: 100, Comm: "worker", Time: t0.Add(time.Duration(n) * time.Millisecond)}, Filename: "/usr/bin/worker"})
	}
	child(1) // total 1
	child(2) // total 2
	child(3) // total 3 → in [3,4), span 2ms ≥ 1ms → evasion fires
	as := drain(e)
	if !fired(as, MetaEvasion.ID) {
		t.Fatalf("want %s, got %+v", MetaEvasion.ID, as)
	}
}
