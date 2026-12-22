package detect

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

// sameKeyRule raises the same alert for every exec, whoever caused it.
type sameKeyRule struct{}

func (sameKeyRule) Meta() Meta { return Meta{ID: "SAME", Severity: SevHigh} }
func (sameKeyRule) OnExec(*Ctx, *event.Exec) *Finding {
	return &Finding{Message: "x", Key: "same"}
}

// An excluded alert must not hide the same one from another parent.
func TestExcludedDoesNotHideOthers(t *testing.T) {
	e := NewEngine(proc.NewTable(), Options{Dedup: time.Minute, NoBuiltin: true, Extra: []Rule{sameKeyRule{}}})
	e.SetExclude(func(a *Alert) (bool, string) {
		p, _ := a.Parent()
		return p.Comm == "make", "parent"
	})
	run := func(pid, ppid uint32, comm string) {
		e.Handle(&event.Exec{Header: event.Header{Type: event.TypeExec, Time: time.Now(), PID: pid, TID: pid, PPID: ppid, Comm: comm},
			Filename: "/usr/bin/" + comm})
	}
	got := func() (out []bool) {
		for {
			select {
			case a := <-e.Alerts():
				out = append(out, a.Excluded)
			default:
				return out
			}
		}
	}
	run(10, 1, "make")
	run(20, 1, "nginx")
	e.mu.Lock()
	clear(e.seen)
	e.mu.Unlock()
	got()
	for _, c := range []struct {
		ppid uint32
		want int // alerts: 0 none, 1 excluded, 2 raised
	}{{10, 1}, {10, 0}, {20, 2}, {20, 0}} {
		run(100+c.ppid, c.ppid, "curl")
		n := 0
		if g := got(); len(g) == 1 && g[0] {
			n = 1
		} else if len(g) == 1 {
			n = 2
		}
		if n != c.want {
			t.Errorf("parent %d: got %d, want %d", c.ppid, n, c.want)
		}
	}
}
