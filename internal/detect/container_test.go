package detect

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestContainerFileAlerts(t *testing.T) {
	ct := &event.Containment{ID: "c1", Verified: true}
	private := map[string]bool{"/etc/shadow": true}
	e := NewEngine(proc.NewTable(), Options{Dedup: time.Minute, MinSeverity: SevMedium})
	e.SetPrivate(func(_ uint32, paths ...string) bool {
		for _, p := range paths {
			if !private[p] {
				return false
			}
		}
		return true
	})
	m := Meta{ID: "FILE_RULE", Severity: SevHigh}
	fire := func(c *event.Containment, key string, ev event.Event) (Alert, bool) {
		h := ev.Hdr()
		h.PID, h.Container = 10, c
		e.fire(m, &Finding{Message: "x", Key: key}, h, ev, &proc.Snapshot{})
		select {
		case a := <-e.alerts:
			return a, true
		default:
			return Alert{}, false
		}
	}
	file := func(op, p, p2 string) event.Event { return &event.File{Op: op, Path: p, Path2: p2} }

	// Lowered, yet still reported although below the minimum severity.
	if a, ok := fire(ct, "a", file("open", "/etc/shadow", "")); !ok || a.Severity != SevLow || a.Details["lowered"] == nil {
		t.Errorf("container's own file: %v %+v", ok, a)
	}
	if a, ok := fire(nil, "a", file("open", "/etc/shadow", "")); !ok || a.Severity != SevHigh {
		t.Errorf("a container's alert silenced the host's: %v %v", ok, a.Severity)
	}
	if a, _ := fire(ct, "b", file("open", "/etc/hosts", "")); a.Severity != SevHigh {
		t.Errorf("mounted file: %v", a.Severity)
	}
	if a, _ := fire(ct, "c", file("rename", "/etc/shadow", "/etc/hosts")); a.Severity != SevHigh {
		t.Errorf("rename onto a mounted file: %v", a.Severity)
	}
	if a, _ := fire(ct, "d", &event.Exec{Filename: "/etc/shadow"}); a.Severity != SevHigh {
		t.Errorf("execution: %v", a.Severity)
	}
}
