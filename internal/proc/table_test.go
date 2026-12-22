package proc

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

// TestPIDReuseAfterExitStartsFresh checks that when a pid is reused within the
// retention window, the new process does not inherit the dead process's image,
// Start, or the LastOutbound / MemfdAt correlation timestamps, and that Observe
// reports PrevKnown=false so exec-correlation rules cannot false-fire.
func TestPIDReuseAfterExitStartsFresh(t *testing.T) {
	tbl := NewTable()
	t0 := time.Now()

	// Old process: exec /old, record correlation state, then exit.
	tbl.Observe(&event.Exec{
		Header:   event.Header{PID: 1234, PPID: 1, Comm: "old", Time: t0},
		Filename: "/old", Args: []string{"/old"},
	})
	tbl.Update(1234, func(p *Process) {
		p.LastOutbound = t0
		p.MemfdAt = t0
	})
	tbl.Observe(&event.Exit{Header: event.Header{PID: 1234, Time: t0.Add(time.Second)}})

	// The entry is retained (not GC'd yet), still marked exited.
	if p, ok := tbl.Get(1234); !ok || !p.Exited {
		t.Fatalf("expected retained exited entry, got ok=%v exited=%v", ok, p.Exited)
	}

	// PID reused: a new process exec's /new on the same pid shortly after.
	t1 := t0.Add(2 * time.Second)
	prev, known := tbl.Observe(&event.Exec{
		Header:   event.Header{PID: 1234, PPID: 99, Comm: "new", Time: t1},
		Filename: "/new", Args: []string{"/new"},
	})

	if known {
		t.Error("reused pid: Observe should report the predecessor as unknown (PrevKnown=false)")
	}
	if prev.Exe == "/old" {
		t.Error("reused pid: prev leaked the dead process's image to exec rules")
	}

	p, ok := tbl.Get(1234)
	if !ok {
		t.Fatal("new process missing from table")
	}
	if p.Exe != "/new" || p.Comm != "new" || p.PPID != 99 {
		t.Errorf("new process not recorded correctly: %+v", p)
	}
	if p.Exited {
		t.Error("new process wrongly marked exited")
	}
	if !p.LastOutbound.IsZero() || !p.MemfdAt.IsZero() {
		t.Errorf("stale correlation state leaked: LastOutbound=%v MemfdAt=%v", p.LastOutbound, p.MemfdAt)
	}
	if !p.Start.Equal(t1) {
		t.Errorf("Start not reset for reused pid: got %v want %v", p.Start, t1)
	}
}

// TestPIDReuseViaGenericEvent checks the fallback path: a non-fork/non-exec
// event for a reused pid starts a fresh entry rather than enriching it with the
// dead process's image and ancestry.
func TestPIDReuseViaGenericEvent(t *testing.T) {
	tbl := NewTable()
	t0 := time.Now()
	tbl.Observe(&event.Exec{
		Header:   event.Header{PID: 5000, PPID: 1, Comm: "old", Time: t0},
		Filename: "/old", Args: []string{"/old"},
	})
	tbl.Observe(&event.Exit{Header: event.Header{PID: 5000, Time: t0.Add(time.Second)}})

	// Reused pid first seen via a syscall event (fork/exec missed).
	tbl.Observe(&event.Syscall{
		Header: event.Header{PID: 5000, PPID: 42, Comm: "new", Time: t0.Add(2 * time.Second)},
		Name:   "memfd_create",
	})
	p, ok := tbl.Get(5000)
	if !ok {
		t.Fatal("reused pid missing")
	}
	if p.Exe == "/old" || p.Exited || p.PPID != 42 {
		t.Errorf("generic-event reuse did not start fresh: %+v", p)
	}
}

// TestExecOnLivingProcessKeepsState checks the fix does not clobber a genuine
// exec of the same (non-exited) process: memfd/outbound state must survive so
// fileless-exec and shell-after-outbound rules still work.
func TestExecOnLivingProcessKeepsState(t *testing.T) {
	tbl := NewTable()
	t0 := time.Now()
	tbl.Observe(&event.Fork{Header: event.Header{PID: 700, PPID: 1, Comm: "sh", Time: t0}})
	tbl.Update(700, func(p *Process) { p.MemfdAt = t0 })

	prev, known := tbl.Observe(&event.Exec{
		Header:   event.Header{PID: 700, PPID: 1, Comm: "sh", Time: t0.Add(time.Second)},
		Filename: "/bin/evil", Args: []string{"/bin/evil"},
	})
	if !known {
		t.Error("genuine exec of a living process should report PrevKnown=true")
	}
	if prev.MemfdAt.IsZero() {
		t.Error("prev should carry the pre-exec MemfdAt for fileless-exec detection")
	}
}
