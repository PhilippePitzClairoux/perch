package proc

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

// A snapshot must not follow what happens to its processes later.
func TestSnapshotStays(t *testing.T) {
	tbl := NewTable()
	h := func(ty event.Type, pid, ppid uint32, comm string) event.Header {
		return event.Header{Type: ty, PID: pid, PPID: ppid, UID: 1000, EUID: 1000, Comm: comm, Time: time.Now()}
	}
	tbl.Observe(&event.Exec{Header: h(event.TypeExec, 10, 1, "bash"), Filename: "/usr/bin/bash"})
	tbl.Observe(&event.Exec{Header: h(event.TypeExec, 11, 10, "ls"), Filename: "/usr/bin/ls"})
	s := tbl.Snapshot(11, 10, 16)

	root := h(event.TypeFile, 11, 10, "renamed")
	root.UID, root.EUID = 0, 0
	tbl.Observe(&event.File{Header: root})
	tbl.Observe(&event.Exec{Header: h(event.TypeExec, 10, 1, "evil"), Filename: "/tmp/evil"})
	tbl.Update(11, func(p *Process) { p.MemfdAt = time.Now() })
	tbl.Observe(&event.Exit{Header: h(event.TypeExit, 11, 10, "ls")})

	if p := s.Self; p.UID != 1000 || p.Comm != "ls" || p.Exited || !p.MemfdAt.IsZero() {
		t.Errorf("the process changed: %+v", p)
	}
	if len(s.Ancestors) != 1 || s.Ancestors[0] != s.Parent || s.Parent.Exe != "/usr/bin/bash" {
		t.Errorf("the parent changed: %+v", s.Parent)
	}
	if p, _ := tbl.Get(11); p.UID != 0 || p.Comm != "renamed" || !p.Exited || p.MemfdAt.IsZero() {
		t.Errorf("the table did not change: %+v", p)
	}
}
