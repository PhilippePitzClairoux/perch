package detect

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

// A web application is known by its process, whatever its name is.
func TestShellOfWebApplication(t *testing.T) {
	procs := proc.NewTable()
	for _, p := range []struct {
		pid, ppid uint32
		exe       string
	}{
		{10, 1, "/srv/shop/server"},
		{11, 10, "/srv/shop/server"}, // its worker
		{12, 11, "/usr/bin/convert"},
		{20, 1, "/srv/other/server"},
	} {
		e := &event.Exec{Filename: p.exe, Args: []string{p.exe}}
		e.PID, e.PPID, e.Time = p.pid, p.ppid, time.Now()
		procs.Observe(e)
	}
	c := &Ctx{Procs: procs, Server: func(pid uint32) bool { return pid == 10 }}
	for parent, want := range map[uint32]bool{10: true, 11: true, 12: false, 20: false} {
		e := &event.Exec{Filename: "/bin/sh", Args: []string{"sh", "-c", "id"}}
		e.PID, e.PPID = 99, parent
		if got := (webShellRule{}).OnExec(c, e) != nil; got != want {
			t.Errorf("shell of %d: alert %v, want %v", parent, got, want)
		}
	}
}
