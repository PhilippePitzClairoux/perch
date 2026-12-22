package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestAlertDescribesSyscall(t *testing.T) {
	e := NewEngine(proc.NewTable(), Options{Dedup: time.Minute})
	h := func(typ event.Type) event.Header {
		return event.Header{Type: typ, PID: 50, TID: 50, PPID: 1, Comm: "evil", Time: time.Now()}
	}
	fire := func(ev event.Event) Alert {
		t.Helper()
		e.Handle(ev)
		select {
		case a := <-e.Alerts():
			return a
		default:
			t.Fatalf("no alert for %v", ev)
			return Alert{}
		}
	}
	ok, denied := int64(0), int64(-13)

	a := fire(&event.Syscall{Header: h(event.TypeSyscall), Nr: 313, Name: "finit_module", Module: "rk", ModuleFile: "/tmp/a.ko", Args: [6]uint64{3}, Ret: &ok})
	if !strings.Contains(a.Message, "module rk: succeeded") || a.Syscall == nil || a.Syscall.Args[0].Value != "3 </tmp/a.ko>" {
		t.Errorf("load: %q %v", a.Message, a.Syscall)
	}
	// Another module, and unloading the first, are not repeats.
	a = fire(&event.Syscall{Header: h(event.TypeSyscall), Nr: 175, Name: "init_module", Module: "rk2"})
	if !strings.Contains(a.Message, "module rk2: result unknown") {
		t.Errorf("second load: %q", a.Message)
	}
	fire(&event.Syscall{Header: h(event.TypeSyscall), Nr: 176, Name: "delete_module", Str: "rk", Module: "rk", Ret: &ok})

	a = fire(&event.File{Header: h(event.TypeFile), Nr: 257, Syscall: "openat", Op: "open", Path: "/etc/shadow", Ret: &denied})
	if a.Syscall == nil || a.Syscall.Name != "openat" || !strings.Contains(a.Syscall.Status, "EACCES") {
		t.Errorf("file alert: %v", a.Syscall)
	}
}
