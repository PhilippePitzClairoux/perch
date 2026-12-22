package probe

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

func TestJoiner(t *testing.T) {
	now := time.Now()
	j := joiner{held: map[uint32]*heldCall{}}
	hd := func(pid, tid uint32) event.Header { return event.Header{PID: pid, TID: tid} }
	push := func(ev event.Event, want int) []event.Event {
		t.Helper()
		out := j.push(ev, now)
		if len(out) != want {
			t.Fatalf("%v released %d events, want %d", ev, len(out), want)
		}
		return out
	}

	// A module load gets its name and result, others pass meanwhile.
	s := &event.Syscall{Header: hd(1, 1), Nr: 313, Name: "finit_module"}
	push(s, 0)
	push(&event.Net{Header: hd(2, 2)}, 1)
	push(&moduleLoad{hd(1, 1), "evil"}, 0)
	push(&sysRet{hd(1, 1), 313, 0, nil}, 1)
	if s.Module != "evil" || s.Ret == nil || *s.Ret != 0 {
		t.Fatalf("not completed: %+v", s)
	}

	// Strings that were not in memory on entry come with the result.
	s = &event.Syscall{Header: hd(1, 1), Nr: 165, Name: "mount", Str: "/b", Strings: map[int]string{1: "/b"}}
	push(s, 0)
	push(&sysRet{hd(1, 1), 165, 0, map[int]string{0: "/a"}}, 1)
	if s.Str != "/a" || len(s.Strings) != 2 {
		t.Fatalf("strings not completed: %+v", s)
	}

	// Both events of one call share the result.
	f, s := &event.File{Header: hd(1, 1), Nr: 257}, &event.Syscall{Header: hd(1, 1), Nr: 257}
	push(f, 0)
	push(s, 0)
	if out := push(&sysRet{hd(1, 1), 257, -13, nil}, 2); out[0] != event.Event(f) || *f.Ret != -13 || *s.Ret != -13 {
		t.Fatal("file and syscall event not completed")
	}

	// A lost return must not be made up from the next call's.
	a, b := &event.File{Header: hd(1, 1), Nr: 257}, &event.File{Header: hd(1, 1), Nr: 257}
	push(a, 0)
	push(b, 1)
	push(&sysRet{hd(1, 1), 257, 5, nil}, 1)
	if a.Ret != nil || b.Ret == nil {
		t.Fatal("result given to the wrong call")
	}

	// The process ends inside the call: reported, and before the exit.
	push(&event.Syscall{Header: hd(1, 9), Nr: 101}, 0)
	if out := push(&event.Exit{Header: hd(1, 1)}, 2); out[1].Hdr().TID != 1 {
		t.Fatal("exit reported before the call")
	}

	// A call that does not return is reported anyway.
	push(&event.Syscall{Header: hd(1, 1), Nr: 313}, 0)
	if out := j.expire(now.Add(resultWait / 2)); len(out) != 0 {
		t.Fatal("expired too early")
	}
	if out := j.expire(now.Add(resultWait)); len(out) != 1 || len(j.held) != 0 {
		t.Fatal("not expired")
	}
}
