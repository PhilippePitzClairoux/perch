package probe

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/syscalls"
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
	push(&moduleLoad{hd(1, 1), "evil", "/tmp/evil.ko"}, 0)
	push(&sysRet{hd(1, 1), 313, 0, nil}, 1)
	if s.Module != "evil" || s.ModuleFile != "/tmp/evil.ko" || s.Ret == nil || *s.Ret != 0 {
		t.Fatalf("not completed: %+v", s)
	}

	// A bpf call is completed, and a security event does not end the wait.
	s = &event.Syscall{Header: hd(1, 1), Nr: 321, Name: "bpf"}
	push(s, 0)
	push(&bpfCall{hd(1, 1), syscalls.BPF{Cmd: 5, Type: 2, Name: "spy"}}, 0)
	push(&event.Security{Header: hd(1, 1), Op: event.RawSocket}, 1)
	push(&sysRet{hd(1, 1), 321, 4, nil}, 1)
	if s.BPF == nil || s.BPF.Name != "spy" || s.Ret == nil {
		t.Fatalf("bpf call not completed: %+v", s)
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

	// One call on one file is reported once, whichever sensor saw it and
	// however often. The real path is reported too if it is another one.
	file := func(path string, resolved bool) *event.File {
		return &event.File{Header: hd(1, 1), Nr: 257, Op: "open", Path: path, Resolved: resolved}
	}
	push(file("/etc/shadow", false), 0)
	push(file("/etc/shadow", true), 0)
	push(file("/etc/shadow", true), 0)
	push(&sysRet{hd(1, 1), 257, 3, nil}, 1)
	push(file("/etc/shadow", true), 0)
	push(file("/etc/ssh/../shadow", false), 0) // read when the call returned
	if out := push(&sysRet{hd(1, 1), 257, 3, nil}, 2); *out[0].(*event.File).Ret != 3 || *out[1].(*event.File).Ret != 3 {
		t.Fatal("result missing")
	}
	push(file("/etc/shadow", false), 0)
	push(file("/etc/shadow", false), 1) // another call, the first return was lost
	push(&sysRet{hd(1, 1), 257, 3, nil}, 1)

	// io_uring: no result to wait for.
	u := file("/etc/shadow", true)
	u.NoResult = true
	push(u, 1)
	push(u, 0)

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
