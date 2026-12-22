package probe

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/syscalls"
)

// resultWait is how long a call is held back for its result. Some never
// return, and a rootkit may stop perch from seeing its module load return.
const resultWait = 250 * time.Millisecond

// sysRet is the return of a call reported before by the same thread.
type sysRet struct {
	event.Header
	nr  uint64
	ret int64
	// strs holds the string arguments that were not in memory on entry.
	strs map[int]string
}

func (r *sysRet) String() string { return fmt.Sprintf("SYSRET nr=%d ret=%d", r.nr, r.ret) }

// moduleLoad is the kernel reading a module (file) or accepting it (name),
// before its init code runs.
type moduleLoad struct {
	event.Header
	name, file string
}

// bpfCall is what a bpf() call reported before is about.
type bpfCall struct {
	event.Header
	info syscalls.BPF
}

func (b *bpfCall) String() string { return "BPF " + b.info.Name }

func (m *moduleLoad) String() string { return "MODULE " + m.name + m.file }

// joiner completes the calls the kernel reports on entry with what is learnt
// until they return. Events of other threads are not held up.
type joiner struct {
	held map[uint32]*heldCall // by thread
	next time.Time            // no call expires before this
	last *event.File          // the last one that did not wait for a result
}

type heldCall struct {
	pid   uint32
	until time.Time
	nr    uint64
	sys   *event.Syscall
	files []*event.File
}

func (h *heldCall) events() []event.Event {
	var out []event.Event
	for _, f := range h.files {
		out = append(out, f)
	}
	if h.sys != nil {
		out = append(out, h.sys)
	}
	return out
}

func (j *joiner) release(tid uint32) []event.Event {
	h := j.held[tid]
	if h == nil {
		return nil
	}
	delete(j.held, tid)
	return h.events()
}

// push takes the next event and returns those that are complete, in order.
func (j *joiner) push(ev event.Event, now time.Time) []event.Event {
	tid := ev.Hdr().TID
	h := j.held[tid]
	switch e := ev.(type) {
	case *sysRet:
		if h != nil && h.nr == e.nr {
			if h.sys != nil {
				h.sys.Ret = &e.ret
				addStrings(h.sys, e.strs)
			}
			for _, f := range h.files {
				f.Ret = &e.ret
			}
		}
		return j.release(tid)
	case *moduleLoad:
		if h != nil && h.sys != nil {
			if e.name != "" {
				h.sys.Module = e.name
			}
			if e.file != "" {
				h.sys.ModuleFile = e.file
			}
		}
		return nil
	case *bpfCall:
		if h != nil && h.sys != nil && h.sys.Name == "bpf" {
			h.sys.BPF = &e.info
		}
		return nil
	case *event.Security: // may be part of the held call, which goes on
		return []event.Event{ev}
	case *event.Syscall:
		var out []event.Event
		if h != nil && (h.nr != e.Nr || h.sys != nil) {
			out, h = j.release(tid), nil
		}
		j.hold(h, e.PID, tid, e.Nr, now).sys = e
		return out
	case *event.File:
		if e.NoResult {
			last := j.last
			j.last = e
			if last != nil && last.TID == tid && sameFile(last, e) && e.Time.Sub(last.Time) < time.Millisecond {
				return nil
			}
			return append(j.release(tid), e)
		}
		if h != nil && h.nr == e.Nr && (e.Resolved || len(h.files) == 0 || h.files[0].Resolved) {
			// The same call, seen on entry and inside the kernel. Report it
			// once if the caller gave the real path. File systems on top of
			// others, like overlayfs, open a file twice.
			for _, f := range h.files {
				if sameFile(f, e) {
					return nil
				}
			}
			h.files = append(h.files, e)
			return nil
		}
		var out []event.Event
		if h != nil {
			out = j.release(tid)
		}
		h = j.hold(nil, e.PID, tid, e.Nr, now)
		h.files = append(h.files, e)
		return out
	case *event.Exit:
		var out []event.Event
		for t, h := range j.held {
			if h.pid == e.PID {
				out = append(out, j.release(t)...)
			}
		}
		return append(out, ev)
	}
	return append(j.release(tid), ev)
}

func sameFile(a, b *event.File) bool {
	return a.Op == b.Op && a.Path == b.Path && a.Path2 == b.Path2
}

func (j *joiner) hold(h *heldCall, pid, tid uint32, nr uint64, now time.Time) *heldCall {
	if h == nil {
		h = &heldCall{pid: pid, nr: nr, until: now.Add(resultWait)}
		if len(j.held) == 0 {
			j.next = h.until
		}
		j.held[tid] = h
	}
	return h
}

// expire returns the calls that were held for too long.
func (j *joiner) expire(now time.Time) []event.Event {
	if len(j.held) == 0 || now.Before(j.next) {
		return nil
	}
	var out []event.Event
	j.next = now.Add(resultWait)
	for t, h := range j.held {
		if !now.Before(h.until) {
			out = append(out, j.release(t)...)
		} else if h.until.Before(j.next) {
			j.next = h.until
		}
	}
	return out
}

// openModule opens the file given to finit_module while the caller still has
// it open, for the scanner, and learns its full path.
func openModule(e *event.Syscall) {
	link := fmt.Sprintf("/proc/%d/fd/%d", e.PID, int32(e.Args[0]))
	if path, err := os.Readlink(link); err == nil {
		e.ModuleFile = path
	}
	// O_NONBLOCK: the caller chose the file, and a FIFO must not stall us.
	if f, err := os.OpenFile(link, os.O_RDONLY|unix.O_NONBLOCK, 0); err == nil {
		e.ModuleFD = f // closed by the scanner, or when collected
	}
}
