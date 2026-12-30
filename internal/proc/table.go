// Package proc maintains an in-memory process table built from /proc at
// startup and kept current from exec/fork/exit events. Detections use it
// for ancestry and per-process state.
package proc

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/event"
)

// Process is what we know about a live (or recently exited) process.
type Process struct {
	PID      uint32
	PPID     uint32
	UID      uint32
	EUID     uint32
	SUID     uint32 // saved set-user-ID
	Comm     string
	Exe      string
	Deleted  bool // its file was not on disk any more when perch started
	Args     []string
	Start    time.Time
	ExecAt   time.Time // last exec time; zero if never seen exec
	Exited   bool
	ExitAt   time.Time
	FromProc bool // seeded from /proc rather than observed

	// Container is where the process ran its current image; nil on the host.
	Container *event.Containment
	// Setup marks runc preparing a container, until it runs the command.
	Setup bool

	// Detection state.
	LastOutbound time.Time // last outbound TCP connect
	MemfdAt      time.Time // last memfd_create
	// Listening is set while the process itself waits for others at a port.
	Listening *Listener
	// Origin is the closest process above that did so when this one, or the
	// program that it was before, was started. It is still known when the
	// processes in between are gone.
	Origin *Listener
}

// Cmdline returns the argv joined by spaces.
func (p *Process) Cmdline() string { return strings.Join(p.Args, " ") }

// Name returns the best short name: exe basename, else comm.
func (p *Process) Name() string {
	if p.Exe != "" {
		return filepath.Base(p.Exe)
	}
	return p.Comm
}

// Table is a concurrency-safe process table.
type Table struct {
	mu sync.RWMutex
	// procs holds processes that never change: an update puts a changed copy in
	// their place. So a Snapshot can share them.
	procs map[uint32]*Process
	// how long exited processes are kept for late lookups (e.g. orphans).
	retain time.Duration
}

// NewTable returns an empty table.
func NewTable() *Table {
	return &Table{procs: make(map[uint32]*Process), retain: 30 * time.Second}
}

// Seed populates the table from /proc.
func (t *Table) Seed() error {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		if p := readProc(uint32(pid)); p != nil {
			t.procs[p.PID] = p
		}
	}
	return nil
}

func readProc(pid uint32) *Process {
	dir := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return nil
	}
	p := &Process{PID: pid, FromProc: true}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		switch k {
		case "Name":
			p.Comm = strings.TrimSpace(v)
		case "PPid":
			if len(f) > 0 {
				n, _ := strconv.ParseUint(f[0], 10, 32)
				p.PPID = uint32(n)
			}
		case "Uid":
			if len(f) > 2 {
				n, _ := strconv.ParseUint(f[0], 10, 32)
				m, _ := strconv.ParseUint(f[1], 10, 32)
				s, _ := strconv.ParseUint(f[2], 10, 32)
				p.UID, p.EUID, p.SUID = uint32(n), uint32(m), uint32(s)
			}
		}
	}
	exe, _ := os.Readlink(dir + "/exe")
	p.Exe, p.Deleted = CutDeleted(exe)
	if cl, err := os.ReadFile(dir + "/cmdline"); err == nil {
		cl = bytes.TrimRight(cl, "\x00")
		if len(cl) > 0 {
			for _, a := range bytes.Split(cl, []byte{0}) {
				p.Args = append(p.Args, string(a))
			}
		}
	}
	return p
}

// CutDeleted splits a path as the kernel shows it in /proc into the path and
// whether the file is gone, which the kernel tells by a word at the end. What is
// only in memory (/memfd:NAME) counts as gone.
func CutDeleted(path string) (string, bool) {
	return strings.CutSuffix(path, " (deleted)")
}

// Image returns the program that a process runs, and whether its file is gone.
func Image(pid uint32) (string, bool) {
	exe, _ := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
	return CutDeleted(exe)
}

// Get returns a copy of the process, if known.
func (t *Table) Get(pid uint32) (Process, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	p, ok := t.procs[pid]
	if !ok {
		return Process{}, false
	}
	return *p, true
}

// Update changes the process under lock. It is a no-op for unknown pids.
func (t *Table) Update(pid uint32, fn func(*Process)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.procs[pid]; ok {
		fn(t.replace(p))
	}
}

// replace puts a copy of p in the table, to be changed before t.mu is unlocked.
func (t *Table) replace(p *Process) *Process {
	c := *p
	t.procs[p.PID] = &c
	return &c
}

// Snapshot is a process and its ancestors as they were at one moment, whatever
// happens to them later. The processes must not be changed.
type Snapshot struct {
	Self      *Process   // nil if unknown
	Parent    *Process   // nil if unknown
	Ancestors []*Process // nearest first
}

// Snapshot returns pid, up to max of its ancestors, and ppid, which is the
// parent according to the event and nearly always the first ancestor.
func (t *Table) Snapshot(pid, ppid uint32, max int) Snapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s := Snapshot{Self: t.procs[pid], Parent: t.procs[ppid]}
	if s.Self != nil {
		s.Ancestors = t.ancestors(s.Self, max)
	}
	return s
}

func (t *Table) ancestors(p *Process, max int) []*Process {
	out := make([]*Process, 0, 8)
	self := p.PID
	for len(out) < max {
		parent, ok := t.procs[p.PPID]
		if !ok || parent.PID == self || slices.Contains(out, parent) {
			break
		}
		out = append(out, parent)
		p = parent
	}
	return out
}

// Ancestors returns up to max ancestors of pid, nearest first.
func (t *Table) Ancestors(pid uint32, max int) []Process {
	t.mu.RLock()
	defer t.mu.RUnlock()
	p, ok := t.procs[pid]
	if !ok {
		return nil
	}
	var out []Process
	for _, a := range t.ancestors(p, max) {
		out = append(out, *a)
	}
	return out
}

// Observe applies an event to the table. It returns the process state
// *before* the event was applied (useful for exec, where the old image
// matters) and whether it was known.
func (t *Table) Observe(ev event.Event) (prev Process, known bool) {
	h := ev.Hdr()
	t.mu.Lock()
	defer t.mu.Unlock()

	p, known := t.procs[h.PID]
	if known {
		prev = *p
	}

	// PID reuse: the kernel can hand a freshly created process a pid that, within
	// our retention window, still names a process we recorded as exited. That new
	// process is unrelated to its predecessor, so none of the dead process's
	// state — image, ancestry, Start, and especially the LastOutbound / MemfdAt
	// correlation timestamps that feed exec rules — may leak into it. Treat the
	// entry as absent: start fresh below, and report PrevKnown=false so
	// exec-after-outbound / memfd-then-exec cannot false-fire on the reused pid.
	// (An Exit for an already-exited pid is just a late/duplicate exit, not
	// reuse, so leave it alone.)
	if _, isExit := ev.(*event.Exit); known && p.Exited && !isExit {
		known = false
		prev = Process{}
	}

	switch e := ev.(type) {
	case *event.Fork:
		np := &Process{PID: h.PID, PPID: h.PPID, UID: h.UID, EUID: h.EUID, SUID: h.EUID, Comm: h.Comm, Start: h.Time, Container: h.Container}
		// A fork inherits its parent's image and credentials.
		if parent, ok := t.procs[h.PPID]; ok && !parent.Exited {
			np.Exe, np.Deleted, np.Args, np.SUID = parent.Exe, parent.Deleted, parent.Args, parent.SUID
			np.LastOutbound = parent.LastOutbound
			np.Setup = parent.Setup
			if np.Origin = parent.Origin; parent.Listening != nil {
				np.Origin = parent.Listening
			}
		}
		t.procs[h.PID] = np
	case *event.Exec:
		if !known {
			p = &Process{PID: h.PID, Start: h.Time}
			t.procs[h.PID] = p
		} else {
			p = t.replace(p)
		}
		// After exec the saved set-user-ID is the new effective UID.
		p.PPID, p.UID, p.EUID, p.SUID, p.Comm = h.PPID, h.UID, h.EUID, h.EUID, h.Comm
		p.Exe, p.Deleted, p.Args, p.ExecAt = e.Filename, false, e.Args, h.Time
		p.Container, p.Setup = h.Container, e.RuncInit
		p.Exited = false
		if p.Listening != nil { // a socket is normally closed by exec
			p.Origin, p.Listening = p.Listening, nil
		}
	case *event.Exit:
		if known {
			p = t.replace(p)
			p.Exited, p.ExitAt = true, h.Time
		}
	default:
		if !known {
			// First sighting of a process we missed (e.g. started before
			// seeding raced). Record the basics.
			t.procs[h.PID] = &Process{PID: h.PID, PPID: h.PPID, UID: h.UID, EUID: h.EUID, SUID: h.EUID, Comm: h.Comm, Start: h.Time, Container: h.Container}
		} else if p.EUID != h.EUID || p.UID != h.UID || h.Comm != "" && p.Comm != h.Comm {
			p = t.replace(p)
			p.EUID, p.UID = h.EUID, h.UID
			if h.Comm != "" {
				p.Comm = h.Comm
			}
		}
	}
	if e, ok := ev.(*event.Net); ok && e.Dir == event.NetListen && e.SrcPort != 0 {
		p := t.replace(t.procs[h.PID])
		var ports []Port
		if p.Listening != nil {
			ports = p.Listening.Ports
		}
		if n := (Port{"tcp", e.SrcPort, e.Src.IsLoopback()}); !slices.Contains(ports, n) && len(ports) < maxPorts {
			ports = append(slices.Clone(ports), n)
		}
		p.Listening = &Listener{PID: p.PID, Exe: p.Exe, Comm: p.Comm, Ports: ports, At: h.Time}
	}
	return prev, known
}

// GC removes processes that exited more than the retention period ago.
func (t *Table) GC(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for pid, p := range t.procs {
		if p.Exited && now.Sub(p.ExitAt) > t.retain {
			delete(t.procs, pid)
		}
	}
}

// Len returns the number of tracked processes.
func (t *Table) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.procs)
}

// Live returns the pids of tracked processes that have not exited and were
// first seen before the cutoff time.
func (t *Table) Live(before time.Time) []uint32 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]uint32, 0, len(t.procs))
	for pid, p := range t.procs {
		if !p.Exited && (p.Start.IsZero() || p.Start.Before(before)) {
			out = append(out, pid)
		}
	}
	return out
}
