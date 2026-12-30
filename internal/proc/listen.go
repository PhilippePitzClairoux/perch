package proc

import (
	"slices"
	"time"
)

// maxPorts is how many ports of a process are kept.
const maxPorts = 32

// Port is one that a process has bound.
type Port struct {
	Proto  string // tcp or udp
	Number uint16
	Local  bool // only programs on this computer can reach it
}

// Listener is a process that waits for others at a port. It never changes.
type Listener struct {
	PID       uint32
	Exe, Comm string
	Ports     []Port
	At        time.Time // when that was seen last
}

// SetListening replaces what is known about ports by what was found at a time.
// What an event told later than that stays.
func (t *Table) SetListening(ports map[uint32][]Port, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for pid, p := range t.procs {
		now := ports[pid]
		if p.Exited || p.Listening == nil && len(now) == 0 || p.Listening != nil && p.Listening.At.After(at) {
			continue
		}
		p = t.replace(p)
		if p.Listening = nil; len(now) > 0 {
			p.Listening = &Listener{PID: pid, Exe: p.Exe, Comm: p.Comm, Ports: slices.Clone(now[:min(len(now), maxPorts)]), At: at}
		}
	}
}
