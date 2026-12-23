package dnsnames

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/event"
)

// drainMax bounds the packets one lookup processes, so a flood of DNS
// traffic cannot stall the event loop.
const drainMax = 512

// Sniffer feeds a Table from the DNS responses seen on any interface.
type Sniffer struct {
	table *Table
	mu    sync.Mutex // guards fd and buf
	fd    int
	buf   []byte

	watcher *Watcher
	observe func(Observation)
	known   func(id uint16, query string) bool
	unsure  []reply // not yet compared with known
}

type reply struct {
	ev *event.DNS
	at time.Time
}

const (
	// askWait is how long to wait for the news that a process sent the
	// question of a reply.
	askWait   = time.Second
	maxUnsure = 4096
)

// Observe calls fn for each suspicious use of DNS in the replies to questions
// that are not known to come from a process, such as those of virtual machines.
// Call it before Run. fn must not call back into s.
func (s *Sniffer) Observe(known func(id uint16, query string) bool, fn func(Observation)) {
	s.watcher, s.observe, s.known = NewWatcher(), fn, known
}

// watch examines the replies that have waited long enough.
func (s *Sniffer) watch(now time.Time) {
	for len(s.unsure) > 0 && now.Sub(s.unsure[0].at) >= askWait {
		e := s.unsure[0].ev
		s.unsure = s.unsure[1:]
		if s.known(e.ID, e.Query) {
			continue
		}
		for _, o := range s.watcher.Add(e, "", now) {
			s.observe(o)
		}
	}
}

// filter accepts unfragmented UDP packets from port 53, starting at the IP
// header. IPv6 packets with extension headers are not recognised.
var filter = []bpf.Instruction{
	bpf.LoadAbsolute{Off: 0, Size: 1},
	bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 4},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: 4, SkipFalse: 7},
	// IPv4
	bpf.LoadAbsolute{Off: 9, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: 11},
	bpf.LoadAbsolute{Off: 6, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 9},
	bpf.LoadMemShift{Off: 0},
	bpf.LoadIndirect{Off: 0, Size: 2},
	bpf.Jump{Skip: 4},
	// IPv6
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 6, SkipTrue: 5},
	bpf.LoadAbsolute{Off: 6, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: 3},
	bpf.LoadAbsolute{Off: 40, Size: 2},
	// source port
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 53, SkipTrue: 1},
	bpf.RetConstant{Val: 0xffff},
	bpf.RetConstant{Val: 0},
}

// Open starts capturing for t. It needs CAP_NET_RAW.
func Open(t *Table) (*Sniffer, error) {
	raw, err := bpf.Assemble(filter)
	if err != nil {
		return nil, err
	}
	prog := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		prog[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	// Protocol 0 receives nothing until bind, so no packet escapes the filter.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("dns capture: %w", err)
	}
	fail := func(err error) (*Sniffer, error) {
		unix.Close(fd)
		return nil, fmt.Errorf("dns capture: %w", err)
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}); err != nil {
		return fail(err)
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20) // best effort
	const all = unix.ETH_P_ALL<<8&0xff00 | unix.ETH_P_ALL>>8       // network byte order
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all}); err != nil {
		return fail(err)
	}
	return &Sniffer{table: t, fd: fd, buf: make([]byte, 65536)}, nil
}

// Names returns the names a was resolved from. The kernel queues a response
// here before the program that asked for it can read it, so draining the
// queue first means the name is known by the time of the connection.
func (s *Sniffer) Names(a netip.Addr) []string {
	now := time.Now()
	s.drain(now)
	return s.table.Names(a, now)
}

func (s *Sniffer) drain(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd < 0 {
		return
	}
	if s.watcher != nil {
		s.watch(now)
	}
	for range drainMax {
		n, _, err := unix.Recvfrom(s.fd, s.buf, unix.MSG_DONTWAIT)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return // EAGAIN: empty
		}
		if msg := payload(s.buf[:n]); msg != nil {
			s.table.Add(msg, now)
			if s.watcher != nil && len(s.unsure) < maxUnsure {
				if e, response, _, ok := Parse(msg); ok && response {
					s.unsure = append(s.unsure, reply{e, now})
				}
			}
		}
	}
}

// Run empties the queue between lookups until ctx is done, then stops
// capturing.
func (s *Sniffer) Run(ctx context.Context) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			unix.Close(s.fd)
			s.fd = -1
			s.mu.Unlock()
			return
		case now := <-t.C:
			s.drain(now)
		}
	}
}
