package probe

import (
	"encoding/binary"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/dnsnames"
)

// DNS returns the tracker of the lookups that processes make.
func (p *Probe) DNS() *dnsnames.Tracker { return p.dns }

var dnsKinds = map[perchDnsKind]dnsnames.PacketKind{
	perchDnsKindDNS_SENT: dnsnames.Sent, perchDnsKindDNS_RECEIVED: dnsnames.Received,
	perchDnsKindDNS_LOOKUP: dnsnames.Lookup, perchDnsKindDNS_RESOLVED: dnsnames.Resolved,
}

func (p *Probe) dnsPacket(e *perchDnsEvent) *dnsnames.Packet {
	out := &dnsnames.Packet{Header: p.hdr(&e.Hdr), Kind: dnsKinds[perchDnsKind(e.Kind)], Status: e.Status, Protocol: "udp"}
	if e.Protocol == unix.IPPROTO_TCP {
		out.Protocol = "tcp"
	}
	if e.Family != 0 {
		out.Server = addr(e.Family, e.Server)
	}
	data := e.Data[:min(int(e.Len), len(e.Data))]
	if out.Kind != dnsnames.Resolved {
		out.Data = append([]byte(nil), data...)
		return out
	}
	const size = 18 // struct dns_addr
	for ; len(data) >= size; data = data[size:] {
		if f := binary.NativeEndian.Uint16(data); f == unix.AF_INET || f == unix.AF_INET6 {
			out.Addrs = append(out.Addrs, addr(f, [16]byte(data[2:size])))
		}
	}
	return out
}

// libcPaths are where C libraries are found on x86_64.
var libcPaths = []string{
	"/lib64/libc.so.6", "/usr/lib64/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/libc.so.6",
	"/lib/ld-musl-x86_64.so.1",
}

type inode struct{ dev, ino uint64 }

// libcHook holds the links to getaddrinfo in each C library.
type libcHook struct {
	mu     sync.Mutex
	closed bool
	links  map[inode][]link.Link
}

// HookLibc attaches to getaddrinfo in the C libraries of the host. It reveals
// the lookups that go to a local service in another way than DNS. An update
// replaces the library, so call this from time to time.
func (p *Probe) HookLibc() {
	h := &p.libc
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if h.links == nil {
		h.links = map[inode][]link.Link{}
	}
	for _, path := range libcPaths {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		st, err := os.Stat(real)
		if err != nil {
			continue
		}
		sys := st.Sys().(*syscall.Stat_t)
		id := inode{sys.Dev, sys.Ino}
		if _, done := h.links[id]; done {
			continue
		}
		h.links[id] = nil // try each only once
		ex, err := link.OpenExecutable(real)
		if err != nil {
			slog.Warn("optional probe not attached", "probe", "getaddrinfo", "file", real, "err", err)
			continue
		}
		enter, err := ex.Uprobe("getaddrinfo", p.objs.GetaddrinfoEnter, nil)
		if err != nil {
			slog.Warn("optional probe not attached", "probe", "getaddrinfo", "file", real, "err", err)
			continue
		}
		exit, err := ex.Uretprobe("getaddrinfo", p.objs.GetaddrinfoExit, nil)
		if err != nil {
			enter.Close()
			slog.Warn("optional probe not attached", "probe", "getaddrinfo", "file", real, "err", err)
			continue
		}
		h.links[id] = []link.Link{enter, exit}
	}
}

func (h *libcHook) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for _, ls := range h.links {
		for _, l := range ls {
			l.Close()
		}
	}
}
