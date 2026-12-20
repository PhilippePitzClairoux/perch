// Package netmon keeps a running registry of the remote hosts the monitored
// machine has contacted. It is fed outbound-connection events from the live
// stream and aggregates them by remote IP — which ports and protocols were
// used, how many times, when first and last, and which local processes reached
// out — so an analyst can answer "every foreign host this box has talked to"
// and pivot from a host to the processes behind it. It complements the
// per-socket snapshot in internal/sysmon (which shows live sockets and pairs
// the two ends of a connection) with durable, aggregated history.
package netmon

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Registry aggregates outbound connections by remote host. Safe for concurrent
// use.
type Registry struct {
	mu       sync.Mutex
	hosts    map[netip.Addr]*host
	max      int // cap on tracked hosts
	maxPorts int
	maxProcs int
}

type host struct {
	first, last time.Time
	count       uint64
	ports       map[uint16]struct{}
	protos      map[string]struct{}
	procs       map[uint32]string // pid -> comm
}

// Config tunes the registry. Zero values pick sensible defaults.
type Config struct {
	MaxHosts int // default 8192
	MaxPorts int // distinct ports kept per host (default 64)
	MaxProcs int // distinct pids kept per host (default 64)
}

// New creates a registry.
func New(cfg Config) *Registry {
	if cfg.MaxHosts <= 0 {
		cfg.MaxHosts = 8192
	}
	if cfg.MaxPorts <= 0 {
		cfg.MaxPorts = 64
	}
	if cfg.MaxProcs <= 0 {
		cfg.MaxProcs = 64
	}
	return &Registry{
		hosts: map[netip.Addr]*host{}, max: cfg.MaxHosts,
		maxPorts: cfg.MaxPorts, maxProcs: cfg.MaxProcs,
	}
}

// Observe records an outbound connection to dst:port over proto by pid/comm.
// Loopback, unspecified and invalid destinations are ignored. Nil-safe.
func (r *Registry) Observe(dst netip.Addr, port uint16, proto string, pid uint32, comm string, t time.Time) {
	if r == nil || !dst.IsValid() || dst.IsLoopback() || dst.IsUnspecified() {
		return
	}
	if t.IsZero() {
		t = time.Now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hosts[dst]
	if h == nil {
		if len(r.hosts) >= r.max {
			r.evictOldestLocked()
		}
		h = &host{first: t, ports: map[uint16]struct{}{}, protos: map[string]struct{}{}, procs: map[uint32]string{}}
		r.hosts[dst] = h
	}
	h.count++
	if t.After(h.last) {
		h.last = t
	}
	if _, ok := h.ports[port]; !ok && len(h.ports) < r.maxPorts {
		h.ports[port] = struct{}{}
	}
	if proto != "" {
		h.protos[proto] = struct{}{}
	}
	if pid != 0 {
		if _, ok := h.procs[pid]; !ok && len(h.procs) < r.maxProcs {
			h.procs[pid] = comm
		}
	}
}

func (r *Registry) evictOldestLocked() {
	var oldestKey netip.Addr
	var oldest time.Time
	first := true
	for k, h := range r.hosts {
		if first || h.last.Before(oldest) {
			oldestKey, oldest, first = k, h.last, false
		}
	}
	if !first {
		delete(r.hosts, oldestKey)
	}
}

// ProcRef names a local process that reached a host.
type ProcRef struct {
	PID  uint32 `json:"pid"`
	Comm string `json:"comm,omitempty"`
}

// HostView is one host's aggregated record, for the API and GUI.
type HostView struct {
	IP      string    `json:"ip"`
	Foreign bool      `json:"foreign"` // routable public address (not private/CGNAT/link-local)
	Private bool      `json:"private"`
	Count   uint64    `json:"count"`
	Ports   []int     `json:"ports"`
	Protos  []string  `json:"protos"`
	Procs   []ProcRef `json:"procs"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// Len reports the number of tracked hosts. Nil-safe.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.hosts)
}

// Snapshot returns every tracked host, most-recently-contacted first.
func (r *Registry) Snapshot() []HostView {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]HostView, 0, len(r.hosts))
	for ip, h := range r.hosts {
		v := HostView{
			IP: ip.String(), Count: h.count, First: h.first, Last: h.last,
			Private: isPrivate(ip), Foreign: !isPrivate(ip),
		}
		for p := range h.ports {
			v.Ports = append(v.Ports, int(p))
		}
		sort.Ints(v.Ports)
		for p := range h.protos {
			v.Protos = append(v.Protos, p)
		}
		sort.Strings(v.Protos)
		for pid, comm := range h.procs {
			v.Procs = append(v.Procs, ProcRef{PID: pid, Comm: comm})
		}
		sort.Slice(v.Procs, func(i, j int) bool { return v.Procs[i].PID < v.Procs[j].PID })
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// isPrivate reports whether an address is non-routable on the public internet
// (loopback, private, link-local, CGNAT, ULA) and so not a "foreign" host.
func isPrivate(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() {
		return true
	}
	// RFC 6598 carrier-grade NAT 100.64.0.0/10.
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
	}
	return false
}
