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
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/store"
)

// Registry aggregates outbound connections by remote host. Safe for concurrent
// use.
type Registry struct {
	mu       sync.Mutex
	hosts    map[netip.Addr]*host
	max      int // cap on tracked hosts
	maxPorts int
	maxProcs int

	resolve  bool
	names    map[netip.Addr]string                            // reverse-DNS cache ("" = looked up, no name)
	resolver func(context.Context, netip.Addr) (string, bool) // injectable (tests)

	path string // JSON snapshot path ("" disables persistence)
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
	MaxHosts int  // default 8192
	MaxPorts int  // distinct ports kept per host (default 64)
	MaxProcs int  // distinct pids kept per host (default 64)
	Resolve  bool // resolve each host's name via reverse DNS (best-effort)
	// File is a JSON snapshot path. When set, New loads it so the host
	// history survives restarts, and Save / StartPersister write it back.
	File string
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
	r := &Registry{
		hosts: map[netip.Addr]*host{}, max: cfg.MaxHosts,
		maxPorts: cfg.MaxPorts, maxProcs: cfg.MaxProcs,
		resolve: cfg.Resolve, names: map[netip.Addr]string{},
		resolver: defaultResolver,
		path:     cfg.File,
	}
	if r.path != "" {
		r.load()
	}
	return r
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
		delete(r.names, oldestKey)
	}
}

// ResolvePending looks up a reverse-DNS name for every tracked host that does
// not have one yet (best-effort, bounded concurrency), caching the result —
// including an empty string, so a host that has no PTR record is not retried.
// It returns how many names it newly resolved. Runs the lookups itself, so call
// it from a background goroutine (see StartResolver), never the event loop.
func (r *Registry) ResolvePending(ctx context.Context) int {
	if r == nil || !r.resolve || r.resolver == nil {
		return 0
	}
	r.mu.Lock()
	var pending []netip.Addr
	for ip := range r.hosts {
		if _, done := r.names[ip]; !done {
			pending = append(pending, ip)
		}
	}
	r.mu.Unlock()
	if len(pending) == 0 {
		return 0
	}
	const maxConc = 8
	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup
	var rmu sync.Mutex
	resolved := make(map[netip.Addr]string, len(pending))
	for _, ip := range pending {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(ip netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			name, _ := r.resolver(ctx, ip)
			rmu.Lock()
			resolved[ip] = name
			rmu.Unlock()
		}(ip)
	}
	wg.Wait()
	n := 0
	r.mu.Lock()
	for ip, name := range resolved {
		r.names[ip] = name
		if name != "" {
			n++
		}
	}
	r.mu.Unlock()
	return n
}

// StartResolver runs ResolvePending on a background goroutine: shortly after
// start, then periodically, until ctx is cancelled. A no-op unless resolution
// is enabled.
func (r *Registry) StartResolver(ctx context.Context) {
	if r == nil || !r.resolve {
		return
	}
	go func() {
		initial := time.NewTimer(2 * time.Second)
		defer initial.Stop()
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-initial.C:
				r.ResolvePending(ctx)
			case <-tick.C:
				r.ResolvePending(ctx)
			}
		}
	}()
}

// defaultResolver is the real reverse-DNS lookup, with a short timeout.
func defaultResolver(ctx context.Context, ip netip.Addr) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(cctx, ip.String())
	if err != nil || len(names) == 0 {
		return "", false
	}
	return strings.TrimSuffix(names[0], "."), true
}

// --- persistence: a JSON snapshot that survives restarts ---

// persisted is the on-disk shape of the registry.
type persisted struct {
	Saved time.Time       `json:"saved"`
	Hosts []persistedHost `json:"hosts"`
}

type persistedHost struct {
	IP     string    `json:"ip"`
	Name   string    `json:"name,omitempty"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Count  uint64    `json:"count"`
	Ports  []int     `json:"ports,omitempty"`
	Protos []string  `json:"protos,omitempty"`
	Procs  []ProcRef `json:"procs,omitempty"`
}

// Save writes the current registry to the snapshot file atomically. A no-op
// when persistence is disabled. Nil-safe.
func (r *Registry) Save() error {
	if r == nil || r.path == "" {
		return nil
	}
	r.mu.Lock()
	snap := persisted{Saved: time.Now(), Hosts: make([]persistedHost, 0, len(r.hosts))}
	for ip, h := range r.hosts {
		ph := persistedHost{
			IP: ip.String(), Name: r.names[ip], First: h.first, Last: h.last, Count: h.count,
		}
		for p := range h.ports {
			ph.Ports = append(ph.Ports, int(p))
		}
		sort.Ints(ph.Ports)
		for p := range h.protos {
			ph.Protos = append(ph.Protos, p)
		}
		sort.Strings(ph.Protos)
		for pid, comm := range h.procs {
			ph.Procs = append(ph.Procs, ProcRef{PID: pid, Comm: comm})
		}
		sort.Slice(ph.Procs, func(i, j int) bool { return ph.Procs[i].PID < ph.Procs[j].PID })
		snap.Hosts = append(snap.Hosts, ph)
	}
	r.mu.Unlock()
	sort.Slice(snap.Hosts, func(i, j int) bool { return snap.Hosts[i].Last.After(snap.Hosts[j].Last) })

	// Gzip the snapshot when the path opts in with a ".gz" suffix (the default
	// under the embedded store), keeping one rotated backup; otherwise write
	// plain JSON. Either way the write is atomic and 0600.
	if strings.HasSuffix(r.path, ".gz") {
		return store.WriteJSONGz(r.path, snap, 1)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".hosts-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, r.path)
}

// load reads a snapshot written by Save, most-recently-contacted hosts first up
// to the host cap. Missing or corrupt files leave the registry empty. It reads
// the gzip form transparently and falls back to a legacy uncompressed file.
func (r *Registry) load() {
	var snap persisted
	if strings.HasSuffix(r.path, ".gz") {
		if ok, err := store.ReadJSONGz(r.path, &snap); !ok || err != nil {
			return
		}
	} else {
		b, err := os.ReadFile(r.path)
		if err != nil {
			return
		}
		if err := json.Unmarshal(b, &snap); err != nil {
			return
		}
	}
	sort.Slice(snap.Hosts, func(i, j int) bool { return snap.Hosts[i].Last.After(snap.Hosts[j].Last) })
	for _, ph := range snap.Hosts {
		if len(r.hosts) >= r.max {
			break
		}
		ip, err := netip.ParseAddr(ph.IP)
		if err != nil || !ip.IsValid() {
			continue
		}
		h := &host{
			first: ph.First, last: ph.Last, count: ph.Count,
			ports: map[uint16]struct{}{}, protos: map[string]struct{}{}, procs: map[uint32]string{},
		}
		for _, p := range ph.Ports {
			if p >= 0 && p <= 65535 && len(h.ports) < r.maxPorts {
				h.ports[uint16(p)] = struct{}{}
			}
		}
		for _, p := range ph.Protos {
			h.protos[p] = struct{}{}
		}
		for _, pr := range ph.Procs {
			if len(h.procs) < r.maxProcs {
				h.procs[pr.PID] = pr.Comm
			}
		}
		r.hosts[ip] = h
		if ph.Name != "" {
			r.names[ip] = ph.Name
		}
	}
}

// StartPersister saves the registry every `every` (minimum 5s) on a background
// goroutine, and once more when ctx is cancelled, so the latest state is kept on
// a clean shutdown. A no-op when persistence is disabled.
func (r *Registry) StartPersister(ctx context.Context, every time.Duration) {
	if r == nil || r.path == "" {
		return
	}
	if every < 5*time.Second {
		every = 5 * time.Second
	}
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				if err := r.Save(); err != nil {
					slog.Warn("netmon: final host-registry save failed", "err", err)
				}
				return
			case <-tick.C:
				if err := r.Save(); err != nil {
					slog.Warn("netmon: host-registry save failed", "err", err)
				}
			}
		}
	}()
}

// ProcRef names a local process that reached a host.
type ProcRef struct {
	PID  uint32 `json:"pid"`
	Comm string `json:"comm,omitempty"`
}

// HostView is one host's aggregated record, for the API and GUI.
type HostView struct {
	IP       string    `json:"ip"`
	Hostname string    `json:"hostname,omitempty"` // reverse-DNS name, if resolved
	Foreign  bool      `json:"foreign"`            // routable public address (not private/CGNAT/link-local)
	Private  bool      `json:"private"`
	Count    uint64    `json:"count"`
	Ports    []int     `json:"ports"`
	Protos   []string  `json:"protos"`
	Procs    []ProcRef `json:"procs"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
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
			IP: ip.String(), Hostname: r.names[ip], Count: h.count, First: h.first, Last: h.last,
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
