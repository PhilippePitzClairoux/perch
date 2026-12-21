package netmon

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResolvePending(t *testing.T) {
	r := New(Config{Resolve: true})
	// Inject a fake resolver: 8.8.8.8 has a name, 1.2.3.4 does not.
	r.resolver = func(_ context.Context, ip netip.Addr) (string, bool) {
		if ip == netip.MustParseAddr("8.8.8.8") {
			return "dns.google", true
		}
		return "", false
	}
	now := time.Now()
	r.Observe(netip.MustParseAddr("8.8.8.8"), 443, "tcp", 1, "curl", now)
	r.Observe(netip.MustParseAddr("1.2.3.4"), 443, "tcp", 1, "curl", now)

	if got := r.ResolvePending(context.Background()); got != 1 {
		t.Fatalf("resolved=%d want 1", got)
	}
	names := map[string]string{}
	for _, h := range r.Snapshot() {
		names[h.IP] = h.Hostname
	}
	if names["8.8.8.8"] != "dns.google" {
		t.Fatalf("8.8.8.8 hostname=%q want dns.google", names["8.8.8.8"])
	}
	if names["1.2.3.4"] != "" {
		t.Fatalf("1.2.3.4 hostname=%q want empty", names["1.2.3.4"])
	}

	// A second pass does no work (both already cached, including the negative).
	if got := r.ResolvePending(context.Background()); got != 0 {
		t.Fatalf("second pass resolved=%d want 0", got)
	}

	// Resolution disabled => no lookups, no names.
	r2 := New(Config{}) // Resolve defaults false
	r2.resolver = func(context.Context, netip.Addr) (string, bool) {
		t.Fatal("resolver must not be called when disabled")
		return "", false
	}
	r2.Observe(netip.MustParseAddr("8.8.8.8"), 443, "tcp", 1, "curl", now)
	if got := r2.ResolvePending(context.Background()); got != 0 {
		t.Fatalf("disabled resolved=%d want 0", got)
	}
}

func TestObserveAndSnapshot(t *testing.T) {
	r := New(Config{})
	base := time.Now()
	r.Observe(netip.MustParseAddr("8.8.8.8"), 53, "udp", 100, "resolver", base)
	r.Observe(netip.MustParseAddr("8.8.8.8"), 443, "tcp", 100, "resolver", base.Add(time.Second))
	r.Observe(netip.MustParseAddr("8.8.8.8"), 443, "tcp", 101, "curl", base.Add(2*time.Second))
	r.Observe(netip.MustParseAddr("10.0.0.5"), 22, "tcp", 102, "ssh", base)
	// Loopback and unspecified are ignored.
	r.Observe(netip.MustParseAddr("127.0.0.1"), 7117, "tcp", 1, "x", base)
	r.Observe(netip.Addr{}, 0, "tcp", 1, "x", base)

	if r.Len() != 2 {
		t.Fatalf("len=%d want 2", r.Len())
	}
	snap := r.Snapshot()
	var g *HostView
	for i := range snap {
		if snap[i].IP == "8.8.8.8" {
			g = &snap[i]
		}
	}
	if g == nil {
		t.Fatal("8.8.8.8 missing")
	}
	if g.Count != 3 {
		t.Fatalf("count=%d want 3", g.Count)
	}
	if !g.Foreign || g.Private {
		t.Fatal("8.8.8.8 should be foreign")
	}
	if len(g.Ports) != 2 || g.Ports[0] != 53 || g.Ports[1] != 443 {
		t.Fatalf("ports=%v", g.Ports)
	}
	if len(g.Procs) != 2 {
		t.Fatalf("procs=%v", g.Procs)
	}
	// Private host flagged correctly.
	for i := range snap {
		if snap[i].IP == "10.0.0.5" && (snap[i].Foreign || !snap[i].Private) {
			t.Fatal("10.0.0.5 should be private")
		}
	}
}

func TestEvictOldest(t *testing.T) {
	r := New(Config{MaxHosts: 2})
	r.Observe(netip.MustParseAddr("1.1.1.1"), 1, "tcp", 1, "a", time.Unix(100, 0))
	r.Observe(netip.MustParseAddr("2.2.2.2"), 1, "tcp", 1, "a", time.Unix(200, 0))
	r.Observe(netip.MustParseAddr("3.3.3.3"), 1, "tcp", 1, "a", time.Unix(300, 0))
	if r.Len() != 2 {
		t.Fatalf("len=%d want 2", r.Len())
	}
	if _, ok := r.hosts[netip.MustParseAddr("1.1.1.1")]; ok {
		t.Fatal("oldest host should be evicted")
	}
}

func TestForeignClassification(t *testing.T) {
	cases := map[string]bool{ // ip -> foreign?
		"8.8.8.8":         true,
		"1.1.1.1":         true,
		"192.168.1.1":     false,
		"10.1.2.3":        false,
		"172.16.0.1":      false,
		"169.254.1.1":     false, // link-local
		"100.64.0.1":      false, // CGNAT
		"2606:4700::1111": true,
		"fd00::1":         false, // ULA
	}
	for ip, foreign := range cases {
		if got := !isPrivate(netip.MustParseAddr(ip)); got != foreign {
			t.Errorf("%s foreign=%v want %v", ip, got, foreign)
		}
	}
}

func TestPersistRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts.json")
	now := time.Now().Truncate(time.Second)

	r := New(Config{File: path})
	r.Observe(netip.MustParseAddr("8.8.8.8"), 53, "udp", 10, "dig", now.Add(-time.Minute))
	r.Observe(netip.MustParseAddr("8.8.8.8"), 443, "tcp", 11, "curl", now)
	r.Observe(netip.MustParseAddr("1.1.1.1"), 443, "tcp", 12, "wget", now.Add(-2*time.Minute))
	r.names[netip.MustParseAddr("8.8.8.8")] = "dns.google"
	if err := r.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if fi, err := os.Stat(path); err != nil {
		t.Fatalf("stat: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("perm = %v, want 0600", fi.Mode().Perm())
	}

	// A fresh registry pointed at the same file reloads the history.
	r2 := New(Config{File: path})
	if r2.Len() != 2 {
		t.Fatalf("reloaded hosts = %d, want 2", r2.Len())
	}
	snap := r2.Snapshot()
	// Most-recently-contacted first.
	if snap[0].IP != "8.8.8.8" {
		t.Fatalf("first host = %s, want 8.8.8.8", snap[0].IP)
	}
	g := snap[0]
	if g.Count != 2 || g.Hostname != "dns.google" {
		t.Errorf("8.8.8.8: count=%d hostname=%q, want 2 dns.google", g.Count, g.Hostname)
	}
	if len(g.Ports) != 2 || g.Ports[0] != 53 || g.Ports[1] != 443 {
		t.Errorf("8.8.8.8 ports = %v, want [53 443]", g.Ports)
	}
	if !g.Last.Equal(now) {
		t.Errorf("8.8.8.8 last = %v, want %v", g.Last, now)
	}
	if len(g.Procs) != 2 {
		t.Errorf("8.8.8.8 procs = %v, want 2", g.Procs)
	}

	// Further observations continue to accumulate on the reloaded state.
	r2.Observe(netip.MustParseAddr("8.8.8.8"), 443, "tcp", 11, "curl", now.Add(time.Minute))
	if c := r2.Snapshot()[0].Count; c != 3 {
		t.Errorf("after reload+observe count = %d, want 3", c)
	}
}

func TestPersistDisabledAndMissing(t *testing.T) {
	// No File: Save is a no-op, nothing written.
	r := New(Config{})
	r.Observe(netip.MustParseAddr("8.8.8.8"), 443, "tcp", 1, "x", time.Now())
	if err := r.Save(); err != nil {
		t.Fatalf("Save with no file: %v", err)
	}
	// Missing file loads to an empty registry without error.
	r2 := New(Config{File: filepath.Join(t.TempDir(), "absent.json")})
	if r2.Len() != 0 {
		t.Fatalf("missing file: len = %d, want 0", r2.Len())
	}
}

func TestNilSafe(t *testing.T) {
	var r *Registry
	r.Observe(netip.MustParseAddr("8.8.8.8"), 1, "tcp", 1, "a", time.Now())
	if r.Len() != 0 || r.Snapshot() != nil {
		t.Fatal("nil registry must be a no-op")
	}
}
