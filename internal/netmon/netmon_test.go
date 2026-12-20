package netmon

import (
	"net/netip"
	"testing"
	"time"
)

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

func TestNilSafe(t *testing.T) {
	var r *Registry
	r.Observe(netip.MustParseAddr("8.8.8.8"), 1, "tcp", 1, "a", time.Now())
	if r.Len() != 0 || r.Snapshot() != nil {
		t.Fatal("nil registry must be a no-op")
	}
}
