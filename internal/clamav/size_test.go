package clamav

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestSize measures loading and matching with as many signatures as the
// official databases have. Run it with SIZE=1.
func TestSize(t *testing.T) {
	if os.Getenv("SIZE") == "" {
		t.Skip("SIZE is not set")
	}
	r := rand.New(rand.NewSource(1))
	exe, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	piece := func(n int) string { // looks like code, but does not occur
		at := r.Intn(len(exe) - n)
		b := append([]byte(nil), exe[at:at+n]...)
		b[r.Intn(n)] ^= byte(1 + r.Intn(255))
		b[r.Intn(n)] ^= byte(1 + r.Intn(255))
		return hex.EncodeToString(b)
	}
	db := New()
	start := time.Now()
	var hash [32]byte
	feed := func(name string, n int, line func(i int) string) {
		var b strings.Builder
		for i := range n {
			b.WriteString(line(i))
			if b.Len() > 1<<20 || i == n-1 {
				if err := db.loadLines(name, strings.NewReader(b.String())); err != nil {
					t.Fatal(err)
				}
				b.Reset()
			}
		}
	}
	feed("a.hdb", 2_000_000, func(i int) string {
		r.Read(hash[:])
		return fmt.Sprintf("%x:%d:Win.Trojan.Agent-%d\n", hash[:16], r.Intn(1<<20), i)
	})
	feed("a.hsb", 2_000_000, func(i int) string {
		r.Read(hash[:])
		return fmt.Sprintf("%x:%d:Win.Malware.Generic-%d-0\n", hash[:], r.Intn(1<<20), i)
	})
	feed("a.ndb", 60_000, func(i int) string {
		return fmt.Sprintf("Unix.Trojan.A-%d:%d:*:%s*%s\n", i, []int{0, 6}[i%2], piece(20), piece(12))
	})
	feed("a.ldb", 40_000, func(i int) string {
		return fmt.Sprintf("Unix.Trojan.B-%d;Engine:81-255,Target:%d;0&1&2;%s;%s;%s\n", i, []int{0, 6}[i%2], piece(16), piece(10), piece(8))
	})
	fed := time.Since(start)
	db.finish()
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	t.Logf("%+v: parsed in %v, finished in %v, %d MB", db.Stats(), fed, time.Since(start)-fed, m.HeapAlloc>>20)
	for _, p := range []string{"/bin/true", "/bin/bash", "/usr/bin/python3", "/proc/self/exe", "/usr/bin/docker", "/usr/bin/dockerd"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		start := time.Now()
		n, _, err := db.MatchContent(b)
		t.Logf("%s: %.1f MB in %v %s %v", p, float64(len(b))/1e6, time.Since(start), n, err)
	}
	b := make([]byte, 128<<20)
	r.Read(b)
	for _, c := range []struct{ name, head string }{{"random", "\x7fELF"}, {"zeros", "\x7fELF"}} {
		copy(b, c.head)
		start := time.Now()
		_, _, err := db.MatchContent(b)
		t.Logf("%s: 134 MB in %v %v", c.name, time.Since(start), err)
		clear(b)
	}
	runtime.KeepAlive(db)
}
