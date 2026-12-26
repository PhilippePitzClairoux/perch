//go:build yara

package scan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

func TestPickRegions(t *testing.T) {
	const maps = `00400000-00401000 r-xp 00000000 fe:00 12 /usr/bin/x
01000000-01002000 rw-p 00000000 00:00 0 [heap]
02000000-02001000 rwxp 00000000 00:00 0
02001000-02002000 rw-p 00000000 00:00 0
03000000-03001000 r--p 00000000 00:01 99 /memfd:a (deleted)
03001000-03002000 r-xp 00001000 00:01 99 /memfd:a (deleted)
03002000-03003000 rw-p 00000000 00:00 0
04000000-04001000 r-xp 00000000 fe:00 13 /usr/lib/y.so (deleted)
05000000-05001000 --xp 00000000 00:00 0
7ffd0000-7ffd2000 r-xp 00000000 00:00 0 [vdso]
7fff0000-7fff2000 rwxp 00000000 00:00 0 [stack]
`
	got := pickRegions(strings.NewReader(maps), func(at uint64) bool { return at == 0x3000000 })
	want := [][2]uint64{{0x2000000, 0x2001000}, {0x3000000, 0x3003000}, {0x7fff0000, 0x7fff2000}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, r := range got {
		if r.start != want[i][0] || r.end != want[i][1] {
			t.Errorf("%d: %+v", i, r)
		}
	}
}

// TestMemoryChild is the process that TestMemory examines.
func TestMemoryChild(t *testing.T) {
	mode := os.Getenv("MEMORY_CHILD")
	if mode == "" {
		t.Skip("only for TestMemory")
	}
	prot := unix.PROT_READ | unix.PROT_WRITE
	if mode == "code" {
		prot |= unix.PROT_EXEC
	}
	b, err := unix.Mmap(-1, 0, 8<<20, prot, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []byte("xjdlfe!qbzmpbe") { // not in the file as it is in memory
		b[5<<20+i] = c - 1
	}
	os.Stdout.WriteString("ready\n")
	time.Sleep(time.Minute)
}

func TestMemory(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "r.yar")
	os.WriteFile(rules, []byte(`rule Wicked { meta: severity = "critical" strings: $a = { 77 69 63 6b 65 64 20 70 61 79 6c 6f 61 64 }
		condition: uint32(0) == 0x464c457f and $a }`), 0o644)
	yr, err := LoadYara([]string{rules}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[string]int{"code": 1, "data": 0} {
		c := exec.Command(os.Args[0], "-test.run=^TestMemoryChild$")
		c.Env = append(os.Environ(), "MEMORY_CHILD="+mode)
		out, _ := c.StdoutPipe()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		defer c.Wait()
		defer c.Process.Kill()
		out.Read(make([]byte, 16))
		pid := uint32(c.Process.Pid)
		var got []Alert
		m := NewMemoryScanner(New(Config{Yara: yr}), MemoryConfig{}, func(_ uint32, a Alert) { got = append(got, a) })
		before := rss(t, pid)
		m.Check(context.Background(), pid)
		m.Check(context.Background(), pid) // reported once
		if len(got) != want {
			t.Fatalf("%s: %+v", mode, got)
		}
		if want > 0 && (got[0].Meta.ID != "MEMORY_MATCH:Wicked" || got[0].Meta.Severity != detect.SevCritical) {
			t.Fatalf("%+v", got[0])
		}
		if after := rss(t, pid); after > before+1<<20 {
			t.Errorf("looking at the process made it grow from %d to %d", before, after)
		}
		// Not if the process is excluded.
		got = nil
		m = NewMemoryScanner(New(Config{Yara: yr}), MemoryConfig{Excluded: func(p uint32, sig string) bool { return p == pid && sig == "" }},
			func(_ uint32, a Alert) { got = append(got, a) })
		if m.Check(context.Background(), pid); len(got) != 0 {
			t.Fatalf("%s, excluded: %+v", mode, got)
		}
		// By way of an alert about it.
		got = nil
		m = NewMemoryScanner(New(Config{Yara: yr}), MemoryConfig{}, func(_ uint32, a Alert) { got = append(got, a) })
		m.Suspect(&detect.Alert{Severity: detect.SevHigh, PID: 1 << 30, Event: &event.Security{Target: pid}})
		ctx, cancel := context.WithTimeout(context.Background(), suspectDelay+2*time.Second)
		m.Run(ctx)
		cancel()
		if len(got) != want {
			t.Fatalf("%s, suspected: %+v", mode, got)
		}
	}
}

func rss(t *testing.T, pid uint32) int64 {
	var size, resident int64
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Sscan(string(b), &size, &resident)
	return resident * int64(os.Getpagesize())
}
