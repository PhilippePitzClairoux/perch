package detect

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestBeacon(t *testing.T) {
	r := newBeaconRule()
	c := &Ctx{Procs: proc.NewTable()}
	start := time.Now()
	hits := func(dst string, comm string, offsets ...int) (n int) {
		for i, s := range offsets {
			f := r.OnNet(c, &event.Net{Header: event.Header{PID: uint32(100 + i), Comm: comm, Time: start.Add(time.Duration(s) * time.Second)},
				Dir: event.NetConnect, Dst: netip.MustParseAddr(dst), DstPort: 443})
			if f != nil {
				n++
			}
		}
		return
	}
	even := []int{0, 60, 121, 178, 240, 303, 359, 420, 480, 541}
	if n := hits("203.0.113.1", "x", even...); n != 1 {
		t.Errorf("even intervals: %d alerts, want 1", n)
	}
	if n := hits("192.168.1.1", "x", even...); n != 0 {
		t.Error("alert for a private address")
	}
	if n := hits("203.0.113.2", "firefox", 0, 1, 30, 31, 33, 200, 201, 900, 1000, 1010); n != 0 {
		t.Error("alert for browsing")
	}
	if n := hits("203.0.113.3", "x", 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10); n != 0 {
		t.Error("alert for quick retries")
	}
	r.GC(start.Add(48 * time.Hour))
	if len(r.state) != 0 {
		t.Errorf("%d entries left", len(r.state))
	}
}

func TestRenamedUtility(t *testing.T) {
	sh, err := filepath.EvalSymlinks("/bin/bash")
	if err != nil {
		t.Skip(err)
	}
	copied := filepath.Join(t.TempDir(), "updater")
	in, _ := os.Open(sh)
	out, _ := os.Create(copied)
	io.Copy(out, in)
	out.Close()
	in.Close()
	r := &renamedUtilityRule{}
	exec := func(name, image string) *Finding {
		r.image = func(uint32) (*os.File, error) { return os.Open(image) }
		return r.OnExec(&Ctx{}, &event.Exec{Header: event.Header{PID: 1, Time: time.Now()}, Filename: name})
	}
	if f := exec("/home/a/updater", copied); f == nil {
		t.Error("renamed copy not noticed")
	}
	if f := exec("/home/a/bash", copied); f != nil {
		t.Error("alert although the name is right:", f.Message)
	}
	if f := exec("/home/a/link", sh); f != nil {
		t.Error("alert for the tool itself:", f.Message)
	}
	if f := exec("/home/a/other", "/etc/passwd"); f != nil {
		t.Error("alert for another file:", f.Message)
	}
}

// An alert names the techniques that were seen, not all the rule knows.
func TestBurstTechniques(t *testing.T) {
	e := NewEngine(proc.NewTable(), Options{Dedup: time.Minute})
	for i, tool := range []string{"whoami", "id", "uname", "lsusb", "lsblk", "ps"} {
		e.Handle(&event.Exec{Header: event.Header{Type: event.TypeExec, PID: uint32(100 + i), PPID: 50, Time: time.Now()}, Filename: "/usr/bin/" + tool, Args: []string{tool}})
	}
	for len(e.Alerts()) > 0 {
		if a := <-e.Alerts(); a.Rule.ID == "DISCOVERY_BURST" {
			if want := []string{"T1033", "T1057", "T1082", "T1120", "T1680"}; !slices.Equal(a.Rule.MITRE, want) {
				t.Errorf("techniques %v, want %v", a.Rule.MITRE, want)
			}
			return
		}
	}
	t.Error("no alert")
}

func TestRaiseDisabled(t *testing.T) {
	e := NewEngine(proc.NewTable(), Options{Disabled: []string{"some_check"}})
	e.Raise(Meta{ID: "SOME_CHECK"}, &Finding{}, &event.Header{})
	if len(e.Alerts()) != 0 {
		t.Error("a disabled check raised an alert")
	}
}
