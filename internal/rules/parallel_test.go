package rules

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

// busyHost makes events of processes that quickly start, act, change and end,
// and reuse a few process ids.
func busyHost(rounds int) []event.Event {
	// Ahead of the clock, or GC would drop more state the slower the test runs.
	now := time.Now().Add(time.Hour)
	hd := func(t event.Type, pid, ppid, uid uint32, comm string) event.Header {
		now = now.Add(time.Millisecond)
		return event.Header{Type: t, Time: now, PID: pid, PPID: ppid, UID: uid, EUID: uid, Comm: comm}
	}
	parents := []string{"/usr/sbin/nginx", "/usr/sbin/cron", "/usr/bin/bash", "/usr/bin/python3"}
	cmds := []string{"/usr/bin/ls -la", "/usr/bin/curl -T /tmp/a.tgz http://x", "/bin/sh -c id;whoami",
		"/usr/sbin/hping3 --flood -S h", "/usr/bin/gh repo create x --public", "/usr/bin/crontab -e", "/usr/bin/make -j8"}
	var evs []event.Event
	for i := range rounds {
		n := uint32(i)
		ppid, pid := 4000000+n%7, 4000100+n%13
		parent, args := parents[i%len(parents)], strings.Fields(cmds[i%len(cmds)])
		evs = append(evs,
			&event.Exec{Header: hd(event.TypeExec, ppid, 1, 0, "p"), Filename: parent, Args: []string{parent, fmt.Sprint(i)}},
			&event.Fork{Header: hd(event.TypeFork, pid, ppid, 33, "p")},
			&event.Exec{Header: hd(event.TypeExec, pid, ppid, 33, "c"), Filename: args[0], Args: args},
			&event.Net{Header: hd(event.TypeNet, pid, ppid, 33, "c"), Dir: event.NetConnect, Protocol: "tcp",
				Dst: netip.AddrFrom4([4]byte{140, 82, byte(i / 250), byte(i % 250)}), DstPort: 80},
			&event.File{Header: hd(event.TypeFile, pid, ppid, 33, "c"), Op: "open",
				Path: []string{"/etc/motd", "/var/www/html/index.html", "/etc/shadow", "/home/a/x"}[i%4], Flags: 0o101},
			&event.Exit{Header: hd(event.TypeExit, pid, ppid, 33, "c")})
	}
	return evs
}

// TestParallel checks that several goroutines raise the same alerts as one, in
// the same order and with the same processes in them.
func TestParallel(t *testing.T) {
	evs := busyHost(1000)
	run := func(workers int) (out []string) {
		set, err := Load([]string{"../../rules"})
		if err != nil {
			t.Fatal(err)
		}
		var extra []detect.Rule
		for _, r := range set.Rules {
			extra = append(extra, r)
		}
		// A threshold that repeats, to see that events are counted in order.
		extra = append(extra, compile(t, `
id: EVERY_CONNECTION
event: net
detection:
  s: { dir: connect }
threshold: { count: 5, window: 40ms, group_by: [pid] }
message: "{name} {dst} by {parent.cmdline} of {ancestors.name}"
dedup_key: "{pid} {dst}"
`))
		e := detect.NewEngine(proc.NewTable(), detect.Options{Dedup: time.Minute, Extra: extra})
		if workers > 0 {
			e.Start(workers)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for a := range e.Alerts() {
				out = append(out, fmt.Sprint(a.Rule.ID, a.PID, a.Message, a.Exe, a.Cmdline, a.Ancestry, a.AncestryInfo))
			}
		}()
		for i, ev := range evs {
			e.Handle(ev)
			if i%100 == 0 {
				e.GC()
				for _, r := range set.Rules {
					r.SaveState()
				}
			}
		}
		e.Close()
		<-done
		return out
	}
	want := run(0)
	if len(want) < 50 {
		t.Fatalf("only %d alerts to compare", len(want))
	}
	t.Log(len(want), "alerts")
	for _, n := range []int{1, 4, 12} {
		got := run(n)
		if !slices.Equal(got, want) {
			for i := range min(len(got), len(want)) {
				if got[i] != want[i] {
					t.Fatalf("%d workers: alert %d of %d/%d\n got %s\nwant %s", n, i, len(got), len(want), got[i], want[i])
				}
			}
			t.Fatalf("%d workers: %d alerts, want %d", n, len(got), len(want))
		}
	}
}

// BenchmarkParallel is BenchmarkEngine with workers, on a busier mix of events.
func BenchmarkParallel(b *testing.B) {
	set, err := Load([]string{"../../rules"})
	if err != nil {
		b.Fatal(err)
	}
	extra := make([]detect.Rule, len(set.Rules))
	for i, r := range set.Rules {
		extra[i] = r
	}
	evs := busyHost(500)
	for _, n := range []int{0, 1, 2, 4, 6} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			e := detect.NewEngine(proc.NewTable(), detect.Options{Dedup: time.Minute, Extra: extra})
			if n > 0 {
				e.Start(n)
			}
			go func() {
				for range e.Alerts() {
				}
			}()
			i := 0
			for b.Loop() {
				e.Handle(evs[i%len(evs)])
				i++
			}
			e.Close()
		})
	}
}
