package rules

import (
	"net/netip"
	"testing"
	"time"

	"github.com/philonitor/philonitor/internal/detect"
	"github.com/philonitor/philonitor/internal/event"
	"github.com/philonitor/philonitor/internal/proc"
)

// BenchmarkEngine pushes a benign mix of events through the built-in rules
// plus the shipped YAML rules, the way the main loop does.
func BenchmarkEngine(b *testing.B) {
	set, err := Load([]string{"../../rules"})
	if err != nil {
		b.Fatal(err)
	}
	extra := make([]detect.Rule, len(set.Rules))
	for i, r := range set.Rules {
		extra[i] = r
	}
	e := detect.NewEngine(proc.NewTable(), detect.Options{Dedup: time.Minute, Extra: extra})
	go func() {
		for range e.Alerts() {
		}
	}()
	now := time.Now()
	hd := func(t event.Type, pid uint32, comm string) event.Header {
		return event.Header{Type: t, Time: now, PID: pid, PPID: 1, UID: 1000, EUID: 1000, Comm: comm}
	}
	evs := []event.Event{
		&event.Fork{Header: hd(event.TypeFork, 4000000, "bash")},
		&event.Exec{Header: hd(event.TypeExec, 4000000, "ls"), Filename: "/usr/bin/ls", Args: []string{"ls", "-la", "/var/log"}},
		&event.Net{Header: hd(event.TypeNet, 4000000, "ls"), Dir: event.NetUDP, Protocol: "udp",
			Dst: netip.MustParseAddr("192.168.1.1"), DstPort: 53},
		&event.Net{Header: hd(event.TypeNet, 4000000, "ls"), Dir: event.NetConnect, Protocol: "tcp",
			Dst: netip.MustParseAddr("140.82.112.3"), DstPort: 443},
		&event.Exit{Header: hd(event.TypeExit, 4000000, "ls")},
	}
	b.ReportAllocs()
	for b.Loop() {
		for _, ev := range evs {
			e.Handle(ev)
		}
	}
}
