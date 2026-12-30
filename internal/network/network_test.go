package network

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/incident"
	"github.com/perch/perch/internal/timeline"
)

type device struct {
	*Node
	stop func()
}

func newDevice(t *testing.T, name string) *device {
	t.Helper()
	dir := t.TempDir()
	st, err := timeline.New(timeline.Config{Dir: filepath.Join(dir, "db", "timeline")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tr, _ := incident.New("", 1)
	return &device{Node: &Node{poll: 50 * time.Millisecond, Files: At(dir), StateDir: dir, Local: st, Incidents: tr,
		Info: func() Info { return Info{Name: name, Version: "test", Time: time.Now()} }}}
}

func (d *device) start() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.Run(ctx) }()
	d.stop = func() { cancel(); <-done }
}

func (d *device) alert(rule, text string) {
	a := detect.Alert{Time: time.Now(), Rule: detect.Meta{ID: rule, Name: rule, MITRE: []string{"T1059"}}, Severity: detect.SevHigh, Message: text, PID: 50, Comm: "sh",
		AncestryInfo: []detect.ProcInfo{{PID: 50, Exe: "/bin/sh"}, {PID: 40, Exe: "/srv/x"}}}
	d.Local.AppendAlert(a)
	d.Incidents.Add(&a)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func summaries(st *timeline.Store, device string) string {
	if st == nil {
		return "none"
	}
	var out []string
	st.Each(timeline.Filter{Limit: 100, Device: device}, func(r *timeline.Record) bool { out = append(out, r.Summary); return true })
	return strings.Join(out, ",")
}

func TestNetwork(t *testing.T) {
	ctx := context.Background()
	main, laptop, stranger := newDevice(t, "server"), newDevice(t, "laptop"), newDevice(t, "stranger")
	if err := main.Create("server", freePort(t)); err != nil {
		t.Fatal(err)
	}
	if err := main.Create("again", ":1"); err == nil {
		t.Error("created twice")
	}
	main.start()
	defer func() { main.stop() }()
	waitFor(t, "main device", func() bool { return main.Records() != nil })

	code, _, err := main.Invite("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	code, err = ParseCode(" " + code.String() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	info := func(name string) Info { return Info{Name: name} }
	wrong := code
	wrong.secret = make([]byte, 16)
	if _, err := stranger.Join(ctx, wrong, info("stranger")); err == nil {
		t.Error("joined with a wrong secret")
	}
	wrong = code
	wrong.keyHash = make([]byte, 32)
	if _, err := stranger.Join(ctx, wrong, info("stranger")); err == nil || !strings.Contains(err.Error(), errStranger.Error()) {
		t.Errorf("joined a false main device: %v", err)
	}
	laptop.alert("BEFORE", "before joining")
	if name, err := laptop.Join(ctx, code, info("server")); err != nil || name != "server" {
		t.Fatalf("join: %q, %v", name, err)
	}
	if c, _ := laptop.Load(); c.Name != "server-2" || c.Role != RoleMember {
		t.Errorf("two devices with one name: %+v", c)
	}
	if _, err := stranger.Join(ctx, code, info("stranger")); err == nil {
		t.Error("a code worked twice")
	}

	// What happens on either arrives, once, also from before and after a break.
	laptop.start()
	time.Sleep(150 * time.Millisecond) // or both alerts are one moment
	laptop.alert("FIRST", "first")
	laptop.Local.AppendEvent(&event.Exec{Header: event.Header{PID: 9, Time: time.Now()}, Filename: "/bin/private"})
	main.alert("OWN", "own")
	c, _ := main.Load()
	id := c.Devices[0].ID
	waitFor(t, "records", func() bool { return summaries(main.Records(), id) == "first,before joining" })
	waitFor(t, "own records", func() bool { return strings.Contains(summaries(main.Records(), ""), "own") })
	waitFor(t, "incident", func() bool { l := main.Others(); return len(l) == 1 && l[0].Device == "server-2" })
	if l := main.Devices(); len(l.Devices) != 2 || !l.Devices[1].Online || l.Devices[1].Incidents != 1 || !l.Devices[0].Self {
		t.Errorf("devices: %+v", l)
	}

	main.stop()
	laptop.alert("LATER", "while the main device was off")
	main.start()
	waitFor(t, "what was missed", func() bool {
		return summaries(main.Records(), id) == "while the main device was off,first,before joining"
	})
	laptop.stop()
	laptop.alert("OFFLINE", "while it was off itself")
	laptop.start()
	waitFor(t, "what it recorded alone", func() bool {
		return summaries(main.Records(), id) == "while it was off itself,while the main device was off,first,before joining"
	})

	// A removed device is refused at once, also on its open connection.
	if _, err := main.Remove("server-2"); err != nil {
		t.Fatal(err)
	}
	laptop.alert("GONE", "after removal")
	waitFor(t, "refusal", func() bool { return laptop.Devices().Problem != "" })
	if s := summaries(main.Records(), id); strings.Contains(s, "after removal") {
		t.Errorf("records of a removed device: %s", s)
	}
	laptop.stop()
	if err := laptop.Leave(); err != nil {
		t.Error(err)
	}
	if c, _ := laptop.Load(); c.Role != "" || c.Main != nil {
		t.Errorf("after leaving: %+v", c)
	}
}

func TestInviteExpires(t *testing.T) {
	d := newDevice(t, "server")
	if _, _, err := d.Invite("h"); err == nil {
		t.Error("invited to no network")
	}
	d.Create("server", ":7118")
	code, until, err := d.Invite("h")
	if err != nil || code.Address != "h:7118" {
		t.Fatalf("%v %v", code, err)
	}
	r := &receiver{files: d.Files}
	if !r.accepts([]byte("anybody")) {
		t.Error("nobody can join")
	}
	if _, err := r.join([]byte("k"), &joinRequest{Secret: code.secret}, until.Add(time.Second)); err == nil {
		t.Error("joined with an old code")
	}
	d.Update(func(c *Config) error { c.Invites[0].Expires = time.Now().Add(-time.Second); return nil })
	if r.accepts([]byte("anybody")) {
		t.Error("strangers can connect without an invitation")
	}
	for _, s := range []string{"", "perch1-@h:1", code.String()[:60], strings.TrimSuffix(code.String(), ":7118")} {
		if _, err := ParseCode(s); err == nil {
			t.Errorf("%q is a code", s)
		}
	}
}

// A member that was taken over cannot harm the main device by what it sends.
func TestBadMember(t *testing.T) {
	d := newDevice(t, "server")
	r := &receiver{store: d.Local, devices: map[string]*seen{}, have: map[string]timeline.Origin{}}
	now := time.Now()
	const epoch = "0123456789abcdef"
	ok := timeline.Record{Seq: 5, Time: now, Kind: "alert", Type: "RULE", Severity: "high", Raw: json.RawMessage(`{"a":1}`)}
	with := func(f func(*timeline.Record)) *push {
		r := ok
		f(&r)
		return &push{Epoch: epoch, Records: []timeline.Record{r}}
	}
	for name, p := range map[string]*push{
		"kind":     with(func(r *timeline.Record) { r.Kind = "event" }),
		"severity": with(func(r *timeline.Record) { r.Severity = `x" onclick="` }),
		"type":     with(func(r *timeline.Record) { r.Type = "<b>" }),
		"raw":      with(func(r *timeline.Record) { r.Raw = json.RawMessage(`{`) }),
		"size":     with(func(r *timeline.Record) { r.Raw = json.RawMessage(`"` + strings.Repeat("a", maxRaw) + `"`) }),
		"epoch":    {Epoch: "../../x"},
		"incident": {Epoch: epoch, Incidents: []incident.Incident{{ID: 1, Severity: "high", Status: "?"}}},
	} {
		if _, err := r.take("a", p, now); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	p := with(func(r *timeline.Record) {
		r.MITRE, r.Device, r.Time = []string{"T1059", "javascript:x"}, "b", now.Add(1000*time.Hour)
	})
	if have, err := r.take("a", p, now); err != nil || have != 5 {
		t.Fatalf("%d, %v", have, err)
	}
	if have, _ := r.take("a", with(func(*timeline.Record) {}), now); have != 5 {
		t.Errorf("have %d", have)
	}
	n := 0
	r.store.Each(timeline.Filter{Limit: 10}, func(rec *timeline.Record) bool {
		n++
		if rec.Device != "a" || len(rec.MITRE) != 1 || rec.Time.After(now.Add(time.Second)) {
			t.Errorf("stored %+v", rec)
		}
		return true
	})
	if n != 1 {
		t.Errorf("%d records", n)
	}
	// It has numbers of its own per timeline.
	p = with(func(r *timeline.Record) { r.Seq = 1 })
	p.Epoch = "fedcba9876543210"
	if have, err := r.take("a", p, now); have != 1 || err != nil {
		t.Errorf("new timeline: %d, %v", have, err)
	}
	if o, err := r.store.Origins(); err != nil || o["a"] != (timeline.Origin{Epoch: p.Epoch, Seq: 1}) {
		t.Errorf("origins %v, %v", o, err)
	}
	r.device("a").count = maxPerHour
	if _, err := r.take("a", with(func(r *timeline.Record) { r.Seq = 9 }), now); err != errTooMany {
		t.Errorf("flood: %v", err)
	}
}
