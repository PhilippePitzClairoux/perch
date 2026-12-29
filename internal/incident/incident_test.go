package incident

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

var start = time.Now().Add(-10 * time.Minute)

// alert is raised at a second by the first process of the chain, such as
// "12:/bin/sh 10:/usr/sbin/nginx 1:/usr/lib/systemd/systemd".
func alert(at int, rule string, sev detect.Severity, chain string, path string) *detect.Alert {
	a := &detect.Alert{Time: start.Add(time.Duration(at) * time.Second), Severity: sev, Message: rule + " " + path,
		Rule: detect.Meta{ID: rule, Name: strings.ToLower(rule)}}
	for i, p := range strings.Fields(chain) {
		num, exe, _ := strings.Cut(p, ":")
		pid := uint32(0)
		for _, c := range num {
			pid = pid*10 + uint32(c-'0')
		}
		if i == 0 {
			a.PID, a.Exe, a.Comm = pid, exe, filepath.Base(exe)
		}
		a.AncestryInfo = append(a.AncestryInfo, detect.ProcInfo{PID: pid, Exe: exe, Comm: filepath.Base(exe)})
	}
	if path != "" {
		a.Details = map[string]any{"path": path}
	}
	return a
}

const (
	med, high = detect.SevMedium, detect.SevHigh
	init1     = " 1:/usr/lib/systemd/systemd"
	web       = "10:/usr/sbin/php-fpm" + init1
)

func excluded(a *detect.Alert) *detect.Alert { a.Excluded = true; return a }

func TestGrouping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		alerts []*detect.Alert
		want   string // titles, "|" between incidents
	}{
		{"one signal", []*detect.Alert{alert(0, "SHELL", high, "11:/bin/sh "+web, "")}, ""},
		{"the same signal again", []*detect.Alert{alert(0, "SHELL", high, "11:/bin/sh "+web, ""), alert(9, "SHELL", high, "12:/bin/sh "+web, "")}, ""},
		{"parents connect", []*detect.Alert{alert(0, "SHELL", high, "11:/bin/sh "+web, ""), alert(9, "TMP", med, "13:/tmp/x 12:/bin/bash "+web, "")},
			"php-fpm: shell, and 1 more"},
		{"systemd does not", []*detect.Alert{alert(0, "SHELL", high, "11:/bin/sh "+web, ""), alert(9, "TMP", med, "20:/usr/bin/python3"+init1, "")}, ""},
		{"nor a terminal", []*detect.Alert{alert(0, "A", high, "31:/bin/bash 30:/usr/bin/konsole 5:/usr/bin/plasmashell"+init1, ""),
			alert(9, "B", med, "41:/bin/bash 30:/usr/bin/konsole 5:/usr/bin/plasmashell"+init1, "")}, ""},
		{"a file connects", []*detect.Alert{alert(0, "DROP", med, "11:/usr/bin/curl 10:/bin/sh"+init1, "/var/www/x.php"), alert(9, "RUN", high, "50:/usr/bin/php"+init1, "/var/www/x.php")},
			"sh: run, and 1 more"},
		{"a system file does not", []*detect.Alert{alert(0, "A", med, "11:/usr/bin/a"+init1, "/etc/shadow"), alert(9, "B", high, "50:/usr/bin/b"+init1, "/etc/shadow")}, ""},
		{"signatures are one signal", []*detect.Alert{alert(0, "YARA_MATCH:A", high, "11:/tmp/x"+init1, ""), alert(9, "CLAMAV_SIGNATURE_MATCH", high, "11:/tmp/x"+init1, "")}, ""},
		{"one moment is one signal", []*detect.Alert{alert(0, "WRITE", high, "11:/usr/bin/tee"+init1, ""), alert(0, "PROFILE", med, "11:/usr/bin/tee"+init1, "")}, ""},
		{"nothing serious", []*detect.Alert{alert(0, "A", detect.SevLow, "11:/tmp/x"+init1, ""), alert(9, "B", detect.SevLow, "11:/tmp/x"+init1, "")}, ""},
		{"excluded ones count", []*detect.Alert{excluded(alert(0, "SHELL", high, "11:/bin/sh "+web, "")), alert(9, "TMP", med, "12:/tmp/x "+web, "")},
			"php-fpm: tmp, and 1 more"},
		{"but not alone", []*detect.Alert{excluded(alert(0, "SHELL", high, "11:/bin/sh "+web, "")), excluded(alert(9, "TMP", med, "12:/tmp/x "+web, ""))}, ""},
		{"much later", []*detect.Alert{alert(0, "SHELL", high, "11:/bin/sh "+web, ""), alert(5*3600, "TMP", med, "12:/tmp/x "+web, "")}, ""},
		{"two become one", []*detect.Alert{alert(0, "A", med, "11:/bin/sh"+init1, "/tmp/x"), alert(1, "B", med, "11:/bin/sh"+init1, ""),
			alert(2, "A", med, "21:/bin/sh"+init1, "/tmp/y"), alert(3, "B", med, "21:/bin/sh"+init1, ""), alert(4, "C", high, "21:/bin/sh"+init1, "/tmp/x")},
			"sh: c, and 2 more"},
	} {
		tr, _ := New("", 99)
		for _, a := range tc.alerts {
			tr.Add(a)
		}
		var got []string
		for _, i := range tr.List() {
			got = append(got, i.Title)
		}
		if s := strings.Join(got, "|"); s != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, s, tc.want)
		}
	}
}

func with(a *detect.Alert, f func(*detect.Alert)) *detect.Alert { f(a); return a }

func contacts(a *detect.Alert, dst string, port uint16) *detect.Alert {
	a.Event = &event.Net{Dir: event.NetConnect, Dst: netip.MustParseAddr(dst), DstPort: port}
	return a
}

func about(a *detect.Alert, key, value string) *detect.Alert {
	a.Details = map[string]any{key: value}
	return a
}

// Alerts of all kinds can belong together.
func TestKinds(t *testing.T) {
	one, two := "11:/usr/bin/a"+init1, "50:/usr/bin/b"+init1
	in := func(a *detect.Alert) { a.Container = &event.Containment{ID: "c"} }
	for _, tc := range []struct {
		name   string
		alerts []*detect.Alert
		want   string // kind and reason of each signal
	}{
		{"address", []*detect.Alert{contacts(alert(0, "A", med, one, ""), "203.0.113.7", 443), contacts(alert(9, "B", med, two, ""), "203.0.113.7", 80)},
			"network|network: same address 203.0.113.7"},
		{"DNS server", []*detect.Alert{contacts(alert(0, "A", med, one, ""), "9.9.9.9", 53), contacts(alert(9, "B", med, two, ""), "9.9.9.9", 53)}, ""},
		{"domain, then its address", []*detect.Alert{about(alert(0, "DNS_TUNNEL", high, one, ""), "domain", "evil.example"), contacts(alert(9, "B", med, two, ""), "198.51.100.1", 443)},
			"DNS|network: same domain evil.example"},
		{"customers of a host", []*detect.Alert{about(alert(0, "DNS_A", high, one, ""), "domain", "a.github.io"), about(alert(9, "DNS_B", med, two, ""), "domain", "b.github.io")}, ""},
		{"content", []*detect.Alert{with(alert(0, "YARA_MATCH:X", high, one, "/tmp/a"), func(a *detect.Alert) { a.Details["sha256"] = "00" }),
			with(alert(9, "PACKED_EXECUTABLE", med, two, "/tmp/b"), func(a *detect.Alert) { a.Details["sha256"] = "00" })}, "malware|file: same file content"},
		{"container", []*detect.Alert{with(alert(0, "A", med, one, ""), in), with(alert(9, "B", med, two, ""), in)}, "program|program: same container"},
		{"computer after", []*detect.Alert{alert(0, "A", med, one, ""), alert(9, "B", med, one, ""), alert(60, "HIDDEN_KERNEL_MODULE", high, "99:/perch", "")},
			"program|program: same chain of programs|kernel: around the same time"},
		{"computer before", []*detect.Alert{alert(0, "DNS_TUNNEL", high, "0:", ""), alert(9, "A", med, one, ""), alert(20, "B", med, one, "")},
			"DNS: around the same time|program|program: same chain of programs"},
		{"computer alone", []*detect.Alert{alert(0, "KERNEL_TAINTED", med, "99:/perch", ""), alert(60, "HIDDEN_PROCESS", high, "99:/perch", "")},
			"kernel|computer: around the same time"},
		{"too long ago", []*detect.Alert{alert(0, "KERNEL_TAINTED", med, "99:/perch", ""), alert(600, "HIDDEN_PROCESS", high, "99:/perch", "")}, ""},
		{"one program and the computer", []*detect.Alert{alert(0, "A", med, one, ""), alert(9, "DNS_TUNNEL", high, "0:", "")}, ""},
		{"no endless story", []*detect.Alert{alert(0, "A", med, one, ""), alert(9, "B", med, one, ""), alert(200, "DNS_X", med, "0:", ""), alert(400, "DNS_Y", med, "0:", "")},
			"program|program: same chain of programs|DNS: around the same time"},
		{"state of perch", []*detect.Alert{alert(0, "SENSOR_EVENTS_DROPPED", med, "99:/perch", ""), alert(9, "HIDDEN_PROCESS", high, "99:/perch", "")}, ""},
	} {
		tr, _ := New("", 99)
		tr.Names = func(ip netip.Addr) []string {
			if ip == netip.MustParseAddr("198.51.100.1") {
				return []string{"www.evil.example"}
			}
			return nil
		}
		for _, a := range tc.alerts {
			tr.Add(a)
		}
		var got []string
		for _, i := range tr.List() {
			for _, s := range i.Signals {
				line := s.Kind
				if s.Why != "" {
					line += ": " + s.Why
				}
				got = append(got, line)
			}
			if strings.HasPrefix(tc.name, "computer ") && tc.name != "computer alone" && (i.Severity != "medium" || !strings.HasPrefix(i.Title, "a: ")) {
				t.Errorf("%s: what is only close in time decides: %s %q", tc.name, i.Severity, i.Title)
			}
		}
		if s := strings.Join(got, "|"); s != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, s, tc.want)
		}
	}
}

// What two containers call /app/x are two files.
func TestContainersApart(t *testing.T) {
	tr, _ := New("", 99)
	for i, id := range []string{"a", "b"} {
		a := alert(i, "R"+id, high, "1"+string(rune('0'+i))+":/app/x", "/app/x")
		a.Container = &event.Containment{ID: id}
		tr.Add(a)
	}
	if l := tr.List(); len(l) != 0 {
		t.Errorf("combined: %+v", l)
	}
}

func TestStatusAndRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "incidents.json.gz")
	tr, fresh := New(file, 99)
	if !fresh {
		t.Error("not fresh")
	}
	var opened []int
	tr.OnOpen = func(i Incident) { opened = append(opened, i.ID) }
	tr.Add(alert(0, "SHELL", high, "11:/bin/sh "+web, ""))
	tr.Add(alert(1, "TMP", med, "12:/tmp/x "+web, ""))
	tr.Add(alert(2, "MORE", med, "12:/tmp/x "+web, ""))
	tr.Save(start.Add(time.Minute))

	// Signals still join after a restart of perch.
	tr, fresh = New(file, 99)
	tr.OnOpen = func(i Incident) { opened = append(opened, i.ID) }
	tr.Add(alert(3, "TMP", med, "12:/tmp/x "+web, ""))
	l := tr.List()
	if fresh || len(l) != 1 || l[0].Alerts != 4 || len(l[0].Signals) != 3 || l[0].Signals[1].Count != 2 || l[0].Severity != "high" || tr.OpenCount() != 1 {
		t.Fatalf("after a restart: %+v", l)
	}
	if !slices.Equal(l[0].Chain, []string{"php-fpm", "sh"}) || l[0].Links != nil {
		t.Errorf("chain %q, links %v", l[0].Chain, l[0].Links)
	}

	// What follows a closed incident is another one.
	if err := tr.SetStatus(1, Resolved); err != nil || tr.OpenCount() != 0 {
		t.Fatal(err)
	}
	tr.Add(alert(4, "SHELL", high, "11:/bin/sh "+web, ""))
	tr.Add(alert(5, "TMP", med, "12:/tmp/x "+web, ""))
	if l = tr.List(); len(l) != 2 || l[0].ID != 2 || l[1].Status != Resolved || l[1].Alerts != 4 {
		t.Errorf("after closing: %+v", l)
	}
	if !slices.Equal(opened, []int{1, 2}) {
		t.Errorf("opened %v", opened)
	}
	if tr.SetStatus(7, Open) == nil || tr.SetStatus(0, Open) == nil || tr.SetStatus(1, "gone") == nil {
		t.Error("accepted nonsense")
	}

	// Old ones are forgotten.
	tr.Save(start.Add(keep + time.Hour))
	if l, err := Load(file); err != nil || len(l) != 0 {
		t.Errorf("%d left, %v", len(l), err)
	}
}

func TestLimits(t *testing.T) {
	tr, _ := New("", 99)
	for i := range 3 * maxSignals {
		a := alert(i, "R", med, "12:/tmp/x", "")
		a.Message += time.Duration(i).String()
		if i%2 == 0 {
			a.Rule.ID = "S"
		}
		tr.Add(a)
	}
	if l := tr.List(); len(l) != 1 || len(l[0].Signals) != maxSignals || l[0].Alerts != 3*maxSignals {
		t.Errorf("%d incidents", len(l))
	}
}
