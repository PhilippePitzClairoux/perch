package response

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/state"
)

func alertAt(t time.Time, pid uint32, exe string, sev detect.Severity) *detect.Alert {
	return &detect.Alert{Time: t, PID: pid, Exe: exe, Severity: sev, Rule: detect.Meta{ID: "R"}}
}

func TestJudge(t *testing.T) {
	const week = 7 * 24 * time.Hour
	now := time.Now()
	start := now.Add(-week)
	j := NewJudge(3, week-time.Hour)
	// Many programs with an alert or two, and a backup that always has ten.
	for i := range 100 {
		exe := "/usr/bin/a" + string(rune('a'+i%26))
		for range 1 + i%2 {
			j.Learn(alertAt(start.Add(time.Duration(i)*time.Minute), uint32(1000+i), exe, detect.SevMedium), start)
		}
	}
	for range 10 {
		j.Learn(alertAt(start.Add(time.Hour), 50, "/opt/backup-1.2.3/run", detect.SevHigh), start)
	}
	// feed returns after how many alerts there is a verdict, 0 if never.
	feed := func(j *Judge, pid uint32, exe string, n int, sev detect.Severity, every time.Duration) int {
		for i := range n {
			a := alertAt(now.Add(time.Duration(i)*every), pid, exe, sev)
			who, _ := lineage(a)
			if _, v := j.Add(a, who, image{}, detect.SevHigh); v != nil {
				if v.Count != i+1 {
					t.Errorf("%v", v)
				}
				return i + 1
			}
		}
		return 0
	}
	for name, c := range map[string]struct {
		pid   uint32
		exe   string
		sev   detect.Severity
		every time.Duration
		want  int
	}{
		"new program":          {1, "/tmp/x", detect.SevHigh, time.Second, 4},
		"known, quiet program": {2, "/usr/bin/aa", detect.SevHigh, time.Second, 4},
		"noisy one, updated":   {3, "/opt/backup-1.3.0/run", detect.SevHigh, time.Second, 11},
		"nothing severe":       {4, "/tmp/y", detect.SevMedium, time.Second, 0},
		"spread out":           {5, "/tmp/z", detect.SevHigh, 25 * time.Minute, 0},
		"information only":     {6, "/tmp/i", detect.SevInfo, time.Second, 0},
	} {
		if got := feed(j, c.pid, c.exe, 30, c.sev, c.every); got != c.want {
			t.Errorf("%s: verdict after %d alerts, want %d", name, got, c.want)
		}
	}
	// A process that was judged does not move the baseline.
	if got := feed(j, 7, "/tmp/x", 30, detect.SevHigh, time.Second); got != 4 {
		t.Errorf("the second time: %d", got)
	}
	// Over a restart.
	b, _ := json.Marshal(j.SaveState())
	k := NewJudge(3, week-time.Hour)
	if err := k.LoadState(func(v any) error { return json.Unmarshal(b, v) }, state.Gap{}); err != nil || !k.Learned() {
		t.Fatal(err)
	}
	if got := feed(k, 3, "/opt/backup-1.3.0/run", 30, detect.SevHigh, time.Second); got != 11 {
		t.Errorf("after a restart: %d", got)
	}
	// While it learns, nothing is malicious.
	if got := feed(NewJudge(3, week), 1, "/tmp/x", 30, detect.SevHigh, time.Second); got != 0 {
		t.Errorf("while learning: %d", got)
	}
}

func TestLineage(t *testing.T) {
	p := func(pid uint32, exe, cmdline string) detect.ProcInfo {
		return detect.ProcInfo{PID: pid, Exe: exe, Cmdline: cmdline}
	}
	bash := p(5, "/usr/bin/bash", "bash")
	for name, c := range map[string]struct {
		info   []detect.ProcInfo
		want   []uint32
		known  bool // whether the last only counts if it raised alerts
		origin string
		key    string // of the last
	}{
		"web server": {[]detect.ProcInfo{p(9, "/usr/bin/cat", ""), p(6, "/usr/bin/dash", ""), bash, p(4, "/usr/sbin/nginx", ""), p(1, "/sbin/init", "")},
			[]uint32{9, 6, 5}, false, "/usr/sbin/nginx", "/usr/bin/bash from /usr/sbin/nginx"},
		"python gives a terminal": {[]detect.ProcInfo{p(9, "/tmp/x", ""), p(7, "/bin/sh", ""), p(6, "/usr/bin/python3.13", "python3 -c import pty"), bash, p(4, "/usr/sbin/nginx", "")},
			[]uint32{9, 7, 6, 5}, false, "/usr/sbin/nginx", "/usr/bin/bash from /usr/sbin/nginx"},
		"python service":  {[]detect.ProcInfo{p(9, "/tmp/x", ""), bash, p(4, "/usr/bin/python3.13", "python3 /srv/app.py -c x")}, []uint32{9, 5}, false, "/usr/bin/python3.13", "/usr/bin/bash from /usr/bin/python*"},
		"dropper":         {[]detect.ProcInfo{p(9, "/usr/bin/curl", ""), bash, p(4, "/tmp/dropper", ""), p(3, "/usr/bin/bash", "")}, []uint32{9, 5, 4}, true, "/tmp/dropper", "/tmp/dropper"},
		"not too far":     {[]detect.ProcInfo{p(9, "/tmp/x", ""), p(8, "/bin/sh", ""), p(7, "/bin/sh", ""), p(6, "/bin/sh", ""), bash, p(4, "/usr/sbin/nginx", "")}, []uint32{9, 8, 7, 6}, false, "/usr/sbin/nginx", "/bin/sh from /usr/sbin/nginx"},
		"through sudo":    {[]detect.ProcInfo{p(9, "/tmp/x", ""), p(7, "/usr/bin/sudo", ""), bash, p(4, "/usr/sbin/sshd", "")}, []uint32{9, 7, 5}, false, "/usr/sbin/sshd", "/usr/bin/bash from /usr/sbin/sshd"},
		"left behind":     {[]detect.ProcInfo{p(9, "/tmp/x", ""), bash, p(1, "/sbin/init", "")}, []uint32{9, 5}, false, "/sbin/init", "/usr/bin/bash from /sbin/init"},
		"no shell":        {[]detect.ProcInfo{p(9, "/usr/sbin/nginx", ""), p(4, "/usr/sbin/nginx", "")}, []uint32{9}, false, "/usr/sbin/nginx", "/usr/sbin/nginx"},
		"shell of nobody": {[]detect.ProcInfo{bash}, []uint32{5}, false, "", "/usr/bin/bash"},
	} {
		a := &detect.Alert{PID: c.info[0].PID, Exe: c.info[0].Exe, AncestryInfo: c.info}
		who, origin := lineage(a)
		var got []uint32
		for _, s := range who {
			got = append(got, s.pid)
		}
		last := who[len(who)-1]
		if !slices.Equal(got, c.want) || origin != c.origin || last.known != c.known || last.name != c.key {
			t.Errorf("%s: %v %+v from %q", name, got, last, origin)
		}
	}
}

// Short-lived commands add up to the shell that runs them, and what is usual in
// one place is not in another.
func TestJudgeParents(t *testing.T) {
	now := time.Now()
	j := NewJudge(3, time.Hour)
	run := func(at time.Time, shell, pid uint32, origin string) *detect.Alert {
		a := alertAt(at, pid, "/usr/bin/cat", detect.SevHigh)
		a.AncestryInfo = []detect.ProcInfo{{PID: pid, Exe: "/usr/bin/cat"}, {PID: shell, Exe: "/usr/bin/bash"}, {PID: 2, Exe: origin}}
		return a
	}
	start := now.Add(-3 * time.Hour)
	for i := range uint32(10) {
		j.Learn(run(start, 10, 100+i, "/usr/bin/terminal"), start)
	}
	for origin, want := range map[string]int{"/usr/bin/terminal": 11, "/usr/sbin/nginx": 4} {
		got := 0
		for i := range 20 {
			a := run(now, uint32(20+want), uint32(1000*want+i), origin)
			who, _ := lineage(a)
			if at, v := j.Add(a, who, image{}, detect.SevHigh); v != nil {
				if got = i + 1; at != 1 || len(v.PIDs) != got {
					t.Errorf("%s: %d %+v", origin, at, v)
				}
				break
			}
		}
		if got != want {
			t.Errorf("%s: after %d, want %d", origin, got, want)
		}
	}
}

// A program outside of the system answers for its shells only if it did
// something severe itself.
func TestJudgeOrigin(t *testing.T) {
	for sev, want := range map[detect.Severity]uint32{detect.SevMedium: 5, detect.SevHigh: 4} {
		j := NewJudge(3, 0)
		j.base.Since = time.Now().Add(-time.Hour)
		add := func(a *detect.Alert) (uint32, *Verdict) {
			who, _ := lineage(a)
			at, v := j.Add(a, who, image{}, detect.SevHigh)
			return who[at].pid, v
		}
		editor := alertAt(time.Now(), 4, "/home/u/editor", sev)
		editor.AncestryInfo = []detect.ProcInfo{{PID: 4, Exe: "/home/u/editor"}}
		add(editor)
		for i := range uint32(10) {
			a := alertAt(time.Now(), 100+i, "/usr/bin/cat", detect.SevHigh)
			a.AncestryInfo = []detect.ProcInfo{{PID: a.PID, Exe: a.Exe}, {PID: 5, Exe: "/usr/bin/bash"}, {PID: 4, Exe: "/home/u/editor"}}
			if pid, v := add(a); v != nil {
				if pid != want {
					t.Errorf("%v: %d is to blame, want %d", sev, pid, want)
				}
				break
			}
		}
	}
}
