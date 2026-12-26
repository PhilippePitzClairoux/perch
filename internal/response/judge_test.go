package response

import (
	"encoding/json"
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
			if v := j.Add(alertAt(now.Add(time.Duration(i)*every), pid, exe, sev), "1", detect.SevHigh); v != nil {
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
