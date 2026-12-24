package rules

import (
	"encoding/json"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/state"
)

func TestThresholdAcrossRestarts(t *testing.T) {
	compile := func(threshold string) *Rule {
		t.Helper()
		var s Spec
		if err := yaml.Unmarshal([]byte("id: X\nevent: exec\ndetection: {a: {comm: x}}\nthreshold: "+threshold), &s); err != nil {
			t.Fatal(err)
		}
		r, err := Compile(s)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	start := time.Now()
	run := func(r *Rule, at time.Time, arg string) bool {
		return r.OnEvent(&detect.Ctx{Procs: proc.NewTable()}, &event.Exec{
			Header: event.Header{Type: event.TypeExec, PID: 5, UID: 1, Comm: "x", Time: at}, Filename: arg}) != nil
	}
	for _, c := range []struct {
		name, before, after string
		away                time.Duration
		sameBoot, fires     bool
	}{
		{"window goes on", "{count: 3, window: 1h, group_by: [uid]}", "", 10 * time.Minute, false, true},
		{"window over", "{count: 3, window: 1h, group_by: [uid]}", "", 2 * time.Hour, false, false},
		{"distinct", "{count: 3, window: 1h, distinct: filename}", "", 10 * time.Minute, false, true},
		{"rule edited", "{count: 3, window: 1h, group_by: [uid]}", "{count: 3, window: 2h, group_by: [uid]}", time.Minute, false, false},
		{"threshold removed", "{count: 3, window: 1h, group_by: [uid]}", "{count: 9, window: 1h}", time.Minute, false, false},
		{"process gone", "{count: 3, window: 1h, group_by: [pid]}", "", time.Minute, false, false},
		{"process still there", "{count: 3, window: 1h, group_by: [pid]}", "", time.Minute, true, true},
		{"clock set back", "{count: 3, window: 1h, group_by: [uid]}", "", -24 * time.Hour, false, false},
	} {
		old := compile(c.before)
		run(old, start, "a")
		run(old, start.Add(time.Second), "b")
		raw, err := json.Marshal(old.SaveState())
		if err != nil {
			t.Fatal(err)
		}
		if c.after == "" {
			c.after = c.before
		}
		r, now := compile(c.after), start.Add(c.away)
		if err := r.LoadState(func(v any) error { return json.Unmarshal(raw, v) }, state.Gap{Saved: start, Now: now, SameBoot: c.sameBoot}); err != nil {
			t.Fatal(err)
		}
		if got := run(r, now.Add(time.Second), "c"); got != c.fires {
			t.Errorf("%s: alert %v, want %v", c.name, got, c.fires)
		}
	}
	short := compile("{count: 3, window: 10s}")
	run(short, start, "a")
	if short.SaveState() != nil {
		t.Error("a window of seconds is saved")
	}
}
