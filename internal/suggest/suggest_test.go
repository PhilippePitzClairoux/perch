package suggest

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/philonitor/philonitor/internal/exclude"
)

func TestSuggestable(t *testing.T) {
	for _, r := range []string{"SELF_PROTECTION_MAP_TAMPERED", "INTEL_HASH_MATCH", "YARA_MATCH", "BPF_PROG_TAMPERED", ""} {
		if suggestable(r) {
			t.Errorf("%q must not be suggestable", r)
		}
	}
	for _, r := range []string{"SHELL_OUTBOUND", "TMP_EXEC", "UNUSUAL_CHILD_PROCESS"} {
		if !suggestable(r) {
			t.Errorf("%q should be suggestable", r)
		}
	}
}

func writeTimeline(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "timeline.ndjson")
	if err := os.WriteFile(p, []byte(joinLines(lines)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func joinLines(ls []string) string {
	out := ""
	for _, l := range ls {
		out += l + "\n"
	}
	return out
}

func TestFromTimeline(t *testing.T) {
	// TMP_EXEC fires 3x for /tmp/app (candidate at min=3), SHELL_OUTBOUND once
	// (below min), a SELF_ rule 5x (never suggestable), and one already-excluded
	// TMP_EXEC line that must be ignored.
	path := writeTimeline(t,
		`{"kind":"event","type":"EXEC"}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"app","raw":{"exe":"/tmp/app"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"app","raw":{"exe":"/tmp/app"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"app","raw":{"exe":"/tmp/app"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"app","raw":{"exe":"/tmp/app"},"excluded":true}`,
		`{"kind":"alert","type":"SHELL_OUTBOUND","comm":"bash","raw":{"exe":"/bin/bash"}}`,
		`{"kind":"alert","type":"SELF_PROTECTION_MAP_TAMPERED","comm":"x","raw":{"exe":"/x"}}`,
		`{"kind":"alert","type":"SELF_PROTECTION_MAP_TAMPERED","comm":"x","raw":{"exe":"/x"}}`,
		`{"kind":"alert","type":"SELF_PROTECTION_MAP_TAMPERED","comm":"x","raw":{"exe":"/x"}}`,
	)
	cands, err := FromTimeline(path, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(cands), cands)
	}
	c := cands[0]
	if c.Rule != "TMP_EXEC" || c.Exe != "/tmp/app" || c.Count != 3 {
		t.Fatalf("unexpected candidate %+v", c)
	}
	// The excluded line must not count.
	if c.Count == 4 {
		t.Fatal("excluded alert was counted")
	}

	// An existing exclusion that already covers the alert suppresses it.
	cur := exclude.NewSet([]exclude.Exclusion{{Rules: []string{"TMP_EXEC"}, Exe: []string{"/tmp/app"}}})
	cands, err = FromTimeline(path, 3, cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("already-covered candidate should be filtered, got %+v", cands)
	}
}

func TestCandidateExclusion(t *testing.T) {
	c := Candidate{Rule: "TMP_EXEC", Exe: "/tmp/app", Count: 7}
	e := c.Exclusion()
	if len(e.Rules) != 1 || e.Rules[0] != "TMP_EXEC" || len(e.Exe) != 1 || e.Exe[0] != "/tmp/app" {
		t.Fatalf("bad exclusion %+v", e)
	}
	if ok, _ := exclude.NewSet([]exclude.Exclusion{e}).Match("TMP_EXEC", "app", "/tmp/app", "", 0, 0); !ok {
		t.Fatal("generated exclusion should match its own alert")
	}
}

func TestTrackerFiresOnce(t *testing.T) {
	tr := NewTracker(3)
	now := time.Now()
	for i := 0; i < 2; i++ {
		if _, ok := tr.Observe("TMP_EXEC", "/tmp/app", "app", now); ok {
			t.Fatalf("fired early at i=%d", i)
		}
	}
	c, ok := tr.Observe("TMP_EXEC", "/tmp/app", "app", now)
	if !ok || c.Count != 3 {
		t.Fatalf("expected a suggestion at threshold, got ok=%v %+v", ok, c)
	}
	if _, ok := tr.Observe("TMP_EXEC", "/tmp/app", "app", now); ok {
		t.Fatal("must suggest a pair only once")
	}
	// A never-suggestable rule never fires.
	tr2 := NewTracker(1)
	if _, ok := tr2.Observe("SELF_PROTECTION_MAP_TAMPERED", "/x", "x", now); ok {
		t.Fatal("self-protection must never be suggested")
	}
	// A disabled tracker never fires.
	if _, ok := NewTracker(0).Observe("TMP_EXEC", "/tmp/app", "app", now); ok {
		t.Fatal("threshold 0 disables suggestions")
	}
}
