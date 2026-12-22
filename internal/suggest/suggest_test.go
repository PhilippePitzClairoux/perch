package suggest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/exclude"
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

func TestFromTimelineGroupsByCommonPath(t *testing.T) {
	// One rule firing for three programs under /tmp/game: each below min on its
	// own (2,2,1) but together 5 — must collapse into one /tmp/game/* candidate.
	// A second rule fires for two files directly in /usr/bin: /usr/bin is a
	// broad dir, so they must NOT merge into /usr/bin/* — they stay separate.
	path := writeTimeline(t,
		`{"kind":"alert","type":"TMP_EXEC","comm":"a","raw":{"exe":"/tmp/game/a"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"a","raw":{"exe":"/tmp/game/a"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"b","raw":{"exe":"/tmp/game/b"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"b","raw":{"exe":"/tmp/game/b"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"c","raw":{"exe":"/tmp/game/c"}}`,
		`{"kind":"alert","type":"WEIRD","comm":"foo","raw":{"exe":"/usr/bin/foo"}}`,
		`{"kind":"alert","type":"WEIRD","comm":"foo","raw":{"exe":"/usr/bin/foo"}}`,
		`{"kind":"alert","type":"WEIRD","comm":"foo","raw":{"exe":"/usr/bin/foo"}}`,
		`{"kind":"alert","type":"WEIRD","comm":"bar","raw":{"exe":"/usr/bin/bar"}}`,
		`{"kind":"alert","type":"WEIRD","comm":"bar","raw":{"exe":"/usr/bin/bar"}}`,
		`{"kind":"alert","type":"WEIRD","comm":"bar","raw":{"exe":"/usr/bin/bar"}}`,
	)
	cands, err := FromTimeline(path, 3, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var group *Candidate
	usrbin := map[string]int{}
	for i := range cands {
		c := cands[i]
		switch {
		case c.Rule == "TMP_EXEC":
			if group != nil {
				t.Fatalf("TMP_EXEC should yield one grouped candidate, got extra %+v", c)
			}
			group = &cands[i]
		case c.Rule == "WEIRD":
			usrbin[c.Exe] = c.Count
		}
	}
	if group == nil {
		t.Fatal("no grouped TMP_EXEC candidate")
	}
	if group.Exe != "/tmp/game/*" || group.Count != 5 || len(group.Members) != 3 {
		t.Fatalf("grouped candidate = %+v (want /tmp/game/* count 5 members 3)", *group)
	}
	// /usr/bin files must remain separate exact paths, never /usr/bin/*.
	if _, bad := usrbin["/usr/bin/*"]; bad {
		t.Fatal("must not widen into the broad dir /usr/bin/*")
	}
	if usrbin["/usr/bin/foo"] != 3 || usrbin["/usr/bin/bar"] != 3 {
		t.Fatalf("usr/bin candidates = %+v (want foo=3 bar=3, unmerged)", usrbin)
	}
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
	cands, err := FromTimeline(path, 3, nil, nil)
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
	cands, err = FromTimeline(path, 3, cur, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("already-covered candidate should be filtered, got %+v", cands)
	}

	// A cleared (dismissed) suggestion is filtered, and persists across reload.
	dpath := filepath.Join(t.TempDir(), "suggest-dismissed.json")
	dis, err := LoadDismissed(dpath)
	if err != nil {
		t.Fatal(err)
	}
	if !dis.Add(Candidate{Rule: "TMP_EXEC", Exe: "/tmp/app"}) {
		t.Fatal("Add should report a new entry")
	}
	if dis.Add(Candidate{Rule: "TMP_EXEC", Exe: "/tmp/app"}) {
		t.Fatal("duplicate Add should report false")
	}
	if err := SaveDismissed(dpath, dis); err != nil {
		t.Fatal(err)
	}
	dis2, err := LoadDismissed(dpath)
	if err != nil {
		t.Fatal(err)
	}
	if dis2.Len() != 1 {
		t.Fatalf("reloaded dismissed len=%d, want 1", dis2.Len())
	}
	cands, err = FromTimeline(path, 3, nil, dis2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("cleared candidate should be filtered, got %+v", cands)
	}
	// Reset forgets it again.
	if err := SaveDismissed(dpath, nil); err != nil {
		t.Fatal(err)
	}
	dis3, _ := LoadDismissed(dpath)
	if dis3.Len() != 0 {
		t.Fatalf("after reset len=%d, want 0", dis3.Len())
	}
	cands, _ = FromTimeline(path, 3, nil, dis3)
	if len(cands) != 1 {
		t.Fatalf("after reset candidate should return, got %+v", cands)
	}
}

func TestCandidateExclusion(t *testing.T) {
	c := Candidate{Rule: "TMP_EXEC", Exe: "/tmp/app", Count: 7}
	e := c.Exclusion()
	if len(e.Rules) != 1 || e.Rules[0] != "TMP_EXEC" || len(e.Exe) != 1 || e.Exe[0] != "/tmp/app" {
		t.Fatalf("bad exclusion %+v", e)
	}
	if ok, _ := exclude.NewSet([]exclude.Exclusion{e}).Match(exclude.Subject{Rule: "TMP_EXEC", Comm: "app", Exe: "/tmp/app"}); !ok {
		t.Fatal("generated exclusion should match its own alert")
	}
}

func TestTrackerFiresOnce(t *testing.T) {
	tr := NewTracker(3)
	now := time.Now()
	for i := 0; i < 2; i++ {
		if _, ok := tr.Observe("TMP_EXEC", "/tmp/app", "app", nil, now); ok {
			t.Fatalf("fired early at i=%d", i)
		}
	}
	c, ok := tr.Observe("TMP_EXEC", "/tmp/app", "app", nil, now)
	if !ok || c.Count != 3 {
		t.Fatalf("expected a suggestion at threshold, got ok=%v %+v", ok, c)
	}
	if _, ok := tr.Observe("TMP_EXEC", "/tmp/app", "app", nil, now); ok {
		t.Fatal("must suggest a pair only once")
	}
	// A never-suggestable rule never fires.
	tr2 := NewTracker(1)
	if _, ok := tr2.Observe("SELF_PROTECTION_MAP_TAMPERED", "/x", "x", nil, now); ok {
		t.Fatal("self-protection must never be suggested")
	}
	// A disabled tracker never fires.
	if _, ok := NewTracker(0).Observe("TMP_EXEC", "/tmp/app", "app", nil, now); ok {
		t.Fatal("threshold 0 disables suggestions")
	}
}

func TestAppliedSuggestionIsSettled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.ndjson")
	var b strings.Builder
	for _, exe := range []string{"/opt/app/a", "/opt/app/b", "/opt/app/c"} {
		for range 5 {
			b.WriteString(`{"kind":"alert","type":"R1","comm":"x","raw":{"exe":"` + exe + `"}}` + "\n")
		}
	}
	os.WriteFile(path, []byte(b.String()), 0o600)
	get := func(items ...exclude.Exclusion) []Candidate {
		c, err := FromTimeline(path, 2, exclude.NewSet(items), nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := get(); len(c) != 1 || c[0].Exe != "/opt/app/*" {
		t.Fatalf("candidates = %+v", c)
	}
	// Narrowed to one program: the rest must not come back as a new suggestion.
	e := exclude.Exclusion{Rules: []string{"R1"}, Exe: []string{"/opt/app/a"}}
	if len(get(e)) != 1 {
		t.Error("an unrelated exclusion settled the suggestion")
	}
	e.Suggestions = []exclude.Suggestion{{Rule: "R1", Exe: "/opt/app/*"}}
	if c := get(e); len(c) != 0 {
		t.Errorf("still suggested: %+v", c)
	}
	// Turned into an exclusion for another rule: not settled.
	e.Rules = []string{"R2"}
	e.KeepSuggestions()
	if len(get(e)) != 1 {
		t.Error("settled by an exclusion for another rule")
	}
}
