package exclude

import (
	"path/filepath"
	"testing"
)

func TestGlob(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"EXEC_FROM_TMP", "EXEC_FROM_TMP", true},
		{"EXEC_FROM_TMP", "EXEC_FROM_HOME", false},
		{"SELF_*", "SELF_SIGNAL", true},
		{"*_TMP", "EXEC_FROM_TMP", true},
		{"/opt/app/*", "/opt/app/bin/worker", true},
		{"/opt/app/*", "/opt/other/x", false},
		{"*worker*", "/opt/app/bin/worker-1", true},
		{"/a/*/c", "/a/b/c", true},
		{"/a/*/c", "/a/b/d", false},
	}
	for _, c := range cases {
		if got := glob(c.pat, c.s); got != c.want {
			t.Errorf("glob(%q,%q)=%v want %v", c.pat, c.s, got, c.want)
		}
	}
}

func TestMatchAllCriteria(t *testing.T) {
	e := Exclusion{Rules: []string{"EXEC_FROM_TMP"}, Exe: []string{"/opt/app/*"}}
	// Both rule and exe must match.
	if !e.matches("EXEC_FROM_TMP", "worker", "/opt/app/bin/worker", "", 0, 0) {
		t.Fatal("should match when all criteria satisfied")
	}
	if e.matches("EXEC_FROM_TMP", "worker", "/usr/bin/evil", "", 0, 0) {
		t.Fatal("must not match when exe differs")
	}
	if e.matches("CREDENTIAL_ACCESS", "worker", "/opt/app/bin/worker", "", 0, 0) {
		t.Fatal("must not match when rule differs")
	}
}

func TestRuleMatchCaseInsensitive(t *testing.T) {
	e := Exclusion{Rules: []string{"self_*"}}
	if !e.matches("SELF_SIGNAL", "", "", "", 0, 0) {
		t.Fatal("rule glob should be case-insensitive")
	}
}

func TestCmdlineSubstringAndIDsAndWildcardGuard(t *testing.T) {
	e := Exclusion{Cmdline: []string{"--health-check"}, PID: []uint32{42}, UID: []uint32{1000}}
	if !e.matches("", "", "", "/opt/app --health-check now", 42, 1000) {
		t.Fatal("cmdline substring + pid + uid should match")
	}
	if e.matches("", "", "", "no match here", 42, 1000) {
		t.Fatal("cmdline must be required")
	}
	// Empty exclusion matches nothing and is rejected.
	var empty Exclusion
	if empty.matches("ANY", "x", "/x", "x", 1, 1) {
		t.Fatal("empty exclusion must match nothing")
	}
	if empty.Validate() == nil {
		t.Fatal("empty exclusion must fail validation")
	}
}

func TestSetMatchAndReason(t *testing.T) {
	s := NewSet([]Exclusion{
		{}, // dropped (empty)
		{ID: "ci", Reason: "CI runner", Comm: []string{"runner"}},
		{Exe: []string{"/opt/app/*"}},
	})
	if s.Len() != 2 {
		t.Fatalf("empty exclusion not dropped: len=%d", s.Len())
	}
	if ok, by := s.Match("X", "runner", "/usr/bin/runner", "", 0, 0); !ok || by != "CI runner" {
		t.Fatalf("expected CI runner reason, got ok=%v by=%q", ok, by)
	}
	if ok, _ := s.Match("X", "other", "/opt/app/x", "", 0, 0); !ok {
		t.Fatal("exe exclusion should match")
	}
	if ok, _ := s.Match("X", "other", "/usr/bin/x", "", 0, 0); ok {
		t.Fatal("unrelated should not match")
	}
}

func TestLoadSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exclusions.yml")
	items := []Exclusion{{ID: "a", Reason: "r", Rules: []string{"EXEC_FROM_TMP"}, Exe: []string{"/opt/*"}}}
	if err := Save(path, items); err != nil {
		t.Fatal(err)
	}
	set, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 1 || set.List()[0].ID != "a" {
		t.Fatalf("round trip lost data: %+v", set.List())
	}
	// Missing file -> empty set, no error.
	empty, err := Load(filepath.Join(dir, "nope.yml"))
	if err != nil || empty.Len() != 0 {
		t.Fatalf("missing file: err=%v len=%d", err, empty.Len())
	}
}

func TestNilSetSafe(t *testing.T) {
	var s *Set
	if ok, _ := s.Match("X", "c", "/e", "cmd", 1, 1); ok {
		t.Fatal("nil set should not match")
	}
	if s.Len() != 0 || s.List() != nil {
		t.Fatal("nil set accessors")
	}
}
