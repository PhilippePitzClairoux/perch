package exclude

import (
	"github.com/perch/perch/internal/event"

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
		if got := event.Glob(c.pat, c.s); got != c.want {
			t.Errorf("event.Glob(%q,%q)=%v want %v", c.pat, c.s, got, c.want)
		}
	}
}

func TestMatchAllCriteria(t *testing.T) {
	e := Exclusion{Rules: []string{"EXEC_FROM_TMP"}, Exe: []string{"/opt/app/*"}}
	// Both rule and exe must match.
	if !e.matches(Subject{Rule: "EXEC_FROM_TMP", Comm: "worker", Exe: "/opt/app/bin/worker", Cmdline: "", UID: 0}) {
		t.Fatal("should match when all criteria satisfied")
	}
	if e.matches(Subject{Rule: "EXEC_FROM_TMP", Comm: "worker", Exe: "/usr/bin/evil", Cmdline: "", UID: 0}) {
		t.Fatal("must not match when exe differs")
	}
	if e.matches(Subject{Rule: "CREDENTIAL_ACCESS", Comm: "worker", Exe: "/opt/app/bin/worker", Cmdline: "", UID: 0}) {
		t.Fatal("must not match when rule differs")
	}
}

func TestRuleMatchCaseInsensitive(t *testing.T) {
	e := Exclusion{Rules: []string{"self_*"}}
	if !e.matches(Subject{Rule: "SELF_SIGNAL", Comm: "", Exe: "", Cmdline: "", UID: 0}) {
		t.Fatal("rule glob should be case-insensitive")
	}
}

func TestCmdlineSubstringAndIDsAndWildcardGuard(t *testing.T) {
	e := Exclusion{Cmdline: []string{"--health-check"}, UID: []uint32{1000}}
	if !e.matches(Subject{Rule: "", Comm: "", Exe: "", Cmdline: "/opt/app --health-check now", UID: 1000}) {
		t.Fatal("cmdline substring + uid should match")
	}
	if e.matches(Subject{Rule: "", Comm: "", Exe: "", Cmdline: "no match here", UID: 1000}) {
		t.Fatal("cmdline must be required")
	}
	// Empty exclusion matches nothing and is rejected.
	var empty Exclusion
	if empty.matches(Subject{Rule: "ANY", Comm: "x", Exe: "/x", Cmdline: "x", UID: 1}) {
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
	if ok, by := s.Match(Subject{Rule: "X", Comm: "runner", Exe: "/usr/bin/runner", Cmdline: "", UID: 0}); !ok || by != "CI runner" {
		t.Fatalf("expected CI runner reason, got ok=%v by=%q", ok, by)
	}
	if ok, _ := s.Match(Subject{Rule: "X", Comm: "other", Exe: "/opt/app/x", Cmdline: "", UID: 0}); !ok {
		t.Fatal("exe exclusion should match")
	}
	if ok, _ := s.Match(Subject{Rule: "X", Comm: "other", Exe: "/usr/bin/x", Cmdline: "", UID: 0}); ok {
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
	if ok, _ := s.Match(Subject{Rule: "X", Comm: "c", Exe: "/e", Cmdline: "cmd", UID: 1}); ok {
		t.Fatal("nil set should not match")
	}
	if s.Len() != 0 || s.List() != nil {
		t.Fatal("nil set accessors")
	}
}

func TestContainerScope(t *testing.T) {
	web := &event.Containment{ID: "0123456789abcdef", Name: "web-1", Image: "reg.io:5000/app/nginx:1.27", Verified: true}
	fake := *web
	fake.Verified = false
	at := func(c *event.Containment) Subject {
		return Subject{Rule: "R", Comm: "x", Exe: "/usr/bin/x", Container: c}
	}
	for _, c := range []struct {
		name string
		e    Exclusion
		s    Subject
		want bool
	}{
		{"path covers the host", Exclusion{Exe: []string{"/usr/bin/x"}}, at(nil), true},
		{"path does not reach into containers", Exclusion{Exe: []string{"/usr/bin/x"}}, at(web), false},
		{"nor into fake ones", Exclusion{Exe: []string{"/usr/bin/x"}}, at(&fake), false},
		{"no path covers both", Exclusion{Comm: []string{"x"}}, at(web), true},
		{"any container", Exclusion{Exe: []string{"/usr/bin/x"}, Container: []string{"*"}}, at(web), true},
		{"but not the host", Exclusion{Exe: []string{"/usr/bin/x"}, Container: []string{"*"}}, at(nil), false},
		{"by name", Exclusion{Comm: []string{"x"}, Container: []string{"web-*"}}, at(web), true},
		{"by image", Exclusion{Comm: []string{"x"}, Container: []string{"reg.io:5000/app/nginx"}}, at(web), true},
		{"by short ID", Exclusion{Comm: []string{"x"}, Container: []string{"0123456789ab"}}, at(web), true},
		{"other name", Exclusion{Comm: []string{"x"}, Container: []string{"db"}}, at(web), false},
		{"fake never matches", Exclusion{Comm: []string{"x"}, Container: []string{"web-1"}}, at(&fake), false},
		{"every container is too much", Exclusion{Container: []string{"*"}}, at(web), false},
	} {
		if got := c.e.matches(c.s); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestParent(t *testing.T) {
	box := &event.Containment{ID: "c1", Name: "web", Verified: true}
	for _, c := range []struct {
		name string
		e    Exclusion
		a    Subject
		want bool
	}{
		{"name", Exclusion{Parent: []string{"make"}}, Subject{ParentComm: "make"}, true},
		{"glob", Exclusion{Parent: []string{"ninja", "ma*"}}, Subject{ParentComm: "make"}, true},
		{"other", Exclusion{Parent: []string{"make"}}, Subject{ParentComm: "nginx", ParentExe: "/usr/sbin/nginx"}, false},
		{"unknown", Exclusion{Parent: []string{"*"}}, Subject{Comm: "curl"}, false},
		{"long name", Exclusion{Parent: []string{"gnome-terminal-server"}},
			Subject{ParentComm: "gnome-terminal-", ParentExe: "/usr/libexec/gnome-terminal-server"}, true},
		{"path", Exclusion{Parent: []string{"/opt/ci/*"}}, Subject{ParentComm: "run", ParentExe: "/opt/ci/run"}, true},
		{"path is not a name", Exclusion{Parent: []string{"/opt/ci/*"}}, Subject{ParentComm: "/opt/ci/x", ParentExe: "/tmp/x"}, false},
		{"and", Exclusion{Comm: []string{"curl"}, Parent: []string{"make"}}, Subject{Comm: "wget", ParentComm: "make"}, false},
		{"path in a container", Exclusion{Parent: []string{"/opt/ci/*"}}, Subject{ParentExe: "/opt/ci/run", Container: box}, false},
		{"path in the named container", Exclusion{Parent: []string{"/opt/ci/*"}, Container: []string{"web"}},
			Subject{ParentExe: "/opt/ci/run", Container: box}, true},
	} {
		if err := c.e.Validate(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := c.e.matches(c.a); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}
