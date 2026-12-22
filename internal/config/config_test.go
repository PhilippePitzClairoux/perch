package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditKeepsTheRest(t *testing.T) {
	d, err := Parse([]byte("# top\n\n# why\ngui: true # inline\nrules:\n  - /a\n  - /b\ndedup: 1m\n"))
	if err != nil {
		t.Fatal(err)
	}
	v, _ := d.Values()
	if v["gui"] != "true" || v["rules"] != "/a,/b" || v["dedup"] != "1m" {
		t.Fatalf("values: %v", v)
	}
	d.Set("gui", "false", Bool)
	d.Set("rules", "/a, /c", List)
	d.Set("top", "9", Number)
	d.Set("gui-user", "123", String) // must stay a string
	d.Set("disable", "", List)
	d.Delete("dedup")
	b, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	want := "# top\n\n# why\ngui: false # inline\nrules:\n  - /a\n  - /c\ntop: 9\ngui-user: \"123\"\ndisable: []\n"
	if string(b) != want {
		t.Errorf("got:\n%s\nwant:\n%s", b, want)
	}
	if d, err = Parse(b); err != nil {
		t.Fatal(err)
	}
	if v, _ = d.Values(); v["rules"] != "/a,/c" || v["gui-user"] != "123" {
		t.Errorf("reread: %v", v)
	}
}

func TestDefaultKeepsItsLayout(t *testing.T) {
	d, err := Parse(Default)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := d.Bytes(); string(b) != string(Default) {
		t.Errorf("rewritten as:\n%s", b)
	}
}

func TestParseRefuses(t *testing.T) {
	for _, s := range []string{"gui: true\ngui: false\n", "- a\n", "gui:\n  x: 1\n", "rules: [\"a,b\"]\n", "gui: true\n---\ngui: false\n", "a: [", "just text"} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"", "# only a comment\n", "gui:\n"} {
		d, err := Parse([]byte(s))
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		d.Set("top", "3", Number)
		if b, _ := d.Bytes(); !strings.Contains(string(b), "top: 3") || strings.Contains(s, "comment") && !strings.Contains(string(b), "only a comment") {
			t.Errorf("%q became %q", s, b)
		}
	}
}

func TestFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "etc", "perch.yml")
	if err := Write(p, Default); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if _, _, err := Load(p); err != nil {
		t.Errorf("default: %v", err)
	}
	os.Chmod(p, 0o620)
	if _, _, err := Load(p); err == nil {
		t.Error("accepted a file others can write")
	}
}
