package investigate

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/perch/perch/internal/mitre"
)

var (
	code        = regexp.MustCompile("`([^`]*)`")
	placeholder = regexp.MustCompile(`\{([a-z_]+)\}`)
	values      = map[string]string{"pid": "12", "ppid": "11", "uid": "1000", "comm": "x", "exe": "'/usr/bin/a b'", "path": "'/etc/a b'", "dst": "192.0.2.1", "dst_port": "80", "query": "a.test"}
)

func TestSteps(t *testing.T) {
	if _, err := load(); err != nil {
		t.Fatal(err)
	}
	var script strings.Builder
	for key, steps := range guides() {
		if len(steps) < 2 {
			t.Errorf("%s: only %d step", key, len(steps))
		}
		for _, s := range steps {
			if strings.Count(s, "`")%2 != 0 {
				t.Errorf("%s: odd number of `: %s", key, s)
			}
			for _, m := range code.FindAllStringSubmatch(s, -1) {
				for _, p := range placeholder.FindAllStringSubmatch(m[1], -1) {
					if values[p[1]] == "" {
						t.Errorf("%s: unknown value %s in %s", key, p[0], m[1])
					}
				}
				if !strings.HasPrefix(m[1], "search ") {
					script.WriteString(": ; " + placeholder.ReplaceAllStringFunc(m[1], func(p string) string { return values[p[1:len(p)-1]] }) + "\n")
				}
			}
			if placeholder.MatchString(code.ReplaceAllString(s, "")) {
				t.Errorf("%s: value outside of a command: %s", key, s)
			}
		}
	}
	// Only the syntax is checked; nothing is run.
	c := exec.Command("bash", "-n")
	c.Stdin = strings.NewReader(script.String())
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("%v: %s", err, out)
	}
}

func TestFallback(t *testing.T) {
	if s := Steps("SIGMA-49aae26c-450e-448b-911d-b3c13d178dfc", nil, nil); len(s) == 0 || !strings.Contains(s[1], "pam_tty_audit") {
		t.Errorf("Sigma rule: %v", s)
	}
	if a, b := Steps("MINE", []string{"T9999", "T1110.003"}, nil), guides()["T1110"]; len(a) == 0 || a[0] != b[0] {
		t.Errorf("parent technique: %v", a)
	}
	for _, tech := range mitre.Catalog() {
		if len(Steps("MINE", []string{tech.ID}, tech.Tactics)) == 0 {
			t.Errorf("nothing for %s", tech.ID)
		}
		for _, tac := range tech.Tactics {
			if guides()[tac] == nil {
				t.Errorf("no steps for the tactic %s", tac)
			}
		}
	}
	if len(Steps("GONE", nil, nil)) == 0 {
		t.Error("nothing for an unknown rule")
	}
}
