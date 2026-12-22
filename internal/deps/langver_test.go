package deps

import "testing"

func TestSemverCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.2.10", "1.2.9", 1}, // numeric, not lexical
		{"2.0.0", "1.9.9", 1},
		{"v1.2.3", "1.2.3", 0}, // Go leading v
		{"1.2.3-alpha", "1.2.3", -1},
		{"1.2.3-alpha.1", "1.2.3-alpha.2", -1},
		{"1.2.3-alpha", "1.2.3-beta", -1},
		{"1.2.3-rc.1", "1.2.3-rc.1+build99", 0}, // build metadata ignored
		{"1.0.0", "1.0", 0},                     // zero-pad
	}
	for _, c := range cases {
		if got := semverCompare(c.a, c.b); got != c.want {
			t.Errorf("semverCompare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestPEP440Compare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"1.2.3", "1.2.10", -1},
		{"2.0", "1.9.9", 1},
		{"1.0.0a1", "1.0.0", -1},   // alpha < final
		{"1.0.0rc1", "1.0.0", -1},  // rc < final
		{"1.0.0a1", "1.0.0b1", -1}, // a < b
		{"1.0.0b1", "1.0.0rc1", -1},
		{"1.0.0.post1", "1.0.0", 1},   // post > final
		{"1.0.0.dev1", "1.0.0a1", -1}, // dev < pre
		{"1!1.0", "2.0", 1},           // epoch dominates
	}
	for _, c := range cases {
		if got := pep440Compare(c.a, c.b); got != c.want {
			t.Errorf("pep440Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVerCompareDispatch(t *testing.T) {
	// npm/Go use semver (numeric, not lexical).
	if verCompare("npm", "1.2.10", "1.2.9") != 1 {
		t.Error("npm should use semver")
	}
	if verCompare("Go", "v1.2.0", "v1.10.0") != -1 {
		t.Error("Go should use semver")
	}
	if verCompare("PyPI", "1.0.0rc1", "1.0.0") != -1 {
		t.Error("PyPI should use PEP 440")
	}
}
