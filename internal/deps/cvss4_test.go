package deps

import "testing"

func TestCVSS4Qualitative(t *testing.T) {
	cases := []struct {
		vec     string
		wantSev string
		wantOK  bool
	}{
		// Canonical all-high base vector: macrovector 000100 -> 10.0 (critical).
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "critical", true},
		// VC/VI/VA high but no subsequent impact: 000200 -> 9.3 (critical).
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "critical", true},
		// Physical, high complexity, minimal impact: should rate low-ish, not critical.
		{"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "", true},
		// A v3 vector must not be parsed as v4.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "", false},
		// Garbage.
		{"not a vector", "", false},
		// Missing mandatory base metrics.
		{"CVSS:4.0/AV:N/AC:L", "", false},
	}
	for _, c := range cases {
		_, sev, ok := cvss4Qualitative(c.vec)
		if ok != c.wantOK {
			t.Errorf("%s: ok=%v want %v (sev=%q)", c.vec, ok, c.wantOK, sev)
			continue
		}
		if c.wantSev != "" && sev != c.wantSev {
			t.Errorf("%s: sev=%q want %q", c.vec, sev, c.wantSev)
		}
		if ok && (sev == "" || sev == "unknown") {
			t.Errorf("%s: parseable vector should yield a real bucket, got %q", c.vec, sev)
		}
		if c.vec[:8] == "CVSS:4.0" && ok && c.wantSev == "" && sev == "critical" {
			t.Errorf("%s: low-impact vector should not rate critical", c.vec)
		}
	}
}
