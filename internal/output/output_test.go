package output

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/philonitor/philonitor/internal/detect"
)

func TestSanitizeStripsControlBytes(t *testing.T) {
	in := "ok\n\r\x1b[2Kbad\ttab\x00nul\x7f"
	got := sanitize(in)
	for _, r := range got {
		if r < 0x20 || r == 0x7f {
			if r == ' ' { // tab was turned into a space, which is fine
				continue
			}
			t.Fatalf("sanitized string still contains control byte %#x in %q", r, got)
		}
	}
	if strings.Contains(got, "\x1b") || strings.Contains(got, "\n") {
		t.Fatalf("escape/newline survived: %q", got)
	}
	if !strings.Contains(got, `\x1b`) {
		t.Fatalf("expected escaped ESC, got %q", got)
	}
}

func TestSanitizeLeavesCleanStringsUntouched(t *testing.T) {
	in := "/usr/bin/curl https://example.com/path?q=1"
	if got := sanitize(in); got != in {
		t.Fatalf("clean string changed: %q -> %q", in, got)
	}
}

// An attacker-controlled cmdline with a newline + ANSI must not inject extra
// lines or terminal escapes into the text output.
func TestAlertCmdlineCannotInjectLines(t *testing.T) {
	var buf bytes.Buffer
	p := New(&buf, false)
	p.color = false
	a := detect.Alert{
		Time:    time.Unix(0, 0),
		Rule:    detect.Meta{ID: "TEST"},
		Message: "msg\n[CRITICAL] FORGED",
		Cmdline: "/tmp/x\x1b[2K\r2026 [CRITICAL] FORGED-BY-ATTACKER clean",
		Comm:    "x",
	}
	p.Alert(a)
	out := buf.String()
	if strings.Contains(out, "\x1b") {
		t.Fatalf("ANSI escape reached output: %q", out)
	}
	// The header line, the "cmd:" line and the message must not have been
	// split by the injected newline into a forged standalone line.
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[CRITICAL] FORGED") {
			t.Fatalf("injected line appears as standalone output: %q", line)
		}
	}
}
