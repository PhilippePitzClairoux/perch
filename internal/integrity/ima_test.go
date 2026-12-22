package integrity

import (
	"strings"
	"testing"

	"github.com/perch/perch/internal/detect"
)

const imaSample = `10 8d814e3b... ima-ng sha256:abc123def456 /usr/bin/bash
10 1122334455... ima-ng sha256:deadbeef0001 /usr/lib/x86_64-linux-gnu/libc.so.6
10 99aabbccdd... ima-ng sha256:feedface0002 boot_aggregate
`

func TestParseIMA(t *testing.T) {
	ms, err := parseIMA(strings.NewReader(imaSample))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 3 {
		t.Fatalf("expected 3 measurements, got %d", len(ms))
	}
	if ms[0].PCR != 10 || ms[0].Template != "ima-ng" || ms[0].Alg != "sha256" ||
		ms[0].FileHash != "abc123def456" || ms[0].Path != "/usr/bin/bash" {
		t.Fatalf("bad parse: %+v", ms[0])
	}
	// Malformed lines are skipped.
	ms2, _ := parseIMA(strings.NewReader("garbage\n10 x\n" + imaSample))
	if len(ms2) != 3 {
		t.Fatalf("malformed lines should be skipped, got %d", len(ms2))
	}
}

func TestIMALatest(t *testing.T) {
	ms, _ := parseIMA(strings.NewReader(imaSample +
		"10 ffff... ima-ng sha256:abc999rehash /usr/bin/bash\n")) // bash re-measured
	latest := imaLatest(ms)
	if latest["/usr/bin/bash"] != "abc999rehash" {
		t.Fatalf("latest hash for bash = %q, want the re-measured one", latest["/usr/bin/bash"])
	}
}

// checkIMA raises IMA_MEASURED_FILE_CHANGED when a known path's hash changes,
// stays silent for a brand-new path, and silent when nothing changed.
func TestCheckIMAChangeDetection(t *testing.T) {
	var raised []string
	m := &Monitor{
		cfg:   Config{IMA: true},
		raise: func(meta detect.Meta, _ *detect.Finding) { raised = append(raised, meta.ID) },
		ima:   map[string]string{"/usr/bin/bash": "oldhash", "/usr/lib/libc.so.6": "libhash"},
	}
	// Simulate a refresh via the same logic checkIMA uses, with an injected map.
	cur := map[string]string{
		"/usr/bin/bash":      "NEWHASH",  // changed → alert
		"/usr/lib/libc.so.6": "libhash",  // unchanged → silent
		"/usr/bin/newtool":   "freshone", // new path → silent
	}
	m.applyIMA(cur)

	if len(raised) != 1 || raised[0] != MetaIMAFileChanged.ID {
		t.Fatalf("expected one IMA change alert, got %v", raised)
	}
	// Baseline updated: a second pass with the same state is silent.
	raised = nil
	m.applyIMA(cur)
	if len(raised) != 0 {
		t.Fatalf("second pass should be silent, got %v", raised)
	}
}
