package integrity

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/perch/perch/internal/detect"
)

// imaPath is the kernel's IMA runtime measurement log. Present only when the
// kernel was booted with IMA enabled and a measurement policy; absent otherwise,
// in which case the IMA check is a no-op.
const imaPath = "/sys/kernel/security/ima/ascii_runtime_measurements"

// MetaIMAFileChanged fires when IMA measured a path with a hash different from
// the one perch first saw — the file's contents changed. For a binary, library
// or config that perch does not itself hash, this is tamper evidence the kernel
// produced and that a userspace rootkit cannot easily suppress once logged.
var MetaIMAFileChanged = detect.Meta{ID: "IMA_MEASURED_FILE_CHANGED",
	Name:     "IMA re-measured a file with a different hash (contents changed)",
	Severity: detect.SevHigh, MITRE: []string{"T1565.001", "T1554"}}

// imaMeasurement is one line of the IMA log.
type imaMeasurement struct {
	PCR      int
	Template string // e.g. "ima-ng"
	Alg      string // file-hash algorithm, e.g. "sha256"
	FileHash string // hex digest
	Path     string
}

// parseIMA parses ascii_runtime_measurements. Each line is:
//
//	<pcr> <template-data-hash> <template-name> <alg>:<file-hash> <path>
//
// Malformed lines are skipped rather than failing the whole parse.
func parseIMA(r io.Reader) ([]imaMeasurement, error) {
	var out []imaMeasurement
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		var pcr int
		if _, err := fmt.Sscanf(fields[0], "%d", &pcr); err != nil {
			continue
		}
		alg, hash := fields[3], ""
		if i := strings.IndexByte(alg, ':'); i >= 0 {
			alg, hash = fields[3][:i], fields[3][i+1:]
		}
		// The path is the remainder (paths can contain spaces in theory; IMA
		// escapes them, but join the tail to be safe).
		path := strings.Join(fields[4:], " ")
		out = append(out, imaMeasurement{PCR: pcr, Template: fields[2], Alg: alg, FileHash: hash, Path: path})
	}
	return out, sc.Err()
}

// imaLatest folds measurements into a path→latest-hash map (last line wins, so
// the current measured hash of each path is retained).
func imaLatest(ms []imaMeasurement) map[string]string {
	out := make(map[string]string, len(ms))
	for _, m := range ms {
		if m.Path != "" && m.FileHash != "" {
			out[m.Path] = m.FileHash
		}
	}
	return out
}

// readIMALatest reads and folds the live IMA log; ok is false when IMA is not
// available (no kernel log), so callers can treat the check as inactive.
func readIMALatest() (map[string]string, bool) {
	f, err := os.Open(imaPath)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	ms, err := parseIMA(f)
	if err != nil {
		return nil, false
	}
	return imaLatest(ms), true
}

// checkIMA compares the current IMA measurements against the baseline and raises
// on any path whose measured hash changed. A brand-new path is recorded silently
// (IMA measures new files constantly as they are first accessed); only a changed
// hash for a path perch has already seen is reported.
func (m *Monitor) checkIMA() {
	if m.ima == nil {
		return // IMA not available or disabled
	}
	cur, ok := readIMALatest()
	if !ok {
		return
	}
	m.applyIMA(cur)
}

// applyIMA compares cur against the baseline, raising on a changed hash and
// recording new/updated entries. Split out from checkIMA so it can be tested
// without reading /sys.
func (m *Monitor) applyIMA(cur map[string]string) {
	for path, hash := range cur {
		prev, seen := m.ima[path]
		if seen && prev != hash {
			m.raise(MetaIMAFileChanged, &detect.Finding{Key: "ima|" + path,
				Message: fmt.Sprintf("IMA re-measured %s with a new hash (%s… → %s…)", path, short12(prev), short12(hash)),
				Details: map[string]any{"path": path, "old_hash": prev, "new_hash": hash}})
		}
		m.ima[path] = hash
	}
}

func short12(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
