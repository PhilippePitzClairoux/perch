package response

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/perch/perch/internal/scan"
)

// A process in a container or chroot reports its image by the path it sees.
// The same path on the host is another file, which must be left alone.
func TestQuarantineLeavesNamesakeAlone(t *testing.T) {
	dir := t.TempDir()
	host, foreign := filepath.Join(dir, "tool"), filepath.Join(dir, "rootfs-tool")
	os.WriteFile(host, []byte("legitimate"), 0o755)
	os.WriteFile(foreign, []byte("malicious!"), 0o755)
	r, err := New(Config{Quarantine: true, StateDir: filepath.Join(dir, "state")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(foreign)
	defer f.Close()
	key, _, err := scan.KeyOf(f)
	if err != nil {
		t.Fatal(err)
	}
	hashes, _ := scan.HashReader(f)
	if _, err := r.Block(BlockEntry{SHA256: hashes.SHA256}); err != nil {
		t.Fatal(err)
	}
	quarantine := func(path string) (out []Action) {
		for _, a := range r.OnScan(scan.Result{Path: path, Key: key, Reason: "exec", Hashes: &hashes}) {
			if a.Kind == "quarantine" {
				out = append(out, a)
			}
		}
		return out
	}
	acts := quarantine(host)
	if b, err := os.ReadFile(host); err != nil || string(b) != "legitimate" {
		t.Errorf("host file touched: %q, %v", b, err)
	}
	if st, err := os.Stat(host); err == nil && st.Mode().Perm() != 0o755 {
		t.Errorf("host file mode changed to %v", st.Mode())
	}
	if len(acts) != 1 || acts[0].Err == "" {
		t.Errorf("actions = %+v, want one failed quarantine", acts)
	}
	// The scanned file itself is still quarantined.
	acts = quarantine(foreign)
	if _, err := os.Stat(foreign); !os.IsNotExist(err) || len(acts) != 1 || acts[0].Err != "" {
		t.Errorf("real target not quarantined: %+v", acts)
	}
}
