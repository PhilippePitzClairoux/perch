package scan

import (
	"context"
	"github.com/perch/perch/internal/event"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perch/perch/internal/intel"
)

func TestHashAndIntel(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "evil")
	os.WriteFile(p, []byte("hello\n"), 0o755)
	st := intel.NewStore()
	// sha256("hello\n")
	st.Add(intel.Indicator{Kind: intel.KindSHA256, Value: "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03", Source: "t", Ref: "test pulse"})
	s := New(Config{Intel: func() *intel.Store { return st }})
	r := s.ScanPath(p)
	if r.Hashes == nil || r.Hashes.MD5 != "b1946ac92492d2347c6235b4d2611184" || len(r.Intel) != 1 {
		t.Fatalf("result: %+v", r)
	}
	al := Findings(r)
	if len(al) != 1 || al[0].Meta.ID != "INTEL_FILE_HASH" || !strings.Contains(al[0].Finding.Message, "test pulse") {
		t.Fatalf("findings: %+v", al)
	}
	// Cached verdicts still see intel changes.
	st2 := intel.NewStore()
	s.cfg.Intel = func() *intel.Store { return st2 }
	if r := s.ScanPath(p); len(r.Intel) != 0 {
		t.Error("stale intel verdict")
	}
}

func TestPackages(t *testing.T) {
	root := t.TempDir()
	info := filepath.Join(root, "var/lib/dpkg/info")
	os.MkdirAll(info, 0o755)
	os.WriteFile(filepath.Join(info, "coreutils.md5sums"), []byte(
		"b1946ac92492d2347c6235b4d2611184  usr/bin/ls\n00000000000000000000000000000000  bin/cat\n"), 0o644)
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/diversions"), []byte("/usr/bin/x\n/usr/bin/x.distrib\npkg\n"), 0o644)
	p := &Packages{root: root}
	for path, want := range map[string]PkgState{
		"/usr/bin/ls": PkgVerified, "/bin/ls": PkgVerified, "/usr/bin/cat": PkgModified,
		"/usr/bin/evil": PkgUnpackaged, "/usr/local/bin/x": PkgUnknown, "/usr/bin/x": PkgUnknown,
		"/usr/lib/python3/dist-packages/a.so": PkgUnknown,
	} {
		if got := p.Check(path, "b1946ac92492d2347c6235b4d2611184").State; got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestRealSystemBinaries(t *testing.T) {
	p := NewPackages()
	if !p.Available() {
		t.Skip("no package database")
	}
	s := New(Config{Packages: true})
	r := s.ScanPath("/usr/bin/ls")
	if r.Pkg.State != PkgVerified {
		t.Errorf("/usr/bin/ls: %+v", r.Pkg)
	}
	if !r.Traits.ELF {
		t.Error("ls is ELF")
	}
}

func TestModuleSignature(t *testing.T) {
	dir := t.TempDir()
	signed := filepath.Join(dir, "a.ko")
	os.WriteFile(signed, []byte("\x7fELF....payload...."+moduleSigMagic), 0o644)
	unsigned := filepath.Join(dir, "b.ko")
	os.WriteFile(unsigned, []byte("\x7fELF....payload...."), 0o644)
	for p, want := range map[string]bool{signed: true, unsigned: false} {
		f, _ := os.Open(p)
		got, known := ModuleSigned(f)
		f.Close()
		if !known || got != want {
			t.Errorf("%s: signed=%v known=%v", p, got, known)
		}
	}
}

func TestSweepAndWorkers(t *testing.T) {
	s := New(Config{Workers: 2})
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var got []Result
	s.Start(ctx, func(r Result) { mu.Lock(); got = append(got, r); mu.Unlock() })
	s.SubmitExec(&event.Exec{Header: event.Header{PID: uint32(os.Getpid()), Comm: "test"}})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	s.Wait()
	if len(got) != 1 || got[0].Hashes == nil || got[0].Reason != "exec" {
		t.Fatalf("got %+v", got)
	}
}

func TestSkipFastPath(t *testing.T) {
	s := New(Config{Exclude: []string{"/opt/vendor/"}})
	cases := []struct {
		path    string
		deleted bool
		want    bool
	}{
		{"/proc/123/exe", false, true},     // pseudo-fs: skip
		{"/sys/kernel/x", false, true},     // pseudo-fs: skip
		{"/dev/sda", false, true},          // device node: skip
		{"/dev/shm/payload", false, false}, // tmpfs drop zone: scan
		{"/usr/bin/bash", false, false},    // system binary: scan
		{"/home/u/a.out", false, false},    // home: scan
		{"/opt/vendor/app", false, true},   // operator exclude prefix: skip
		{"/proc/123/exe", true, false},     // deleted/memfd image: never skipped
		{"/dev/shm/x", true, false},        // deleted: scan
	}
	for _, c := range cases {
		if got := s.skip(c.path, c.deleted, nil); got != c.want {
			t.Errorf("skip(%q, deleted=%v) = %v, want %v", c.path, c.deleted, got, c.want)
		}
	}
}
