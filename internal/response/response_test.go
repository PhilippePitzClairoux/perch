package response

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/philonitor/philonitor/internal/detect"
	"github.com/philonitor/philonitor/internal/scan"
)

func TestQuarantineRoundTrip(t *testing.T) {
	dir := t.TempDir()
	q, err := OpenQuarantine(filepath.Join(dir, "q"))
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "mal")
	os.WriteFile(f, []byte("#!/bin/sh\necho pwned\n"), 0o755)
	e, err := q.Add(f, "test", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatal("original still present")
	}
	st, _ := os.Stat(filepath.Join(q.Dir(), e.ID, "data"))
	if st.Mode().Perm() != 0o400 {
		t.Errorf("quarantined data mode %v", st.Mode())
	}
	list, _ := q.List()
	if len(list) != 1 || list[0].SHA256 == "" || list[0].Mode != 0o755 {
		t.Fatalf("list: %+v", list)
	}
	if _, err := q.Restore(e.ID, ""); err != nil {
		t.Fatal(err)
	}
	st, err = os.Stat(f)
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("restore: %v %v", st, err)
	}
	if _, err := q.Get("../etc"); err == nil {
		t.Error("path traversal accepted")
	}
}

func TestBlocklistPersistence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bl.json")
	b, _ := OpenBlocklist(p)
	h := "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	if err := b.Add(BlockEntry{SHA256: h, Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Add(BlockEntry{SHA256: "zz"}); err == nil {
		t.Error("bad hash accepted")
	}
	b2, err := OpenBlocklist(p)
	if err != nil || !b2.HasHash(h) {
		t.Fatalf("reload: %v", err)
	}
	if n, _ := b2.Remove(h); n != 1 || b2.HasHash(h) {
		t.Error("remove")
	}
}

func TestKillOnMaliciousScan(t *testing.T) {
	dir := t.TempDir()
	r, err := New(Config{Kill: true, StateDir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	pid := uint32(cmd.Process.Pid)
	time.Sleep(50 * time.Millisecond)
	res := scan.Result{Path: "/usr/bin/sleep", PID: pid, Reason: "exec"}
	alerts := []scan.Alert{{Meta: scan.MetaYara, Finding: &detect.Finding{Severity: detect.SevCritical}}}
	acts := r.OnScan(res, alerts)
	if len(acts) != 1 || acts[0].Kind != "kill" || acts[0].Err != "" {
		t.Fatalf("actions: %+v", acts)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("process not killed")
	}
	// Below MinSeverity: nothing. Self and pid 1 are never killed.
	if acts := r.OnScan(res, []scan.Alert{{Meta: scan.MetaYara, Finding: &detect.Finding{Severity: detect.SevLow}}}); len(acts) != 0 {
		t.Errorf("low severity acted: %+v", acts)
	}
	if a := r.kill(uint32(os.Getpid()), scan.FileKey{}, "t"); a.Err == "" {
		t.Error("killed self")
	}
	if a := r.kill(1, scan.FileKey{}, "t"); a.Err == "" {
		t.Error("killed init")
	}
}
