package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/integrity"
)

func cvd(version int, line string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "daily.ndb", Mode: 0o644, Size: int64(len(line)), Typeflag: tar.TypeReg})
	tw.Write([]byte(line))
	tw.Close()
	gz.Close()
	return append(fmt.Appendf(nil, "%-512s", fmt.Sprintf("ClamAV-VDB:20 Dec 2026 00-00 +0000:%d:1:0:x:0:b:0", version)), buf.Bytes()...)
}

func TestClamUpdater(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Write(cvd(2, "New:0:*:6576696c\n"))
	}))
	defer srv.Close()
	state := t.TempDir()
	dir, ok := managedClamDir(state, []string{"/elsewhere", state + "/clamav/"})
	if !ok {
		t.Fatal("the state directory was not recognised")
	}
	if _, ok := managedClamDir(state, []string{"/var/lib/clamav"}); ok {
		t.Fatal("perch would replace files of freshclam")
	}
	os.Mkdir(dir, 0o755)
	daily := filepath.Join(dir, "daily.cvd")
	var alerts []string
	mon := integrity.New(integrity.Config{Files: []string{daily}}, func(m detect.Meta, f *detect.Finding) {
		if m.ID == integrity.MetaFileTamper.ID {
			alerts = append(alerts, f.Message)
		}
	})
	reloads := 0
	u := &clamUpdater{
		updater:  clamav.Updater{Mirror: srv.URL, Dir: dir, SkipVerify: true, Guard: &clamGuard{newFileLock(nil, nil), mon}},
		interval: time.Hour, stamp: filepath.Join(state, "clamav-checked"),
		reload: func() error { reloads++; return nil },
	}
	// The first download is up to the user.
	u.check(context.Background())
	if requests != 0 || reloads != 0 {
		t.Fatal(requests, reloads)
	}
	os.WriteFile(daily, cvd(1, "Old:0:*:6576696c\n"), 0o644)
	mon.Baseline()
	u.check(context.Background())
	if v, _ := clamav.ReadCVDVersion(daily); v != 2 || requests != 1 || reloads != 1 {
		t.Fatal(v, requests, reloads)
	}
	if fi, err := os.Stat(u.stamp); err != nil || time.Since(fi.ModTime()) > time.Minute {
		t.Fatal("no record of the check", err)
	}
	mon.Check()
	if len(alerts) != 0 {
		t.Fatal("perch raised an alarm about itself:", alerts)
	}
	os.WriteFile(daily, []byte("tampered"), 0o644)
	mon.Check()
	if len(alerts) != 1 {
		t.Fatal("a change by someone else went unnoticed:", alerts)
	}
}
