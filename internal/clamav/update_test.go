package clamav

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// cvdBytes builds a minimal valid .cvd blob (512-byte header at the given
// version, followed by a gzip-tar with one main.hdb member).
func cvdBytes(version string, hdbLine string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte(hdbLine + "\n")
	tw.WriteHeader(&tar.Header{Name: "main.hdb", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write(body)
	tw.Close()
	gz.Close()

	hdr := make([]byte, 512)
	copy(hdr, []byte("ClamAV-VDB:20 Dec 2026 00-00 +0000:"+version+":1:0:deadbeef:0:builder:0"))
	for i := range hdr {
		if hdr[i] == 0 {
			hdr[i] = ' '
		}
	}
	return append(hdr, buf.Bytes()...)
}

func TestReadCVDVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.cvd")
	if err := os.WriteFile(path, cvdBytes("62", "5d41402abc4b2a76b9719d911017c592:5:X"), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := ReadCVDVersion(path)
	if err != nil || v != 62 {
		t.Fatalf("ReadCVDVersion = %d, %v; want 62", v, err)
	}
	// A non-CVD file is rejected.
	bad := filepath.Join(t.TempDir(), "bad")
	os.WriteFile(bad, []byte("not a cvd"), 0o644)
	if _, err := ReadCVDVersion(bad); err == nil {
		t.Fatal("expected error for non-CVD file")
	}
}

func TestUpdaterDownloadAndConditional(t *testing.T) {
	blob := cvdBytes("99", "5d41402abc4b2a76b9719d911017c592:5:Test.Hello")
	var gotUA string
	var conditional bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		if r.Header.Get("If-Modified-Since") != "" {
			conditional = true
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write(blob)
	}))
	defer srv.Close()

	dir := t.TempDir()
	// This test exercises the download / conditional-GET path; the fixture is
	// not a genuinely signed CVD, so skip cryptographic verification here (that
	// is covered in verify_test.go).
	up := &Updater{Mirror: srv.URL, Dir: dir, DBs: []string{"main.cvd"}, UserAgent: "perch-test", SkipVerify: true}

	// First run: fresh download.
	res, err := up.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || !res[0].Updated || res[0].Err != "" || res[0].Version != 99 {
		t.Fatalf("first run = %+v", res[0])
	}
	if gotUA != "perch-test" {
		t.Fatalf("User-Agent = %q", gotUA)
	}
	// The downloaded DB loads and matches.
	db, err := Load(filepath.Join(dir, "main.cvd"))
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := db.Match("5d41402abc4b2a76b9719d911017c592", "", "", 5); !ok || n != "Test.Hello" {
		t.Fatalf("downloaded DB did not match: %q %v", n, ok)
	}

	// Second run: the local copy exists, so the request is conditional and the
	// server replies 304 — reported as unchanged, not updated.
	res, err = up.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !conditional {
		t.Fatal("second run did not send If-Modified-Since")
	}
	if res[0].Updated || !res[0].Unchanged {
		t.Fatalf("second run = %+v, want unchanged", res[0])
	}
}

// With verification on (the default), a downloaded CVD that fails authentication
// is rejected and not installed.
func TestUpdaterRejectsUnverifiedDownload(t *testing.T) {
	blob := cvdBytes("99", "5d41402abc4b2a76b9719d911017c592:5:Test.Hello") // header MD5 "deadbeef" won't verify
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(blob)
	}))
	defer srv.Close()

	dir := t.TempDir()
	up := &Updater{Mirror: srv.URL, Dir: dir, DBs: []string{"main.cvd"}, UserAgent: "perch-test"} // verify ON
	res, err := up.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Updated || res[0].Err == "" {
		t.Fatalf("expected rejection, got %+v", res[0])
	}
	if _, err := os.Stat(filepath.Join(dir, "main.cvd")); !os.IsNotExist(err) {
		t.Fatalf("rejected CVD should not be installed (stat err = %v)", err)
	}
}

func TestUpdaterRejectsNonCVD(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>not a signature db</html>"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	up := &Updater{Mirror: srv.URL, Dir: dir, DBs: []string{"daily.cvd"}}
	res, err := up.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Err == "" || res[0].Updated {
		t.Fatalf("expected rejection, got %+v", res[0])
	}
	// Nothing should have been left behind in the dir.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Fatalf("temp/garbage left behind: %v", ents)
	}
}

type fakeGuard struct{ log []string }

func (g *fakeGuard) Created(string)   { g.log = append(g.log, "created") }
func (g *fakeGuard) Discarded(string) { g.log = append(g.log, "discarded") }
func (g *fakeGuard) Replace(tmp, dest string, rename func() error) error {
	g.log = append(g.log, "replaced")
	return rename()
}

func TestUpdaterVersions(t *testing.T) {
	version, status := "99", 0
	published := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != 0 {
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Last-Modified", published.Format(http.TimeFormat))
		w.Write(cvdBytes(version, "5d41402abc4b2a76b9719d911017c592:5:X"))
	}))
	defer srv.Close()
	dir, g := t.TempDir(), &fakeGuard{}
	up := &Updater{Mirror: srv.URL, Dir: dir, DBs: []string{"daily.cvd"}, SkipVerify: true, Guard: g}
	run := func() UpdateResult {
		t.Helper()
		g.log = nil
		res, err := up.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return res[0]
	}
	if r := run(); !r.Updated || !slices.Equal(g.log, []string{"created", "replaced"}) {
		t.Fatalf("%+v %v", r, g.log)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "daily.cvd")); !fi.ModTime().Equal(published) {
		t.Fatal(fi.ModTime())
	}
	// An old database, though signed, would take signatures away.
	version = "98"
	if r := run(); r.Updated || r.Err == "" || !slices.Equal(g.log, []string{"created", "discarded"}) {
		t.Fatalf("%+v %v", r, g.log)
	}
	version = "100"
	if r := run(); !r.Updated || r.OldVersion != 99 || r.Version != 100 {
		t.Fatalf("%+v", r)
	}
	status = http.StatusTooManyRequests
	if r := run(); r.Err == "" || r.Wait != 2*time.Hour {
		t.Fatalf("%+v", r)
	}
}
