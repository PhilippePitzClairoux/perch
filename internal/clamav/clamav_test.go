package clamav

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndMatch(t *testing.T) {
	dir := t.TempDir()
	// .hdb: MD5:size:name (size 10, and one wildcard)
	os.WriteFile(filepath.Join(dir, "a.hdb"), []byte(
		"d41d8cd98f00b204e9800998ecf8427e:10:Test.Md5.Sized\n"+
			"0123456789abcdef0123456789abcdef:*:Test.Md5.Any\n"), 0o644)
	// .hsb: SHA256:size:name
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	os.WriteFile(filepath.Join(dir, "b.hsb"), []byte(sha+":*:Test.Sha256\n"), 0o644)

	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if db.Len() != 3 {
		t.Fatalf("len=%d want 3 (%+v)", db.Len(), db.Stats())
	}
	// size-specific MD5 matches only at the right size
	if n, ok := db.Match("d41d8cd98f00b204e9800998ecf8427e", "", "", 10); !ok || n != "Test.Md5.Sized" {
		t.Fatalf("md5 sized: %q %v", n, ok)
	}
	if _, ok := db.Match("d41d8cd98f00b204e9800998ecf8427e", "", "", 11); ok {
		t.Fatal("md5 wrong size should not match")
	}
	// wildcard size matches any size, case-insensitive
	if n, ok := db.Match("0123456789ABCDEF0123456789ABCDEF", "", "", 999); !ok || n != "Test.Md5.Any" {
		t.Fatalf("md5 any: %q %v", n, ok)
	}
	// sha256
	if n, ok := db.Match("", "", sha, 5); !ok || n != "Test.Sha256" {
		t.Fatalf("sha256: %q %v", n, ok)
	}
	if _, ok := db.Match("aa", "bb", "cc", 1); ok {
		t.Fatal("unknown hash matched")
	}
}

func TestAllowlist(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.hdb"), []byte("0123456789abcdef0123456789abcdef:*:Bad\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "a.fp"), []byte("0123456789abcdef0123456789abcdef:*:FalsePositive\n"), 0o644)
	db, _ := Load(dir)
	if _, ok := db.Match("0123456789abcdef0123456789abcdef", "", "", 1); ok {
		t.Fatal("allowlisted hash must not match")
	}
	if db.Stats().Allow != 1 {
		t.Fatalf("allow=%d", db.Stats().Allow)
	}
}

func TestCVDContainer(t *testing.T) {
	// Build a minimal gzip-tar payload with one .hdb member.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("5d41402abc4b2a76b9719d911017c592:5:Test.Hello\n")
	tw.WriteHeader(&tar.Header{Name: "main.hdb", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write(body)
	tw.Close()
	gz.Close()

	hdr := make([]byte, 512)
	copy(hdr, []byte("ClamAV-VDB:20 Dec 2026 00-00 +0000:1:1:0:deadbeef:0:builder:0"))
	for i := range hdr {
		if hdr[i] == 0 {
			hdr[i] = ' '
		}
	}
	path := filepath.Join(t.TempDir(), "test.cvd")
	os.WriteFile(path, append(hdr, buf.Bytes()...), 0o644)

	db, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := db.Match("5d41402abc4b2a76b9719d911017c592", "", "", 5); !ok || n != "Test.Hello" {
		t.Fatalf("cvd member not loaded: %q %v (stats %+v)", n, ok, db.Stats())
	}
}

func TestNilSafe(t *testing.T) {
	var db *DB
	if _, ok := db.Match("a", "b", "c", 1); ok || db.Len() != 0 {
		t.Fatal("nil DB must be a safe no-op")
	}
}

func TestFileInfo(t *testing.T) {
	var fi FileInfo
	parseHeader([]byte("ClamAV-VDB:16 Sep 2021 08-32 -0400:333:4567:63:md5:sig:builder:1631795562   "), &fi)
	if fi.Version != 333 || fi.Declared != 4567 || fi.Built.UTC().Format("2006-01-02 15:04") != "2021-09-16 12:32" {
		t.Fatalf("%+v", fi)
	}
	fi = FileInfo{}
	parseHeader([]byte("ClamAV-VDB:garbage"), &fi)
	if !fi.Built.IsZero() {
		t.Fatalf("%+v", fi)
	}

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.hdb"), []byte("0123456789abcdef0123456789abcdef:*:A\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.hdb"), []byte("1123456789abcdef0123456789abcdef:*:B\n2123456789abcdef0123456789abcdef:*:C\nbroken\n"), 0o644)
	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := db.Files()
	if len(f) != 2 || f[0].Stats.Len() != 1 || f[1].Stats.Len() != 2 || f[1].Stats.Skipped != 1 {
		t.Fatalf("%+v", f)
	}
}
