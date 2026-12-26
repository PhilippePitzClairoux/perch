package scan

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/perch/perch/internal/clamav"
)

func clamDB(t *testing.T, name, sigs string) *clamav.DB {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	os.WriteFile(p, []byte(sigs), 0o644)
	db, err := clamav.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestClamContent(t *testing.T) {
	db := clamDB(t, "a.ndb", "Unix.Bad-1:0:*:"+hex.EncodeToString([]byte("wicked thing"))+"\n")
	s := New(Config{Clam: db})
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte("\x01 some wicked thing\n"), 0o755)
	r := s.ScanPath(p)
	if r.Clam != "Unix.Bad-1" || r.ClamBy != "content" || !r.Malicious() {
		t.Fatalf("%+v", r)
	}
	a := Findings(r)
	if len(a) == 0 || a[0].Meta.ID != MetaClamAV.ID || a[0].Finding.Details["match"] != "content" {
		t.Fatalf("%+v", a)
	}
}

// A file that gets shorter while it is mapped must not crash perch.
func TestClamTruncated(t *testing.T) {
	db := clamDB(t, "a.ndb", "Unix.Bad-1:0:*:"+hex.EncodeToString([]byte("wicked thing"))+"\n")
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, bytes.Repeat([]byte{1}, 1<<20), 0o644)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	os.Truncate(p, 5000)
	if names, err := clamContent(db, f, 1<<20); len(names) > 0 || err == nil {
		t.Fatalf("%v %v", names, err)
	}
}

// An excluded signature must not hide another one that matches as well.
func TestPreferNotExcluded(t *testing.T) {
	dir := t.TempDir()
	db, f := filepath.Join(dir, "a.ndb"), filepath.Join(dir, "f")
	os.WriteFile(db, []byte("One:0:*:6576696c31\nTwo:0:*:6576696c32\n"), 0o644)
	os.WriteFile(f, []byte("\x00\x00\x00\x00 evil1 evil2"), 0o644)
	c, err := clamav.Load(db)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{Clam: c})
	for _, tc := range []struct{ excluded, want string }{{"", "One"}, {"One", "Two"}, {"Two", "One"}, {"both", "One"}} {
		r := s.ScanPath(f) // from the cache after the first time
		r.Prefer(func(n string) bool { return tc.excluded == "both" || n == tc.excluded })
		if r.Clam != tc.want {
			t.Errorf("without %q: %q", tc.excluded, r.Clam)
		}
	}
}
