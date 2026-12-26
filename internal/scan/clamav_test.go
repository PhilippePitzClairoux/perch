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
	if _, ok, err := clamContent(db, f, 1<<20); ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
}
