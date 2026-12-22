package localauth

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFindService(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if s := findService([]string{a, b}); s != "" {
		t.Fatalf("empty: %q", s)
	}
	os.WriteFile(filepath.Join(a, "su"), nil, 0o644)
	if s := findService([]string{a, b}); s != "" {
		t.Fatalf("su must not be used: %q", s)
	}
	os.WriteFile(filepath.Join(a, "sudo"), nil, 0o644)
	os.WriteFile(filepath.Join(b, "perch"), nil, 0o644)
	if s := findService([]string{a, b}); s != "perch" {
		t.Fatalf("perch must win: %q", s)
	}
}

func TestRejectsImplausible(t *testing.T) {
	p := &PAM{service: "sudo"}
	for _, c := range [][2]string{{"", "x"}, {"root", ""}, {"a\x00b", "x"}, {"root", "a\x00b"}, {"a\nb", "x"}} {
		if _, err := p.Authenticate(c[0], c[1]); !errors.Is(err, ErrCredentials) {
			t.Errorf("%q: %v", c, err)
		}
	}
	if _, err := (&PAM{}).Authenticate("root", "x"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no service: %v", err)
	}
}

// TestPAM checks real accounts. It runs as root in a throwaway container
// (PERCH_PAM_TEST=1) with these accounts, all with password "s3cret pass":
// boss and locked (in sudo or wheel; locked has an expired account), bob (no
// admin group), and nopass (admin, empty password).
func TestPAM(t *testing.T) {
	if os.Getenv("PERCH_PAM_TEST") == "" {
		t.Skip("PERCH_PAM_TEST not set")
	}
	p, err := New(DefaultAdminGroups)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("service:", p.Service())
	for _, c := range []struct {
		name, pass string
		want       error
	}{
		{"boss", "s3cret pass", nil},
		{"root", "s3cret pass", nil},
		{"boss", "wrong", ErrCredentials},
		{"root", "wrong", ErrCredentials},
		{"bob", "s3cret pass", ErrNotAdmin},
		{"bob", "wrong", ErrCredentials},
		{"locked", "s3cret pass", ErrCredentials},
		{"nopass", "anything", ErrCredentials},
		{"nosuchuser", "s3cret pass", ErrCredentials},
	} {
		t.Run(c.name+"/"+c.pass, func(t *testing.T) {
			t.Parallel() // failures are slow on purpose; also exercises concurrency
			if name, err := p.Authenticate(c.name, c.pass); !errors.Is(err, c.want) || err == nil && name != c.name {
				t.Errorf("got %q, %v; want %v", name, err, c.want)
			}
		})
	}
}
