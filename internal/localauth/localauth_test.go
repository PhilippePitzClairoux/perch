package localauth

import (
	"errors"
	"os"
	"os/user"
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
	p := &PAM{service: "sudo", uid: "0"}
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
// boss, bob, locked (an expired account) and nopass (an empty password).
func TestPAM(t *testing.T) {
	if os.Getenv("PERCH_PAM_TEST") == "" {
		t.Skip("PERCH_PAM_TEST not set")
	}
	for _, c := range []struct {
		owner, name, pass string
		want              error
	}{
		{"boss", "boss", "s3cret pass", nil},
		{"boss", "boss", "wrong", ErrCredentials},
		{"boss", "root", "s3cret pass", ErrNotOwner},
		{"boss", "bob", "s3cret pass", ErrNotOwner},
		{"boss", "bob", "wrong", ErrNotOwner},
		{"boss", "nosuchuser", "s3cret pass", ErrNotOwner},
		{"root", "root", "s3cret pass", nil},
		{"root", "root", "wrong", ErrCredentials},
		{"root", "boss", "s3cret pass", ErrNotOwner},
		{"bob", "bob", "s3cret pass", nil}, // may be in sudoers by name
		{"locked", "locked", "s3cret pass", ErrCredentials},
		{"nopass", "nopass", "anything", ErrCredentials},
	} {
		t.Run(c.owner+"/"+c.name+"/"+c.pass, func(t *testing.T) {
			t.Parallel() // failures are slow on purpose; also exercises concurrency
			owner, err := user.Lookup(c.owner)
			if err != nil {
				t.Fatal(err)
			}
			p, err := New(owner)
			if err != nil {
				t.Fatal(err)
			}
			if name, err := p.Authenticate(c.name, c.pass); !errors.Is(err, c.want) || err == nil && name != c.name {
				t.Errorf("got %q, %v; want %v", name, err, c.want)
			}
		})
	}
}

func TestStarter(t *testing.T) {
	uid1, err := user.LookupId("1") // daemon or bin
	if err != nil {
		t.Skip(err)
	}
	for _, c := range []struct {
		name  string
		uid   int
		env   map[string]string
		login string
		want  string // uid; empty for an error
	}{
		{"service", 0, nil, "4294967295", "0"},
		{"root login", 0, nil, "0", "0"},
		{"sudo", 0, map[string]string{"SUDO_UID": "1"}, "2", "1"},
		{"sudo from a root shell", 0, map[string]string{"SUDO_UID": "0"}, "1", "1"},
		{"pkexec", 0, map[string]string{"PKEXEC_UID": "1"}, "", "1"},
		{"doas", 0, map[string]string{"DOAS_USER": uid1.Username}, "", "1"},
		{"su", 0, nil, "1", "1"},
		{"not root", 1, map[string]string{"SUDO_UID": "2"}, "2", "1"},
		{"no such account", 0, map[string]string{"SUDO_UID": "3999999999"}, "", ""},
	} {
		u, err := starter(c.uid, func(k string) string { return c.env[k] }, c.login)
		if (err != nil) != (c.want == "") || err == nil && u.Uid != c.want {
			t.Errorf("%s: %v, %v; want uid %q", c.name, u, err, c.want)
		}
	}
}
