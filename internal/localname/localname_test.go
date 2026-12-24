package localname

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSet(t *testing.T) {
	lo, lan := net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.5")
	line := func(ip, name string) string { return ip + "\t" + name + "\t" + marker + "\n" }
	const base = "127.0.0.1 localhost\n# perch.local is nice\n"
	for _, c := range []struct {
		what, old, name string
		ip              net.IP
		want            string // "" = refused, unchanged
	}{
		{"add", base, "perch.local", lo, base + line("127.0.0.1", "perch.local")},
		{"empty file", "", "perch.local", lo, line("127.0.0.1", "perch.local")},
		{"no final newline", "::1 localhost", "perch.local", lo, "::1 localhost\n" + line("127.0.0.1", "perch.local")},
		{"already there", base + line("127.0.0.1", "perch.local") + "1.2.3.4 x\n", "perch.local", lo, base + line("127.0.0.1", "perch.local") + "1.2.3.4 x\n"},
		{"the user's own", base + "127.0.0.1 a PERCH.local\n", "perch.local", lo, base + "127.0.0.1 a PERCH.local\n"},
		{"rename, shorter", line("127.0.0.1", "perch.local") + base, "p.lan", lo, base + line("127.0.0.1", "p.lan")},
		{"new address", base + line("127.0.0.1", "perch.local"), "perch.local", lan, base + line("10.0.0.5", "perch.local")},
		{"remove", "1.2.3.4 x\n" + line("127.0.0.1", "perch.local") + base, "", nil, "1.2.3.4 x\n" + base},
		{"nothing to remove", base, "", nil, base},
		{"taken", base + "1.2.3.4 perch.local\n", "perch.local", lo, ""},
	} {
		file := filepath.Join(t.TempDir(), "hosts")
		os.WriteFile(file, []byte(c.old), 0o644)
		err := Set(file, c.name, c.ip)
		if (err != nil) != (c.want == "") {
			t.Errorf("%s: error %v", c.what, err)
		}
		if c.want == "" {
			c.want = c.old
		}
		if got, _ := os.ReadFile(file); string(got) != c.want {
			t.Errorf("%s: got\n%swant\n%s", c.what, got, c.want)
		}
	}
	if Set(filepath.Join(t.TempDir(), "none"), "perch.local", lo) == nil {
		t.Error("a missing hosts file was accepted")
	}
}

func TestCheck(t *testing.T) {
	for _, n := range []string{"perch.local", "perch", "my-perch.home.arpa"} {
		if err := Check(n); err != nil {
			t.Error(err)
		}
	}
	for _, n := range []string{"", "localhost", "127.0.0.1", "a b", "a\n1.2.3.4 b", "perch.local.", "-a", "a#b", strings.Repeat("a.", 130) + "a"} {
		if Check(n) == nil {
			t.Errorf("%q was accepted", n)
		}
	}
}

func TestAddress(t *testing.T) {
	for host, want := range map[string]string{"": "127.0.0.1", "localhost": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "127.0.0.1",
		"::1": "::1", "10.0.0.5": "10.0.0.5", "some.host": "<nil>"} {
		if got := Address(host).String(); got != want {
			t.Errorf("%q: %s, want %s", host, got, want)
		}
	}
}
