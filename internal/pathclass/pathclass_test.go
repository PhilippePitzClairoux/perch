package pathclass

import "testing"

func TestOf(t *testing.T) {
	cases := []struct {
		path string
		want Class
	}{
		{"/usr/bin/bash", System},
		{"/bin/ls", System},
		{"/sbin/init", System},
		{"/lib64/ld-linux-x86-64.so.2", System},
		{"/opt/app/run", System},
		{"/etc/passwd", System},
		{"/boot/vmlinuz", System},
		{"/home/alice/a.out", Home},
		{"/home", Home},
		{"/root/.local/bin/x", Home},
		{"/root", Home},
		{"/tmp/payload", Tmp},
		{"/tmp", Tmp},
		{"/var/tmp/x", Tmp},
		{"/dev/shm/evil", Tmp}, // world-writable, must stay scannable
		{"/dev/shm", Tmp},
		{"/run/foo", Runtime},
		{"/var/run/bar", Runtime},
		{"/dev/sda", Dev},
		{"/dev/null", Dev},
		{"/dev", Dev},
		{"/proc/123/exe", Proc},
		{"/proc", Proc},
		{"/sys/kernel/x", Sys},
		{"/data/thing", Other},
		{"relative/path", Other},
		{"", Other},
		// Prefix must respect segment boundaries: /devious is not /dev.
		{"/devious/x", Other},
		{"/systemd", Other},
		{"/root-ish/x", Other},
	}
	for _, c := range cases {
		if got := Of(c.path); got != c.want {
			t.Errorf("Of(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestSkipScan(t *testing.T) {
	skip := []string{"/proc/1/exe", "/sys/kernel/x", "/dev/sda", "/dev/null"}
	keep := []string{
		"/usr/bin/bash", "/home/bob/a.out", "/tmp/x", "/dev/shm/x", "/run/y", "/data/z",
	}
	for _, p := range skip {
		if !SkipScan(p) {
			t.Errorf("SkipScan(%q) = false, want true", p)
		}
	}
	for _, p := range keep {
		if SkipScan(p) {
			t.Errorf("SkipScan(%q) = true, want false", p)
		}
	}
}

func TestStringStable(t *testing.T) {
	want := map[Class]string{
		Other: "OTHER", System: "SYSTEM", Home: "HOME", Tmp: "TMP",
		Runtime: "RUNTIME", Proc: "PROC", Sys: "SYS", Dev: "DEV",
	}
	for c, s := range want {
		if c.String() != s {
			t.Errorf("%d.String() = %q, want %q", c, c.String(), s)
		}
	}
}
