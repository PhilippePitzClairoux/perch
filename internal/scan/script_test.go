package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/perch/perch/internal/event"
)

func TestScriptArgs(t *testing.T) {
	for cmd, want := range map[string]string{
		"/usr/bin/python3.13 tool.py -x":     "tool.py -x",
		"/usr/bin/python3 -u tool.py":        "tool.py",
		"/usr/bin/python3 -W ignore tool.py": "ignore tool.py",
		"/usr/bin/python3 -c print(1) x.py":  "",
		"/usr/bin/python3 -m http.server":    "",
		"/bin/bash /tmp/x.sh a b":            "/tmp/x.sh a",
		"/bin/bash --norc x.sh":              "x.sh",
		"/bin/bash -lc x":                    "",
		"/bin/sh -s":                         "",
		"/bin/bash":                          "",
		"/usr/bin/perl -I/home/me/lib x.pl":  "x.pl",
		"/usr/bin/perl -ne print x":          "",
		"/usr/bin/node -e 1 x.js":            "",
		"/usr/bin/node --inspect x.js":       "x.js",
		"/usr/bin/php -f x.php":              "x.php",
		"/usr/bin/ls /tmp/x.sh":              "",
		"/usr/bin/shred x":                   "",
	} {
		args := strings.Fields(cmd)
		got := ScriptArgs(args[0], args)
		want := strings.Fields(want)
		if i := slices.Index(want, "-x"); i >= 0 {
			want = want[:i]
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

func TestSubmitScript(t *testing.T) {
	dir := t.TempDir()
	script, pipe := filepath.Join(dir, "x.py"), filepath.Join(dir, "pipe")
	if err := os.WriteFile(script, []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir) // relative names belong to the process, which is this one
	var mu sync.Mutex
	var got []string
	s := New(Config{})
	ctx, cancel := context.WithCancel(context.Background())
	s.Start(ctx, func(r Result) {
		mu.Lock()
		defer mu.Unlock()
		if r.Reason == "script" || r.PID == 1<<31-1 {
			got = append(got, r.Path)
		}
	})
	run := func(pid uint32, filename string, args ...string) {
		s.SubmitExec(&event.Exec{Header: event.Header{PID: pid, PPID: uint32(os.Getpid())}, Filename: filename, Args: args})
	}
	const gone = 1<<31 - 1 // no such process
	self := uint32(os.Getpid())
	run(self, "/usr/bin/python3", "python3", "-W", "ignore", "x.py")
	run(self, "/bin/bash", "bash", pipe) // must not wait
	run(self, "/bin/bash", "bash", "/dev/stdin")
	run(gone, "./x.py", "./x.py")
	s.Drain()
	cancel()
	s.Wait()
	real, _ := filepath.EvalSymlinks(script)
	got = slices.DeleteFunc(got, func(p string) bool { return !strings.HasPrefix(p, filepath.Dir(real)) })
	if !slices.Equal(got, []string{real, real}) {
		t.Errorf("scanned scripts %q, want %q twice", got, real)
	}
}
