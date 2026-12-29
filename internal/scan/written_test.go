package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

// writtenFixture runs a scanner for a folder, with short waits.
func writtenFixture(t *testing.T) (*WrittenScanner, string, func() []string) {
	t.Helper()
	dir := t.TempDir()
	var mu sync.Mutex
	var got []string
	w := NewWrittenScanner(New(Config{MaxSize: 1 << 10}), inFolder(dir+"/"), func(r Result) {
		mu.Lock()
		defer mu.Unlock()
		if r.Reason != "written" || r.PID != 7 || r.Comm != "cp" || r.Hashes == nil {
			t.Errorf("result %+v", r)
		}
		got = append(got, strings.TrimPrefix(r.Path, dir+"/"))
	})
	w.quiet, w.recheck = 40*time.Millisecond, 200*time.Millisecond
	go w.Run(t.Context())
	return w, dir, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(got)
		slices.Sort(out)
		return out
	}
}

func inFolder(dir string) func(string, *event.Containment) bool {
	in := UnderAny([]string{dir})
	return func(path string, c *event.Containment) bool { return c == nil && in(path) }
}

func fileEvent(op, path, path2 string) *event.File {
	e := &event.File{Op: op, Path: path, Path2: path2, Modify: op != "open", Flags: int32(os.O_WRONLY)}
	e.PID, e.Comm = 7, "cp"
	return e
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, got func() []string, want ...string) {
	t.Helper()
	for range 200 {
		if slices.Equal(got(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("scanned %q, want %q", got(), want)
}

func TestWrittenFiles(t *testing.T) {
	w, dir, got := writtenFixture(t)
	in := func(name string) string { return filepath.Join(dir, name) }

	for _, name := range []string{"a.php", "photo.jpg", "moved", "site/x.py", "site/deep/y"} {
		write(t, in(name), name)
	}
	write(t, in("big"), strings.Repeat("x", 2<<10))
	if err := syscall.Mkfifo(in("pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	for range 5 { // many events, one scan
		w.Observe(fileEvent("open", in("a.php"), ""))
	}
	w.Observe(fileEvent("create", in("photo.jpg"), ""))
	w.Observe(fileEvent("rename", "/tmp/new", in("moved")))
	w.Observe(fileEvent("rename", "/tmp/site", in("site"))) // a folder
	w.Observe(fileEvent("open", in("big"), ""))
	w.Observe(fileEvent("open", in("pipe"), ""))
	w.Observe(fileEvent("open", in("gone"), ""))

	// Not wanted: elsewhere, only read, another kind of change, a container that is not
	write(t, in("quiet"), "quiet")
	w.Observe(fileEvent("open", "/etc/hostname", ""))
	read := fileEvent("open", in("quiet"), "")
	read.Flags = int32(os.O_RDONLY)
	w.Observe(read)
	w.Observe(fileEvent("chmod", in("quiet"), ""))
	inside := fileEvent("open", in("quiet"), "")
	inside.Container = &event.Containment{ID: "c"}
	w.Observe(inside)

	want := []string{"a.php", "moved", "photo.jpg", "site/deep/y", "site/x.py"}
	eventually(t, got, want...)
	time.Sleep(3 * w.recheck / 2) // unchanged files are not scanned again
	eventually(t, got, want...)
}

// A file is reported when it is opened. Its content can come much later.
func TestWrittenSlowly(t *testing.T) {
	w, dir, got := writtenFixture(t)
	path := filepath.Join(dir, "slow")
	write(t, path, "")
	w.Observe(fileEvent("create", path, ""))
	time.Sleep(3 * w.quiet)
	eventually(t, got) // empty
	write(t, path, "content")
	eventually(t, got, "slow")
}

func TestWrittenOverflow(t *testing.T) {
	w := NewWrittenScanner(New(Config{}), inFolder("/w/"), nil)
	w.limit = 2
	for _, p := range []string{"/w/1", "/w/2", "/w/2", "/w/3"} {
		w.Observe(fileEvent("open", p, ""))
	}
	if len(w.waiting) != 2 || w.dropped != 1 {
		t.Errorf("%d waiting, %d dropped, want 2 and 1", len(w.waiting), w.dropped)
	}
}

// Traits of programs mean something when the program is started.
func TestWrittenFindings(t *testing.T) {
	r := Result{Path: "/var/www/x.php", Comm: "php-fpm", Reason: "written", Clam: "Php.Shell",
		Traits: Traits{NoSection: true}, Pkg: PkgResult{State: PkgUnpackaged}}
	out := Findings(r)
	if len(out) != 1 || out[0].Finding.Message != "/var/www/x.php, written by php-fpm, matches ClamAV signature Php.Shell" {
		t.Errorf("%+v", out)
	}
}

// The same path in two places is two files.
func TestWrittenInContainers(t *testing.T) {
	w := NewWrittenScanner(New(Config{}), func(string, *event.Containment) bool { return true }, nil)
	for _, id := range []string{"", "a", "b", "b"} {
		e := fileEvent("open", "/app/x.php", "")
		if id != "" {
			e.Container = &event.Containment{ID: id}
		}
		w.Observe(e)
	}
	if len(w.waiting) != 3 {
		t.Errorf("%d waiting, want 3", len(w.waiting))
	}
}
