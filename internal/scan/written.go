package scan

import (
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/perch/perch/internal/event"
)

const (
	// writtenQuiet is how long a file has to be left alone before it is scanned:
	// it is reported when it is opened, before anything is in it.
	writtenQuiet = 2 * time.Second
	// writtenPatience is how long a file that keeps changing is waited for.
	writtenPatience = time.Minute
	// writtenRecheck is when a scanned file is looked at again, for a program
	// that paused while writing.
	writtenRecheck = 30 * time.Second
	// maxWritten is how many files can wait. They are not open meanwhile.
	maxWritten = 50000
)

// WrittenScanner scans files that were written, where a file has an effect
// without being started as a program: a web page, a scheduled job. It has a
// queue and a goroutine of its own, so that it never delays the scan of
// programs.
type WrittenScanner struct {
	files          *Scanner
	wanted         func(path string, c *event.Containment) bool
	handle         func(Result)
	limit          int
	quiet, recheck time.Duration

	mu      sync.Mutex
	waiting map[writtenKey]*written
	dropped uint64
	logged  uint64
}

// writtenKey names a file as seen from the host or in a container.
type writtenKey struct{ path, container string }

// written is a file that waits.
type written struct {
	in      *event.Containment // the container it was written in, or nil
	pid     uint32
	comm    string
	first   time.Time // when it was reported
	due     time.Time
	scanned *FileKey // the version scanned already, when looking again
}

// NewWrittenScanner returns a scanner for the written files that are wanted.
// Results go to handle, one at a time.
func NewWrittenScanner(files *Scanner, wanted func(path string, c *event.Containment) bool, handle func(Result)) *WrittenScanner {
	return &WrittenScanner{files: files, wanted: wanted, handle: handle, limit: maxWritten, quiet: writtenQuiet, recheck: writtenRecheck,
		waiting: map[writtenKey]*written{}}
}

// Observe notes the file that e changed. It does not block or open files.
func (w *WrittenScanner) Observe(e *event.File) {
	if e.PID == uint32(os.Getpid()) || !e.Write() {
		return
	}
	path := e.Path
	switch e.Op {
	case "open", "create", "truncate":
	case "rename", "link":
		path = e.Path2
	default: // the content is the same, or gone
		return
	}
	w.add(path, written{in: e.Container, pid: e.PID, comm: e.Comm}, time.Now())
}

func (w *WrittenScanner) add(path string, x written, now time.Time) {
	if !filepath.IsAbs(path) || !w.wanted(path, x.in) || w.files.skip(path, false, x.in) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	key := x.key(path)
	if old, ok := w.waiting[key]; ok {
		if old.scanned != nil { // written again after it was scanned
			old.first, old.scanned = now, nil
		}
		old.in, old.pid, old.comm, old.due = x.in, x.pid, x.comm, now.Add(w.quiet)
		return
	}
	if len(w.waiting) >= w.limit {
		w.dropped++
		return
	}
	x.first, x.due, x.scanned = now, now.Add(w.quiet), nil
	w.waiting[key] = &x
}

func (x *written) key(path string) writtenKey {
	if x.in != nil {
		return writtenKey{path, x.in.ID}
	}
	return writtenKey{path: path}
}

// Run scans until ctx is done.
func (w *WrittenScanner) Run(ctx context.Context) {
	tick := time.NewTicker(w.quiet / 4)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w.scanDue(ctx, time.Now())
		}
	}
}

// scanDue scans the files whose time has come.
func (w *WrittenScanner) scanDue(ctx context.Context, now time.Time) {
	due := map[writtenKey]written{}
	w.mu.Lock()
	for key, x := range w.waiting {
		if !x.due.After(now) {
			due[key] = *x
			delete(w.waiting, key)
		}
	}
	w.mu.Unlock()
	for key, x := range due {
		if ctx.Err() != nil {
			return
		}
		w.scan(ctx, key.path, x)
	}
}

func (w *WrittenScanner) scan(ctx context.Context, path string, x written) {
	f, err := w.open(path, x)
	if err != nil {
		return // removed again, as temporary files are
	}
	// Closes f, and has the root directory for a file in a container.
	j := w.files.newJob(f, Result{Path: path, PID: x.pid, Comm: x.comm, Reason: "written", Container: x.in})
	defer j.close()
	key, st, err := KeyOf(f)
	if err != nil {
		return
	}
	if st.IsDir() {
		if x.in != nil {
			return // its files have no path here to look for them
		}
		w.addFolder(ctx, path, x)
		return
	}
	if !st.Mode().IsRegular() || st.Size() > w.files.cfg.MaxSize || x.scanned != nil && *x.scanned == key {
		return
	}
	now := time.Now()
	// The time of the last change of any kind, which programs cannot set.
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		changed := time.Unix(sys.Ctim.Unix())
		if now.Sub(changed) < w.quiet && now.Sub(x.first) < writtenPatience {
			x.due = now.Add(w.quiet)
			w.again(path, x)
			return
		}
	}
	if st.Size() > 0 {
		w.handle(w.files.scanOpen(f, j.root, j.res))
	}
	if x.scanned == nil {
		x.scanned, x.due = &key, time.Now().Add(w.recheck)
		w.again(path, x)
	}
}

func (w *WrittenScanner) open(path string, x written) (*os.File, error) {
	if x.in != nil {
		return w.files.cfg.Containers.Open(x.in, x.pid, path)
	}
	// O_NONBLOCK: opening a named pipe would wait for its other end.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// again puts a file back, unless it was reported anew meanwhile.
func (w *WrittenScanner) again(path string, x written) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.waiting[x.key(path)]; !ok && len(w.waiting) < w.limit {
		w.waiting[x.key(path)] = &x
	}
}

// addFolder adds the files of a folder that was moved into place as a whole.
// The files in it were not reported.
func (w *WrittenScanner) addFolder(ctx context.Context, dir string, x written) {
	now := time.Now()
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && d.Type().IsRegular() {
			w.add(path, x, now)
		}
		return nil
	})
}

// LogStats warns if files were skipped since the last call.
func (w *WrittenScanner) LogStats() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dropped > w.logged {
		slog.Warn("too many files were written at once: some were not scanned", "new", w.dropped-w.logged, "total", w.dropped)
		w.logged = w.dropped
	}
}

// UnderAny returns a function that reports whether a path starts with one of
// the prefixes.
func UnderAny(prefixes []string) func(string) bool {
	return func(path string) bool {
		for _, p := range prefixes {
			if strings.HasPrefix(path, p) {
				return true
			}
		}
		return false
	}
}
