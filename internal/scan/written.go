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
	"github.com/perch/perch/internal/pathclass"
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
	wanted         func(path string) bool
	handle         func(Result)
	limit          int
	quiet, recheck time.Duration

	mu      sync.Mutex
	waiting map[string]*written
	dropped uint64
	logged  uint64
}

// written is a file that waits.
type written struct {
	pid     uint32
	comm    string
	first   time.Time // when it was reported
	due     time.Time
	scanned *FileKey // the version scanned already, when looking again
}

// NewWrittenScanner returns a scanner for the written files that are wanted.
// Results go to handle, one at a time.
func NewWrittenScanner(files *Scanner, wanted func(path string) bool, handle func(Result)) *WrittenScanner {
	return &WrittenScanner{files: files, wanted: wanted, handle: handle, limit: maxWritten, quiet: writtenQuiet, recheck: writtenRecheck,
		waiting: map[string]*written{}}
}

// Observe notes the file that e changed. It does not block or open files.
func (w *WrittenScanner) Observe(e *event.File) {
	// The paths of a container are not those of the host.
	if e.Container != nil || e.PID == uint32(os.Getpid()) || !e.Write() {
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
	w.add(path, e.PID, e.Comm, time.Now())
}

func (w *WrittenScanner) add(path string, pid uint32, comm string, now time.Time) {
	if !filepath.IsAbs(path) || !w.wanted(path) || pathclass.SkipScan(path) || w.files.excluded(path) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if old, ok := w.waiting[path]; ok {
		if old.scanned != nil { // written again after it was scanned
			old.first, old.scanned = now, nil
		}
		old.pid, old.comm, old.due = pid, comm, now.Add(w.quiet)
		return
	}
	if len(w.waiting) >= w.limit {
		w.dropped++
		return
	}
	w.waiting[path] = &written{pid: pid, comm: comm, first: now, due: now.Add(w.quiet)}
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
	due := map[string]written{}
	w.mu.Lock()
	for path, x := range w.waiting {
		if !x.due.After(now) {
			due[path] = *x
			delete(w.waiting, path)
		}
	}
	w.mu.Unlock()
	for path, x := range due {
		if ctx.Err() != nil {
			return
		}
		w.scan(ctx, path, x)
	}
}

func (w *WrittenScanner) scan(ctx context.Context, path string, x written) {
	// O_NONBLOCK: opening a named pipe would wait for its other end.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return // removed again, as temporary files are
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	key, st, err := KeyOf(f)
	if err != nil {
		return
	}
	if st.IsDir() {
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
		w.handle(w.files.scanOpen(f, nil, Result{Path: path, PID: x.pid, Comm: x.comm, Reason: "written"}))
	}
	if x.scanned == nil {
		x.scanned, x.due = &key, time.Now().Add(w.recheck)
		w.again(path, x)
	}
}

// again puts a file back, unless it was reported anew meanwhile.
func (w *WrittenScanner) again(path string, x written) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.waiting[path]; !ok && len(w.waiting) < w.limit {
		w.waiting[path] = &x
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
			w.add(path, x.pid, x.comm, now)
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
