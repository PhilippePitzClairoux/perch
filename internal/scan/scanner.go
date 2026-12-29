package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/container"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/pathclass"
	"github.com/perch/perch/internal/syscalls"
)

// Match is a YARA rule match.
type Match struct {
	Rule      string            `json:"rule"`
	Namespace string            `json:"namespace,omitempty"`
	Tags      []string          `json:"tags,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
}

// Result describes one scanned file.
type Result struct {
	Path   string             `json:"path"`
	PID    uint32             `json:"pid,omitempty"`
	Comm   string             `json:"comm,omitempty"`
	Reason string             `json:"reason"`          // exec, sweep, module, written, update, manual
	Class  string             `json:"class,omitempty"` // coarse path category (SYSTEM, HOME, TMP, …)
	Key    FileKey            `json:"-"`
	Size   int64              `json:"size"`
	Hashes *Digests           `json:"hashes,omitempty"`
	Intel  []*intel.Indicator `json:"intel,omitempty"`
	Yara   []Match            `json:"yara,omitempty"`
	Clam   string             `json:"clamav,omitempty"`    // ClamAV signature name, if matched
	ClamBy string             `json:"clamav_by,omitempty"` // what matched: "checksum" or "content"
	clams  []ClamHit          // all of them
	Pkg    PkgResult          `json:"package,omitzero"`
	Traits Traits             `json:"traits"`
	// Module signature state for kernel modules (Reason "module").
	ModuleSigned *bool  `json:"module_signed,omitempty"`
	Deleted      bool   `json:"deleted,omitempty"` // image unlinked or memfd
	Err          string `json:"error,omitempty"`
	// Container is where the process ran. Path is then the path it sees, which
	// names another file, or none, on the host.
	Container *event.Containment `json:"container,omitempty"`
	// Call is the system call that made perch look at the file, if any.
	Call *syscalls.Call `json:"-"`
}

// Malicious reports whether the file matched an indicator, YARA rule or
// ClamAV signature.
func (r *Result) Malicious() bool { return len(r.Intel) > 0 || len(r.Yara) > 0 || r.Clam != "" }

// Config configures a Scanner.
type Config struct {
	Workers int
	// MaxSize bounds the bytes hashed / YARA-scanned per file (default 128 MiB).
	MaxSize int64
	// Intel returns the current indicator store (may be nil).
	Intel func() *intel.Store
	// Yara is the compiled rule set (may be nil). Replace it with SetYara.
	Yara *Yara
	// Clam is a ClamAV signature database (may be nil). Replace with SetClam.
	Clam *clamav.DB
	// Packages enables package-manager verification.
	Packages bool
	// Exclude path prefixes from scanning.
	Exclude []string
	// Containers finds files of containers (may be nil).
	Containers *container.Resolver
	// SkipContainers leaves them out of Sweep.
	SkipContainers bool
}

// Scanner scans files asynchronously; results go to the handler passed to
// Start. Identical file versions are scanned once.
type Scanner struct {
	cfg     Config
	yara    atomic.Pointer[Yara]
	clam    atomic.Pointer[clamav.DB]
	gen     atomic.Uint64 // bumped when rules change, invalidates verdicts
	pkgs    *Packages
	ctPkgs  containerPackages
	jobs    chan job
	mu      sync.Mutex
	cache   map[FileKey]cached
	Dropped atomic.Uint64
	wg      sync.WaitGroup
	pending sync.WaitGroup // queued or in-flight jobs

	// joined holds the results that wait for a job already queued or running
	// for the same file. A key without results is just such a job.
	joinMu  sync.Mutex
	joined  map[joinKey][]Result
	joiners int // results in joined

	logged uint64 // Dropped when it was last logged
}

// maxJobs is how many files can wait. Each keeps one or two files open.
const maxJobs = 4096

// maxJoiners is how many results can wait for the files in the queue.
const maxJoiners = 65536

// joinKey names a file as seen from one place.
type joinKey struct {
	file            FileKey
	path, container string
}

type cached struct {
	gen uint64
	pkg string // whose package database was asked, "" for none
	res Result
}

type job struct {
	f    *os.File
	root *container.Root // root directory of the container, or nil
	res  Result
	key  *joinKey // set if others can join
}

func (j job) close() {
	j.f.Close()
	if j.root != nil {
		j.root.Close()
	}
}

// New returns a scanner.
func New(cfg Config) *Scanner {
	if cfg.Workers <= 0 {
		cfg.Workers = 2
	}
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = 128 << 20
	}
	size := maxJobs
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil && lim.Cur/4 < maxJobs {
		size = max(int(lim.Cur/4), 1)
	}
	s := &Scanner{cfg: cfg, jobs: make(chan job, size), cache: map[FileKey]cached{}, joined: map[joinKey][]Result{}}
	if cfg.Packages {
		s.pkgs = NewPackages()
	}
	s.yara.Store(cfg.Yara)
	s.clam.Store(cfg.Clam)
	return s
}

// SetYara swaps the YARA rules (e.g. after an intel update); the previous
// set is returned for the caller to Close once in-flight scans finish.
func (s *Scanner) SetYara(y *Yara) *Yara {
	old := s.yara.Swap(y)
	s.gen.Add(1)
	return old
}

// SetClam swaps the ClamAV signature database and invalidates cached verdicts.
func (s *Scanner) SetClam(db *clamav.DB) {
	s.clam.Store(db)
	s.gen.Add(1)
}

// Invalidate forgets cached verdicts (call after an intel update).
func (s *Scanner) Invalidate() { s.gen.Add(1) }

// Start runs the workers until ctx is done; handle is called from worker
// goroutines for every result.
func (s *Scanner) Start(ctx context.Context, handle func(Result)) {
	for range s.cfg.Workers {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-s.jobs:
					s.run(j, handle)
					s.pending.Done()
				}
			}
		}()
	}
}

// run scans the file of j and handles the result, also for those that joined.
func (s *Scanner) run(j job, handle func(Result)) {
	defer j.close()
	first := s.scanOpen(j.f, j.root, j.res)
	handle(first)
	if j.key == nil {
		return
	}
	for {
		s.joinMu.Lock()
		others := s.joined[*j.key]
		s.joiners -= len(others)
		if len(others) == 0 {
			delete(s.joined, *j.key)
			s.joinMu.Unlock()
			return
		}
		s.joined[*j.key] = nil
		s.joinMu.Unlock()
		for _, r := range others {
			handle(first.as(r))
		}
	}
}

// as returns the verdict on the same file for another process, described by p.
func (r Result) as(p Result) Result {
	r.Path, r.PID, r.Comm, r.Reason, r.Deleted = p.Path, p.PID, p.Comm, p.Reason, p.Deleted
	r.Container = p.Container
	return r
}

// Wait blocks until the workers have exited.
func (s *Scanner) Wait() {
	s.wg.Wait()
	for {
		select {
		case j := <-s.jobs:
			j.close()
			s.pending.Done()
		default:
			return
		}
	}
}

// Drain blocks until every queued job has been handled.
func (s *Scanner) Drain() { s.pending.Wait() }

// SubmitPath queues a file, blocking while the queue is full (for bulk
// on-demand scans; the event path uses the non-blocking submitters).
func (s *Scanner) SubmitPath(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	s.pending.Add(1)
	s.jobs <- job{f: f, res: Result{Path: path, Reason: "manual"}}
}

func (s *Scanner) excluded(path string) bool {
	for _, p := range s.cfg.Exclude {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// skip reports whether an event-path scan of this image should be dropped
// before any I/O: either it lives on a pseudo-filesystem where whole-file
// hashing is pointless (/proc, /sys, device nodes) or it matches an operator
// exclude prefix, which is about the host. A deleted or memory-backed image is always inspected — those
// are inherently suspicious — so it is never skipped for being on a pseudo-fs.
func (s *Scanner) skip(path string, deleted bool, c *event.Containment) bool {
	if !deleted && pathclass.SkipScan(path) {
		return true
	}
	return c == nil && s.excluded(path)
}

// SubmitExec queues the image of a just-executed process. It opens
// /proc/<pid>/exe immediately, so the file is scanned even if the process
// exits or unlinks it; filename is the fallback if the process is gone.
// It never blocks: when the queue is full the scan is dropped.
func (s *Scanner) SubmitExec(e *event.Exec) {
	pid, comm, filename, c := e.PID, e.Comm, e.Filename, e.Container
	exe := "/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe"
	path, _ := os.Readlink(exe)
	f, err := os.Open(exe)
	if err != nil {
		if path = absolute(filename, e); path == "" {
			return
		}
		if f, err = s.open(c, pid, path); err != nil {
			return
		}
	}
	if path == "" {
		path = filename
	}
	del, memfd := deletedOrMemfd(path)
	path = strings.TrimSuffix(path, " (deleted)")
	if s.skip(path, del || memfd, c) {
		f.Close()
		return
	}
	s.submit(f, Result{Path: path, PID: pid, Comm: comm, Reason: "exec", Deleted: del || memfd, Container: c})

	// A script run through its shebang: the image is the interpreter, the
	// payload is the script itself. Skip kernel "magic" paths such as
	// /proc/self/exe (Chromium/Electron re-exec themselves this way): they are
	// not shebang scripts, and resolving "/proc/self/..." here would resolve
	// against perch itself, not the target process — causing perch to scan its
	// own binary and attribute the match to an unrelated process.
	if filename != "" && filename != path && !strings.HasPrefix(filename, "/proc/") {
		s.submitScript(filename, path, e)
	}
	// Or the script is an argument of the interpreter: python3 tool.py
	for _, script := range ScriptArgs(filename, e.Args) {
		if s.submitScript(script, path, e) {
			break
		}
	}
}

// submitScript queues the script that image runs, and reports whether there is
// such a file.
func (s *Scanner) submitScript(script, image string, e *event.Exec) bool {
	c := e.Container
	if script = absolute(script, e); script == "" {
		return false
	}
	if c == nil {
		real, err := filepath.EvalSymlinks(script)
		if err != nil || real == image {
			return false
		}
		// Opening a named pipe would wait for its other end.
		if st, err := os.Stat(real); err != nil || !st.Mode().IsRegular() {
			return false
		}
		script = real
	}
	if s.skip(script, false, c) {
		return false
	}
	f, err := s.open(c, e.PID, script)
	if err != nil {
		return false
	}
	s.submit(f, Result{Path: script, PID: e.PID, Comm: e.Comm, Reason: "script", Container: c})
	return true
}

// absolute resolves a path the way the process does, or returns "". Short-lived
// processes are gone by now; then the folder of the parent is used, which is
// nearly always the same.
func absolute(path string, e *event.Exec) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	for _, pid := range []uint32{e.PID, e.PPID} {
		if cwd, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cwd"); pid != 0 && err == nil {
			return filepath.Join(cwd, path)
		}
	}
	return ""
}

var interpreter = regexp.MustCompile(`^(?:((?:ba|da|z|k|mk)?sh|busybox)|(python|pypy)[0-9.]*|(perl|ruby|lua|luajit)[0-9.]*|(php|node|nodejs|bun|deno|pwsh|Rscript)[0-9.]*)$`)

// ScriptArgs returns the arguments that may be the script which the interpreter
// exe runs. An option can have a value, so there may be two candidates.
func ScriptArgs(exe string, args []string) (out []string) {
	m := interpreter.FindStringSubmatch(filepath.Base(exe))
	if m == nil || len(args) < 2 {
		return nil
	}
	code := "" // options after which the code itself follows
	switch {
	case m[1] != "":
		code = "cs"
	case m[2] != "":
		code = "cm"
	case m[3] != "":
		code = "e"
	}
	for _, a := range args[1:] {
		switch {
		case a == "-":
			return out
		case strings.HasPrefix(a, "--"):
			if a == "--eval" || a == "--print" {
				return out
			}
		case strings.HasPrefix(a, "-I"): // a path of its own
		case strings.HasPrefix(a, "-"):
			if strings.ContainsAny(a, code) || code == "" && (a == "-e" || a == "-p" || a == "-r" || a == "-c") {
				return out
			}
		default:
			if out = append(out, a); len(out) == 2 {
				return out
			}
		}
	}
	return out
}

// open opens a file by the path a process uses for it.
func (s *Scanner) open(c *event.Containment, pid uint32, path string) (*os.File, error) {
	if c == nil {
		return os.Open(path)
	}
	return s.cfg.Containers.Open(c, pid, path)
}

// SubmitModule queues the file passed to finit_module.
func (s *Scanner) SubmitModule(e *event.Syscall) {
	if e.ModuleFD == nil {
		return // the caller was gone before it could be opened
	}
	s.submit(e.ModuleFD, Result{Path: e.ModuleFile, PID: e.PID, Comm: e.Comm, Reason: "module",
		Container: e.Container, Call: e.Call()})
}

// newJob also opens the container's root directory, while its process is there.
func (s *Scanner) newJob(f *os.File, r Result) job {
	j := job{f: f, res: r}
	if r.Container != nil && s.pkgs != nil {
		j.root, _ = s.cfg.Containers.Root(r.Container, r.PID)
	}
	return j
}

// submit takes over f. Programs that start often are scanned once for all that
// come while the file waits, so that they do not fill the queue.
func (s *Scanner) submit(f *os.File, r Result) {
	var key *joinKey
	if r.Reason != "module" { // each load has its own system call
		if k, _, err := KeyOf(f); err == nil {
			key = &joinKey{file: k, path: r.Path}
			if r.Container != nil {
				key.container = r.Container.ID
			}
			if s.join(*key, r) {
				f.Close()
				return
			}
		}
	}
	j := s.newJob(f, r)
	j.key = key
	s.pending.Add(1)
	select {
	case s.jobs <- j:
	default:
		s.pending.Done()
		s.Dropped.Add(1)
		j.close()
		if key != nil {
			s.joinMu.Lock()
			lost := len(s.joined[*key])
			s.joiners -= lost
			delete(s.joined, *key)
			s.joinMu.Unlock()
			s.Dropped.Add(uint64(lost))
		}
	}
}

// join adds r to the job for the same file. If there is none it announces one,
// which the caller has to queue, and returns false.
func (s *Scanner) join(k joinKey, r Result) bool {
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	waiting, ok := s.joined[k]
	if !ok {
		s.joined[k] = nil
		return false
	}
	if s.joiners >= maxJoiners {
		s.Dropped.Add(1)
		return true
	}
	s.joiners++
	s.joined[k] = append(waiting, r)
	return true
}

// ScanPath scans one file synchronously.
func (s *Scanner) ScanPath(path string) Result {
	r := Result{Path: path, Reason: "manual"}
	f, err := os.Open(path)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	defer f.Close()
	return s.scanOpen(f, nil, r)
}

func (s *Scanner) scanOpen(f *os.File, root *container.Root, r Result) Result {
	key, st, err := KeyOf(f)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	if !st.Mode().IsRegular() {
		r.Err = "not a regular file"
		return r
	}
	r.Key, r.Size, r.Class = key, st.Size(), pathclass.Of(r.Path).String()
	gen := s.gen.Load()
	pkg := s.packagesOf(f, root, &r)
	s.mu.Lock()
	c, hit := s.cache[key]
	s.mu.Unlock()
	if hit && c.gen == gen && r.Reason != "module" {
		out := c.res.as(r)
		out.Class = r.Class
		if c.pkg != pkg { // the same file, seen from elsewhere
			out.Pkg = s.checkPackage(pkg, f, root, &out)
		}
		out.Intel = s.lookup(out.Hashes)
		return out
	}

	r.Traits = imageTraits(f, r.Size)
	if r.Size <= s.cfg.MaxSize {
		if _, err := f.Seek(0, io.SeekStart); err == nil {
			if d, err := HashReader(io.LimitReader(f, s.cfg.MaxSize)); err == nil {
				r.Hashes = &d
			} else {
				r.Err = err.Error()
			}
		}
		if y := s.yara.Load(); y != nil {
			m, err := y.ScanFile(f, r.Path)
			if err != nil {
				r.Err = errors.Join(errors.New(r.Err), err).Error()
			}
			r.Yara = m
		}
	}
	if c := s.clam.Load(); c != nil && r.Hashes != nil {
		if name, ok := c.Match(r.Hashes.MD5, r.Hashes.SHA1, r.Hashes.SHA256, r.Size); ok {
			r.clams = append(r.clams, ClamHit{name, "checksum"})
		}
		if !c.Allowed(r.Hashes.MD5, r.Hashes.SHA1, r.Hashes.SHA256) {
			names, err := clamContent(c, f, r.Size)
			if err != nil {
				r.Err = strings.TrimSpace(r.Err + "\n" + err.Error())
			}
			for _, n := range names {
				r.clams = append(r.clams, ClamHit{n, "content"})
			}
		}
		if len(r.clams) > 0 {
			r.Clam, r.ClamBy = r.clams[0].Name, r.clams[0].By
		}
	}
	r.Pkg = s.checkPackage(pkg, f, root, &r)
	if r.Reason == "module" {
		signed, known := ModuleSigned(f)
		if known {
			r.ModuleSigned = &signed
		}
	}
	r.Intel = s.lookup(r.Hashes)

	s.mu.Lock()
	if len(s.cache) >= 16384 {
		clear(s.cache)
	}
	s.cache[key] = cached{gen: gen, pkg: pkg, res: r}
	s.mu.Unlock()
	return r
}

func (s *Scanner) lookup(d *Digests) []*intel.Indicator {
	if d == nil || s.cfg.Intel == nil {
		return nil
	}
	st := s.cfg.Intel()
	if st == nil {
		return nil
	}
	for _, h := range []string{d.SHA256, d.SHA1, d.MD5} {
		if m := st.MatchHash(h); len(m) > 0 {
			return m
		}
	}
	return nil
}

// Sweep queues the image of every running process (an initial scan that
// covers processes started before the monitor), skipping kernel threads.
func (s *Scanner) Sweep(ctx context.Context, self int) int { return s.sweep(ctx, self, "sweep") }

// Resweep is Sweep after new signatures were loaded. Its results only report
// what matches signatures: the rest was reported before.
func (s *Scanner) Resweep(ctx context.Context, self int) int { return s.sweep(ctx, self, "update") }

func (s *Scanner) sweep(ctx context.Context, self int, reason string) int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	n := 0
	type image struct {
		path     string
		dev, ino uint64
	}
	seen := map[image]bool{} // by file too: containers reuse paths
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		link, err := os.Readlink("/proc/" + e.Name() + "/exe")
		var st syscall.Stat_t
		if err != nil || syscall.Stat("/proc/"+e.Name()+"/exe", &st) != nil {
			continue // kernel thread or gone
		}
		img := image{link, st.Dev, st.Ino}
		if seen[img] {
			continue
		}
		seen[img] = true
		comm, _ := os.ReadFile("/proc/" + e.Name() + "/comm")
		// Block (with the context) rather than drop: the sweep is not on
		// the event path.
		f, err := os.Open("/proc/" + e.Name() + "/exe")
		if err != nil {
			continue
		}
		del, memfd := deletedOrMemfd(link)
		r := Result{Path: strings.TrimSuffix(link, " (deleted)"), PID: uint32(pid),
			Comm: strings.TrimSpace(string(comm)), Reason: reason, Deleted: del || memfd,
			Container: s.cfg.Containers.Of(uint32(pid))}
		if s.cfg.SkipContainers && r.Container != nil || s.skip(r.Path, del || memfd, r.Container) {
			f.Close()
			continue
		}
		j := s.newJob(f, r)
		s.pending.Add(1)
		select {
		case s.jobs <- j:
			n++
		case <-ctx.Done():
			s.pending.Done()
			j.close()
			return n
		}
	}
	return n
}

// ---------------------------------------------------------------- findings

// Rule metadata for scanner alerts.
var (
	MetaYara = detect.Meta{ID: "YARA_MATCH", Name: "Executable matches a YARA rule",
		Severity: detect.SevHigh, MITRE: []string{"T1204.002", "T1027"}}
	MetaClamAV = detect.Meta{ID: "CLAMAV_SIGNATURE_MATCH", Name: "File matches a ClamAV malware signature",
		Severity: detect.SevHigh, MITRE: []string{"T1204.002", "T1027"}}
	MetaModified = detect.Meta{ID: "BINARY_MODIFIED", Name: "Packaged binary differs from the package database",
		Severity: detect.SevHigh, MITRE: []string{"T1554", "T1036.005"}}
	MetaUnpackaged = detect.Meta{ID: "UNPACKAGED_SYSTEM_BINARY", Name: "Executable in a system directory is owned by no package",
		Severity: detect.SevMedium, MITRE: []string{"T1036.005", "T1543"}}
	MetaPacked = detect.Meta{ID: "PACKED_EXECUTABLE", Name: "Packed or section-stripped executable started",
		Severity: detect.SevMedium, MITRE: []string{"T1027.002", "T1027.008"}}
	MetaPadded = detect.Meta{ID: "PADDED_EXECUTABLE", Name: "Executable blown up with meaningless data",
		Severity: detect.SevHigh, MITRE: []string{"T1027.001"}}
	MetaEmbedded = detect.Meta{ID: "EMBEDDED_PAYLOAD", Name: "Executable with other data attached to it",
		Severity: detect.SevLow, MITRE: []string{"T1027.009"}}
	MetaDeleted = detect.Meta{ID: "PROCESS_IMAGE_DELETED", Name: "Running process image deleted or memory-backed",
		Severity: detect.SevHigh, MITRE: []string{"T1620", "T1070.004"}}
	MetaUnsignedModule = detect.Meta{ID: "UNSIGNED_KERNEL_MODULE", Name: "Unsigned kernel module loaded",
		Severity: detect.SevHigh, MITRE: []string{"T1547.006", "T1014"}}
)

// Metas lists every scanner rule (for listings and coverage).
func Metas() []detect.Meta {
	return []detect.Meta{intel.MetaHash, MetaYara, MetaClamAV, MetaModified, MetaUnpackaged, MetaPacked, MetaPadded, MetaEmbedded, MetaDeleted, MetaUnsignedModule, MetaMemory}
}

// Alert is a finding with its rule.
type Alert struct {
	Meta    detect.Meta
	Finding *detect.Finding
}

// Findings converts a result into alerts.
func Findings(r Result) []Alert {
	var out []Alert
	key := r.Path
	if r.Hashes != nil {
		key = r.Hashes.SHA256
	}
	if r.Container != nil { // the same file in another container is another case
		key = r.Container.ID + "|" + key
	}
	name := r.Path
	if r.Reason == "written" {
		name = fmt.Sprintf("%s, written by %s,", r.Path, r.Comm)
	}
	details := func() map[string]any {
		d := map[string]any{"path": r.Path, "reason": r.Reason}
		if r.Class != "" {
			d["class"] = r.Class
		}
		if r.Hashes != nil {
			d["sha256"] = r.Hashes.SHA256
		}
		if r.Pkg.Package != "" {
			d["package"] = r.Pkg.Package
		}
		return d
	}
	if len(r.Intel) > 0 {
		f := intel.Finding(r.Path, r.Intel, key)
		f.Details["path"] = r.Path
		out = append(out, Alert{intel.MetaHash, f})
	}
	if r.Clam != "" {
		d := details()
		d["signature"], d["match"] = r.Clam, r.ClamBy
		out = append(out, Alert{MetaClamAV, &detect.Finding{Key: key, Details: d,
			Message: fmt.Sprintf("%s matches ClamAV signature %s", name, r.Clam)}})
	}
	for _, m := range r.Yara {
		// One alert per matched rule, so the specific YARA rule is the alert's
		// identity (shown as the rule in the CLI and the GUI) rather than a
		// generic YARA_MATCH. The ID keeps the YARA_MATCH prefix so a glob such
		// as "YARA_MATCH*" still excludes all YARA findings.
		meta := yaraMeta(m.Rule, m.Meta)
		d := details()
		d["rule"] = m.Rule
		d["rules"] = []Match{m}
		if ns := m.Namespace; ns != "" && ns != "file" {
			d["source"] = ns
		}
		msg := fmt.Sprintf("%s matches YARA rule %s", name, m.Rule)
		if desc := m.Meta["description"]; desc != "" {
			msg += " (" + desc + ")"
		}
		out = append(out, Alert{meta, &detect.Finding{Key: key, Details: d, Message: msg}})
	}
	if r.Reason == "update" || r.Reason == "written" { // the rest is about programs that are started
		return out
	}
	switch r.Pkg.State {
	case PkgModified:
		msg := fmt.Sprintf("%s (package %s) does not match the package database", r.Path, r.Pkg.Package)
		if r.Pkg.InContainer {
			msg += " of its container"
		}
		out = append(out, Alert{MetaModified, &detect.Finding{Key: key, Details: details(), Message: msg}})
	case PkgUnpackaged:
		msg := r.Path + " is not owned by any package"
		if r.Pkg.InContainer {
			msg = r.Path + " was added after its container was created and is not owned by any package"
		}
		out = append(out, Alert{MetaUnpackaged, &detect.Finding{Key: key, Details: details(), Message: msg}})
	}
	if r.Traits.Packer != "" || r.Traits.NoSection && r.Reason != "module" {
		what, technique := r.Traits.Packer+" packed", "T1027.002"
		if r.Traits.Packer == "" {
			what, technique = "section-stripped", "T1027.008"
		}
		out = append(out, Alert{MetaPacked, &detect.Finding{Key: key, Details: details(), MITRE: []string{technique},
			Message: fmt.Sprintf("%s executable %s", what, r.Path)}})
	}
	// Signed modules end with their signature, and packages know their files.
	// A user who can fake a container can also make up its packages.
	packaged := r.Pkg.State == PkgVerified && (r.Container == nil || r.Container.Verified)
	if n := r.Traits.Overlay; n >= 4096 && r.Reason != "module" && r.Traits.Packer == "" && !packaged {
		switch {
		case !r.Traits.Padding:
			out = append(out, Alert{MetaEmbedded, &detect.Finding{Key: key, Details: details(),
				Message: fmt.Sprintf("%s carries %d KiB of data behind the program", r.Path, n>>10)}})
		case n >= 1<<20:
			out = append(out, Alert{MetaPadded, &detect.Finding{Key: key, Details: details(),
				Message: fmt.Sprintf("%s is padded with %d MiB of meaningless data", r.Path, n>>20)}})
		}
	}
	if r.Deleted && r.Reason == "sweep" {
		out = append(out, Alert{MetaDeleted, &detect.Finding{Key: key, Deleted: true, Details: details(),
			Message: fmt.Sprintf("%s(%d) runs %s, which is not on disk any more or never was", r.Comm, r.PID, r.Path)}})
	}
	if r.ModuleSigned != nil && !*r.ModuleSigned {
		verb := "loaded"
		if r.Call != nil && r.Call.Ret != nil && syscalls.Failed(*r.Call.Ret) {
			verb = "failed to load"
		}
		out = append(out, Alert{MetaUnsignedModule, &detect.Finding{Key: key, Details: details(),
			Message: fmt.Sprintf("%s %s unsigned module %s", r.Comm, verb, r.Path)}})
	}
	for _, a := range out {
		a.Finding.Syscall = r.Call
	}
	return out
}

// Queue returns how many files wait to be scanned, and how many can.
func (s *Scanner) Queue() (used, size int) { return len(s.jobs), cap(s.jobs) }

// LogStats warns if files were skipped since the last call.
func (s *Scanner) LogStats() {
	if d := s.Dropped.Load(); d > s.logged {
		slog.Warn("scanner queue overflow: some started programs were not scanned", "new", d-s.logged, "total", d)
		s.logged = d
	}
}
