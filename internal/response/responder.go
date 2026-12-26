package response

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/probe"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/scan"
)

// Config selects responses. Everything is off by default.
type Config struct {
	Kill       bool // kill the process behind an alert
	Quarantine bool // move its file into quarantine
	Block      bool // keep its file from being executed again
	// KillRules are rule IDs of which one alert is enough to kill the process.
	KillRules []string
	// Preview reports what Kill and Quarantine would do where they are off, as
	// actions whose kind begins with Would.
	Preview bool
	// MinSeverity is that of the alerts that trigger a response (default HIGH).
	MinSeverity detect.Severity
	// Exclude path prefixes from every response.
	Exclude []string
	// StateDir holds the quarantine and blocklist (default /var/lib/perch).
	StateDir string
	// Judge decides which processes are malicious. Without one, only the
	// blocklist and KillRules count.
	Judge *Judge
}

// Action records a response taken (or attempted).
type Action struct {
	Kind   string `json:"kind"` // kill, quarantine, block, or spare if deliberately left alone
	Target string `json:"target"`
	PID    uint32 `json:"pid,omitempty"`
	Detail string `json:"detail,omitempty"`
	Err    string `json:"error,omitempty"`
	// Deleted says that the target is not on disk any more, be it that perch put
	// it in quarantine.
	Deleted bool `json:"deleted,omitempty"`
	// Container the process ran in; Target is then the path it sees.
	Container *event.Containment `json:"container,omitempty"`
	// With are the processes that were ended too, since the target or what it
	// started had started them.
	With []string `json:"with,omitempty"`
	// Because is what led to it, if that was alerts.
	Because *Cause `json:"because,omitempty"`
}

// Cause tells which alerts led to an action: those of processes with these rules,
// from Since until the action.
type Cause struct {
	PIDs  []uint32  `json:"pids"`
	Since time.Time `json:"since"`
	Rules []string  `json:"rules"`
}

// Would begins the kind of an action that was not taken, since it is turned off.
const Would = "would "

// Preview reports whether the action was not taken, since it is turned off.
func (a Action) Preview() bool { return strings.HasPrefix(a.Kind, Would) }

func (a Action) String() string {
	s := "RESPONSE " + a.Kind + " " + a.Target
	if a.Preview() {
		s = a.Kind + " " + a.Target
	}
	if a.PID != 0 {
		s += fmt.Sprintf(" pid=%d", a.PID)
	}
	if n := len(a.With); n > 0 {
		s += " with " + strings.Join(a.With[:min(n, 10)], ", ")
		if n > 10 {
			s += fmt.Sprintf(" and %d more", n-10)
		}
	}
	if a.Detail != "" {
		s += " (" + a.Detail + ")"
	}
	if a.Err != "" {
		s += " FAILED: " + a.Err
	}
	return s
}

// Responder executes responses.
type Responder struct {
	cfg       Config
	enf       *probe.Enforcer // nil without BPF LSM
	q         *Quarantine
	bl        *Blocklist
	killRules map[string]bool
	self      int
	ancestors map[int]bool
	mu        sync.Mutex // guards bl, blMtime, pathBlock; serialises responses
	blMtime   time.Time
	pathBlock map[string]probe.Inode // inodes blocked from path entries

	// Excluded, if set, reports that an operator exclusion covers this image,
	// so it must not be killed, quarantined or blocked. Set via SetExcluded.
	exclHook func(exe, comm string, c *event.Containment) bool

	inspect func(path string) scan.Result // nil without a scanner

	previewed map[string]time.Time // when each preview was last reported
}

// SetExcluded installs the exclusion predicate (hot-swappable via the closure).
func (r *Responder) SetExcluded(fn func(exe, comm string, c *event.Containment) bool) {
	if r != nil {
		r.exclHook = fn
	}
}

// isExcluded consults the operator exclusion set, if any.
func (r *Responder) isExcluded(exe, comm string, c *event.Containment) bool {
	return r.exclHook != nil && r.exclHook(exe, comm, c)
}

// SetInspect installs what tells whether a file belongs to a package. Without
// it, files are not touched because of what their programs do.
func (r *Responder) SetInspect(fn func(path string) scan.Result) {
	if r != nil {
		r.inspect = fn
	}
}

// New prepares a responder; enf may be nil.
func New(cfg Config, enf *probe.Enforcer) (*Responder, error) {
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/perch"
	}
	if cfg.MinSeverity == 0 {
		cfg.MinSeverity = detect.SevHigh
	}
	r := &Responder{cfg: cfg, enf: enf, killRules: map[string]bool{}, self: os.Getpid(), ancestors: map[int]bool{},
		pathBlock: map[string]probe.Inode{}, previewed: map[string]time.Time{}}
	for _, id := range cfg.KillRules {
		r.killRules[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	var err error
	if r.q, err = OpenQuarantine(filepath.Join(cfg.StateDir, "quarantine")); err != nil {
		return nil, err
	}
	if r.bl, err = OpenBlocklist(filepath.Join(cfg.StateDir, "blocklist.json")); err != nil {
		return nil, err
	}
	for pid := os.Getppid(); pid > 1; {
		r.ancestors[pid] = true
		pid = parentOf(pid)
	}
	return r, nil
}

// Blocklist returns the persistent blocklist.
func (r *Responder) Blocklist() *Blocklist {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bl
}

// Quarantine returns the quarantine store.
func (r *Responder) Quarantine() *Quarantine { return r.q }

func (r *Responder) blocklistPath() string { return filepath.Join(r.cfg.StateDir, "blocklist.json") }

// LoadBlocklist pushes path entries into the kernel enforcer. Hash entries
// are enforced when a matching file is executed (see OnScan).
func (r *Responder) LoadBlocklist() []Action {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.loadBlocklistLocked()
}

func (r *Responder) loadBlocklistLocked() []Action {
	if st, err := os.Stat(r.blocklistPath()); err == nil {
		r.blMtime = st.ModTime()
	}
	var out []Action
	want := map[string]bool{}
	for _, e := range r.bl.Entries() {
		if e.Path == "" {
			continue
		}
		want[e.Path] = true
		if _, done := r.pathBlock[e.Path]; !done {
			out = append(out, r.blockPath(e.Path, e.Reason))
		}
	}
	for path, in := range r.pathBlock {
		if !want[path] {
			delete(r.pathBlock, path)
			if r.enf != nil {
				r.enf.Unblock(in)
			}
			out = append(out, Action{Kind: "unblock", Target: path})
		}
	}
	return out
}

// ReloadIfChanged re-reads the blocklist when another process (the
// "perch block" command) changed it.
func (r *Responder) ReloadIfChanged() []Action {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := os.Stat(r.blocklistPath())
	if err != nil || st.ModTime().Equal(r.blMtime) {
		return nil
	}
	bl, err := OpenBlocklist(r.blocklistPath())
	if err != nil {
		return []Action{{Kind: "reload", Target: r.blocklistPath(), Err: err.Error()}}
	}
	r.bl = bl
	return r.loadBlocklistLocked()
}

// Reseal re-applies the persistent path blocklist to the BPF map and returns
// how many entries had been removed since the last call. A privileged
// attacker can flush perch's blocked_inodes map with bpftool; the
// integrity monitor calls this to detect that and restore enforcement.
// Hash-based blocks re-apply themselves on the next matching exec.
func (r *Responder) Reseal() int {
	if r == nil || r.enf == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	restored := 0
	for path, in := range r.pathBlock {
		if !r.enf.IsBlocked(in) {
			restored++
			if err := r.enf.Block(in); err != nil {
				slog.Warn("reseal failed", "target", path, "err", err)
			}
		}
	}
	return restored
}

// excluded applies the configured path prefixes, which are about the host.
func (r *Responder) excluded(path string, c *event.Containment) bool {
	if c != nil {
		return false
	}
	for _, p := range r.cfg.Exclude {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// OnScan enforces blocklisted hashes at once. What else a scan finds raises
// alerts, and so gets to OnAlert.
func (r *Responder) OnScan(res scan.Result) []Action {
	if r == nil || res.Path == "" || res.Hashes == nil || r.excluded(res.Path, res.Container) ||
		r.isExcluded(res.Path, res.Comm, res.Container) {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.bl.HasHash(res.Hashes.SHA256) {
		return nil
	}
	const reason = "BLOCKLIST"
	var out []Action
	if res.PID != 0 && (res.Reason == "exec" || res.Reason == "sweep" || res.Reason == "script") {
		out = append(out, r.kill(res.PID, res.Key, reason, res.Container, false))
	}
	out = append(out, r.blockInode(res.Path, res.Key, reason))
	if r.cfg.Quarantine && !res.Deleted && res.Pkg.State != scan.PkgVerified && !strings.HasPrefix(res.Path, "/proc/") {
		a := Action{Kind: "quarantine", Target: res.Path}
		if res.Container != nil {
			a.Err = "files in containers cannot be quarantined"
		} else if e, err := r.q.AddScanned(res.Path, res.Key, reason, "scanner"); err != nil {
			a.Err = err.Error()
		} else {
			a.Detail, a.Deleted = "id "+e.ID, true
		}
		out = append(out, a)
	}
	for i := range out {
		out[i].Container = res.Container
	}
	return out
}

// once drops previews that were reported a short time ago: a program that is
// not stopped can be started over and over. r.mu must be held.
func (r *Responder) once(acts []Action) []Action {
	now := time.Now()
	return slices.DeleteFunc(acts, func(a Action) bool {
		if !a.Preview() && a.Kind != "spare" {
			return false
		}
		key := a.Kind + "|" + a.Target + "|" + a.Detail
		if a.Container != nil {
			key += "|" + a.Container.ID
		}
		if t, ok := r.previewed[key]; ok && now.Sub(t) < previewRepeat {
			return true
		}
		if len(r.previewed) > 4096 {
			clear(r.previewed)
		}
		r.previewed[key] = now
		return false
	})
}

const previewRepeat = 10 * time.Minute

// OnEnforce is called for kernel denials (nothing to do yet beyond the
// alert; kept for symmetry and future escalation such as killing a
// process that repeatedly tries to tamper with the monitor).
func (r *Responder) OnEnforce(e *event.Enforce) []Action { return nil }

// Block adds a path/hash to the blocklist and enforces it now.
func (r *Responder) Block(e BlockEntry) ([]Action, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.bl.Add(e); err != nil {
		return nil, err
	}
	if e.Path != "" {
		return []Action{r.blockPath(e.Path, e.Reason)}, nil
	}
	return nil, nil
}

func (r *Responder) blockPath(path, reason string) Action {
	a := Action{Kind: "block", Target: path, Detail: reason}
	if r.enf == nil {
		a.Detail = "no BPF LSM: enforced by kill-on-exec"
		return a
	}
	in, err := probe.InodeOf(path)
	if err != nil {
		a.Err = err.Error()
		return a
	}
	if err := r.enf.Block(in); err != nil {
		a.Err = err.Error()
	} else {
		r.pathBlock[path] = in
	}
	return a
}

func (r *Responder) blockInode(path string, k scan.FileKey, reason string) Action {
	a := Action{Kind: "block", Target: path, Detail: reason}
	if r.enf == nil {
		a.Detail = "no BPF LSM"
		return a
	}
	if k.Ino == 0 {
		return r.blockPath(path, reason)
	}
	in := probe.Inode{Dev: probe.KernelDev(k.Dev), Ino: k.Ino, Size: uint64(k.Size)}
	if err := r.enf.Block(in); err != nil {
		a.Err = err.Error()
	}
	return a
}

// kill sends SIGKILL through a pidfd after re-checking that pid still runs
// the scanned image (guards against pid reuse) and is not protected. With
// preview, it only checks.
func (r *Responder) kill(pid uint32, img scan.FileKey, reason string, c *event.Containment, preview bool) Action {
	a := Action{Kind: "kill", PID: pid, Detail: reason}
	p := int(pid)
	exe, deleted := proc.Image(pid)
	a.Target, a.Deleted = exe, deleted
	switch {
	case p <= 1 || p == r.self || r.ancestors[p]:
		a.Err = "protected process"
		return a
	case exe == "":
		a.Err = "process gone or kernel thread"
		return a
	case r.excluded(exe, c):
		a.Err = "excluded path"
		return a
	}
	fd, err := unix.PidfdOpen(p, 0)
	if err != nil {
		a.Err = err.Error()
		return a
	}
	defer unix.Close(fd)
	if img.Ino != 0 {
		var st syscall.Stat_t
		if err := syscall.Stat("/proc/"+strconv.Itoa(p)+"/exe", &st); err != nil || st.Ino != img.Ino || st.Dev != img.Dev {
			a.Err = "process image changed (pid reused?)"
			return a
		}
	}
	if preview {
		a.Kind = Would + a.Kind
		return a
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
		a.Err = err.Error()
	}
	return a
}

func parentOf(pid int) int {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0
	}
	pp, _ := strconv.Atoi(f[1])
	return pp
}

// Log writes actions to the structured log.
func Log(actions []Action) {
	for _, a := range actions {
		if a.Err != "" {
			slog.Warn("response failed", "kind", a.Kind, "target", a.Target, "pid", a.PID, "err", a.Err)
		} else {
			slog.Info("response", "kind", a.Kind, "target", a.Target, "pid", a.PID, "detail", a.Detail)
		}
	}
}
