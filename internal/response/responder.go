package response

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/probe"
	"github.com/perch/perch/internal/scan"
)

// Config selects responses. Everything is off by default.
type Config struct {
	Kill       bool // kill processes running malicious images / matching KillRules
	Quarantine bool // move malicious files into quarantine
	Block      bool // block malicious images from executing again
	// KillRules are engine rule IDs whose alerts kill the offending process.
	KillRules []string
	// MinSeverity for scanner verdicts to trigger a response (default HIGH).
	MinSeverity detect.Severity
	// Exclude path prefixes from every response.
	Exclude []string
	// StateDir holds the quarantine and blocklist (default /var/lib/perch).
	StateDir string
}

// Action records a response taken (or attempted).
type Action struct {
	Kind   string `json:"kind"` // kill, quarantine, block
	Target string `json:"target"`
	PID    uint32 `json:"pid,omitempty"`
	Detail string `json:"detail,omitempty"`
	Err    string `json:"error,omitempty"`
	// Container the process ran in; Target is then the path it sees.
	Container *event.Containment `json:"container,omitempty"`
}

func (a Action) String() string {
	s := fmt.Sprintf("RESPONSE %s %s", a.Kind, a.Target)
	if a.PID != 0 {
		s += fmt.Sprintf(" pid=%d", a.PID)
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
	exclHook func(signature, exe, comm string, c *event.Containment) bool
}

// SetExcluded installs the exclusion predicate (hot-swappable via the closure).
// signature is "" when it is asked about the program as a whole.
func (r *Responder) SetExcluded(fn func(signature, exe, comm string, c *event.Containment) bool) {
	if r != nil {
		r.exclHook = fn
	}
}

// isExcluded consults the operator exclusion set, if any.
func (r *Responder) isExcluded(signature, exe, comm string, c *event.Containment) bool {
	return r.exclHook != nil && r.exclHook(signature, exe, comm, c)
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
		pathBlock: map[string]probe.Inode{}}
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

// OnScan responds to a scanner result: blocklisted hashes are always
// enforced; malicious verdicts at or above MinSeverity trigger the
// configured responses. Package-verified files are never quarantined.
func (r *Responder) OnScan(res scan.Result, alerts []scan.Alert) []Action {
	if r == nil || res.Path == "" || r.excluded(res.Path, res.Container) ||
		r.isExcluded("", res.Path, res.Comm, res.Container) {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	blocked := res.Hashes != nil && r.bl.HasHash(res.Hashes.SHA256)
	sev := detect.Severity(0)
	var why []string
	for _, a := range alerts {
		if a.Meta.ID != scan.MetaYara.ID && a.Meta.ID != "INTEL_FILE_HASH" {
			continue
		}
		if sig := scan.Signature(a.Meta.ID, a.Finding.Details); sig != "" && r.isExcluded(sig, res.Path, res.Comm, res.Container) {
			continue
		}
		s := a.Meta.Severity
		if a.Finding.Severity != 0 {
			s = a.Finding.Severity
		}
		sev = max(sev, s)
		why = append(why, a.Meta.ID)
	}
	if blocked {
		why = append(why, "BLOCKLIST")
	}
	if !blocked && sev < r.cfg.MinSeverity {
		return nil
	}
	reason := strings.Join(why, ",")
	var out []Action
	if (r.cfg.Kill || blocked) && res.PID != 0 && (res.Reason == "exec" || res.Reason == "sweep" || res.Reason == "script") {
		out = append(out, r.kill(res.PID, res.Key, reason, res.Container))
	}
	if r.cfg.Block || blocked {
		out = append(out, r.blockInode(res.Path, res.Key, reason))
	}
	if r.cfg.Quarantine && !res.Deleted && res.Pkg.State != scan.PkgVerified && !strings.HasPrefix(res.Path, "/proc/") {
		a := Action{Kind: "quarantine", Target: res.Path}
		if res.Container != nil {
			a.Err = "files in containers cannot be quarantined"
		} else if e, err := r.q.AddScanned(res.Path, res.Key, reason, "scanner"); err != nil {
			a.Err = err.Error()
		} else {
			a.Detail = "id " + e.ID
		}
		out = append(out, a)
	}
	for i := range out {
		out[i].Container = res.Container
	}
	return out
}

// OnAlert kills the process behind alerts from KillRules.
func (r *Responder) OnAlert(a detect.Alert) []Action {
	if r == nil || a.Excluded || !r.cfg.Kill || !r.killRules[a.Rule.ID] || r.excluded(a.Exe, a.Container) {
		return nil
	}
	act := r.kill(a.PID, scan.FileKey{}, a.Rule.ID, a.Container)
	act.Container = a.Container
	return []Action{act}
}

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
// the scanned image (guards against pid reuse) and is not protected.
func (r *Responder) kill(pid uint32, img scan.FileKey, reason string, c *event.Containment) Action {
	a := Action{Kind: "kill", PID: pid, Detail: reason}
	p := int(pid)
	exe, _ := os.Readlink("/proc/" + strconv.Itoa(p) + "/exe")
	a.Target = exe
	switch {
	case p <= 1 || p == r.self || r.ancestors[p]:
		a.Err = "protected process"
		return a
	case exe == "":
		a.Err = "process gone or kernel thread"
		return a
	case r.excluded(strings.TrimSuffix(exe, " (deleted)"), c):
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
