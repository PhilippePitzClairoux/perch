// Package integrity protects the monitor itself and checks the host for
// signs of tampering that event telemetry cannot show: modified monitor
// files, a blinded sensor, foreign BPF programs and kprobes, kernel taint,
// hidden kernel modules and hidden processes.
package integrity

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/state"
)

// Rule metadata.
var (
	MetaFileTamper = detect.Meta{ID: "SELF_FILE_TAMPERED", Name: "perch binary or rule file modified or removed",
		Severity: detect.SevCritical, MITRE: []string{"T1685", "T1070"}}
	MetaBlind = detect.Meta{ID: "SENSOR_BLIND", Name: "perch stopped receiving its own canary events (sensor tampered or overloaded)",
		Severity: detect.SevCritical, MITRE: []string{"T1685"}}
	MetaProgGone = detect.Meta{ID: "SENSOR_PROGRAM_REMOVED", Name: "A perch BPF program disappeared",
		Severity: detect.SevCritical, MITRE: []string{"T1685"}}
	MetaForeignBPF = detect.Meta{ID: "BPF_PROGRAM_LOADED", Name: "New tracing/LSM BPF program loaded by another process",
		Severity: detect.SevMedium, MITRE: []string{"T1014", "T1685"}}
	MetaKprobe = detect.Meta{ID: "KPROBE_OR_FTRACE_HOOK_ADDED", Name: "New kprobe or ftrace hook registered",
		Severity: detect.SevMedium, MITRE: []string{"T1014", "T1685"}}
	MetaHookRemoved = detect.Meta{ID: "KPROBE_OR_FTRACE_HOOK_REMOVED", Name: "Kprobe/uprobe instrumentation removed (possible tracing teardown)",
		Severity: detect.SevHigh, MITRE: []string{"T1685"}}
	MetaTaint = detect.Meta{ID: "KERNEL_TAINTED", Name: "Kernel taint flags changed",
		Severity: detect.SevMedium, MITRE: []string{"T1547.006", "T1014"}}
	MetaHiddenModule = detect.Meta{ID: "HIDDEN_KERNEL_MODULE", Name: "Kernel module present in sysfs but hidden from /proc/modules",
		Severity: detect.SevCritical, MITRE: []string{"T1014", "T1564"}}
	MetaHiddenProc = detect.Meta{ID: "HIDDEN_PROCESS", Name: "Running process hidden from /proc directory listing",
		Severity: detect.SevCritical, MITRE: []string{"T1014", "T1564"}}
	MetaPreload = detect.Meta{ID: "LD_PRELOAD_ACTIVE", Name: "/etc/ld.so.preload is in use",
		Severity: detect.SevHigh, MITRE: []string{"T1574.006"}}
	MetaSignal = detect.Meta{ID: "SELF_SIGNAL", Name: "Signal sent to perch",
		Severity: detect.SevHigh, MITRE: []string{"T1685", "T1489"}}
	MetaTrace = detect.Meta{ID: "SELF_TRACE", Name: "perch memory traced or accessed by another process",
		Severity: detect.SevCritical, MITRE: []string{"T1685", "T1055"}}
	MetaBPFTamper = detect.Meta{ID: "BPF_OBJECT_TAMPERING", Name: "Another process detached or grabbed BPF links/programs/maps",
		Severity: detect.SevHigh, MITRE: []string{"T1685"}}
	MetaStop = detect.Meta{ID: "MONITOR_STOP_REQUESTED", Name: "perch stop requested over the control socket",
		Severity: detect.SevMedium, MITRE: []string{"T1685"}}
	MetaDenied = detect.Meta{ID: "ENFORCEMENT_DENIED", Name: "Action denied by the perch LSM",
		Severity: detect.SevHigh, MITRE: []string{"T1685"}}
	MetaMapTamper = detect.Meta{ID: "SELF_PROTECTION_MAP_TAMPERED", Name: "perch enforcement BPF map entries were removed and restored",
		Severity: detect.SevCritical, MITRE: []string{"T1685", "T1685.004"}}
	MetaDropped = detect.Meta{ID: "SENSOR_EVENTS_DROPPED", Name: "perch dropped events because a ring buffer was full (possible flood/blind spot)",
		Severity: detect.SevHigh, MITRE: []string{"T1685", "T1499"}}
)

// Metas lists the integrity rules.
func Metas() []detect.Meta {
	return []detect.Meta{MetaFileTamper, MetaBlind, MetaProgGone, MetaForeignBPF, MetaKprobe, MetaHookRemoved, MetaTaint,
		MetaHiddenModule, MetaHiddenProc, MetaPreload, MetaSignal, MetaTrace, MetaBPFTamper, MetaDenied, MetaStop,
		MetaMapTamper, MetaDropped, MetaIMAFileChanged}
}

// Config configures the monitor.
type Config struct {
	Interval time.Duration // default 30s
	// Files to protect: the monitor binary, rule files, feeds.
	Files []string
	// ProgramIDs returns the ids of perch's own BPF programs.
	ProgramIDs func() []ebpf.ProgramID
	// Canary runs a marker exec every interval and expects to see it.
	Canary bool
	// LivePIDs lists processes believed alive (for hidden-process checks).
	LivePIDs func(before time.Time) []uint32
	// Reseal re-applies perch's authoritative enforcement-map entries
	// (protected files, blocklist) to the kernel and returns how many had
	// been removed since the last call. A non-zero result means another
	// process tampered with the BPF maps; the entries are already restored.
	Reseal func() int
	// Drops returns the cumulative count of events the kernel dropped
	// because a ring buffer was full. Growth signals a telemetry blind spot.
	Drops func() uint64
	// Behind reports whether events wait that were not handled yet. The canary
	// may be among them, so it then gets more time.
	Behind func() bool
	// IMA enables consuming the kernel's IMA runtime measurement log to detect
	// files re-measured with a changed hash. No-op where IMA is not available.
	IMA bool
}

// Monitor runs the periodic checks.
type Monitor struct {
	cfg   Config
	raise func(detect.Meta, *detect.Finding)
	self  int

	files      map[string]fileState
	ours       map[ebpf.ProgramID]bool
	progs      map[ebpf.ProgramID]bool
	hooks      map[string]map[string]bool
	ima        map[string]string // IMA path→last measured hash (nil = disabled/unavailable)
	taint      uint64
	oldTaint   uint64 // seen by earlier runs of perch
	nonce      string
	canarySeq  atomic.Uint64
	canarySeen atomic.Uint64
	pending    uint64
	misses     int
	blind      bool // reported
	lastDrops  uint64
	mu         sync.Mutex
}

type fileState struct {
	sha256 string
	exists bool
}

// New creates a monitor; raise delivers alerts.
func New(cfg Config, raise func(detect.Meta, *detect.Finding)) *Monitor {
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	var b [8]byte
	rand.Read(b[:])
	return &Monitor{cfg: cfg, raise: raise, self: os.Getpid(), files: map[string]fileState{},
		ours: map[ebpf.ProgramID]bool{}, progs: map[ebpf.ProgramID]bool{}, hooks: map[string]map[string]bool{},
		nonce: "perch-canary-" + hex.EncodeToString(b[:])}
}

// ExpandFiles resolves directories to the files under them.
func ExpandFiles(paths []string) []string {
	var out []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				out = append(out, path)
			}
			return nil
		})
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Replace calls do, which puts a new version of a protected file in place on
// behalf of perch, and records its contents as the right ones. No check runs
// meanwhile. Nil-safe.
func (m *Monitor) Replace(path string, do func() error) error {
	if m == nil {
		return do()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := do(); err != nil {
		return err
	}
	m.files[path] = hashFile(path)
	return nil
}

// Baseline records the current state. Call it after the sensors are
// attached, so they are part of the baseline.
func (m *Monitor) Baseline() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.cfg.Files {
		m.files[f] = hashFile(f)
	}
	if m.cfg.ProgramIDs != nil {
		for _, id := range m.cfg.ProgramIDs() {
			m.ours[id] = true
		}
	}
	for _, id := range programIDs() {
		m.progs[id] = true
	}
	for _, f := range hookFiles {
		m.hooks[f] = readLines(f)
	}
	if m.cfg.IMA {
		if latest, ok := readIMALatest(); ok {
			m.ima = latest
		}
	}
	m.taint = readTaint()
	// lastDrops stays 0: what was lost while perch started has to be reported too.
	if st, err := os.Stat("/etc/ld.so.preload"); err == nil && st.Size() > 0 {
		data, _ := os.ReadFile("/etc/ld.so.preload")
		m.raise(MetaPreload, &detect.Finding{Key: "preload",
			Message: fmt.Sprintf("/etc/ld.so.preload preloads: %s", strings.Join(strings.Fields(string(data)), ", "))})
	}
	m.checkModules()
}

// Run performs the checks every interval until ctx is done.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.cfg.Interval)
	defer t.Stop()
	if m.cfg.Canary {
		m.fireCanary()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check()
			if m.cfg.Canary {
				m.checkCanary()
				m.fireCanary()
			}
		}
	}
}

// Check runs every check once (except the canary).
func (m *Monitor) Check() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checkFiles()
	m.checkPrograms()
	m.checkHooks()
	m.checkTaint()
	m.checkModules()
	m.checkHiddenProcs()
	m.checkIMA()
	m.checkReseal()
	m.checkDrops()
}

// checkReseal re-applies the authoritative enforcement-map entries. If any
// were missing, another process flushed them from the BPF maps: they are
// restored here and the tampering is reported. This closes the gap where a
// privileged attacker deletes protected/blocked inode keys with bpftool to
// disable enforcement without touching perch's process or files.
func (m *Monitor) checkReseal() {
	if m.cfg.Reseal == nil {
		return
	}
	if n := m.cfg.Reseal(); n > 0 {
		m.raise(MetaMapTamper, &detect.Finding{Key: "map-tamper",
			Message: fmt.Sprintf("%d enforcement map entr%s removed and restored (BPF map tampering)",
				n, plural(n, "y was", "ies were"))})
	}
}

// checkDrops reports ring-buffer overflow since the last interval: telemetry
// the kernel could not deliver, which an attacker can cause with an event
// flood to hide activity in the noise.
func (m *Monitor) checkDrops() {
	if m.cfg.Drops == nil {
		return
	}
	cur := m.cfg.Drops()
	if cur > m.lastDrops {
		delta := cur - m.lastDrops
		m.raise(MetaDropped, &detect.Finding{Key: "drops",
			Message: fmt.Sprintf("%d event(s) dropped since last check (ring buffer full); detection may have gaps", delta)})
	}
	m.lastDrops = cur
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func hashFile(path string) fileState {
	f, err := os.Open(path)
	if err != nil {
		return fileState{}
	}
	defer f.Close()
	d, err := scan.HashReader(f)
	if err != nil {
		return fileState{exists: true}
	}
	return fileState{sha256: d.SHA256, exists: true}
}

func (m *Monitor) checkFiles() {
	for path, old := range m.files {
		cur := hashFile(path)
		if cur == old {
			continue
		}
		m.files[path] = cur
		what := "modified"
		if !cur.exists {
			what = "removed"
		} else if !old.exists {
			what = "re-created"
		}
		m.raise(MetaFileTamper, &detect.Finding{Key: path + "|" + cur.sha256,
			Message: fmt.Sprintf("%s was %s since perch started", path, what),
			Details: map[string]any{"path": path, "old_sha256": old.sha256, "new_sha256": cur.sha256}})
	}
}

// ------------------------------------------------------------------ canary

// FilterCanary reports whether ev is a canary exec (which the caller then
// drops) and records it as seen.
func (m *Monitor) FilterCanary(ev event.Event) bool {
	x, ok := ev.(*event.Exec)
	if !ok || len(x.Args) < 2 || !strings.HasPrefix(x.Args[1], m.nonce) {
		return false
	}
	if n, err := strconv.ParseUint(strings.TrimPrefix(x.Args[1], m.nonce+"-"), 10, 64); err == nil {
		for {
			cur := m.canarySeen.Load()
			if n <= cur || m.canarySeen.CompareAndSwap(cur, n) {
				break
			}
		}
	}
	return true
}

// IsCanaryProcess reports whether a non-exec event (exit/fork) belongs to
// a canary child, by its parent being the monitor and comm "true".
func (m *Monitor) IsCanaryProcess(ev event.Event) bool {
	h := ev.Hdr()
	return int(h.PPID) == m.self && h.Comm == "true" || int(h.PID) == m.self && ev.Hdr().Type == event.TypeFork
}

func (m *Monitor) fireCanary() {
	n := m.canarySeq.Add(1)
	m.pending = n
	bin := "/bin/true"
	if _, err := os.Stat(bin); err != nil {
		bin = "/usr/bin/true"
	}
	cmd := exec.Command(bin, fmt.Sprintf("%s-%d", m.nonce, n))
	if err := cmd.Run(); err != nil {
		slog.Debug("canary exec", "err", err)
	}
}

func (m *Monitor) checkCanary() {
	if m.pending == 0 || m.canarySeen.Load() >= m.pending {
		m.misses, m.blind = 0, false
		return
	}
	m.misses++
	// One miss can be an overloaded ring buffer; two in a row is blindness. If
	// perch is working through a burst, events are late, not missing. But it has
	// to get there at some point.
	limit := 2
	if m.cfg.Behind != nil && m.cfg.Behind() {
		limit = 10
	}
	if m.misses >= limit && !m.blind {
		m.blind = true
		m.raise(MetaBlind, &detect.Finding{Key: "canary",
			Message: fmt.Sprintf("canary exec #%d not observed within %s: exec telemetry is not arriving", m.pending, m.cfg.Interval)})
	}
}

// ------------------------------------------------------------ BPF & hooks

func programIDs() []ebpf.ProgramID {
	var out []ebpf.ProgramID
	var id ebpf.ProgramID
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			return out
		}
		out = append(out, next)
		id = next
	}
}

var watchedProgTypes = map[ebpf.ProgramType]bool{
	ebpf.Kprobe: true, ebpf.TracePoint: true, ebpf.RawTracepoint: true, ebpf.RawTracepointWritable: true,
	ebpf.Tracing: true, ebpf.LSM: true, ebpf.PerfEvent: true, ebpf.Extension: true, ebpf.StructOps: true,
}

func (m *Monitor) checkPrograms() {
	cur := programIDs()
	if len(cur) == 0 {
		return // no CAP_SYS_ADMIN, or BPF disabled
	}
	set := make(map[ebpf.ProgramID]bool, len(cur))
	for _, id := range cur {
		set[id] = true
	}
	for id := range m.ours {
		if !set[id] {
			delete(m.ours, id)
			m.raise(MetaProgGone, &detect.Finding{Key: fmt.Sprint(id),
				Message: fmt.Sprintf("perch BPF program id %d no longer exists", id)})
		}
	}
	for _, id := range cur {
		if m.progs[id] {
			continue
		}
		m.progs[id] = true
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		info, err := p.Info()
		p.Close()
		if err != nil || !watchedProgTypes[info.Type] {
			continue
		}
		msg := fmt.Sprintf("BPF program %q (%s, id %d) loaded", info.Name, info.Type, id)
		d := map[string]any{"id": uint32(id), "name": info.Name, "type": info.Type.String(), "tag": info.Tag}
		if uid, ok := info.CreatedByUID(); ok {
			msg += fmt.Sprintf(" by uid %d", uid)
			d["uid"] = uid
		}
		m.raise(MetaForeignBPF, &detect.Finding{Key: fmt.Sprint(id), Message: msg, Details: d})
	}
	for id := range m.progs {
		if !set[id] {
			delete(m.progs, id)
		}
	}
}

var hookFiles = []string{
	"/sys/kernel/debug/kprobes/list",
	"/sys/kernel/tracing/kprobe_events",
	"/sys/kernel/tracing/uprobe_events",
	"/sys/kernel/tracing/enabled_functions",
}

func readLines(path string) map[string]bool {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			// enabled_functions carries a changing call count: keep the
			// function name and flags only.
			out[strings.Join(strings.Fields(l)[:min(2, len(strings.Fields(l)))], " ")] = true
		}
	}
	return out
}

// diffHooks returns the entries present in cur but not old (added) and those in
// old but not cur (removed), both sorted.
func diffHooks(old, cur map[string]bool) (added, removed []string) {
	for l := range cur {
		if !old[l] {
			added = append(added, l)
		}
	}
	for l := range old {
		if !cur[l] {
			removed = append(removed, l)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

// removalChecked reports whether disappearing entries in f are worth alerting
// on. enabled_functions (the live ftrace function list) churns as tracers
// attach and detach, so removals there are noise; the kprobe/uprobe event lists
// and the kprobes list, by contrast, losing entries means instrumentation was
// torn down — an evasion signal (e.g. `echo > kprobe_events`).
func removalChecked(f string) bool {
	return !strings.HasSuffix(f, "enabled_functions")
}

func (m *Monitor) checkHooks() {
	for _, f := range hookFiles {
		old := m.hooks[f]
		cur := readLines(f)
		if cur == nil {
			continue
		}
		m.hooks[f] = cur
		if old == nil {
			continue
		}
		added, removed := diffHooks(old, cur)
		if len(added) > 0 {
			m.raise(MetaKprobe, &detect.Finding{Key: f + "|+|" + strings.Join(added, ";"),
				Message: fmt.Sprintf("%d new entr(ies) in %s: %s", len(added), f, strings.Join(first(added, 5), "; ")),
				Details: map[string]any{"file": f, "added": added}})
		}
		if len(removed) > 0 && removalChecked(f) {
			m.raise(MetaHookRemoved, &detect.Finding{Key: f + "|-|" + strings.Join(removed, ";"),
				Message: fmt.Sprintf("%d entr(ies) removed from %s: %s", len(removed), f, strings.Join(first(removed, 5), "; ")),
				Details: map[string]any{"file": f, "removed": removed}})
		}
	}
}

func first(xs []string, n int) []string {
	if len(xs) > n {
		return append(xs[:n:n], fmt.Sprintf("+%d more", len(xs)-n))
	}
	return xs
}

// --------------------------------------------------------------- kernel

// taintFlags names the bits of /proc/sys/kernel/tainted.
var taintFlags = []string{
	0: "P proprietary module", 1: "F force-loaded module", 2: "S out-of-spec system", 3: "R force-unloaded module",
	4: "M machine check", 5: "B bad page", 6: "U user requested taint", 7: "D kernel died (OOPS/BUG)",
	8: "A ACPI table overridden", 9: "W warning", 10: "C staging driver", 11: "I firmware workaround",
	12: "O out-of-tree module", 13: "E unsigned module", 14: "L soft lockup", 15: "K live patched",
	16: "X auxiliary", 17: "T struct randomization", 18: "N test", 19: "J fwctl mutation",
}

// suspiciousTaint are bits that rootkits typically set.
const suspiciousTaint = 1<<0 | 1<<1 | 1<<3 | 1<<12 | 1<<13

func readTaint() uint64 {
	data, err := os.ReadFile("/proc/sys/kernel/tainted")
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	return v
}

// TaintNames decodes taint bits.
func TaintNames(v uint64) []string {
	var out []string
	for i, n := range taintFlags {
		if v&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

func (m *Monitor) checkTaint() {
	cur := readTaint()
	added := cur &^ m.taint
	m.taint = cur
	m.reportTaint(cur, added, "kernel taint added: ")
}

func (m *Monitor) reportTaint(cur, added uint64, what string) {
	if added == 0 {
		return
	}
	sev := detect.SevLow
	if added&suspiciousTaint != 0 {
		sev = detect.SevHigh
	}
	m.raise(MetaTaint, &detect.Finding{Severity: sev, Key: strconv.FormatUint(cur, 10),
		Message: what + strings.Join(TaintNames(added), ", "),
		Details: map[string]any{"tainted": cur, "added": TaintNames(added)}})
}

// StateName implements state.Part.
func (*Monitor) StateName() string { return "kernel" }

type savedKernel struct {
	Taint uint64 `json:"taint"`
}

// SaveState implements state.Part.
func (m *Monitor) SaveState() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return savedKernel{m.taint | m.oldTaint}
}

// LoadState implements state.Part. It comes after Baseline, which takes the
// taint of a module loaded before perch for normal.
func (m *Monitor) LoadState(read func(any) error, _ state.Gap) error {
	var in savedKernel
	if err := read(&in); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.oldTaint = in.Taint
	m.reportTaint(m.taint, m.taint&^in.Taint, "kernel taint not seen when perch ran before: ")
	return nil
}

// checkModules compares loadable modules in sysfs (those with an
// initstate file) with /proc/modules. A module that unlinks itself from
// the module list (the classic LKM rootkit trick) usually leaves its
// kobject behind.
func (m *Monitor) checkModules() {
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return
	}
	listed := map[string]bool{}
	for l := range strings.Lines(string(data)) {
		if f := strings.Fields(l); len(f) > 0 {
			listed[f[0]] = true
		}
	}
	ents, err := os.ReadDir("/sys/module")
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		if listed[name] {
			continue
		}
		state, err := os.ReadFile(filepath.Join("/sys/module", name, "initstate"))
		if err != nil || strings.TrimSpace(string(state)) != "live" {
			continue // built-in module, or still loading/unloading
		}
		// Re-read to rule out a load racing with our two reads.
		if again, _ := os.ReadFile("/proc/modules"); strings.Contains(string(again), name+" ") {
			continue
		}
		m.raise(MetaHiddenModule, &detect.Finding{Key: name,
			Message: fmt.Sprintf("module %q is live in /sys/module but missing from /proc/modules", name)})
	}
}

// checkHiddenProcs looks for processes that exist (signal 0 succeeds and
// /proc/<pid> resolves) but are missing from the /proc listing.
func (m *Monitor) checkHiddenProcs() {
	if m.cfg.LivePIDs == nil {
		return
	}
	candidates := m.cfg.LivePIDs(time.Now().Add(-5 * time.Second))
	if len(candidates) == 0 {
		return
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	listed := make(map[uint32]bool, len(ents))
	for _, e := range ents {
		if n, err := strconv.ParseUint(e.Name(), 10, 32); err == nil {
			listed[uint32(n)] = true
		}
	}
	for _, pid := range candidates {
		if listed[pid] {
			continue
		}
		if err := syscall.Kill(int(pid), 0); err != nil && !errors.Is(err, syscall.EPERM) {
			continue // exited
		}
		// Threads are reachable as /proc/<tid> but are never listed: only
		// thread-group leaders count.
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil || !strings.Contains(string(status), fmt.Sprintf("\nTgid:\t%d\n", pid)) {
			continue
		}
		// Re-list to rule out a process created between the reads.
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			continue
		}
		if relisted(pid) {
			continue
		}
		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		m.raise(MetaHiddenProc, &detect.Finding{Key: strconv.Itoa(int(pid)),
			Message: fmt.Sprintf("pid %d (%s) is running but hidden from /proc listings", pid, strings.TrimSpace(string(comm)))})
	}
}

func relisted(pid uint32) bool {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	name := strconv.Itoa(int(pid))
	for _, e := range ents {
		if e.Name() == name {
			return true
		}
	}
	return false
}
