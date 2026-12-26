package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/container"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

// MetaMemory is for signatures found in the memory of a process. As with
// YARA_MATCH, the ID of an alert also names the signature.
var MetaMemory = detect.Meta{ID: "MEMORY_MATCH", Name: "Malware signature in the memory of a process",
	Severity: detect.SevHigh, MITRE: []string{"T1055", "T1620", "T1027.002"}}

const (
	maxRegion  = 64 << 20  // of one stretch of memory
	maxProcess = 256 << 20 // of one process at a time

	suspectDelay  = 2 * time.Second // lets the code unpack itself
	suspectRepeat = time.Minute     // between checks of the same process
	memoryShare   = 10              // rests this many times as long as it works
)

// MemoryConfig configures a MemoryScanner.
type MemoryConfig struct {
	// Interval is the time between checks of all processes; 0 checks only
	// those reported by Suspect.
	Interval time.Duration
	// Containers finds the container of a process (may be nil).
	Containers *container.Resolver
	// SkipContainers leaves their processes out.
	SkipContainers bool
	// Excluded, if set, reports whether a signature is excluded for a process,
	// or with "" whether the memory of the process is not to be read at all.
	Excluded func(pid uint32, signature string) bool
}

// MemoryScanner looks for signatures in the code that processes have in memory
// but not in a file: unpacked, decrypted or injected. It uses the YARA rules
// and ClamAV signatures of a Scanner. That such memory exists means nothing, as
// browsers and Java make it all the time; only a signature raises an alert.
type MemoryScanner struct {
	cfg   MemoryConfig
	files *Scanner
	raise func(uint32, Alert)

	suspects chan uint32
	mu       sync.Mutex
	asked    map[uint32]time.Time

	// Used by Run only.
	seed maphash.Seed
	done map[procID]checked
	buf  []byte
}

// procID tells processes with the same number apart.
type procID struct {
	pid   uint32
	start string
}

type checked struct {
	gen      uint64
	sum      uint64
	reported map[string]bool
}

// NewMemoryScanner returns a scanner; raise is called for each finding.
func NewMemoryScanner(files *Scanner, cfg MemoryConfig, raise func(pid uint32, a Alert)) *MemoryScanner {
	return &MemoryScanner{cfg: cfg, files: files, raise: raise, suspects: make(chan uint32, 256),
		asked: map[uint32]time.Time{}, seed: maphash.MakeSeed(), done: map[procID]checked{}}
}

// Suspect asks for a check of the processes that an alert is about. Nil-safe,
// and never blocks.
func (m *MemoryScanner) Suspect(a *detect.Alert) {
	if m == nil || a.Severity < detect.SevMedium || strings.HasPrefix(a.Rule.ID, MetaMemory.ID) {
		return
	}
	pids := []uint32{a.PID}
	switch e := a.Event.(type) {
	case *event.Security:
		pids = append(pids, e.Target)
	case *event.Syscall:
		switch e.Name { // what these write to
		case "process_vm_writev":
			pids = append(pids, uint32(e.Args[0]))
		case "ptrace":
			pids = append(pids, uint32(e.Args[1]))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, pid := range pids {
		if pid == 0 || int(pid) == os.Getpid() || now.Sub(m.asked[pid]) < suspectRepeat {
			continue
		}
		if len(m.asked) > 4096 {
			clear(m.asked)
		}
		m.asked[pid] = now
		time.AfterFunc(suspectDelay, func() {
			select {
			case m.suspects <- pid:
			default: // a flood of alerts; the next full check comes
			}
		})
	}
}

// Run checks processes until ctx is done, one at a time and with breaks, so
// that it takes a small part of one processor.
func (m *MemoryScanner) Run(ctx context.Context) {
	var tick <-chan time.Time
	var all []uint32
	if m.cfg.Interval > 0 {
		t := time.NewTicker(m.cfg.Interval)
		defer t.Stop()
		tick = t.C
		all = allPIDs()
	}
	rest := time.NewTimer(0)
	defer rest.Stop()
	for {
		var next <-chan time.Time
		if len(all) > 0 {
			next = rest.C
		}
		select {
		case <-ctx.Done():
			return
		case <-tick:
			if len(all) == 0 { // else the last round is still going on
				m.forget()
				all = allPIDs()
			}
		case pid := <-m.suspects:
			m.Check(ctx, pid)
		case <-next:
			start := time.Now()
			m.Check(ctx, all[0])
			all = all[1:]
			rest.Reset(min(memoryShare*time.Since(start), 30*time.Second))
		}
	}
}

func allPIDs() []uint32 {
	ents, _ := os.ReadDir("/proc")
	var out []uint32
	for _, e := range ents {
		if n, err := strconv.ParseUint(e.Name(), 10, 32); err == nil {
			out = append(out, uint32(n))
		}
	}
	return out
}

// forget drops what is known about processes that have ended.
func (m *MemoryScanner) forget() {
	for id := range m.done {
		if startTime(id.pid) != id.start {
			delete(m.done, id)
		}
	}
}

func startTime(pid uint32) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	f := bytes.Fields(b[bytes.LastIndexByte(b, ')')+1:])
	if len(f) < 20 {
		return ""
	}
	return string(f[19])
}

// Check compares the memory of one process with the signatures.
func (m *MemoryScanner) Check(ctx context.Context, pid uint32) {
	yr, clam := m.files.yara.Load(), m.files.clam.Load()
	if int(pid) == os.Getpid() || yr.Count() == 0 && clam.Len() == 0 {
		return
	}
	id := procID{pid, startTime(pid)}
	if id.start == "" || m.excluded(pid, "") {
		return
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return // ended, or a kernel thread
	}
	defer mem.Close()
	regions := codeRegions(pid, mem)
	if len(regions) == 0 {
		return
	}
	ct := m.cfg.Containers.Of(pid)
	if ct != nil && m.cfg.SkipContainers {
		return
	}
	gen, old := m.files.gen.Load(), m.done[id]
	var h maphash.Hash
	h.SetSeed(m.seed)
	left := maxProcess
	now := checked{gen: gen, reported: old.reported}
	if now.reported == nil {
		now.reported = map[string]bool{}
	}
	var found []Alert
	for pass := range 2 { // first see whether anything changed, then compare
		if pass == 1 {
			if now.sum = h.Sum64(); old.gen == gen && old.sum == now.sum && old.sum != 0 {
				break
			}
			left = maxProcess
		}
		for _, r := range regions {
			if left <= 0 || ctx.Err() != nil {
				break
			}
			data := m.read(pid, mem, r, min(left, maxRegion))
			left -= len(data)
			if pass == 0 {
				h.Write(data)
			} else if len(data) > 0 {
				found = append(found, m.compare(yr, clam, pid, r, data)...)
			}
		}
	}
	if startTime(pid) != id.start {
		return // another process by now
	}
	m.done[id] = now
	for _, a := range found {
		if !now.reported[a.Meta.ID] {
			now.reported[a.Meta.ID] = true
			if ct != nil {
				a.Finding.Key = ct.ID + "|" + a.Finding.Key
			}
			m.raise(pid, a)
		}
	}
}

func (m *MemoryScanner) excluded(pid uint32, signature string) bool {
	return m.cfg.Excluded != nil && m.cfg.Excluded(pid, signature)
}

// elfPrefix goes before code without a header of its own. Rules for programs
// ask for one, but what is unpacked or injected often has none any more.
var elfPrefix = append([]byte("\x7fELF"), make([]byte, 60)...)

func (m *MemoryScanner) compare(yr *Yara, clam *clamav.DB, pid uint32, r region, data []byte) []Alert {
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	exe, deleted := proc.Image(pid)
	mapping, _ := proc.CutDeleted(r.name)
	name := strings.TrimSpace(string(comm))
	alert := func(meta detect.Meta, sig, engine string) Alert {
		meta.ID = MetaMemory.ID + ":" + sig
		meta.Name = "Memory of a process matches " + sig
		return Alert{meta, &detect.Finding{
			Key:     fmt.Sprintf("%d|%s", pid, sig),
			Deleted: deleted,
			Message: fmt.Sprintf("the memory of %s(%d) matches %s signature %s, in code that is not from a file", name, pid, engine, sig),
			Details: map[string]any{"signature": sig, "engine": engine, "path": exe,
				"region": fmt.Sprintf("%x-%x", r.start, r.end), "permissions": r.perms, "mapping": mapping},
		}}
	}
	var out []Alert
	if yr.Count() > 0 {
		withHeader := data
		if !bytes.HasPrefix(data, elfPrefix[:4]) {
			withHeader = m.buf[:len(elfPrefix)+len(data)] // read left room for it
		}
		ms, err := yr.ScanMem(withHeader, exe)
		if err != nil {
			slog.Debug("memory scan", "pid", pid, "err", err)
		}
		for _, match := range ms {
			meta := yaraMeta(match.Rule, match.Meta)
			a := alert(meta, match.Rule, "YARA")
			if d := match.Meta["description"]; d != "" {
				a.Finding.Message += " (" + d + ")"
			}
			out = append(out, a)
		}
	}
	names, err := clam.MatchAll(data, maxClam)
	if len(names) > 0 {
		i := max(0, slices.IndexFunc(names, func(n string) bool { return !m.excluded(pid, n) }))
		out = append(out, alert(MetaMemory, names[i], "ClamAV"))
	}
	if err != nil {
		slog.Debug("memory scan", "pid", pid, "err", err)
	}
	return out
}

// region is a stretch of memory.
type region struct {
	start, end uint64
	perms      string
	name       string
}

func (r region) size() uint64 { return r.end - r.start }

// codeRegions returns where a process has code that is not from a file on disk.
func codeRegions(pid uint32, mem io.ReaderAt) []region {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil
	}
	defer f.Close()
	return pickRegions(f, func(at uint64) bool {
		var b [4]byte
		n, _ := mem.ReadAt(b[:], int64(at))
		return n == 4 && string(b[:]) == "\x7fELF"
	})
}

// pickRegions picks them from a maps file. Of a whole program in memory, it
// takes the data next to the code as well, since that has most of what
// signatures look for. isELF reports whether one begins at an address.
func pickRegions(maps io.Reader, isELF func(at uint64) bool) []region {
	var out, group []region
	flush := func() {
		if !slices.ContainsFunc(group, func(r region) bool { return r.perms[2] == 'x' }) {
			group = nil
			return
		}
		for len(group) > 0 {
			if group[0].perms[0] == 'r' && isELF(group[0].start) {
				whole := group[0]
				whole.end = group[len(group)-1].end
				for _, r := range group {
					if r.perms[2] == 'x' {
						whole.perms = r.perms
					}
				}
				out = append(out, whole)
				break
			}
			if group[0].perms[2] == 'x' && group[0].perms[0] == 'r' {
				out = append(out, group[0])
			}
			group = group[1:]
		}
		group = nil
	}
	sc := bufio.NewScanner(maps)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		// start-end perms offset device inode name
		f := strings.Fields(sc.Text())
		if len(f) < 5 || len(f[1]) < 4 {
			continue
		}
		a, b, _ := strings.Cut(f[0], "-")
		r := region{perms: f[1], name: strings.Join(f[5:], " ")}
		var err1, err2 error
		r.start, err1 = strconv.ParseUint(a, 16, 64)
		r.end, err2 = strconv.ParseUint(b, 16, 64)
		if err1 != nil || err2 != nil || r.end <= r.start {
			continue
		}
		if !inMemoryOnly(r) {
			flush()
			continue
		}
		if len(group) > 0 && group[len(group)-1].end != r.start {
			flush()
		}
		group = append(group, r)
	}
	flush()
	return out
}

func inMemoryOnly(r region) bool {
	switch {
	case r.name == "[vdso]", r.name == "[vsyscall]", strings.HasPrefix(r.name, "[vvar"), r.name == "[uprobes]":
		return false // the kernel's own
	case r.name == "", r.name[0] == '[':
		return true
	}
	return strings.HasPrefix(r.name, "/memfd:") || strings.HasPrefix(r.name, "/dev/zero") ||
		strings.HasPrefix(r.name, "/SYSV") || strings.HasPrefix(r.name, "/dev/shm/") || strings.HasPrefix(r.name, "//anon")
}

// read returns the contents of r, up to limit bytes. Pages that the process
// never used are zero. The result is valid until the next call, and has room
// for elfPrefix before it.
func (m *MemoryScanner) read(pid uint32, mem io.ReaderAt, r region, limit int) []byte {
	page := uint64(os.Getpagesize())
	n := min(r.size(), uint64(limit))
	head := len(elfPrefix)
	if uint64(cap(m.buf)) < uint64(head)+n {
		m.buf = make([]byte, uint64(head)+n)
	}
	m.buf = m.buf[:uint64(head)+n]
	copy(m.buf, elfPrefix)
	data := m.buf[head:]
	clear(data)

	// Reading only what is there keeps the process from growing.
	pm, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	if err != nil {
		return nil
	}
	defer pm.Close()
	entries := make([]byte, 8*((n+page-1)/page))
	got, _ := pm.ReadAt(entries, int64(r.start/page*8))
	used := func(i int) bool {
		const present, swapped = 1 << 63, 1 << 62
		return binary.NativeEndian.Uint64(entries[8*i:])&(present|swapped) != 0
	}
	last := 0 // end of the last page in use
	for i, pages := 0, got/8; i < pages; {
		if !used(i) {
			i++
			continue
		}
		end := i
		for end < pages && used(end) {
			end++
		}
		from, to := uint64(i)*page, min(uint64(end)*page, n)
		if got, _ := mem.ReadAt(data[from:to], int64(r.start+from)); got > 0 {
			last = int(from) + got
		}
		i = end
	}
	return data[:last]
}
