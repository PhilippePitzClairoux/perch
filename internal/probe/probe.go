package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/dnsnames"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/syscalls"
)

// Watch flags, mirroring enum watch_flags in bpf/perch.h.
const (
	WatchEmit = uint32(perchWatchFlagsWATCH_EMIT)
	// WatchSelf0/1 emit only calls whose arg0/arg1 pid targets the
	// monitor itself (or -1): kill(), tgkill(), pidfd_open(), ...
	WatchSelf0 = uint32(perchWatchFlagsWATCH_SELF0)
	WatchSelf1 = uint32(perchWatchFlagsWATCH_SELF1)
)

const argNone = 0xff

// maxSensitivePaths is max_entries of the sensitive_paths LPM trie. It MUST
// stay equal to the map's max_entries in bpf/perch.bpf.c: if it is larger, the
// pre-flight check below passes and the kernel instead rejects the surplus
// inserts with ENOSPC ("no space left on device"), which reads like a full
// disk but just means the map is full.
const maxSensitivePaths = 4096

// MaxSensitivePaths is the capacity of the kernel sensitive-paths map, exported
// for preflight reporting (see "perch doctor").
func MaxSensitivePaths() int { return maxSensitivePaths }

// fileOps tells the kernel where path-taking syscalls keep their paths.
// Each listed syscall is checked against the sensitive prefixes.
var fileOps = map[string]perchFileOp{
	"open":      fop(perchFileOpKindFOP_OPEN, 0, argNone, 1, 2),
	"openat":    fop(perchFileOpKindFOP_OPEN, 1, argNone, 2, 3),
	"openat2":   fop(perchFileOpKindFOP_OPEN_HOW, 1, argNone, 2, argNone),
	"creat":     fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, 1),
	"truncate":  fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"unlink":    fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"unlinkat":  fop(perchFileOpKindFOP_MODIFY, 1, argNone, 2, argNone),
	"rename":    fop(perchFileOpKindFOP_MODIFY, 0, 1, argNone, argNone),
	"renameat":  fop(perchFileOpKindFOP_MODIFY, 1, 3, argNone, argNone),
	"renameat2": fop(perchFileOpKindFOP_MODIFY, 1, 3, 4, argNone),
	"chmod":     fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, 1),
	"fchmodat":  fop(perchFileOpKindFOP_MODIFY, 1, argNone, argNone, 2),
	"fchmodat2": fop(perchFileOpKindFOP_MODIFY, 1, argNone, 3, 2),
	"chown":     fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"lchown":    fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"fchownat":  fop(perchFileOpKindFOP_MODIFY, 1, argNone, 4, argNone),
	"utime":     fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"utimes":    fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"utimensat": fop(perchFileOpKindFOP_MODIFY, 1, argNone, 3, argNone),
	"futimesat": fop(perchFileOpKindFOP_MODIFY, 1, argNone, argNone, argNone),
	"link":      fop(perchFileOpKindFOP_MODIFY, 0, 1, argNone, argNone),
	"linkat":    fop(perchFileOpKindFOP_MODIFY, 1, 3, 4, argNone),
	"symlink":   fop(perchFileOpKindFOP_MODIFY, 1, 0, argNone, argNone),
	"symlinkat": fop(perchFileOpKindFOP_MODIFY, 2, 0, argNone, argNone),
	"mknod":     fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, 1),
	"mknodat":   fop(perchFileOpKindFOP_MODIFY, 1, argNone, argNone, 2),

	// ACLs are extended attributes too, so these can open a file to others.
	"setxattr":     fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"lsetxattr":    fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"removexattr":  fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"lremovexattr": fop(perchFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
}

// hookOps names the operations seen inside the kernel, as event.FileOp does
// for syscalls.
var hookOps = map[perchFileHook]string{
	perchFileHookFILE_OPEN: "open", perchFileHookFILE_UNLINK: "unlink", perchFileHookFILE_RENAME: "rename",
	perchFileHookFILE_CHMOD: "chmod", perchFileHookFILE_CHOWN: "chown", perchFileHookFILE_TRUNCATE: "truncate",
	perchFileHookFILE_UTIMES: "utimes", perchFileHookFILE_LINK: "link", perchFileHookFILE_SYMLINK: "symlink",
	perchFileHookFILE_MKNOD: "mknod", perchFileHookFILE_XATTR: "setxattr",
}

var securityOps = map[perchSecurityOp]string{
	perchSecurityOpSEC_PROCESS_ACCESS: event.ProcessAccess, perchSecurityOpSEC_DEVICE_OPEN: event.DeviceOpen,
	perchSecurityOpSEC_RAW_SOCKET: event.RawSocket, perchSecurityOpSEC_SOCKET_ACCESS: event.SocketAccess,
	perchSecurityOpSEC_USERNS_CREATE: event.UsernsCreate,
}

func fop(kind perchFileOpKind, path, path2, flags, mode uint8) perchFileOp {
	return perchFileOp{Kind: uint8(kind), PathArg: path, Path2Arg: path2, FlagsArg: flags, ModeArg: mode}
}

// procPidInitIno is PROC_PID_INIT_INO, the inode of the initial pid namespace.
const procPidInitIno = 0xEFFFFFFC

// Config controls what the kernel side collects.
type Config struct {
	// WatchSyscalls maps syscall names to watch flags. Each listed syscall
	// produces an event.Syscall every time it is invoked.
	WatchSyscalls map[string]uint32
	// SensitivePaths are path prefixes; opening anything under them
	// produces an event.File.
	SensitivePaths []SensitivePath
	// Sockets are unix socket paths; connecting to one produces an
	// event.Security.
	Sockets []string
	// LSM prefers BPF LSM programs where a hook has one.
	LSM bool
	// DNS reports the DNS lookups of processes as event.DNS.
	DNS bool
}

// SensitivePath is a monitored path prefix.
type SensitivePath struct {
	Prefix string
	// WriteOnly reports only opens with write/create/truncate intent.
	WriteOnly bool
}

// Probe owns the loaded eBPF objects and attached links.
type Probe struct {
	objs   coreObjects
	links  []link.Link
	reader *ringbuf.Reader
	clock  clock
	dns    *dnsnames.Tracker
	libc   libcHook

	pathMu    sync.Mutex
	pathModes map[string]uint8 // asked for in the Config
	pathsNow  map[string]uint8 // in the kernel

	// LSMHooks and TraceHooks count the hooks attached to the BPF LSM and,
	// instead or for lack of an LSM hook, to fentry and kprobes.
	LSMHooks, TraceHooks int
}

// ringSize is the size of the ring buffer in bytes, a power of two. It has to hold
// what happens while perch is busy, such as thousands of program starts in a
// build: each takes about 1.4 KiB.
const ringSize = 64 << 20

// Load loads and attaches all eBPF programs.
func Load(cfg Config) (*Probe, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	spec, err := loadPerch()
	if err != nil {
		return nil, fmt.Errorf("load spec: %w", err)
	}

	if err := setCommon(spec, true); err != nil {
		return nil, err
	}

	spec.Maps["events"].MaxEntries = ringSize

	p := &Probe{clock: newClock(), dns: dnsnames.NewTracker()}
	core := spec.Copy()
	for _, h := range append(slices.Clip(hooks), dnsHooks...) {
		delete(core.Programs, h.lsm)
		for _, name := range h.fallback {
			delete(core.Programs, name)
		}
	}
	delete(core.Programs, "lsm_check")
	coll, err := ebpf.NewCollection(core)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier: %+v", ve)
		}
		return nil, fmt.Errorf("load objects: %w", err)
	}
	defer coll.Close() // what Assign leaves
	maps := map[string]*ebpf.Map{}
	for name, m := range coll.Maps {
		if !strings.HasPrefix(name, ".") { // .rodata is each collection's own
			maps[name] = m
		}
	}
	if err := coll.Assign(&p.objs); err != nil {
		return nil, fmt.Errorf("load objects: %w", err)
	}

	if err := p.configure(cfg); err != nil {
		p.Close()
		return nil, err
	}
	if err := p.attach(); err != nil {
		p.Close()
		return nil, err
	}
	p.attachHooks(spec, maps, cfg.LSM, cfg.DNS)
	if cfg.DNS {
		p.HookLibc()
	}

	p.reader, err = ringbuf.NewReader(p.objs.Events)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	return p, nil
}

// setCommon sets the globals of bpf/common.h: our own tgid and, inside a
// container, our pid namespace so that pids match /proc.
func setCommon(spec *ebpf.CollectionSpec, log bool) error {
	if err := spec.Variables["self_tgid"].Set(uint32(os.Getpid())); err != nil {
		return fmt.Errorf("set self_tgid: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil || st.Ino == procPidInitIno {
		return nil
	}
	if err := spec.Variables["pidns_dev"].Set(uint64(st.Dev)); err != nil {
		return fmt.Errorf("set pidns_dev: %w", err)
	}
	if err := spec.Variables["pidns_ino"].Set(st.Ino); err != nil {
		return fmt.Errorf("set pidns_ino: %w", err)
	}
	if log {
		slog.Info("running in a non-init pid namespace; reporting namespaced pids", "pidns", st.Ino)
	}
	return nil
}

func (p *Probe) configure(cfg Config) error {
	for name, op := range fileOps {
		nr, ok := syscalls.Number(name)
		if !ok {
			return fmt.Errorf("unknown syscall %q in file op table", name)
		}
		if err := p.objs.FileOps.Put(uint32(nr), op); err != nil {
			return fmt.Errorf("file op %s: %w", name, err)
		}
	}
	for nr32, name := range syscalls.Compat {
		nr, ok := syscalls.Number(name)
		if !ok {
			return fmt.Errorf("unknown syscall %q in i386 table", name)
		}
		if err := p.objs.CompatNr.Put(nr32, uint32(nr)); err != nil {
			return fmt.Errorf("i386 syscall %s: %w", name, err)
		}
	}
	for name, flags := range cfg.WatchSyscalls {
		nr, ok := syscalls.Number(name)
		if !ok {
			return fmt.Errorf("unknown syscall %q", name)
		}
		key := uint32(nr)
		strs, fd := syscalls.StringArgs(name)
		flags |= uint32(strs) * uint32(perchWatchFlagsWATCH_STR)
		if fd {
			flags |= uint32(perchWatchFlagsWATCH_FD0)
		}
		if err := p.objs.SyscallWatch.Put(key, flags); err != nil {
			return fmt.Errorf("watch %s: %w", name, err)
		}
	}
	// A prefix requested both for any access and write-only gets any access.
	modes := map[string]uint8{}
	for _, sp := range cfg.SensitivePaths {
		if len(sp.Prefix) == 0 || len(sp.Prefix) >= 256 {
			return fmt.Errorf("invalid sensitive path %q", sp.Prefix)
		}
		if !sp.WriteOnly {
			modes[sp.Prefix] = uint8(perchPathModePATH_ANY)
		} else if _, ok := modes[sp.Prefix]; !ok {
			modes[sp.Prefix] = uint8(perchPathModePATH_WRITE)
		}
	}
	for _, path := range cfg.Sockets {
		modes[path] |= uint8(perchPathModePATH_SOCKET)
	}
	p.pathModes = maps.Clone(modes)
	inheritModes(modes)
	p.pathsNow = modes
	if len(modes) > maxSensitivePaths {
		return fmt.Errorf("%d sensitive path prefixes, at most %d are supported "+
			"(reduce -paths/-write-paths or the number of file-rule paths; are you loading a large third-party rule corpus?)",
			len(modes), maxSensitivePaths)
	}
	for path, mode := range modes {
		key := pathKey(path)
		if err := p.objs.SensitivePaths.Put(&key, mode); err != nil {
			if errors.Is(err, unix.ENOSPC) {
				return fmt.Errorf("sensitive path %s: the kernel sensitive-paths map is full "+
					"(capacity %d; this is not a disk-space error): reduce the number of monitored paths", path, maxSensitivePaths)
			}
			return fmt.Errorf("sensitive path %s: %w", path, err)
		}
	}
	return nil
}

func pathKey(path string) (key perchPathKey) {
	key.Prefixlen = uint32(len(path) * 8)
	for i := range len(path) {
		key.Path[i] = int8(path[i])
	}
	return key
}

// SetFolders reports what is written under these path prefixes, besides what
// the Config asks for, and no longer under those of the last call. It uses at
// most half of the space for prefixes.
func (p *Probe) SetFolders(prefixes []string) error {
	p.pathMu.Lock()
	defer p.pathMu.Unlock()
	var errs []error
	want := maps.Clone(p.pathModes)
	for _, path := range prefixes {
		if len(path) == 0 || len(path) >= 256 {
			errs = append(errs, fmt.Errorf("invalid folder %q", path))
			continue
		}
		if _, ok := want[path]; !ok && len(want) >= max(len(p.pathModes), maxSensitivePaths/2) {
			errs = append(errs, fmt.Errorf("too many folders to watch: %s and later ones are left out", path))
			break
		}
		want[path] |= uint8(perchPathModePATH_WRITE)
	}
	inheritModes(want)
	for path := range p.pathsNow {
		if _, ok := want[path]; !ok {
			key := pathKey(path)
			if err := p.objs.SensitivePaths.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("stop watching %s: %w", path, err))
				continue
			}
			delete(p.pathsNow, path)
		}
	}
	for path, mode := range want {
		if p.pathsNow[path] == mode {
			continue
		}
		key := pathKey(path)
		if err := p.objs.SensitivePaths.Put(&key, mode); err != nil {
			errs = append(errs, fmt.Errorf("watch %s: %w", path, err))
			continue
		}
		p.pathsNow[path] = mode
	}
	return errors.Join(errs...)
}

// inheritModes adds to each prefix the modes of the shorter ones it is under,
// because the kernel only finds the longest.
func inheritModes(modes map[string]uint8) {
	var above []string // the prefixes of the current one, shortest first
	for _, path := range slices.Sorted(maps.Keys(modes)) {
		for len(above) > 0 && !strings.HasPrefix(path, above[len(above)-1]) {
			above = above[:len(above)-1]
		}
		if len(above) > 0 {
			modes[path] |= modes[above[len(above)-1]]
		}
		above = append(above, path)
	}
}

func (p *Probe) attach() error {
	add := func(l link.Link, err error, what string) error {
		if err != nil {
			return fmt.Errorf("attach %s: %w", what, err)
		}
		p.links = append(p.links, l)
		return nil
	}
	optional := func(l link.Link, err error, what string) {
		if err != nil {
			slog.Warn("optional probe not attached", "probe", what, "err", err)
			return
		}
		p.links = append(p.links, l)
	}

	o := &p.objs
	// BTF-enabled raw tracepoints: no tracefs/debugfs needed.
	l, err := link.AttachTracing(link.TracingOptions{Program: o.HandleExec})
	if err := add(l, err, "sched_process_exec"); err != nil {
		return err
	}
	l, err = link.AttachTracing(link.TracingOptions{Program: o.HandleExit})
	if err := add(l, err, "sched_process_exit"); err != nil {
		return err
	}
	l, err = link.AttachTracing(link.TracingOptions{Program: o.HandleFork})
	if err := add(l, err, "sched_process_fork"); err != nil {
		return err
	}
	l, err = link.AttachTracing(link.TracingOptions{Program: o.HandleSysEnter})
	if err := add(l, err, "sys_enter"); err != nil {
		return err
	}

	l, err = link.AttachTracing(link.TracingOptions{Program: o.HandleSysExit})
	if err := add(l, err, "sys_exit"); err != nil {
		return err
	}
	l, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: "module_load", Program: o.HandleModuleLoad})
	optional(l, err, "module_load") // absent from kernels without modules

	l, err = link.Kprobe("tcp_connect", o.HandleTcpConnect, nil)
	if err := add(l, err, "tcp_connect"); err != nil {
		return err
	}
	l, err = link.Kretprobe("inet_csk_accept", o.HandleAccept, nil)
	if err := add(l, err, "inet_csk_accept"); err != nil {
		return err
	}
	return nil
}

// Close detaches and unloads everything. It unblocks Run.
func (p *Probe) Close() error {
	if p.reader != nil {
		p.reader.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	p.libc.close()
	for _, prog := range p.objs.programs() {
		prog.Close()
	}
	return p.objs.perchMaps.Close()
}

// Run reads events from the ring buffer and sends them to out until Close
// is called.
func (p *Probe) Run(out chan<- event.Event) error {
	var rec ringbuf.Record // reused: decode copies what it keeps
	j := joiner{held: map[uint32]*heldCall{}}
	send := func(evs []event.Event) {
		for _, ev := range evs {
			for _, ev := range p.dns.Push(ev, time.Now()) {
				out <- ev
			}
		}
	}
	for {
		send(j.expire(time.Now()))
		for _, ev := range p.dns.Expire(time.Now()) {
			out <- ev
		}
		var deadline time.Time // none
		if len(j.held) > 0 {
			deadline = j.next
		}
		if t := p.dns.Next(); !t.IsZero() && (deadline.IsZero() || t.Before(deadline)) {
			deadline = t
		}
		p.reader.SetDeadline(deadline)
		err := p.reader.ReadInto(&rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				for tid := range j.held {
					send(j.release(tid))
				}
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}
		p.clock.adjust()
		ev, err := p.decode(rec.RawSample)
		if err != nil {
			slog.Debug("decode", "err", err)
			continue
		}
		if s, ok := ev.(*event.Syscall); ok && s.Name == "finit_module" {
			openModule(s)
		}
		send(j.push(ev, time.Now()))
	}
}

// SyscallCounts returns system-wide syscall counts indexed by number.
func (p *Probe) SyscallCounts() (map[uint64]uint64, error) {
	res := make(map[uint64]uint64)
	var (
		key    uint32
		perCPU []uint64
	)
	it := p.objs.SyscallCounts.Iterate()
	for it.Next(&key, &perCPU) {
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		if sum > 0 {
			res[uint64(key)] = sum
		}
	}
	return res, it.Err()
}

// ProcSyscalls returns cumulative syscall counts per tgid.
func (p *Probe) ProcSyscalls() (map[uint32]uint64, error) {
	res := make(map[uint32]uint64)
	var key uint32
	var val uint64
	it := p.objs.ProcSyscalls.Iterate()
	for it.Next(&key, &val) {
		res[key] = val
	}
	return res, it.Err()
}

// ---------------------------------------------------------------- decoding

// load copies a raw record into a T. The bpf2go types use the host layout,
// which is what the kernel wrote (x86_64 only, see the generated file's
// build constraint), so a plain copy decodes them.
func load[T any](raw []byte, v *T) error {
	b := unsafe.Slice((*byte)(unsafe.Pointer(v)), unsafe.Sizeof(*v))
	if len(raw) < len(b) {
		return fmt.Errorf("short record: %d bytes, want %d", len(raw), len(b))
	}
	copy(b, raw)
	return nil
}

func (p *Probe) decode(raw []byte) (event.Event, error) {
	if len(raw) < 4 {
		return nil, errors.New("short record")
	}
	switch typ := event.Type(binary.LittleEndian.Uint32(raw)); typ {
	case event.TypeExec:
		var e perchExecEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		n := min(int(e.ArgsLen), len(e.Args))
		return &event.Exec{
			Header:    p.hdr(&e.Hdr),
			Filename:  cstr(e.Filename[:]),
			Args:      splitArgs(bytesOf(e.Args[:n])),
			Truncated: e.ArgsTrunc != 0,
		}, nil

	case event.TypeExit:
		var e perchExitEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &event.Exit{Header: p.hdr(&e.Hdr), ExitCode: e.ExitCode, Signal: e.Signal}, nil

	case event.TypeFork:
		var e perchForkEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &event.Fork{Header: p.hdr(&e.Hdr)}, nil

	case event.TypeSyscall:
		var e perchSyscallEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		s := &event.Syscall{
			Header: p.hdr(&e.Hdr),
			Nr:     e.Nr,
			Name:   syscalls.Name(e.Nr),
			Args:   e.Args,
		}
		addStrings(s, argStrings(&e.Strs, s.Name))
		if s.Name == "finit_module" {
			s.ModuleFile = s.Strings[0]
		}
		return s, nil

	case event.Type(perchEventTypeEVENT_SYSRET):
		var e perchSysretEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &sysRet{Header: p.hdr(&e.Hdr), nr: e.Nr, ret: e.Ret, strs: argStrings(&e.Strs, syscalls.Name(e.Nr))}, nil

	case event.Type(perchEventTypeEVENT_MODULE):
		var e perchModuleEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &moduleLoad{Header: p.hdr(&e.Hdr), name: cstr(e.Name[:]), file: cstr(e.Path[:])}, nil

	case event.Type(perchEventTypeEVENT_BPF):
		var e perchBpfEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &bpfCall{Header: p.hdr(&e.Hdr), info: syscalls.BPF{Cmd: e.Cmd, Type: e.Type, Name: cstr(e.Name[:])}}, nil

	case event.TypeDNS:
		var e perchDnsEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return p.dnsPacket(&e), nil

	case event.TypeSecurity:
		var e perchSecurityEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		s := &event.Security{
			Header: p.hdr(&e.Hdr), Op: securityOps[perchSecurityOp(e.Op)], Syscall: syscalls.Name(uint64(e.Nr)),
			Target: e.Target, TargetComm: cstr(e.TargetComm[:]), Object: cstr(e.Object[:]), Flags: e.Flags,
		}
		switch s.Op {
		case event.DeviceOpen:
			s.Device, s.Disk = fmt.Sprintf("%d:%d", e.A, e.B), e.C != 0
		case event.RawSocket:
			s.Family, s.SockType, s.Protocol = e.A, e.B, e.C
		}
		return s, nil

	case event.TypeNet:
		var e perchNetEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		proto := "tcp"
		if e.Protocol == unix.IPPROTO_UDP {
			proto = "udp"
		}
		return &event.Net{
			Header:   p.hdr(&e.Hdr),
			Dir:      event.NetDir(e.Dir),
			Protocol: proto,
			Src:      addr(e.Family, e.Saddr),
			SrcPort:  e.Sport,
			Dst:      addr(e.Family, e.Daddr),
			DstPort:  e.Dport,
		}, nil

	case event.TypeFile:
		var e perchFileEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		name := syscalls.Name(uint64(e.Nr))
		op, resolved := hookOps[perchFileHook(e.Hook)]
		if !resolved {
			op = event.FileOp(name)
		}
		return &event.File{
			Header:  p.hdr(&e.Hdr),
			Syscall: name,
			Nr:      uint64(e.Nr),
			Args:    e.Args,
			Op:      op,
			Path:    cstr(e.Path[:]),
			Path2:   cstr(e.Path2[:]),
			Flags:   e.Flags,
			Mode:    e.Mode,
			Modify:  e.Modify != 0,

			Resolved: resolved,
			NoResult: e.Awaits == 0,
		}, nil

	default:
		return nil, fmt.Errorf("unknown event type %d", typ)
	}
}

// argStrings returns the strings copied from a call's arguments, by position.
func argStrings(a *perchArgStrs, name string) map[int]string {
	var out map[int]string
	n := 0
	for i := 0; i < 6 && n < len(a.Str); i++ {
		if a.Read&(1<<i) == 0 {
			continue
		}
		s := cstr(a.Str[n][:])
		if len(s) == len(a.Str[n])-1 {
			s += "…" // cut off
		}
		if name == "mount" && i == 4 {
			s = syscalls.RedactMountData(s)
		}
		if out == nil {
			out = map[int]string{}
		}
		out[i] = s
		n++
	}
	return out
}

// addStrings adds string arguments to an event.
func addStrings(s *event.Syscall, strs map[int]string) {
	if len(strs) == 0 {
		return
	}
	if s.Strings == nil {
		s.Strings = map[int]string{}
	}
	maps.Copy(s.Strings, strs)
	s.Str = s.Strings[slices.Min(slices.Collect(maps.Keys(s.Strings)))]
	if s.Name == "delete_module" {
		s.Module = s.Strings[0]
	}
}

func (p *Probe) hdr(h *perchEventHdr) event.Header { return header(p.clock.boot, h) }

func header(boot time.Time, h *perchEventHdr) event.Header {
	return event.Header{
		Type:     event.Type(h.Type),
		Time:     boot.Add(time.Duration(h.TsNs)),
		PID:      h.Pid,
		TID:      h.Tid,
		PPID:     h.Ppid,
		UID:      h.Uid,
		EUID:     h.Euid,
		CgroupID: h.CgroupId,
		Comm:     cstr(h.Comm[:]),
	}
}

func addr(family uint16, b [16]uint8) netip.Addr {
	if family == unix.AF_INET {
		return netip.AddrFrom4([4]byte(b[:4]))
	}
	a := netip.AddrFrom16(b)
	return a.Unmap()
}

// bytesOf views a C char array as bytes without copying.
func bytesOf(b []int8) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(b))), len(b))
}

// cstr returns the NUL-terminated string in b.
func cstr(b []int8) string {
	s := bytesOf(b)
	if i := bytes.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return string(s)
}

// splitArgs splits a NUL-separated argv block. The strings are copies.
func splitArgs(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	out := make([]string, 0, bytes.Count(b, []byte{0})+1)
	for {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return append(out, string(b))
		}
		out = append(out, string(b[:i]))
		b = b[i+1:]
	}
}

// KernelDev converts a stat(2) st_dev to the kernel's internal encoding
// (major << 20 | minor) used by the enforcement maps.
func KernelDev(stDev uint64) uint64 {
	return uint64(unix.Major(stDev))<<20 | uint64(unix.Minor(stDev))
}

// BootTime returns the wall-clock time corresponding to CLOCK_BOOTTIME 0.
//
// It has no monotonic reading (Round removes it). That clock stands still while
// the computer sleeps, unlike CLOCK_BOOTTIME, so with it every event after a night
// of sleep would seem to lie hours in the future when compared with time.Now.
func BootTime() time.Time {
	now := time.Now().Round(0)
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return now
	}
	return now.Add(-time.Duration(ts.Nano()))
}

// clock turns the kernel's timestamps into wall-clock time.
type clock struct {
	boot    time.Time // when CLOCK_BOOTTIME was 0
	checked time.Time
}

func newClock() clock { return clock{boot: BootTime(), checked: time.Now()} }

// maxClockError is how far event times may be off before they are corrected.
// Less is not worth it: a correction can put events in the wrong order.
const maxClockError = 100 * time.Millisecond

// adjust follows the wall clock when it is set, which mostly happens soon after
// a boot or a sleep. It looks once a second.
func (c *clock) adjust() {
	if time.Since(c.checked) < time.Second {
		return
	}
	c.checked = time.Now()
	if boot := BootTime(); boot.Sub(c.boot).Abs() > maxClockError {
		c.boot = boot
	}
}

// ProgramIDs returns the kernel ids of the attached sensor programs, for
// integrity checks: if one disappears, something detached it.
func (p *Probe) ProgramIDs() []ebpf.ProgramID { return linkProgramIDs(p.links) }
