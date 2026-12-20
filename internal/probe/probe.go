package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/philonitor/philonitor/internal/event"
	"github.com/philonitor/philonitor/internal/syscalls"
)

// Watch flags, mirroring enum watch_flags in bpf/philonitor.h.
const (
	WatchEmit = uint32(philonitorWatchFlagsWATCH_EMIT)
	WatchStr0 = uint32(philonitorWatchFlagsWATCH_STR0)
	WatchStr1 = uint32(philonitorWatchFlagsWATCH_STR1)
	// WatchSelf0/1 emit only calls whose arg0/arg1 pid targets the
	// monitor itself (or -1): kill(), tgkill(), pidfd_open(), ...
	WatchSelf0 = uint32(philonitorWatchFlagsWATCH_SELF0)
	WatchSelf1 = uint32(philonitorWatchFlagsWATCH_SELF1)
)

const argNone = 0xff

// maxSensitivePaths is max_entries of the sensitive_paths LPM trie.
const maxSensitivePaths = 4096

// fileOps tells the kernel where path-taking syscalls keep their paths.
// Each listed syscall is checked against the sensitive prefixes.
var fileOps = map[string]philonitorFileOp{
	"open":      fop(philonitorFileOpKindFOP_OPEN, 0, argNone, 1, 2),
	"openat":    fop(philonitorFileOpKindFOP_OPEN, 1, argNone, 2, 3),
	"openat2":   fop(philonitorFileOpKindFOP_OPEN_HOW, 1, argNone, 2, argNone),
	"creat":     fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, 1),
	"truncate":  fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"unlink":    fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"unlinkat":  fop(philonitorFileOpKindFOP_MODIFY, 1, argNone, 2, argNone),
	"rename":    fop(philonitorFileOpKindFOP_MODIFY, 0, 1, argNone, argNone),
	"renameat":  fop(philonitorFileOpKindFOP_MODIFY, 1, 3, argNone, argNone),
	"renameat2": fop(philonitorFileOpKindFOP_MODIFY, 1, 3, 4, argNone),
	"chmod":     fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, 1),
	"fchmodat":  fop(philonitorFileOpKindFOP_MODIFY, 1, argNone, argNone, 2),
	"fchmodat2": fop(philonitorFileOpKindFOP_MODIFY, 1, argNone, 3, 2),
	"chown":     fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"lchown":    fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"fchownat":  fop(philonitorFileOpKindFOP_MODIFY, 1, argNone, 4, argNone),
	"utime":     fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"utimes":    fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, argNone),
	"utimensat": fop(philonitorFileOpKindFOP_MODIFY, 1, argNone, 3, argNone),
	"futimesat": fop(philonitorFileOpKindFOP_MODIFY, 1, argNone, argNone, argNone),
	"link":      fop(philonitorFileOpKindFOP_MODIFY, 0, 1, argNone, argNone),
	"linkat":    fop(philonitorFileOpKindFOP_MODIFY, 1, 3, 4, argNone),
	"symlink":   fop(philonitorFileOpKindFOP_MODIFY, 1, 0, argNone, argNone),
	"symlinkat": fop(philonitorFileOpKindFOP_MODIFY, 2, 0, argNone, argNone),
	"mknod":     fop(philonitorFileOpKindFOP_MODIFY, 0, argNone, argNone, 1),
	"mknodat":   fop(philonitorFileOpKindFOP_MODIFY, 1, argNone, argNone, 2),
}

func fop(kind philonitorFileOpKind, path, path2, flags, mode uint8) philonitorFileOp {
	return philonitorFileOp{Kind: uint8(kind), PathArg: path, Path2Arg: path2, FlagsArg: flags, ModeArg: mode}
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
}

// SensitivePath is a monitored path prefix.
type SensitivePath struct {
	Prefix string
	// WriteOnly reports only opens with write/create/truncate intent.
	WriteOnly bool
}

// Probe owns the loaded eBPF objects and attached links.
type Probe struct {
	objs     philonitorObjects
	links    []link.Link
	reader   *ringbuf.Reader
	bootTime time.Time
}

// Load loads and attaches all eBPF programs.
func Load(cfg Config) (*Probe, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	spec, err := loadPhilonitor()
	if err != nil {
		return nil, fmt.Errorf("load spec: %w", err)
	}

	if err := setCommon(spec, true); err != nil {
		return nil, err
	}

	p := &Probe{bootTime: BootTime()}
	if err := spec.LoadAndAssign(&p.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier: %+v", ve)
		}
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
	for name, flags := range cfg.WatchSyscalls {
		nr, ok := syscalls.Number(name)
		if !ok {
			return fmt.Errorf("unknown syscall %q", name)
		}
		key := uint32(nr)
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
			modes[sp.Prefix] = uint8(philonitorPathModePATH_ANY)
		} else if _, ok := modes[sp.Prefix]; !ok {
			modes[sp.Prefix] = uint8(philonitorPathModePATH_WRITE)
		}
	}
	if len(modes) > maxSensitivePaths {
		return fmt.Errorf("%d sensitive path prefixes, at most %d are supported", len(modes), maxSensitivePaths)
	}
	for path, mode := range modes {
		var key philonitorPathKey
		key.Prefixlen = uint32(len(path) * 8)
		for i := range len(path) {
			key.Path[i] = int8(path[i])
		}
		if err := p.objs.SensitivePaths.Put(&key, mode); err != nil {
			return fmt.Errorf("sensitive path %s: %w", path, err)
		}
	}
	return nil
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

	o := &p.objs.philonitorPrograms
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

	l, err = link.Kprobe("tcp_connect", o.HandleTcpConnect, nil)
	if err := add(l, err, "tcp_connect"); err != nil {
		return err
	}
	l, err = link.Kretprobe("inet_csk_accept", o.HandleAccept, nil)
	if err := add(l, err, "inet_csk_accept"); err != nil {
		return err
	}
	l, err = link.Kprobe("inet_listen", o.HandleListen, nil)
	optional(l, err, "inet_listen")
	l, err = link.Kprobe("udp_sendmsg", o.HandleUdpSendmsg, nil)
	optional(l, err, "udp_sendmsg")
	l, err = link.Kprobe("udpv6_sendmsg", o.HandleUdpv6Sendmsg, nil)
	optional(l, err, "udpv6_sendmsg")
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
	return p.objs.Close()
}

// Run reads events from the ring buffer and sends them to out until Close
// is called.
func (p *Probe) Run(out chan<- event.Event) error {
	var rec ringbuf.Record // reused: decode copies what it keeps
	for {
		err := p.reader.ReadInto(&rec)
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}
		ev, err := p.decode(rec.RawSample)
		if err != nil {
			slog.Debug("decode", "err", err)
			continue
		}
		out <- ev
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
		var e philonitorExecEvent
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
		var e philonitorExitEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &event.Exit{Header: p.hdr(&e.Hdr), ExitCode: e.ExitCode, Signal: e.Signal}, nil

	case event.TypeFork:
		var e philonitorForkEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &event.Fork{Header: p.hdr(&e.Hdr)}, nil

	case event.TypeSyscall:
		var e philonitorSyscallEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		return &event.Syscall{
			Header: p.hdr(&e.Hdr),
			Nr:     e.Nr,
			Name:   syscalls.Name(e.Nr),
			Args:   e.Args,
			Str:    cstr(e.Str[:]),
		}, nil

	case event.TypeNet:
		var e philonitorNetEvent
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
		var e philonitorFileEvent
		if err := load(raw, &e); err != nil {
			return nil, err
		}
		name := syscalls.Name(uint64(e.Nr))
		return &event.File{
			Header:  p.hdr(&e.Hdr),
			Syscall: name,
			Op:      event.FileOp(name),
			Path:    cstr(e.Path[:]),
			Path2:   cstr(e.Path2[:]),
			Flags:   e.Flags,
			Mode:    e.Mode,
			Modify:  e.Modify != 0,
		}, nil

	default:
		return nil, fmt.Errorf("unknown event type %d", typ)
	}
}

func (p *Probe) hdr(h *philonitorEventHdr) event.Header { return header(p.bootTime, h) }

func header(boot time.Time, h *philonitorEventHdr) event.Header {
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
func BootTime() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return time.Now()
	}
	return time.Now().Add(-time.Duration(ts.Nano()))
}

// ProgramIDs returns the kernel ids of the attached sensor programs, for
// integrity checks: if one disappears, something detached it.
func (p *Probe) ProgramIDs() []ebpf.ProgramID { return linkProgramIDs(p.links) }
