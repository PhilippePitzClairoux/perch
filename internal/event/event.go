// Package event defines the decoded, Go-native representation of the
// telemetry produced by the eBPF sensors.
package event

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/perch/perch/internal/syscalls"
)

// Type identifies the kind of event.
type Type uint32

const (
	TypeExec    Type = 1
	TypeExit    Type = 2
	TypeFork    Type = 3
	TypeSyscall Type = 4
	TypeNet     Type = 5
	TypeFile    Type = 6
	TypeEnforce Type = 7
	// 8, 9 and 11 are parts of other events.
	TypeSecurity Type = 10
	TypeDNS      Type = 12
)

// Types lists every event type, in order.
var Types = []Type{TypeExec, TypeExit, TypeFork, TypeSyscall, TypeNet, TypeFile, TypeEnforce, TypeSecurity, TypeDNS}

// ParseType parses an event type name as returned by Type.String.
func ParseType(s string) (Type, bool) {
	for _, t := range Types {
		if t.String() == s {
			return t, true
		}
	}
	return 0, false
}

func (t Type) String() string {
	switch t {
	case TypeExec:
		return "exec"
	case TypeExit:
		return "exit"
	case TypeFork:
		return "fork"
	case TypeSyscall:
		return "syscall"
	case TypeNet:
		return "net"
	case TypeFile:
		return "file"
	case TypeEnforce:
		return "enforce"
	case TypeSecurity:
		return "security"
	case TypeDNS:
		return "dns"
	}
	return fmt.Sprintf("type%d", uint32(t))
}

func (t Type) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// Header is common to every event.
type Header struct {
	Type     Type      `json:"type"`
	Time     time.Time `json:"time"`
	PID      uint32    `json:"pid"`
	TID      uint32    `json:"tid"`
	PPID     uint32    `json:"ppid"`
	UID      uint32    `json:"uid"`
	EUID     uint32    `json:"euid"`
	CgroupID uint64    `json:"cgroup_id"`
	Comm     string    `json:"comm"`
	// Container is where the process ran; nil on the host.
	Container *Containment `json:"container,omitempty"`
}

// Event is implemented by all event types.
type Event interface {
	Hdr() *Header
	String() string
}

func (h *Header) Hdr() *Header { return h }

func (h *Header) prefix() string {
	return fmt.Sprintf("pid=%d ppid=%d uid=%d comm=%q", h.PID, h.PPID, h.UID, h.Comm)
}

// Exec is emitted after a successful execve(2)/execveat(2).
type Exec struct {
	Header
	Filename  string   `json:"filename"`
	Args      []string `json:"args"`
	Truncated bool     `json:"args_truncated,omitempty"`
	// RuncInit marks the host's runc executing a sealed copy of itself to
	// set up a container.
	RuncInit bool `json:"runc_init,omitempty"`
}

// Cmdline returns the argv joined by spaces.
func (e *Exec) Cmdline() string { return strings.Join(e.Args, " ") }

func (e *Exec) String() string {
	return fmt.Sprintf("EXEC    %s euid=%d file=%s args=%q", e.prefix(), e.EUID, e.Filename, e.Cmdline())
}

// Exit is emitted when a process (thread group leader) exits.
type Exit struct {
	Header
	ExitCode int32  `json:"exit_code"`
	Signal   uint32 `json:"signal,omitempty"`
}

func (e *Exit) String() string {
	return fmt.Sprintf("EXIT    %s code=%d sig=%d", e.prefix(), e.ExitCode, e.Signal)
}

// Fork is emitted when a new process (not thread) is created.
type Fork struct {
	Header
}

func (e *Fork) String() string {
	return fmt.Sprintf("FORK    %s", e.prefix())
}

// Syscall is emitted for syscalls that are on the watch list.
type Syscall struct {
	Header
	Nr   uint64    `json:"nr"`
	Name string    `json:"name"`
	Args [6]uint64 `json:"args"`
	// Strings holds the string arguments that could be read, by position.
	Strings map[int]string `json:"strings,omitempty"`
	// Str is the first of them.
	Str string `json:"str,omitempty"`
	// Ret is the return value (-errno on failure); nil if the call had not
	// returned when it was reported.
	Ret *int64 `json:"ret,omitempty"`
	// Module is the kernel module of init_module, finit_module (once the
	// kernel has accepted it) and delete_module.
	Module string `json:"module,omitempty"`
	// ModuleFile is the file finit_module loads: its path, or only its name.
	ModuleFile string `json:"module_file,omitempty"`
	// BPF is set for the bpf() calls that load, create or pin something.
	BPF *syscalls.BPF `json:"bpf,omitempty"`
	// ModuleFD is that file, opened during the call; may be nil.
	ModuleFD *os.File `json:"-"`
}

// Call describes the system call.
func (e *Syscall) Call() *syscalls.Call {
	strs := e.Strings
	if e.ModuleFile != "" { // the path, where only the name was captured
		strs = maps.Clone(strs)
		if strs == nil {
			strs = map[int]string{}
		}
		strs[0] = e.ModuleFile
	}
	c := syscalls.Describe(e.Nr, e.Args, strs, e.Ret)
	if e.BPF != nil && len(c.Args) > 1 {
		c.Args[1].Value = e.BPF.String()
	}
	return c
}

// ModuleName is the best known name of the module being loaded or unloaded.
func (e *Syscall) ModuleName() string {
	if e.Module != "" {
		return e.Module
	}
	return e.ModuleFile
}

func (e *Syscall) String() string {
	s := fmt.Sprintf("SYSCALL %s %s", e.prefix(), e.Call())
	if e.Module != "" {
		s += fmt.Sprintf(" module=%q", e.Module)
	}
	return s
}

// NetDir is the direction/kind of a network event.
type NetDir uint8

const (
	NetConnect NetDir = 1
	NetAccept  NetDir = 2
	NetListen  NetDir = 3
	NetUDP     NetDir = 4
)

func (d NetDir) String() string {
	switch d {
	case NetConnect:
		return "connect"
	case NetAccept:
		return "accept"
	case NetListen:
		return "listen"
	case NetUDP:
		return "udp_send"
	}
	return fmt.Sprintf("dir%d", uint8(d))
}

func (d NetDir) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Net is emitted for TCP connect/accept/listen and (deduplicated) UDP sends.
type Net struct {
	Header
	Dir      NetDir     `json:"dir"`
	Protocol string     `json:"protocol"`
	Src      netip.Addr `json:"src"`
	SrcPort  uint16     `json:"src_port"`
	Dst      netip.Addr `json:"dst"`
	DstPort  uint16     `json:"dst_port"`
}

func (e *Net) String() string {
	if e.Dir == NetListen {
		return fmt.Sprintf("NET     %s %s/%s %s", e.prefix(), e.Dir, e.Protocol,
			netip.AddrPortFrom(e.Src, e.SrcPort))
	}
	return fmt.Sprintf("NET     %s %s/%s %s -> %s", e.prefix(), e.Dir, e.Protocol,
		netip.AddrPortFrom(e.Src, e.SrcPort), netip.AddrPortFrom(e.Dst, e.DstPort))
}

// File is emitted when a process opens or modifies a path under a
// sensitive prefix: opens, creat, unlink, rename, chmod, chown, truncate,
// utimes, link, symlink and mknod.
type File struct {
	Header
	Syscall string `json:"syscall"`
	// Op is the kind of operation: open, create, unlink, rename, chmod,
	// chown, truncate, utimes, link, symlink, mknod or setxattr.
	Op    string `json:"op"`
	Path  string `json:"path"`
	Path2 string `json:"path2,omitempty"` // rename/link destination, symlink target
	Flags int32  `json:"flags"`
	Mode  uint32 `json:"mode,omitempty"` // chmod/creat/mknod mode
	// Modify is set for syscalls that always change the file system.
	Modify bool `json:"modify,omitempty"`

	Nr   uint64    `json:"nr"`
	Args [6]uint64 `json:"args"`
	Ret  *int64    `json:"ret,omitempty"` // as in Syscall

	// Resolved is set when the paths are those the kernel found, after
	// following links, relative paths and mounts. Otherwise they are the
	// caller's, and the call may have failed.
	Resolved bool `json:"resolved,omitempty"`
	// NoResult is set when the result of the call will not be known.
	NoResult bool `json:"-"`
}

// Call describes the system call.
func (e *File) Call() *syscalls.Call {
	return syscalls.DescribeFile(e.Nr, e.Args, e.Path, e.Path2, e.Flags, e.Resolved, e.Ret)
}

// FileOp maps a syscall name to the operation kind reported in File.Op.
func FileOp(syscall string) string {
	switch syscall {
	case "open", "openat", "openat2":
		return "open"
	case "creat":
		return "create"
	case "unlink", "unlinkat":
		return "unlink"
	case "rename", "renameat", "renameat2":
		return "rename"
	case "chmod", "fchmodat", "fchmodat2":
		return "chmod"
	case "chown", "lchown", "fchownat":
		return "chown"
	case "truncate":
		return "truncate"
	case "utime", "utimes", "utimensat", "futimesat":
		return "utimes"
	case "link", "linkat":
		return "link"
	case "symlink", "symlinkat":
		return "symlink"
	case "mknod", "mknodat":
		return "mknod"
	case "setxattr", "lsetxattr", "removexattr", "lremovexattr":
		return "setxattr"
	}
	return syscall
}

// Write reports whether the operation modifies the file: any non-open
// operation, or an open for writing, creating or truncating.
func (e *File) Write() bool {
	if e.Modify || e.Op != "open" && e.Op != "" {
		return true
	}
	const oAccMode, oWronly, oRdwr, oCreat, oTrunc = 3, 1, 2, 0o100, 0o1000
	m := e.Flags & oAccMode
	return m == oWronly || m == oRdwr || e.Flags&(oCreat|oTrunc) != 0
}

func (e *File) String() string {
	mode := "read"
	if e.Write() {
		mode = "write"
	}
	s := fmt.Sprintf("FILE    %s %s %s(%s", e.prefix(), e.Op, e.Syscall, e.Path)
	if e.Path2 != "" {
		s += ", " + e.Path2
	}
	s += ") mode=" + mode
	if e.Op == "chmod" || e.Op == "create" || e.Op == "mknod" {
		s += fmt.Sprintf(" perm=%#o", e.Mode)
	}
	return s
}

// EnforceAction is what the kernel denied.
type EnforceAction uint32

const (
	DenyExec   EnforceAction = 1
	DenyMmap   EnforceAction = 2
	DenySignal EnforceAction = 3
	DenyPtrace EnforceAction = 4
	DenyWrite  EnforceAction = 5
	DenyOpen   EnforceAction = 6
)

func (a EnforceAction) String() string {
	switch a {
	case DenyExec:
		return "deny_exec"
	case DenyMmap:
		return "deny_mmap"
	case DenySignal:
		return "deny_signal"
	case DenyPtrace:
		return "deny_ptrace"
	case DenyWrite:
		return "deny_write"
	case DenyOpen:
		return "deny_open"
	}
	return fmt.Sprintf("action%d", uint32(a))
}

func (a EnforceAction) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

// Enforce is emitted when an enforcement LSM hook denied an operation.
type Enforce struct {
	Header
	Action EnforceAction `json:"action"`
	Arg    uint32        `json:"arg,omitempty"` // signal number, ptrace mode, mmap prot
	Dev    uint64        `json:"dev,omitempty"` // kernel encoding (major<<20 | minor)
	Ino    uint64        `json:"ino,omitempty"`
	Target uint32        `json:"target,omitempty"`
	Name   string        `json:"name,omitempty"` // exec filename or file name
}

func (e *Enforce) String() string {
	return fmt.Sprintf("ENFORCE %s %s %s arg=%d ino=%d", e.prefix(), e.Action, e.Name, e.Arg, e.Ino)
}

// Operations of a Security event.
const (
	ProcessAccess = "process_access" // full access to another process: ptrace, /proc/PID/mem, pidfd_getfd, ...
	DeviceOpen    = "device_open"    // a disk or physical memory was opened
	RawSocket     = "raw_socket"     // a packet or raw socket was created
	SocketAccess  = "socket_access"  // connection to the unix socket of a container runtime
	UsernsCreate  = "userns_create"  // a user namespace was created
)

// Security is something the kernel asks its security modules about and that no
// other event covers.
type Security struct {
	Header
	Op      string `json:"op"`
	Syscall string `json:"syscall"` // the call it happened in
	// Target is the process that is accessed (0 if not visible to perch).
	Target     uint32 `json:"target,omitempty"`
	TargetComm string `json:"target_comm,omitempty"`
	Object     string `json:"object,omitempty"` // path of the device or socket
	Device     string `json:"device,omitempty"` // major:minor
	Disk       bool   `json:"disk,omitempty"`   // the device is a disk, not memory
	Flags      int32  `json:"flags,omitempty"`  // open flags
	Family     uint32 `json:"family,omitempty"` // of the raw socket, as are:
	SockType   uint32 `json:"sock_type,omitempty"`
	Protocol   uint32 `json:"protocol,omitempty"`
}

// Write reports whether a device was opened for writing.
func (e *Security) Write() bool { return e.Op == DeviceOpen && e.Flags&3 != 0 }

// FamilyName names the address family of a raw socket.
func (e *Security) FamilyName() string {
	switch e.Family {
	case 2:
		return "inet"
	case 10:
		return "inet6"
	case 17:
		return "packet"
	}
	return fmt.Sprint(e.Family)
}

func (e *Security) String() string {
	s := fmt.Sprintf("SECURITY %s %s", e.prefix(), e.Op)
	switch e.Op {
	case ProcessAccess:
		s += fmt.Sprintf(" target=%s(%d)", e.TargetComm, e.Target)
	case DeviceOpen:
		mode := "read"
		if e.Write() {
			mode = "write"
		}
		s += fmt.Sprintf(" %s (%s) mode=%s", e.Object, e.Device, mode)
	case RawSocket:
		s += fmt.Sprintf(" family=%s type=%d protocol=%d", e.FamilyName(), e.SockType, e.Protocol)
	case SocketAccess:
		s += " " + e.Object
	}
	return s + " syscall=" + e.Syscall
}
