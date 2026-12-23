package rules

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/syscalls"
	"github.com/perch/perch/internal/users"
)

// Field values are one of: string, int64, bool, netip.Addr, []string.

// Fields available on every event. Process fields come from the process
// table (for exec events: the new image).
var commonFields = []string{
	"event", "pid", "tid", "ppid", "uid", "euid", "user", "comm", "cgroup_id", "cwd",
	"container_id", "container_name", "container_image",
	"exe", "name", "cmdline", "args", "argc",
	"parent.pid", "parent.uid", "parent.euid", "parent.user", "parent.comm", "parent.exe", "parent.name", "parent.cmdline", "parent.args",
	"ancestors.name", "ancestors.exe", "ancestors.cmdline",
}

var eventFields = map[string][]string{
	"exec": {"filename", "syscall", "args_truncated", "prev.exe", "prev.name", "prev.cmdline",
		"argv0", "argv1", "argv2", "argv3", "argv4", "argv5", "argv6", "argv7", "argv8", "argv9"},
	"exit": {"exit_code", "signal"},
	"fork": {},
	"net":  {"dir", "protocol", "src", "src_port", "dst", "dst_port", "dst_loopback", "dst_private", "src_loopback", "initiated", "family", "dst_host"},
	"file": {"path", "path2", "paths", "nametype", "op", "syscall", "flags", "mode", "write",
		"nr", "ret", "status", "success"},
	"syscall": {"syscall", "nr", "arg0", "arg1", "arg2", "arg3", "arg4", "arg5", "str",
		"arg0_hex", "arg1_hex", "arg2_hex", "arg3_hex", "ret", "status", "success", "module", "module_file", "bpf_type", "bpf_name"},
	"security": {"op", "syscall", "target", "target_comm", "object", "device", "disk", "write", "flags", "family", "sock_type", "protocol"},
	"enforce":  {"action", "target", "object", "ino"},
	"dns":      {"query", "record_type", "answer", "status", "server", "protocol", "program", "asked_by"},
	"any":      {},
}

var eventTypes = map[string]event.Type{
	"exec": event.TypeExec, "exit": event.TypeExit, "fork": event.TypeFork,
	"net": event.TypeNet, "file": event.TypeFile, "syscall": event.TypeSyscall,
	"enforce": event.TypeEnforce, "security": event.TypeSecurity, "dns": event.TypeDNS,
}

// FieldsFor lists the fields valid for an event kind.
func FieldsFor(kind string) []string {
	out := append([]string{}, commonFields...)
	out = append(out, eventFields[kind]...)
	sort.Strings(out)
	return out
}

func validField(kind, f string) bool {
	for _, x := range commonFields {
		if x == f {
			return true
		}
	}
	for _, x := range eventFields[kind] {
		if x == f {
			return true
		}
	}
	return false
}

// resolver looks up fields for one event, caching table lookups.
type resolver struct {
	ev  event.Event
	ctx *detect.Ctx

	self, parent      *proc.Process
	selfDone, parDone bool
	ancestors         []proc.Process
	ancDone           bool

	values map[string]field // results of get
}

type field struct {
	value any
	ok    bool
}

func (r *resolver) process() *proc.Process {
	if !r.selfDone {
		r.selfDone = true
		if p, ok := r.ctx.Procs.Get(r.ev.Hdr().PID); ok {
			r.self = &p
		}
	}
	return r.self
}

func (r *resolver) parentProc() *proc.Process {
	if !r.parDone {
		r.parDone = true
		if p, ok := r.ctx.Procs.Get(r.ev.Hdr().PPID); ok {
			r.parent = &p
		}
	}
	return r.parent
}

func (r *resolver) ancestorList() []proc.Process {
	if !r.ancDone {
		r.ancDone = true
		r.ancestors = r.ctx.Procs.Ancestors(r.ev.Hdr().PID, 16)
	}
	return r.ancestors
}

func procField(p *proc.Process, f string) (any, bool) {
	if p == nil {
		return nil, false
	}
	switch f {
	case "pid":
		return int64(p.PID), true
	case "uid":
		return int64(p.UID), true
	case "euid":
		return int64(p.EUID), true
	case "user":
		return users.Name(p.UID), true
	case "comm":
		return p.Comm, true
	case "exe":
		return p.Exe, p.Exe != ""
	case "name":
		return p.Name(), true
	case "cmdline":
		return p.Cmdline(), len(p.Args) > 0
	case "args":
		return p.Args, len(p.Args) > 0
	case "argc":
		return int64(len(p.Args)), true
	}
	return nil, false
}

// get returns the value of field f and whether it is present.
func (r *resolver) get(f string) (any, bool) {
	v, done := r.values[f]
	if !done {
		v.value, v.ok = r.lookup(f)
		if r.values == nil {
			r.values = map[string]field{}
		}
		r.values[f] = v
	}
	return v.value, v.ok
}

func (r *resolver) lookup(f string) (any, bool) {
	h := r.ev.Hdr()
	switch f {
	case "event":
		return h.Type.String(), true
	case "pid":
		return int64(h.PID), true
	case "tid":
		return int64(h.TID), true
	case "ppid":
		return int64(h.PPID), true
	case "uid":
		return int64(h.UID), true
	case "euid":
		return int64(h.EUID), true
	case "comm":
		return h.Comm, true
	case "user":
		return users.Name(h.UID), true
	case "cwd":
		cwd, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(h.PID), 10) + "/cwd")
		return cwd, err == nil
	case "cgroup_id":
		return int64(h.CgroupID), true
	case "container_id", "container_name", "container_image":
		c := h.Container
		if c == nil {
			return nil, false
		}
		if !c.Verified && f != "container_id" {
			return nil, false // whoever set it up can choose these, and so slip through a rule
		}
		v := map[string]string{"container_id": c.ID, "container_name": c.Name, "container_image": c.Image}[f]
		return v, v != ""
	case "exe", "name", "cmdline", "args", "argc":
		if e, ok := r.ev.(*event.Exec); ok {
			switch f {
			case "exe":
				return e.Filename, true
			case "name":
				return filepath.Base(e.Filename), true
			case "cmdline":
				return e.Cmdline(), len(e.Args) > 0
			case "args":
				return e.Args, len(e.Args) > 0
			case "argc":
				return int64(len(e.Args)), true
			}
		}
		return procField(r.process(), f)
	case "ancestors.name", "ancestors.exe", "ancestors.cmdline":
		var out []string
		for _, a := range r.ancestorList() {
			switch f {
			case "ancestors.name":
				out = append(out, a.Name())
			case "ancestors.exe":
				out = append(out, a.Exe)
			default:
				out = append(out, a.Cmdline())
			}
		}
		return out, len(out) > 0
	}
	if rest, ok := strings.CutPrefix(f, "parent."); ok {
		return procField(r.parentProc(), rest)
	}

	switch e := r.ev.(type) {
	case *event.Exec:
		switch f {
		case "filename":
			return e.Filename, true
		case "syscall": // or execveat, which is not told apart
			return "execve", true
		case "args_truncated":
			return e.Truncated, true
		case "argv0", "argv1", "argv2", "argv3", "argv4", "argv5", "argv6", "argv7", "argv8", "argv9":
			if i := int(f[4] - '0'); i < len(e.Args) {
				return e.Args[i], true
			}
			return nil, false
		case "prev.exe", "prev.name", "prev.cmdline":
			if !r.ctx.PrevKnown {
				return nil, false
			}
			p := r.ctx.Prev
			return procField(&p, strings.TrimPrefix(f, "prev."))
		}
	case *event.Exit:
		switch f {
		case "exit_code":
			return int64(e.ExitCode), true
		case "signal":
			return int64(e.Signal), true
		}
	case *event.Net:
		switch f {
		case "dir":
			return e.Dir.String(), true
		case "protocol":
			return e.Protocol, true
		case "src":
			return e.Src, e.Src.IsValid()
		case "src_port":
			return int64(e.SrcPort), true
		case "dst":
			return e.Dst, e.Dst.IsValid()
		case "dst_port":
			return int64(e.DstPort), true
		case "dst_loopback":
			return e.Dst.IsLoopback(), true
		case "src_loopback":
			return e.Src.IsLoopback(), true
		case "dst_private":
			return e.Dst.IsPrivate() || e.Dst.IsLoopback() || e.Dst.IsLinkLocalUnicast(), true
		case "initiated":
			return e.Dir == event.NetConnect || e.Dir == event.NetUDP, true
		case "family":
			if e.Dst.Unmap().Is4() {
				return "ipv4", true
			}
			return "ipv6", e.Dst.IsValid()
		case "dst_host":
			if r.ctx.Hostnames == nil {
				return nil, false
			}
			names := r.ctx.Hostnames(e.Dst)
			return names, len(names) > 0
		}
	case *event.DNS:
		switch f {
		case "query":
			return e.Query, true
		case "record_type":
			return e.RecordType, true
		case "answer":
			return e.Values(), len(e.Answers) > 0
		case "status":
			return e.Status, true
		case "server":
			return e.Server, e.Server.IsValid()
		case "protocol":
			return e.Protocol, true
		case "program":
			return e.Who(), true
		case "asked_by":
			return e.AskedBy, e.AskedBy != ""
		}
	case *event.File:
		switch f {
		case "path":
			return e.Path, true
		case "path2":
			return e.Path2, e.Path2 != ""
		case "paths":
			if e.Path2 != "" && (e.Op == "rename" || e.Op == "link") {
				return []string{e.Path, e.Path2}, true
			}
			return []string{e.Path}, true
		case "nametype":
			return nameTypes(e), true
		case "op":
			return e.Op, true
		case "mode":
			return int64(e.Mode), true
		case "syscall":
			return e.Syscall, true
		case "flags":
			return int64(e.Flags), true
		case "write":
			return e.Write(), true
		case "nr":
			return int64(e.Nr), true
		}
		return result(f, e.Ret)
	case *event.Syscall:
		switch f {
		case "syscall":
			return e.Name, true
		case "nr":
			return int64(e.Nr), true
		case "arg0", "arg1", "arg2", "arg3", "arg4", "arg5":
			return int64(e.Args[f[3]-'0']), true
		case "arg0_hex", "arg1_hex", "arg2_hex", "arg3_hex":
			return strconv.FormatUint(e.Args[f[3]-'0'], 16), true
		case "str":
			return e.Str, e.Str != ""
		case "bpf_type":
			if e.BPF == nil {
				return nil, false
			}
			return e.BPF.TypeName(), true
		case "bpf_name":
			if e.BPF == nil {
				return nil, false
			}
			return e.BPF.Name, true
		case "module":
			return e.ModuleName(), e.ModuleName() != ""
		case "module_file":
			return e.ModuleFile, e.ModuleFile != ""
		}
		return result(f, e.Ret)
	case *event.Security:
		switch f {
		case "op":
			return e.Op, true
		case "syscall":
			return e.Syscall, true
		case "target":
			return int64(e.Target), e.Op == event.ProcessAccess
		case "target_comm":
			return e.TargetComm, e.Op == event.ProcessAccess
		case "object":
			return e.Object, e.Object != ""
		case "device":
			return e.Device, e.Device != ""
		case "disk":
			return e.Disk, true
		case "write":
			return e.Write(), true
		case "flags":
			return int64(e.Flags), true
		case "family":
			return e.FamilyName(), e.Op == event.RawSocket
		case "sock_type":
			return int64(e.SockType), e.Op == event.RawSocket
		case "protocol":
			return int64(e.Protocol), e.Op == event.RawSocket
		}
	case *event.Enforce:
		switch f {
		case "action":
			return e.Action.String(), true
		case "target":
			return int64(e.Target), true
		case "object":
			return e.Name, e.Name != ""
		case "ino":
			return int64(e.Ino), true
		}
	}
	return nil, false
}

// result resolves the fields about how a syscall ended. ret and success are
// absent if that is not known.
func result(f string, ret *int64) (any, bool) {
	switch {
	case f == "status":
		return syscalls.Status(ret), true
	case ret == nil:
	case f == "ret":
		return *ret, true
	case f == "success":
		return !syscalls.Failed(*ret), true
	}
	return nil, false
}

// nameTypes is what auditd's PATH records would call the names in e. The
// event is taken on entry to the syscall, so an open with O_CREAT counts as
// CREATE even if the file turns out to exist.
func nameTypes(e *event.File) []string {
	const oCreat = 0o100
	switch e.Op {
	case "create", "mknod", "link", "symlink":
		return []string{"CREATE"}
	case "rename":
		return []string{"DELETE", "CREATE"}
	case "unlink":
		return []string{"DELETE"}
	case "open":
		if e.Flags&oCreat != 0 {
			return []string{"CREATE"}
		}
	}
	return []string{"NORMAL"}
}
