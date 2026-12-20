package rules

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/philonitor/philonitor/internal/detect"
	"github.com/philonitor/philonitor/internal/event"
	"github.com/philonitor/philonitor/internal/proc"
	"github.com/philonitor/philonitor/internal/users"
)

// Field values are one of: string, int64, bool, netip.Addr, []string.

// Fields available on every event. Process fields come from the process
// table (for exec events: the new image).
var commonFields = []string{
	"event", "pid", "tid", "ppid", "uid", "euid", "user", "comm", "cgroup_id", "cwd",
	"exe", "name", "cmdline", "args", "argc",
	"parent.pid", "parent.uid", "parent.euid", "parent.user", "parent.comm", "parent.exe", "parent.name", "parent.cmdline", "parent.args",
	"ancestors.name", "ancestors.exe", "ancestors.cmdline",
}

var eventFields = map[string][]string{
	"exec": {"filename", "args_truncated", "prev.exe", "prev.name", "prev.cmdline",
		"argv0", "argv1", "argv2", "argv3", "argv4", "argv5", "argv6", "argv7", "argv8", "argv9"},
	"exit":    {"exit_code", "signal"},
	"fork":    {},
	"net":     {"dir", "protocol", "src", "src_port", "dst", "dst_port", "dst_loopback", "dst_private", "src_loopback", "initiated"},
	"file":    {"path", "path2", "op", "syscall", "flags", "mode", "write"},
	"syscall": {"syscall", "nr", "arg0", "arg1", "arg2", "arg3", "arg4", "arg5", "str"},
	"enforce": {"action", "target", "object", "ino"},
	"any":     {},
}

var eventTypes = map[string]event.Type{
	"exec": event.TypeExec, "exit": event.TypeExit, "fork": event.TypeFork,
	"net": event.TypeNet, "file": event.TypeFile, "syscall": event.TypeSyscall,
	"enforce": event.TypeEnforce,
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
		}
	case *event.File:
		switch f {
		case "path":
			return e.Path, true
		case "path2":
			return e.Path2, e.Path2 != ""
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
		}
	case *event.Syscall:
		switch f {
		case "syscall":
			return e.Name, true
		case "nr":
			return int64(e.Nr), true
		case "arg0", "arg1", "arg2", "arg3", "arg4", "arg5":
			return int64(e.Args[f[3]-'0']), true
		case "str":
			return e.Str, e.Str != ""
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
