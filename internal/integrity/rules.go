package integrity

import (
	"fmt"
	"os"
	"strings"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

// WatchSyscalls lists the syscalls the self-protection rules need. "self0"
// means the BPF side only emits calls whose first argument targets the
// monitor (or -1); "emit" emits every call.
var WatchSyscalls = map[string]string{
	"kill": "self0", "tkill": "self0", "tgkill": "self0",
	"process_vm_readv": "self0", "process_vm_writev": "self0",
	"pidfd_open": "self0",
	"ptrace":     "emit", "bpf": "emit",
}

// Rules returns the engine rules that protect the monitor. protected are
// path prefixes (binary, rules, state) whose modification is an attack.
func Rules(protected []string) []detect.Rule {
	self := uint32(os.Getpid())
	return []detect.Rule{
		&sysRule{meta: MetaSignal, self: self, fn: signalFinding},
		&sysRule{meta: MetaTrace, self: self, fn: traceFinding},
		&sysRule{meta: MetaBPFTamper, self: self, fn: bpfFinding},
		&fileRule{self: self, protected: protected},
		&enforceRule{},
	}
}

// sysRule applies fn to syscalls from processes other than the monitor.
type sysRule struct {
	meta detect.Meta
	self uint32
	fn   func(self uint32, e *event.Syscall) *detect.Finding
}

func (r *sysRule) Meta() detect.Meta { return r.meta }

// OnSecurity reports access to the monitor's memory by other means than the
// syscalls that traceFinding knows, such as /proc/PID/mem.
func (r *sysRule) OnSecurity(c *detect.Ctx, e *event.Security) *detect.Finding {
	if r.meta.ID != MetaTrace.ID || e.Op != event.ProcessAccess || e.Target != r.self || e.PID == r.self {
		return nil
	}
	switch e.Syscall {
	case "ptrace", "process_vm_readv", "process_vm_writev":
		return nil
	}
	return &detect.Finding{Message: fmt.Sprintf("%s(%d) got access to the memory of perch through %s", e.Comm, e.PID, e.Syscall),
		Key: fmt.Sprintf("%d|%s", e.PID, e.Syscall)}
}

func (r *sysRule) OnSyscall(c *detect.Ctx, e *event.Syscall) *detect.Finding {
	if e.PID == r.self {
		return nil
	}
	return r.fn(r.self, e)
}

type fileRule struct {
	self      uint32
	protected []string
}

func (*fileRule) Meta() detect.Meta { return MetaFileTamper }

// signals that stop or kill the monitor (SIGCONT, SIGCHLD etc. are harmless).
var fatalSignals = map[uint64]string{1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 6: "SIGABRT", 9: "SIGKILL",
	15: "SIGTERM", 19: "SIGSTOP", 20: "SIGTSTP", 10: "SIGUSR1", 12: "SIGUSR2", 14: "SIGALRM"}

// BPF commands that detach or grab objects.
var bpfCmds = map[uint64]string{9: "BPF_PROG_DETACH", 13: "BPF_PROG_GET_FD_BY_ID", 14: "BPF_MAP_GET_FD_BY_ID",
	29: "BPF_LINK_UPDATE", 30: "BPF_LINK_GET_FD_BY_ID", 34: "BPF_LINK_DETACH"}

func target(e *event.Syscall, i int) uint32 { return uint32(int32(e.Args[i])) }

func signalFinding(self uint32, e *event.Syscall) *detect.Finding {
	sigArg := 1
	switch e.Name {
	case "pidfd_open":
		if target(e, 0) != self {
			return nil
		}
		return &detect.Finding{Message: fmt.Sprintf("%s(%d) opened a pidfd for perch", e.Comm, e.PID),
			Severity: detect.SevMedium, Key: fmt.Sprintf("%d|pidfd", e.PID)}
	case "kill", "tkill":
	case "tgkill":
		sigArg = 2
	default:
		return nil
	}
	name, bad := fatalSignals[e.Args[sigArg]]
	all := int32(e.Args[0]) == -1
	if !bad || (target(e, 0) != self && !all) {
		return nil
	}
	who := "perch"
	if all {
		who = "every process (kill -1)"
	}
	return &detect.Finding{Message: fmt.Sprintf("%s(%d) sent %s to %s", e.Comm, e.PID, name, who),
		Key: fmt.Sprintf("%d|%s", e.PID, name)}
}

func traceFinding(self uint32, e *event.Syscall) *detect.Finding {
	switch e.Name {
	case "process_vm_readv", "process_vm_writev":
		if target(e, 0) != self {
			return nil
		}
		return &detect.Finding{Message: fmt.Sprintf("%s(%d) called %s on perch", e.Comm, e.PID, e.Name),
			Key: fmt.Sprintf("%d|%s", e.PID, e.Name)}
	case "ptrace":
		// PTRACE_ATTACH=16, PTRACE_SEIZE=0x4206, PEEK*/POKE* 1..6
		req := e.Args[0]
		if target(e, 1) != self || !(req == 16 || req == 0x4206 || req >= 1 && req <= 6) {
			return nil
		}
		return &detect.Finding{Message: fmt.Sprintf("%s(%d) ptrace request %d on perch", e.Comm, e.PID, req),
			Key: fmt.Sprintf("%d|ptrace", e.PID)}
	}
	return nil
}

func bpfFinding(self uint32, e *event.Syscall) *detect.Finding {
	if e.Name != "bpf" {
		return nil
	}
	name, ok := bpfCmds[e.Args[0]]
	if !ok {
		return nil
	}
	sev := detect.SevMedium // GET_FD_BY_ID: bpftool inspecting, or a first step to detaching
	if strings.Contains(name, "DETACH") || strings.Contains(name, "UPDATE") {
		sev = detect.SevHigh
	}
	return &detect.Finding{Message: fmt.Sprintf("%s(%d) issued %s", e.Comm, e.PID, name),
		Severity: sev, Key: fmt.Sprintf("%d|%s", e.PID, name)}
}

// OnFile reports modification of protected monitor files.
func (r *fileRule) OnFile(c *detect.Ctx, e *event.File) *detect.Finding {
	if e.PID == r.self || !e.Write() {
		return nil
	}
	for _, path := range []string{e.Path, e.Path2} {
		for _, p := range r.protected {
			if path != "" && strings.HasPrefix(path, p) {
				return &detect.Finding{Message: fmt.Sprintf("%s(%d) %s %s (perch file)", e.Comm, e.PID, e.Op, path),
					Key: fmt.Sprintf("%d|%s", e.PID, path)}
			}
		}
	}
	return nil
}

type enforceRule struct{}

func (*enforceRule) Meta() detect.Meta { return MetaDenied }

func (*enforceRule) OnEnforce(c *detect.Ctx, e *event.Enforce) *detect.Finding {
	var msg string
	switch e.Action {
	case event.DenyExec, event.DenyMmap, event.DenyOpen:
		msg = fmt.Sprintf("blocked %s of %s by %s(%d)", e.Action, e.Name, e.Comm, e.PID)
	case event.DenySignal:
		msg = fmt.Sprintf("blocked signal %d from %s(%d) to perch", e.Arg, e.Comm, e.PID)
	case event.DenyPtrace:
		msg = fmt.Sprintf("blocked ptrace of perch by %s(%d)", e.Comm, e.PID)
	case event.DenyWrite:
		msg = fmt.Sprintf("blocked modification of protected file %s by %s(%d)", e.Name, e.Comm, e.PID)
	default:
		msg = fmt.Sprintf("%s by %s(%d)", e.Action, e.Comm, e.PID)
	}
	return &detect.Finding{Message: msg, Key: fmt.Sprintf("%d|%s|%d", e.PID, e.Action, e.Ino)}
}
