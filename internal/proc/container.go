package proc

import (
	"path/filepath"
	"strings"
)

// Containment describes a process's membership in a container, inferred from
// its ancestry: a known runtime supervisor (a containerd/docker shim, a
// conmon, systemd-nspawn, …) sitting above it in the process tree means the
// process — and the command it ran — executed inside that container.
type Containment struct {
	Runtime    string `json:"runtime"`              // containerd, conmon, nspawn, lxc
	ID         string `json:"id,omitempty"`         // container id, when the supervisor's argv reveals it
	Supervisor string `json:"supervisor,omitempty"` // the ancestor process that identified it
}

// MatchContainer decides whether a single process (by its comm and full command
// line) is a container runtime supervisor, and if so returns what it supervises.
// comm is the kernel's truncated name (≤15 bytes); the command line, when
// available, is the authoritative source for the long name and the container id.
func MatchContainer(comm, cmdline string) (Containment, bool) {
	fields := strings.Fields(cmdline)
	// argv[0]'s basename is not truncated like comm, so prefer it when present.
	name := comm
	if len(fields) > 0 {
		if b := filepath.Base(fields[0]); len(b) >= len(name) {
			name = b
		}
	}
	switch {
	case strings.HasPrefix(name, "containerd-shim"):
		// e.g. containerd-shim-runc-v2 -namespace moby -id <id> -address …
		return Containment{Runtime: "containerd", ID: flagVal(fields, "-id", "--id"), Supervisor: name}, true
	case name == "conmon":
		// podman / CRI-O: conmon … -c <container-id> …
		return Containment{Runtime: "conmon", ID: flagVal(fields, "-c", "--cid"), Supervisor: name}, true
	case name == "systemd-nspawn":
		return Containment{Runtime: "nspawn", ID: flagVal(fields, "-M", "--machine"), Supervisor: name}, true
	case strings.HasPrefix(name, "lxc-start"), strings.HasPrefix(name, "lxc-monitor"):
		return Containment{Runtime: "lxc", ID: flagVal(fields, "-n", "--name"), Supervisor: name}, true
	}
	return Containment{}, false
}

// ContainerOf walks pid's ancestry (nearest first) and returns the containment
// implied by the first runtime supervisor found, if any. A host process whose
// chain reaches init without crossing a supervisor is not in a container.
func ContainerOf(t *Table, pid uint32) (Containment, bool) {
	for _, a := range t.Ancestors(pid, 32) {
		if c, ok := MatchContainer(a.Comm, a.Cmdline()); ok {
			return c, true
		}
	}
	return Containment{}, false
}

// flagVal returns the value following the first of flags present in argv,
// supporting both "-flag value" and "-flag=value" forms.
func flagVal(argv []string, flags ...string) string {
	for i, a := range argv {
		for _, f := range flags {
			if a == f && i+1 < len(argv) {
				return argv[i+1]
			}
			if v, ok := strings.CutPrefix(a, f+"="); ok {
				return v
			}
		}
	}
	return ""
}
