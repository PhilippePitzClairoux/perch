package proc

import (
	"path/filepath"
	"strings"

	"github.com/perch/perch/internal/event"
)

// MatchContainer decides whether a single process (by its comm and full command
// line) is a container runtime supervisor, and if so returns what it supervises.
// comm is the kernel's truncated name (≤15 bytes); the command line, when
// available, is the authoritative source for the long name and the container id.
func MatchContainer(comm, cmdline string) (event.Containment, bool) {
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
		return event.Containment{Runtime: "containerd", ID: flagVal(fields, "-id", "--id"), Supervisor: name}, true
	case name == "conmon":
		// podman / CRI-O: conmon … -c <container-id> …
		return event.Containment{Runtime: "conmon", ID: flagVal(fields, "-c", "--cid"), Supervisor: name}, true
	case name == "systemd-nspawn":
		return event.Containment{Runtime: "nspawn", ID: flagVal(fields, "-M", "--machine"), Supervisor: name}, true
	case strings.HasPrefix(name, "lxc-start"), strings.HasPrefix(name, "lxc-monitor"):
		return event.Containment{Runtime: "lxc", ID: flagVal(fields, "-n", "--name"), Supervisor: name}, true
	}
	return event.Containment{}, false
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
