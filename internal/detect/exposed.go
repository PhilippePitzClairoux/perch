package detect

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/pathclass"
	"github.com/perch/perch/internal/proc"
)

// exposedShellRule finds shells anywhere below a program that waits for others
// at a port. SERVER_SPAWNED_SHELL only looks at the direct parent, and needs to
// know the program.
type exposedShellRule struct{}

func (exposedShellRule) Meta() Meta {
	return Meta{ID: "EXPOSED_APP_SHELL", Name: "Shell started below an application with an open port", Severity: SevHigh,
		MITRE: []string{"T1190", "T1059.004"}}
}

// startsShells are programs that wait at a port, or are started by one that
// does, and whose purpose is to run what the user or administrator wants.
var startsShells = set("systemd", "init", "sshd", "sshd-session", "dropbear", "xrdp-sesman", "cron", "crond", "supervisord",
	"dockerd", "containerd", "containerd-shim", "containerd-shim-runc-v2", "buildkitd", "podman", "conmon", "crio", "kubelet",
	"runc", "crun", "tmux", "screen", "gnome-terminal-server", "konsole", "kgx", "ptyxis", "ptyxis-agent", "xterm", "alacritty", "kitty", "foot")

func isShellStarter(pid uint32, exe string) bool {
	// The name alone could be chosen by anybody.
	return pid <= 1 || startsShells[filepath.Base(exe)] && pathclass.Of(exe) == pathclass.System
}

func (exposedShellRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	s := c.Snapshot(&e.Header)
	if s.Self == nil {
		return nil
	}
	server, chain := listenerAbove(s)
	if server == nil {
		return nil
	}
	shell := filepath.Base(e.Filename)
	if !isShell(shell) {
		// For a script, the event has the name of the script.
		image, _ := proc.Image(e.PID)
		if !isShell(image) {
			return nil
		}
		shell += " (a script for " + filepath.Base(image) + ")"
	}
	if p := s.Parent; p != nil {
		// Part of a script: the first shell was reported. But an orphan can get
		// any shell as its parent, such as the first process of a container.
		if isShell(p.Exe) && (p.Origin == server || slices.ContainsFunc(s.Ancestors, func(a *proc.Process) bool { return a.Listening == server })) {
			return nil
		}
		if (webShellRule{}).OnExec(c, e) != nil {
			return nil // reported as SERVER_SPAWNED_SHELL
		}
	}

	sev, where := SevMedium, "only for this computer"
	if slices.ContainsFunc(server.Ports, func(p proc.Port) bool { return !p.Local }) {
		sev, where = SevHigh, "for other computers"
	} else if c.Server != nil && c.Server(server.PID) {
		sev = SevHigh // often behind another web server
	}
	var ports []string
	for _, p := range server.Ports {
		ports = append(ports, fmt.Sprintf("%s %d", p.Proto, p.Number))
	}
	slices.Sort(ports)
	if ports = slices.Compact(ports); len(ports) > 4 {
		ports = append(ports[:4], fmt.Sprintf("%d more", len(ports)-4))
	}
	name := filepath.Base(server.Exe)
	if server.Exe == "" {
		name = server.Comm
	}
	names := append([]string{name}, chain...)
	return &Finding{
		Severity: sev,
		Message: fmt.Sprintf("%s(%d), which has %s open %s, led to a shell: %s > %s: %s", name, server.PID,
			strings.Join(ports, ", "), where, strings.Join(names, " > "), shell, e.Cmdline()),
		// The same command again is no news.
		Key:     fmt.Sprintf("%d|%s", server.PID, e.Cmdline()),
		Details: map[string]any{"server": server.Exe, "server_pid": server.PID, "ports": ports, "steps": len(chain) + 1},
	}
}

// listenerAbove returns the closest process above that waits for others at a
// port, and the names of those between, outermost first. It returns nil if one
// of them is there to start shells.
func listenerAbove(s *proc.Snapshot) (server *proc.Listener, chain []string) {
	for _, p := range s.Ancestors {
		if isShellStarter(p.PID, p.Exe) {
			break
		}
		if p.Listening != nil {
			slices.Reverse(chain)
			return p.Listening, chain
		}
		chain = append(chain, p.Name())
	}
	for _, p := range s.Ancestors {
		if p.PID > 1 && isShellStarter(p.PID, p.Exe) {
			return nil, nil
		}
	}
	// A process in between may have ended, so that the rest has a new parent.
	o := s.Self.Origin
	if o == nil || isShellStarter(o.PID, o.Exe) {
		return nil, nil
	}
	if n := len(s.Ancestors); n > 0 && s.Ancestors[n-1].PID <= 1 {
		chain = chain[:min(len(chain), n-1)]
	}
	slices.Reverse(chain)
	return o, append([]string{"…"}, chain...)
}
