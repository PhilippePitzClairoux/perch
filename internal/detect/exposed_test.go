package detect

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestShellBelowOpenPort(t *testing.T) {
	type step struct {
		what      string // fork, exec, listen or exit
		pid, ppid uint32
		arg       string // program or address
	}
	server := []step{{"exec", 10, 1, "/srv/shop/server"}, {"listen", 10, 1, "0.0.0.0:8080"}}
	with := func(first []step, more ...step) []step { return append(append([]step{}, first...), more...) }
	for _, tc := range []struct {
		name  string
		steps []step // the last one starts the program to check
		sev   Severity
		text  string // in the message; none if there is no alert
	}{
		{"direct", with(server, step{"exec", 11, 10, "/bin/sh"}), SevHigh, "server(10), which has tcp 8080 open for other computers, led to a shell: server > sh:"},
		{"three processes down", with(server, step{"exec", 11, 10, "/srv/shop/worker"}, step{"exec", 12, 11, "/usr/bin/python3"}, step{"exec", 13, 12, "/usr/bin/env"}, step{"exec", 14, 13, "/bin/bash"}),
			SevHigh, "server > worker > python3 > env > bash:"},
		{"port opened later", []step{{"exec", 10, 1, "/srv/a"}, {"exec", 11, 10, "/srv/b"}, {"listen", 10, 1, "127.0.0.1:80"}, {"exec", 12, 11, "/bin/sh"}},
			SevMedium, "a > b > sh:"},
		{"those between have ended", with(server, step{"fork", 11, 10, ""}, step{"exec", 11, 10, "/tmp/x"}, step{"fork", 12, 11, ""}, step{"exit", 11, 10, ""}, step{"exec", 12, 1, "/bin/sh"}),
			SevHigh, "server > … > sh:"},
		{"orphan of a shell", with([]step{{"exec", 1, 0, "/bin/sh"}}, with(server, step{"fork", 11, 10, ""}, step{"exec", 11, 1, "/bin/sh"})...), SevHigh, "server > … > sh:"},
		{"script of an orphan", with(server, step{"fork", 11, 10, ""}, step{"exec", 11, 1, "/bin/sh"}, step{"fork", 12, 11, ""}, step{"exec", 12, 11, "/bin/sh"}), 0, ""},
		{"the server turns into a shell", with(server, step{"exec", 10, 1, "/bin/sh"}), SevHigh, "server > … > sh:"},
		{"no shell", with(server, step{"exec", 11, 10, "/usr/bin/convert"}), 0, ""},
		{"part of a script", with(server, step{"exec", 11, 10, "/bin/sh"}, step{"exec", 12, 11, "/bin/bash"}), 0, ""},
		{"worker of a script", with(server, step{"exec", 11, 10, "/bin/sh"}, step{"exec", 12, 11, "/srv/worker"}, step{"exec", 13, 12, "/bin/sh"}), SevHigh, "server > sh > worker > sh:"},
		{"no port", []step{{"exec", 10, 1, "/srv/a"}, {"exec", 11, 10, "/bin/sh"}}, 0, ""},
		{"login", []step{{"exec", 10, 1, "/usr/sbin/sshd"}, {"listen", 10, 1, "0.0.0.0:22"}, {"fork", 11, 10, ""}, {"exec", 11, 10, "/usr/lib/openssh/sshd-session"}, {"exec", 12, 11, "/bin/bash"}}, 0, ""},
		{"left by a login", []step{{"exec", 10, 1, "/usr/sbin/sshd"}, {"listen", 10, 1, "0.0.0.0:22"}, {"fork", 11, 10, ""}, {"exec", 11, 1, "/bin/bash"}}, 0, ""},
		{"false name", []step{{"exec", 10, 1, "/tmp/sshd"}, {"listen", 10, 1, "0.0.0.0:22"}, {"exec", 12, 10, "/bin/bash"}}, SevHigh, "sshd > bash:"},
		{"known server", []step{{"exec", 10, 1, "/usr/sbin/nginx"}, {"listen", 10, 1, "0.0.0.0:80"}, {"exec", 12, 10, "/bin/bash"}}, 0, ""},
		{"below a known server", []step{{"exec", 10, 1, "/usr/sbin/nginx"}, {"listen", 10, 1, "0.0.0.0:80"}, {"exec", 11, 10, "/usr/bin/convert"}, {"exec", 12, 11, "/bin/bash"}}, SevHigh, "nginx > convert > bash:"},
	} {
		procs := proc.NewTable()
		var f *Finding
		for i, s := range tc.steps {
			h := event.Header{PID: s.pid, PPID: s.ppid, Time: time.Now()}
			var ev event.Event
			switch s.what {
			case "fork":
				ev = &event.Fork{Header: h}
			case "exit":
				ev = &event.Exit{Header: h}
			case "listen":
				a := netip.MustParseAddrPort(s.arg)
				ev = &event.Net{Header: h, Dir: event.NetListen, Src: a.Addr(), SrcPort: a.Port()}
			case "exec":
				ev = &event.Exec{Header: h, Filename: s.arg, Args: []string{s.arg}}
			}
			prev, known := procs.Observe(ev)
			if i == len(tc.steps)-1 {
				f = (exposedShellRule{}).OnExec(&Ctx{Procs: procs, Prev: prev, PrevKnown: known}, ev.(*event.Exec))
			}
		}
		switch {
		case f == nil && tc.text != "":
			t.Errorf("%s: no alert", tc.name)
		case f != nil && (tc.text == "" || !strings.Contains(f.Message, tc.text) || f.Severity != tc.sev):
			t.Errorf("%s: %s %q", tc.name, f.Severity, f.Message)
		}
	}
}
