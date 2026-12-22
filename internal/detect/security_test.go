package detect

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestSecurityRules(t *testing.T) {
	const none = Severity(-1)
	box := &event.Containment{ID: "c1"}
	for _, c := range []struct {
		name string
		ev   event.Security
		rule string
		sev  Severity
	}{
		{"evil", event.Security{Op: event.ProcessAccess, Syscall: "openat", Target: 9, TargetComm: "sshd"}, "PROCESS_MEMORY_ACCESS", SevHigh},
		{"gdb", event.Security{Op: event.ProcessAccess, Syscall: "openat", Target: 9}, "PROCESS_MEMORY_ACCESS", SevLow},
		{"evil", event.Security{Op: event.ProcessAccess, Syscall: "ptrace", Target: 9}, "", none}, // PTRACE_INJECTION's
		{"dd", event.Security{Op: event.DeviceOpen, Disk: true, Object: "/dev/sda", Device: "8:0"}, "RAW_DEVICE_ACCESS", SevHigh},
		{"mkfs.ext4", event.Security{Op: event.DeviceOpen, Disk: true}, "", none},
		{"mkfs.ext4", event.Security{Header: event.Header{Container: box}, Op: event.DeviceOpen, Disk: true}, "RAW_DEVICE_ACCESS", SevHigh},
		{"evil", event.Security{Op: event.RawSocket, Family: 17}, "RAW_SOCKET", SevMedium},
		{"ping", event.Security{Op: event.RawSocket, Family: 2}, "", none},
		{"curl", event.Security{Op: event.SocketAccess, Object: "/run/docker.sock"}, "CONTAINER_SOCKET_ACCESS", SevMedium},
		{"docker", event.Security{Op: event.SocketAccess}, "", none},
		{"docker", event.Security{Header: event.Header{Container: box}, Op: event.SocketAccess}, "CONTAINER_SOCKET_ACCESS", SevHigh},
		{"evil", event.Security{Op: event.UsernsCreate}, "USERNS_CREATE", SevMedium},
		{"chrome", event.Security{Op: event.UsernsCreate}, "USERNS_CREATE", SevMedium}, // no allowlist
	} {
		e := NewEngine(proc.NewTable(), Options{Dedup: time.Minute})
		ev := c.ev
		ev.Type, ev.PID, ev.TID, ev.PPID, ev.Comm, ev.Time = event.TypeSecurity, 50, 50, 1, c.name, time.Now()
		e.Handle(&ev)
		rule, sev := "", none
		select {
		case a := <-e.Alerts():
			rule, sev = a.Rule.ID, a.Severity
		default:
		}
		if rule != c.rule || sev != c.sev {
			t.Errorf("%s %s: got %q %v, want %q %v", c.name, c.ev.Op, rule, sev, c.rule, c.sev)
		}
	}
}
