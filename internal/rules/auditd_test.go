package rules

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func auditd(t *testing.T, detection string) *Rule {
	t.Helper()
	return sigma(t, "title: t\nlogsource: {product: linux, service: auditd}\ndetection:\n"+detection)
}

func sysc(name string, args ...uint64) *event.Syscall {
	e := &event.Syscall{Header: h(event.TypeSyscall, 9, 1, 0, "x"), Name: name}
	copy(e.Args[:], args)
	return e
}

func file(op, path, path2 string, flags int32) *event.File {
	return &event.File{Header: h(event.TypeFile, 9, 1, 0, "x"), Op: op, Path: path, Path2: path2, Flags: flags}
}

func expect(t *testing.T, r *Rule, want bool, evs ...event.Event) {
	t.Helper()
	for _, ev := range evs {
		if got := len(run(r, ev)) == 1; got != want {
			t.Errorf("match = %v, want %v: %s", got, want, ev)
		}
	}
}

func TestAuditdMixedRecords(t *testing.T) {
	r := auditd(t, `
  s1: {type: SYSCALL, SYSCALL: personality, a0: 40000}
  s2: {type: EXECVE, a0: sysctl, a2: 'kernel.randomize_va_space=0'}
  s3: {type: PATH, name: /etc/login.defs}
  condition: 1 of s*
`)
	expect(t, r, true, sysc("personality", 0x40000), exec(5, 1, 0, "/sbin/sysctl", "sysctl", "-w", "kernel.randomize_va_space=0"),
		file("open", "/etc/login.defs", "", 0))
	// a0 is hexadecimal in audit records.
	expect(t, r, false, sysc("personality", 40000), sysc("syslog", 0x40000), exec(5, 1, 0, "/bin/ls", "ls"), file("open", "/etc/x", "", 0))
	if !slices.Equal(r.syscalls, []string{"personality"}) || len(r.paths) != 1 {
		t.Errorf("telemetry: %v %v", r.syscalls, r.paths)
	}
}

func TestAuditdUnobservableRecord(t *testing.T) {
	r := auditd(t, `
  s1: {type: SYSCALL, exe|endswith: /useradd}
  s2: {type: ADD_USER}
  condition: 1 of s*
`)
	expect(t, r, true, exec(5, 1, 0, "/usr/sbin/useradd", "useradd", "eve"))
	expect(t, r, false, exec(5, 1, 0, "/bin/ls", "ls"), sysc("mknod"))
	if !strings.Contains(r.Partial, "ADD_USER") {
		t.Errorf("partial = %q", r.Partial)
	}
	for name, src := range map[string]string{
		"only unobservable": "  s: {type: TTY}\n  condition: s\n",
		"needs both":        "  a: {type: TTY}\n  b: {type: EXECVE, a0: x}\n  condition: a and b\n",
		"never together":    "  a: {type: PATH, name: /etc/x}\n  b: {type: EXECVE, a0: x}\n  condition: a and b\n",
		"local key":         "  s: {type: SYSCALL, key: my_key}\n  condition: s\n",
		"only execveat":     "  s: {type: SYSCALL, SYSCALL: execveat}\n  condition: s\n",
	} {
		if _, err := CompileSigma([]byte("title: t\nlogsource: {product: linux, service: auditd}\ndetection:\n"+src), SigmaOptions{}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestAuditdImpliedExecve(t *testing.T) {
	r := auditd(t, `
  s1: {a1|startswith: --cpu-priority}
  s2: {a5|startswith: --cpu-priority}
  condition: 1 of s*
`)
	expect(t, r, true, exec(5, 1, 0, "/tmp/m", "m", "--cpu-priority=5"))
	expect(t, r, false, exec(5, 1, 0, "/tmp/m", "m", "x"), sysc("mknod"))
}

func TestAuditdExecve(t *testing.T) {
	r := auditd(t, `
  s: {type: SYSCALL, SYSCALL: [execve, execveat], euid: 33}
  condition: s
`)
	expect(t, r, true, exec(5, 1, 33, "/bin/sh", "sh"))
	expect(t, r, false, exec(5, 1, 0, "/bin/sh", "sh"))
	if len(r.syscalls) != 0 {
		t.Errorf("execve must not be watched as a syscall: %v", r.syscalls)
	}
}

func TestAuditdNametype(t *testing.T) {
	r := auditd(t, `
  path: {type: PATH, nametype: CREATE}
  name_1: {name|startswith: /etc/systemd/system/}
  condition: path and 1 of name_*
`)
	const unit = "/etc/systemd/system/x.service"
	expect(t, r, true, file("open", unit, "", 0o101), file("rename", "/tmp/x", unit, 0), file("symlink", unit, "/opt/x", 0))
	expect(t, r, false, file("open", unit, "", 0), file("open", unit, "", 1), file("unlink", unit, "", 0),
		file("open", "/etc/x", "", 0o101), file("symlink", "/tmp/x", unit, 0))
	if len(r.paths) != 1 || !r.paths[0].WriteOnly {
		t.Errorf("paths = %+v", r.paths)
	}
}

func TestAuditdConnectKey(t *testing.T) {
	r := auditd(t, `
  s: {type: SYSCALL, exe|endswith: /nc, key: network_connect_4}
  condition: s
`)
	conn := func(dst string, dir event.NetDir) event.Event {
		return &event.Net{Header: h(event.TypeNet, 5, 1, 0, "nc"), Dir: dir, Dst: netip.MustParseAddr(dst), DstPort: 80}
	}
	nc := exec(5, 1, 0, "/usr/bin/nc", "nc")
	if len(run(r, nc, conn("1.2.3.4", event.NetConnect))) != 1 {
		t.Error("IPv4 connect must match")
	}
	if len(run(r, nc, conn("2001:db8::1", event.NetConnect), conn("1.2.3.4", event.NetAccept))) != 0 {
		t.Error("IPv6 or inbound must not match")
	}
}

func TestSigmaHostnameAndLogonID(t *testing.T) {
	r := sigma(t, `
title: t
logsource: {product: linux, category: network_connection}
detection:
  s: {DestinationHostname|endswith: .localto.net}
  condition: s
`)
	if !r.UsesHostnames() {
		t.Error("UsesHostnames")
	}
	ev := &event.Net{Header: h(event.TypeNet, 5, 1, 0, "x"), Dir: event.NetConnect, Dst: netip.MustParseAddr("1.2.3.4"), DstPort: 443}
	names := map[string][]string{"1.2.3.4": {"cdn.test", "abc.localto.net"}}
	ctx := &detect.Ctx{Procs: proc.NewTable()}
	if r.OnEvent(ctx, ev) != nil {
		t.Error("no hostname source: must not match")
	}
	ctx = &detect.Ctx{Procs: proc.NewTable(), Hostnames: func(a netip.Addr) []string { return names[a.String()] }}
	if f := r.OnEvent(ctx, ev); f == nil || !strings.Contains(f.Message, "abc.localto.net") {
		t.Errorf("finding = %+v", f)
	}

	r = sigma(t, `
title: t
logsource: {product: linux, category: process_creation}
detection:
  s: {LogonId: 0}
  condition: s
`)
	expect(t, r, true, exec(5, 1, 0, "/bin/sh", "sh"))
	expect(t, r, false, exec(5, 1, 1000, "/bin/sh", "sh"))
}
