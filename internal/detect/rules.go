package detect

import (
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/syscalls"
)

// DefaultRules returns the built-in rule set. Rules with state are freshly
// allocated on each call.
func DefaultRules() []Rule {
	return []Rule{
		&reverseShellRule{},
		&shellOutboundRule{},
		&webShellRule{},
		&exposedShellRule{},
		&suspiciousCmdlineRule{},
		&tmpExecRule{},
		&filelessExecRule{},
		&privEscExecRule{},
		&rootWithoutExecRule{},
		&setuidAttemptRule{},
		&ptraceRule{},
		&kernelModuleRule{},
		&bpfLoadRule{},
		&credentialAccessRule{},
		&persistenceWriteRule{},
		&processMemoryRule{},
		&rawDeviceRule{},
		&rawSocketRule{},
		&containerSocketRule{},
		&usernsRule{},
		&masqueradeRule{},
		&renamedUtilityRule{},
		&bindShellRule{},
		&suspiciousPortRule{},
		newPortScanRule(),
		newBeaconRule(),
		newDiscoveryBurstRule(),
	}
}

// ------------------------------------------------------------------ sets

func set(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

var (
	shells = set("sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "busybox")

	interpreters = set("python", "python2", "python3", "perl", "ruby", "php", "lua", "node", "nodejs", "tclsh", "awk", "gawk")

	netTools = set("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "socat", "telnet")

	servers = set("nginx", "apache", "apache2", "httpd", "lighttpd", "caddy", "php-fpm", "php-cgi",
		"tomcat", "catalina", "java", "gunicorn", "uwsgi", "unicorn", "puma",
		"postgres", "mysqld", "mariadbd", "redis-server", "mongod", "memcached", "w3wp")

	debuggers = set("gdb", "lldb", "strace", "ltrace", "dlv", "perf", "rr", "valgrind", "crash", "gcore")

	setuidOK = set("sudo", "su", "pkexec", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount",
		"fusermount", "fusermount3", "ping", "unix_chkpwd", "ssh-keysign", "Xorg", "Xorg.wrap",
		"doas", "at", "crontab", "polkit-agent-helper-1", "dbus-daemon-launch-helper", "chage", "expiry",
		"newuidmap", "newgidmap", "sg", "run0", "systemd-run")

	credReaders = set("sshd", "sshd-session", "sudo", "su", "login", "passwd", "unix_chkpwd", "chage",
		"useradd", "usermod", "userdel", "groupadd", "chpasswd", "systemd", "systemd-logind",
		"systemd-userdbd", "polkitd", "gdm-session-wor", "lightdm", "cron", "crond", "pkexec",
		"doas", "run0", "vipw", "pwck", "grpck", "accounts-daemon", "sssd", "nscd", "ssh-keygen")

	pkgManagers = set("dpkg", "apt", "apt-get", "rpm", "dnf", "yum", "pacman", "apk", "zypper",
		"systemctl", "systemd", "crontab", "useradd", "usermod", "visudo", "vipw", "chpasswd",
		"passwd", "unattended-upgr", "packagekitd", "ssh-keygen", "sshd", "cloud-init", "chef-client",
		"puppet", "ansible", "salt-minion", "debconf", "ucf", "cp", "install")
)

// imageName normalises a name for set lookup: basename, strip version
// suffixes like python3.12 -> python3, php-fpm8.2 -> php-fpm.
func imageName(s string) string {
	s = filepath.Base(s)
	return strings.TrimRight(s, "0123456789.")
}

// IsInterpreter reports whether name, a path or a process name, is a shell or
// another program that runs scripts.
func IsInterpreter(name string) bool { return isShell(name) || isInterpreter(name) }

// IsShell reports whether name, a path or a process name, is a shell.
func IsShell(name string) bool { return isShell(name) }

func isShell(name string) bool { return shells[imageName(name)] }
func isInterpreter(name string) bool {
	return interpreters[imageName(name)] || interpreters[filepath.Base(name)]
}

func procName(p proc.Process) string {
	if p.Exe != "" {
		return imageName(p.Exe)
	}
	return imageName(p.Comm)
}

// ----------------------------------------------------- reverse shell (fd)

// reverseShellRule: a shell or interpreter whose stdin and stdout are both
// TCP/UDP sockets. This is the defining property of a classic reverse or
// bind shell and has very few legitimate causes.
type reverseShellRule struct{}

func (reverseShellRule) Meta() Meta {
	return Meta{ID: "REVERSE_SHELL", Name: "Shell with network socket as stdio", Severity: SevCritical,
		MITRE: []string{"T1059.004", "T1071"}}
}

func (reverseShellRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	name := imageName(e.Filename)
	if !shells[name] && !isInterpreter(e.Filename) && !netTools[name] {
		return nil
	}
	in, out := stdioSockets(e.PID)
	if in == nil || out == nil {
		return nil
	}
	return &Finding{
		Message: fmt.Sprintf("%s started with stdin/stdout connected to %s", name, in.Remote),
		Details: map[string]any{"stdin": in.String(), "stdout": out.String()},
	}
}

// shellOutboundRule: shells don't open TCP connections themselves except
// via bash's /dev/tcp pseudo-device, a staple of reverse shells. Also
// fires when a process that just made an outbound connection exec()s an
// interactive shell in the same pid (connect -> dup2 -> execve pattern).
type shellOutboundRule struct{}

func (shellOutboundRule) Meta() Meta {
	return Meta{ID: "SHELL_NETWORK", Name: "Shell making network connection", Severity: SevHigh,
		MITRE: []string{"T1059.004", "T1095"}}
}

func (shellOutboundRule) OnNet(c *Ctx, e *event.Net) *Finding {
	if e.Dir != event.NetConnect || e.Dst.IsLoopback() {
		return nil
	}
	if !isShell(e.Comm) {
		return nil
	}
	return &Finding{
		Message: fmt.Sprintf("shell %q connected to %s", e.Comm, netip.AddrPortFrom(e.Dst, e.DstPort)),
		Key:     fmt.Sprintf("%d|%s", e.PID, e.Dst),
	}
}

func (shellOutboundRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	if !isShell(e.Filename) || !c.PrevKnown || c.Prev.LastOutbound.IsZero() {
		return nil
	}
	if isShell(procName(c.Prev)) || e.Time.Sub(c.Prev.LastOutbound) > 10*time.Second {
		return nil
	}
	// Non-interactive "sh -c cmd" is common for helpers; reverse shells are
	// interactive (no -c, or -i).
	for _, a := range e.Args[1:] {
		if a == "-c" {
			return nil
		}
	}
	return &Finding{
		Message:  fmt.Sprintf("%s made an outbound connection and then exec'd interactive %s", procName(c.Prev), filepath.Base(e.Filename)),
		Severity: SevHigh,
	}
}

// ------------------------------------------------------------- web shell

type webShellRule struct{}

func (webShellRule) Meta() Meta {
	return Meta{ID: "SERVER_SPAWNED_SHELL", Name: "Server process spawned a shell", Severity: SevHigh,
		MITRE: []string{"T1505.003", "T1190"}}
}

func (webShellRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	if !isShell(e.Filename) && !netTools[imageName(e.Filename)] {
		return nil
	}
	parent, ok := c.Procs.Get(e.PPID)
	if !ok {
		return nil
	}
	pn := procName(parent)
	if !servers[pn] && !servers[imageName(parent.Comm)] && !c.inServer(parent) {
		return nil
	}
	return &Finding{Message: fmt.Sprintf("%s(%d) spawned %s: %s", pn, parent.PID, filepath.Base(e.Filename), e.Cmdline())}
}

// inServer reports whether p is a web application, or one of the workers that
// the application made of itself.
func (c *Ctx) inServer(p proc.Process) bool {
	if c.Server == nil {
		return false
	}
	for range 4 {
		if c.Server(p.PID) {
			return true
		}
		up, ok := c.Procs.Get(p.PPID)
		if !ok || up.Exe == "" || up.Exe != p.Exe || isShell(p.Exe) {
			return false
		}
		p = up
	}
	return false
}

// --------------------------------------------------- suspicious cmdlines

// cmdPattern is a suspicious command line regex. lits are substrings of
// which at least one must occur for re to match; they let the common benign
// case skip the regex entirely. Keep them in sync when editing re.
type cmdPattern struct {
	re   *regexp.Regexp
	lits []string
	desc string
	sev  Severity
}

func pat(re string, desc string, sev Severity, lits ...string) cmdPattern {
	return cmdPattern{re: regexp.MustCompile(re), lits: lits, desc: desc, sev: sev}
}

func (p *cmdPattern) match(cl string) bool {
	for _, l := range p.lits {
		if strings.Contains(cl, l) {
			return p.re.MatchString(cl)
		}
	}
	return false
}

var cmdPatterns = []cmdPattern{
	pat(`/dev/(tcp|udp)/[^/\s]+/\d+`, "bash /dev/tcp network redirection", SevCritical, "/dev/tcp/", "/dev/udp/"),
	pat(`\b(nc|ncat|netcat)\b.*\s-[a-z]*[ec]\s`, "netcat with -e/-c (command execution)", SevCritical, "nc", "netcat"),
	pat(`\bncat\b.*--(exec|sh-exec)`, "ncat --exec", SevCritical, "ncat"),
	pat(`\bsocat\b.*\b(exec|system):`, "socat exec", SevHigh, "socat"),
	pat(`mkfifo\b.*\b(nc|ncat|netcat|telnet)\b`, "mkfifo + netcat pipe shell", SevCritical, "mkfifo"),
	pat(`pty\.spawn\(`, "python pty.spawn shell upgrade", SevHigh, "pty.spawn("),
	pat(`socket\.socket\(.*(subprocess|os\.dup2|pty)`, "inline socket + subprocess (scripted reverse shell)", SevCritical, "socket.socket("),
	pat(`\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b`, "download piped to shell", SevHigh, "curl", "wget"),
	pat(`\b(curl|wget)\b[^|;]*\|\s*(python|perl|ruby|php)`, "download piped to interpreter", SevHigh, "curl", "wget"),
	pat(`base64\s+(-d|--decode)[^|]*\|\s*(ba|da|z)?sh\b`, "base64 decoded payload piped to shell", SevHigh, "base64"),
	pat(`\becho\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64\s+(-d|--decode)`, "inline base64 blob decode", SevMedium, "base64"),
	pat(`\b(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0)`, "shell history evasion", SevMedium, "history", "HISTFILE", "HISTSIZE"),
	pat(`(rm|shred|truncate)\b.*(\.bash_history|/var/log/(auth|secure|syslog|wtmp|btmp|lastlog))`, "log / history deletion", SevHigh, ".bash_history", "/var/log/"),
	pat(`\bjournalctl\b.*--vacuum`, "journal vacuum", SevMedium, "journalctl"),
	pat(`\biptables\b.*\s-F\b|\bufw\s+disable|\bsetenforce\s+0`, "firewall / SELinux disabled", SevHigh, "iptables", "ufw", "setenforce"),
	pat(`\bchmod\b\s+([ugoa]*\+s|[2467][0-7]{3})\s`, "setuid/setgid bit set", SevMedium, "chmod"),
	pat(`stratum\+(tcp|ssl)://|\bxmrig\b|--donate-level`, "cryptominer", SevHigh, "stratum+", "xmrig", "--donate-level"),
	pat(`\b(LD_PRELOAD|LD_LIBRARY_PATH)=/(tmp|dev/shm|var/tmp)/`, "library preload from temp dir", SevHigh, "LD_PRELOAD=", "LD_LIBRARY_PATH="),
	pat(`/etc/ld\.so\.preload`, "reference to /etc/ld.so.preload", SevHigh, "/etc/ld.so.preload"),
	pat(`\bcrontab\s+-r\b|\(crontab -l.*\)\s*\|\s*crontab`, "crontab manipulation", SevMedium, "crontab"),
	pat(`\bssh-keygen\b.*-f\s*/root/|>>\s*\S*authorized_keys`, "SSH key implant", SevHigh, "ssh-keygen", "authorized_keys"),
	pat(`\binsmod\b|\bmodprobe\b\s+(-f\s+)?/`, "loading kernel module from path", SevMedium, "insmod", "modprobe"),
	pat(`\bdocker\b.*run.*(--privileged|-v\s*/:/)|nsenter\b.*-t\s*1\b`, "container escape primitive", SevHigh, "docker", "nsenter"),
}

type suspiciousCmdlineRule struct{}

func (suspiciousCmdlineRule) Meta() Meta {
	return Meta{ID: "SUSPICIOUS_CMDLINE", Name: "Suspicious command line", Severity: SevMedium,
		MITRE: []string{"T1059"}}
}

func (suspiciousCmdlineRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	cl := e.Cmdline()
	var best *cmdPattern
	var hits []string
	for i := range cmdPatterns {
		p := &cmdPatterns[i]
		if p.match(cl) {
			hits = append(hits, p.desc)
			if best == nil || p.sev > best.sev {
				best = p
			}
		}
	}
	if best == nil {
		return nil
	}
	return &Finding{
		Message:  fmt.Sprintf("%s: %s", best.desc, truncate(cl, 200)),
		Severity: best.sev,
		Key:      fmt.Sprintf("%d|%s", e.PID, best.desc),
		Details:  map[string]any{"matches": hits},
	}
}

// --------------------------------------------------------- exec location

var tmpDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/dev/mqueue/"}

type tmpExecRule struct{}

func (tmpExecRule) Meta() Meta {
	return Meta{ID: "EXEC_FROM_TMP", Name: "Binary executed from world-writable directory", Severity: SevMedium,
		MITRE: []string{"T1059", "T1036.005"}}
}

func (tmpExecRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	for _, d := range tmpDirs {
		if strings.HasPrefix(e.Filename, d) {
			sev := SevMedium
			if d == "/dev/shm/" || d == "/dev/mqueue/" {
				sev = SevHigh
			}
			// Hidden file names in tmp are a strong signal.
			if strings.HasPrefix(filepath.Base(e.Filename), ".") {
				sev = SevHigh
			}
			return &Finding{Message: "executed " + e.Filename, Severity: sev, Key: e.Filename}
		}
	}
	return nil
}

type filelessExecRule struct{}

func (filelessExecRule) Meta() Meta {
	return Meta{ID: "FILELESS_EXEC", Name: "Fileless / in-memory execution", Severity: SevCritical,
		MITRE: []string{"T1620", "T1027.011"}}
}

func (filelessExecRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	// The new image as the kernel sees it. One readlink per exec.
	exe, deleted := proc.Image(e.PID)
	f := e.Filename
	if strings.HasPrefix(f, "/dev/fd/") || strings.HasPrefix(f, "memfd:") ||
		(strings.HasPrefix(f, "/proc/") && strings.Contains(f, "/fd/")) {
		if e.RuncInit {
			return nil
		}
		msg := "executed from file descriptor " + f
		if exe != "" {
			msg += " (" + exe + ")"
		}
		return &Finding{Message: msg, Deleted: deleted}
	}
	if strings.HasPrefix(exe, "/memfd:") {
		if c.PrevKnown && !c.Prev.MemfdAt.IsZero() && e.Time.Sub(c.Prev.MemfdAt) < time.Minute {
			return &Finding{Message: "memfd_create followed by exec of " + exe, Deleted: deleted}
		}
		return &Finding{Message: "process image is " + exe, Deleted: deleted}
	}
	if deleted {
		return &Finding{Message: "runs " + exe + ", which is not on disk any more", Deleted: true}
	}
	return nil
}

// -------------------------------------------------- privilege escalation

type privEscExecRule struct{}

func (privEscExecRule) Meta() Meta {
	return Meta{ID: "PRIVESC_EXEC", Name: "Unexpected root process from non-root parent", Severity: SevHigh,
		MITRE: []string{"T1548.001", "T1068"}}
}

func (privEscExecRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	if e.EUID != 0 || e.UID == 0 {
		return nil
	}
	// Real UID is non-root but effective is root: a setuid-root image.
	name := filepath.Base(e.Filename)
	if setuidOK[name] {
		return nil
	}
	sev := SevHigh
	if isShell(name) || isInterpreter(name) {
		sev = SevCritical // setuid shell / interpreter (e.g. a planted /tmp/.sh with +s)
	}
	return &Finding{
		Message:  fmt.Sprintf("uid %d executed %s with euid 0 (unexpected setuid binary)", e.UID, e.Filename),
		Severity: sev,
		Key:      e.Filename,
	}
}

// rootWithoutExecRule: a process that started unprivileged (real, effective
// and saved UID all non-zero) later shows euid 0 without executing a new
// image. Userspace can't do that; it indicates a kernel exploit
// (commit_creds(prepare_kernel_cred(0)) and friends).
type rootWithoutExecRule struct{}

func (rootWithoutExecRule) Meta() Meta {
	return Meta{ID: "PRIVESC_KERNEL", Name: "Credentials became root without exec", Severity: SevCritical,
		MITRE: []string{"T1068"}}
}

func (rootWithoutExecRule) OnEvent(c *Ctx, ev event.Event) *Finding {
	h := ev.Hdr()
	if h.EUID != 0 {
		return nil
	}
	var before proc.Process
	switch ev.(type) {
	case *event.Exec:
		return nil
	case *event.Fork:
		// Fork events carry the parent's creds; compare with the parent.
		p, ok := c.Procs.Get(h.PPID)
		if !ok {
			return nil
		}
		before = p
	default:
		if !c.PrevKnown {
			return nil
		}
		before = c.Prev
	}
	if before.UID == 0 || before.EUID == 0 || before.SUID == 0 {
		return nil
	}
	if before.FromProc && before.Exe == "" {
		return nil // incomplete info (kernel thread / unreadable)
	}
	return &Finding{Message: fmt.Sprintf("%s(%d) went from uid=%d/euid=%d/suid=%d to euid 0 without exec",
		procName(before), before.PID, before.UID, before.EUID, before.SUID)}
}

type setuidAttemptRule struct{}

func (setuidAttemptRule) Meta() Meta {
	return Meta{ID: "SETUID_ROOT_ATTEMPT", Name: "Non-root process tried to become root", Severity: SevMedium,
		MITRE: []string{"T1548"}}
}

func (setuidAttemptRule) OnSyscall(c *Ctx, e *event.Syscall) *Finding {
	// Root processes that temporarily dropped euid may legitimately regain it.
	if e.EUID == 0 || e.UID == 0 {
		return nil
	}
	if p, ok := c.Procs.Get(e.PID); ok && p.SUID == 0 {
		return nil
	}
	var zero bool
	switch e.Name {
	case "setuid", "setgid":
		zero = int32(e.Args[0]) == 0
	case "setreuid", "setregid":
		zero = int32(e.Args[0]) == 0 || int32(e.Args[1]) == 0
	case "setresuid", "setresgid":
		zero = int32(e.Args[0]) == 0 || int32(e.Args[1]) == 0 || int32(e.Args[2]) == 0
	default:
		return nil
	}
	if !zero {
		return nil
	}
	return &Finding{Message: fmt.Sprintf("%s(%d, ...) called with euid %d", e.Name, int32(e.Args[0]), e.EUID)}
}

// ------------------------------------------------------ process injection

const (
	ptracePokeText = 4
	ptracePokeData = 5
	ptracePokeUser = 6
	ptraceSetRegs  = 13
	ptraceAttach   = 16
	ptraceSeize    = 0x4206
)

type ptraceRule struct{}

func (ptraceRule) Meta() Meta {
	return Meta{ID: "PTRACE_INJECTION", Name: "ptrace attach / memory write", Severity: SevHigh,
		MITRE: []string{"T1055.008"}}
}

func (ptraceRule) OnSyscall(c *Ctx, e *event.Syscall) *Finding {
	if e.Name != "ptrace" {
		return nil
	}
	req := e.Args[0]
	var what string
	switch req {
	case ptraceAttach:
		what = "PTRACE_ATTACH"
	case ptraceSeize:
		what = "PTRACE_SEIZE"
	case ptracePokeText, ptracePokeData, ptracePokeUser:
		what = "PTRACE_POKE"
	case ptraceSetRegs:
		what = "PTRACE_SETREGS"
	default:
		return nil
	}
	target := uint32(e.Args[1])
	tname := "?"
	if t, ok := c.Procs.Get(target); ok {
		tname = procName(t)
	}
	sev := SevHigh
	if debuggers[imageName(e.Comm)] {
		sev = SevLow
	} else if tname == "sshd" || tname == "sshd-session" || tname == "sudo" || tname == "gpg-agent" || tname == "ssh-agent" {
		sev = SevCritical
	}
	return &Finding{
		Message:  fmt.Sprintf("%s on %s(%d)", what, tname, target),
		Severity: sev,
		Key:      fmt.Sprintf("%d|%d|%s", e.PID, target, what),
	}
}

// ---------------------------------------------------------- kernel / bpf

type kernelModuleRule struct{}

func (kernelModuleRule) Meta() Meta {
	return Meta{ID: "KERNEL_MODULE", Name: "Kernel module load/unload", Severity: SevHigh,
		MITRE: []string{"T1547.006", "T1014"}}
}

func (kernelModuleRule) OnSyscall(c *Ctx, e *event.Syscall) *Finding {
	switch e.Name {
	case "init_module", "finit_module":
		sev := SevHigh
		if n := imageName(e.Comm); n == "modprobe" || n == "systemd-udevd" || n == "kmod" {
			sev = SevLow
		}
		mod := e.ModuleName()
		if mod == "" {
			mod = "(name unknown)"
		}
		return &Finding{Message: fmt.Sprintf("%s called %s to load kernel module %s: %s", e.Comm, e.Name, mod, syscalls.Status(e.Ret)),
			Severity: sev, Key: fmt.Sprintf("%d|%s", e.PID, mod)}
	case "delete_module":
		return &Finding{Message: fmt.Sprintf("%s called delete_module to unload kernel module %s: %s", e.Comm, e.Str, syscalls.Status(e.Ret)),
			Severity: SevMedium, Key: fmt.Sprintf("%d|unload|%s", e.PID, e.Str)}
	}
	return nil
}

const bpfProgLoad = 5

var bpfLoaders = set("systemd", "bpftool", "cilium-agent", "tetragon", "falco", "bpftrace", "tracee",
	"containerd", "dockerd", "runc", "crun", "systemd-network", "systemd-resolve", "iproute2", "tc", "ip")

type bpfLoadRule struct{}

func (bpfLoadRule) Meta() Meta {
	return Meta{ID: "BPF_PROG_LOAD", Name: "eBPF program loaded", Severity: SevMedium,
		MITRE: []string{"T1014"}}
}

func (bpfLoadRule) OnSyscall(c *Ctx, e *event.Syscall) *Finding {
	if e.Name != "bpf" || e.Args[0] != bpfProgLoad {
		return nil
	}
	if bpfLoaders[imageName(e.Comm)] {
		return nil
	}
	if e.BPF == nil {
		return &Finding{Message: "BPF_PROG_LOAD by " + e.Comm}
	}
	return &Finding{Message: fmt.Sprintf("%s loaded eBPF program %q (%s): %s", e.Comm, e.BPF.Name, e.BPF.TypeName(), syscalls.Status(e.Ret)),
		Key: fmt.Sprintf("%d|%s", e.PID, e.BPF.TypeName())}
}

// ------------------------------------------------------------ file access

var credPrefixes = []string{"/etc/shadow", "/etc/gshadow", "/etc/security/opasswd", "/etc/ssh/ssh_host_"}

type credentialAccessRule struct{}

func (credentialAccessRule) Meta() Meta {
	return Meta{ID: "CREDENTIAL_ACCESS", Name: "Access to credential material", Severity: SevHigh,
		MITRE: []string{"T1003.008", "T1552.004"}}
}

func (credentialAccessRule) OnFile(c *Ctx, e *event.File) *Finding {
	comm := imageName(e.Comm)
	isCred := false
	for _, p := range credPrefixes {
		if strings.HasPrefix(e.Path, p) {
			isCred = true
			break
		}
	}
	// Private SSH keys in home directories (not .pub, not known_hosts/config).
	if strings.Contains(e.Path, "/.ssh/id_") && !strings.HasSuffix(e.Path, ".pub") {
		isCred = true
		if comm == "ssh" || comm == "ssh-add" || comm == "ssh-agent" || comm == "git" || comm == "scp" || comm == "sftp" {
			return nil
		}
	}
	if !isCred || credReaders[comm] {
		return nil
	}
	if strings.HasPrefix(e.Path, "/etc/ssh/ssh_host_") && strings.HasSuffix(e.Path, ".pub") {
		return nil
	}
	return &Finding{Message: fmt.Sprintf("%s opened %s", e.Comm, e.Path), Key: fmt.Sprintf("%d|%s", e.PID, e.Path)}
}

type persistenceWriteRule struct{}

func (persistenceWriteRule) Meta() Meta {
	return Meta{ID: "PERSISTENCE_WRITE", Name: "Write to persistence / auth configuration", Severity: SevHigh,
		MITRE: []string{"T1053.003", "T1543.002", "T1098.004", "T1574.006", "T1136"}}
}

// PersistencePrefixes are the locations PERSISTENCE_WRITE watches for
// modifications. "~/" entries are expanded to /root and every /home/*
// directory when the monitor starts.
var PersistencePrefixes = []string{
	"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ld.so.preload",
	"/etc/crontab", "/etc/cron.", "/var/spool/cron/", "/etc/systemd/system/", "/lib/systemd/system/",
	"/usr/lib/systemd/system/", "/etc/rc.local", "/etc/init.d/", "/etc/profile", "/etc/bash.bashrc",
	"/etc/pam.d/", "/etc/update-motd.d/", "/etc/ssh/sshd_config",
	"~/.bashrc", "~/.profile", "~/.bash_profile", "~/.zshrc", "~/.config/autostart/",
	"~/.config/systemd/user/", "~/.ssh/authorized_keys",
}

// persistencePath reports whether p is under a persistence location.
func persistencePath(p string) bool {
	if p == "" {
		return false
	}
	for _, pre := range PersistencePrefixes {
		if rest, ok := strings.CutPrefix(pre, "~/"); ok {
			if strings.HasPrefix(p, "/root/"+rest) || (strings.HasPrefix(p, "/home/") && strings.Contains(p, "/"+rest)) {
				return true
			}
			continue
		}
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// StartupFile reports whether what is in the file p can make programs start:
// all persistence locations but the lists of users and passwords.
func StartupFile(p string) bool {
	for _, list := range []string{"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"} {
		if strings.HasPrefix(p, list) {
			return false
		}
	}
	return persistencePath(p)
}

func (persistenceWriteRule) OnFile(c *Ctx, e *event.File) *Finding {
	if !e.Write() {
		return nil
	}
	// A rename or link into a persistence location is checked on its
	// destination: "write to /tmp, then mv into /etc/cron.d" is common.
	path := e.Path
	if !persistencePath(path) {
		if !persistencePath(e.Path2) || e.Op == "symlink" {
			return nil
		}
		path = e.Path2
	}
	comm := imageName(e.Comm)
	sev := SevHigh
	if strings.Contains(path, "/.ssh/") && !strings.Contains(path, "authorized_keys") {
		return nil // known_hosts etc.
	}
	switch {
	case path == "/etc/ld.so.preload":
		sev = SevCritical
	case strings.HasSuffix(path, "/authorized_keys") || strings.HasSuffix(path, "/authorized_keys2"):
		sev = SevHigh
	case strings.HasPrefix(path, "/etc/shadow") || strings.HasPrefix(path, "/etc/gshadow"):
		// handled by CREDENTIAL_ACCESS when unexpected; writes by passwd etc are fine
		if credReaders[comm] {
			return nil
		}
	default:
		if pkgManagers[comm] {
			return nil
		}
	}
	if pkgManagers[comm] && sev < SevCritical {
		sev = SevLow
	}
	verb := "opened " + path + " for writing"
	if e.Op != "open" {
		verb = e.Op + " " + e.Path
		if e.Path2 != "" {
			verb += " -> " + e.Path2
		}
	}
	return &Finding{Message: fmt.Sprintf("%s %s", e.Comm, verb), Severity: sev,
		Key: fmt.Sprintf("%d|%s", e.PID, path)}
}

// masqueradeRule: argv[0] claims to be a well-known daemon, but the image
// is something else (malware commonly renames itself "sshd" or "[kworker]").
type masqueradeRule struct{}

func (masqueradeRule) Meta() Meta {
	return Meta{ID: "MASQUERADE_ARGV0", Name: "argv[0] impersonates a system daemon", Severity: SevHigh,
		MITRE: []string{"T1036.004", "T1036.005"}}
}

var impersonated = set("sshd", "sshd-session", "systemd", "init", "cron", "crond", "atd", "dbus-daemon",
	"rsyslogd", "syslogd", "systemd-journald", "systemd-logind", "systemd-udevd", "nginx", "httpd",
	"apache2", "mysqld", "postgres", "containerd", "dockerd", "kubelet", "polkitd", "agetty", "getty",
	"udevd", "auditd", "irqbalance", "snapd", "NetworkManager", "chronyd", "ntpd")

// Impersonates reports whether argv0 claims to be a system daemon or a kernel
// thread although the image, a file name, is something else.
func Impersonates(argv0, image string) (claimed string, bad bool) {
	a0 := strings.TrimSuffix(strings.TrimPrefix(strings.Fields(argv0 + " x")[0], "-"), ":")
	claimed = filepath.Base(a0)
	kthread := strings.HasPrefix(argv0, "[") && strings.HasSuffix(argv0, "]")
	if kthread {
		claimed = argv0
	}
	if !impersonated[claimed] && !kthread {
		return claimed, false
	}
	// Daemons legitimately rewrite their argv[0] after re-exec
	// (sshd: "sshd: user [priv]"); those keep their own image.
	return claimed, imageName(image) != imageName(claimed) && !strings.HasPrefix(image, claimed) && !strings.HasPrefix(claimed, image)
}

func (masqueradeRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	if len(e.Args) == 0 {
		return nil
	}
	if _, bad := Impersonates(e.Args[0], filepath.Base(e.Filename)); !bad {
		return nil
	}
	return &Finding{Message: fmt.Sprintf("%s started with argv[0] %q", e.Filename, e.Args[0]), Key: e.Filename}
}

// ----------------------------------------------------------------- network

type bindShellRule struct{}

func (bindShellRule) Meta() Meta {
	return Meta{ID: "SUSPICIOUS_LISTENER", Name: "Shell / scripting tool listening on a port", Severity: SevMedium,
		MITRE: []string{"T1059", "T1571"}}
}

func (bindShellRule) OnNet(c *Ctx, e *event.Net) *Finding {
	if e.Dir != event.NetListen {
		return nil
	}
	n := imageName(e.Comm)
	switch {
	case shells[n]:
		return &Finding{Message: fmt.Sprintf("shell %s listening on port %d", e.Comm, e.SrcPort), Severity: SevCritical}
	case netTools[n]:
		return &Finding{Message: fmt.Sprintf("%s listening on port %d", e.Comm, e.SrcPort), Severity: SevHigh}
	case interpreters[n]:
		p, _ := c.Procs.Get(e.PID)
		if strings.Contains(p.Cmdline(), "http.server") || strings.Contains(p.Cmdline(), "SimpleHTTPServer") {
			return &Finding{Message: fmt.Sprintf("ad-hoc HTTP server on port %d", e.SrcPort), Severity: SevLow}
		}
		return nil
	}
	return nil
}

var badPorts = map[uint16]string{
	4444: "metasploit default", 4445: "metasploit", 1337: "leet", 31337: "back orifice / elite",
	5555: "common backdoor", 6666: "IRC / backdoor", 6667: "IRC C2", 6697: "IRC TLS C2",
	9001: "Tor ORPort", 9030: "Tor DirPort", 3333: "mining stratum", 14444: "mining stratum",
	45700: "mining stratum", 7777: "common backdoor", 12345: "netbus",
}

type suspiciousPortRule struct{}

func (suspiciousPortRule) Meta() Meta {
	return Meta{ID: "SUSPICIOUS_PORT", Name: "Connection to port associated with C2/mining", Severity: SevMedium,
		MITRE: []string{"T1571"}}
}

func (suspiciousPortRule) OnNet(c *Ctx, e *event.Net) *Finding {
	if e.Dir != event.NetConnect && e.Dir != event.NetUDP {
		return nil
	}
	if e.Dst.IsLoopback() {
		return nil
	}
	why, ok := badPorts[e.DstPort]
	if !ok {
		return nil
	}
	ap := netip.AddrPortFrom(e.Dst, e.DstPort)
	return &Finding{Message: fmt.Sprintf("%s connected to %s (%s)", e.Comm, ap, why), Key: fmt.Sprintf("%d|%s", e.PID, ap)}
}

// portScanRule: many distinct destinations in a short window.
type portScanRule struct {
	window    time.Duration
	threshold int
	state     map[uint32]*scanState
}

type scanState struct {
	start time.Time
	dsts  map[netip.AddrPort]struct{}
	fired bool
}

func newPortScanRule() *portScanRule {
	return &portScanRule{window: 10 * time.Second, threshold: 40, state: map[uint32]*scanState{}}
}

func (*portScanRule) Meta() Meta {
	return Meta{ID: "PORT_SCAN", Name: "Network scanning", Severity: SevMedium, MITRE: []string{"T1046"}}
}

func (r *portScanRule) OnNet(c *Ctx, e *event.Net) *Finding {
	if e.Dir != event.NetConnect {
		return nil
	}
	s := r.state[e.PID]
	if s == nil || e.Time.Sub(s.start) > r.window {
		s = &scanState{start: e.Time, dsts: map[netip.AddrPort]struct{}{}}
		r.state[e.PID] = s
	}
	s.dsts[netip.AddrPortFrom(e.Dst, e.DstPort)] = struct{}{}
	if s.fired || len(s.dsts) < r.threshold {
		return nil
	}
	s.fired = true
	hosts, ports := map[netip.Addr]bool{}, map[uint16]bool{}
	for d := range s.dsts {
		hosts[d.Addr()], ports[d.Port()] = true, true
	}
	return &Finding{
		Message: fmt.Sprintf("%d distinct destinations in %s (%d hosts, %d ports)", len(s.dsts), r.window, len(hosts), len(ports)),
		Details: map[string]any{"hosts": len(hosts), "ports": len(ports)},
	}
}

func (r *portScanRule) GC(now time.Time) {
	for pid, s := range r.state {
		if now.Sub(s.start) > 2*r.window {
			delete(r.state, pid)
		}
	}
}

// discoveryBurstRule: several distinct reconnaissance tools run under the
// same parent within a short window (typical of post-exploitation scripts
// and hands-on-keyboard attackers).
type discoveryBurstRule struct {
	window    time.Duration
	threshold int
	state     map[uint32]*burstState
}

type burstState struct {
	start time.Time
	tools map[string]bool
	fired bool
}

// reconTools maps tools that tell something about the system to the technique
// they are used for.
var reconTools = map[string]string{
	"whoami": "T1033", "id": "T1033", "w": "T1033", "who": "T1033", "last": "T1033", "users": "T1033",
	"uname": "T1082", "hostname": "T1082", "hostnamectl": "T1082", "lsb_release": "T1082", "lscpu": "T1082",
	"nproc": "T1082", "dmesg": "T1082", "env": "T1082", "printenv": "T1082", "uptime": "T1082", "free": "T1082",
	"ifconfig": "T1016", "ip": "T1016", "route": "T1016", "arp": "T1018", "netstat": "T1049", "ss": "T1049",
	"ps": "T1057", "pgrep": "T1057", "pstree": "T1057", "top": "T1057", "lsof": "T1057",
	"getent": "T1087.001", "groups": "T1069.001", "sudo": "T1069.001", "find": "T1083", "locate": "T1083",
	"crontab": "T1007", "systemctl": "T1007", "service": "T1007", "curl": "T1016.001", "wget": "T1016.001",
	"ping": "T1016.001", "lsmod": "T1652", "modinfo": "T1652", "lspci": "T1120", "lsusb": "T1120", "lshw": "T1120",
	"mount": "T1680", "df": "T1680", "lsblk": "T1680", "blkid": "T1680", "date": "T1124", "timedatectl": "T1124",
	"locale": "T1614.001", "localectl": "T1614.001", "dpkg": "T1518", "rpm": "T1518",
}

func newDiscoveryBurstRule() *discoveryBurstRule {
	return &discoveryBurstRule{window: 30 * time.Second, threshold: 6, state: map[uint32]*burstState{}}
}

func (*discoveryBurstRule) Meta() Meta {
	return Meta{ID: "DISCOVERY_BURST", Name: "Burst of reconnaissance commands", Severity: SevMedium,
		MITRE: slices.Compact(slices.Sorted(maps.Values(reconTools)))}
}

func (r *discoveryBurstRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	tool := filepath.Base(e.Filename)
	if reconTools[tool] == "" {
		return nil
	}
	// sudo -l counts, plain sudo usage doesn't.
	if tool == "sudo" && !(len(e.Args) > 1 && e.Args[1] == "-l") {
		return nil
	}
	s := r.state[e.PPID]
	if s == nil || e.Time.Sub(s.start) > r.window {
		s = &burstState{start: e.Time, tools: map[string]bool{}}
		r.state[e.PPID] = s
	}
	s.tools[tool] = true
	if s.fired || len(s.tools) < r.threshold {
		return nil
	}
	s.fired = true
	names := slices.Sorted(maps.Keys(s.tools))
	parent, _ := c.Procs.Get(e.PPID)
	var techniques []string
	for _, n := range names {
		techniques = append(techniques, reconTools[n])
	}
	slices.Sort(techniques)
	return &Finding{
		MITRE:   slices.Compact(techniques),
		Message: fmt.Sprintf("%d recon tools run by %s(%d) within %s: %s", len(names), procName(parent), e.PPID, r.window, strings.Join(names, ", ")),
		Key:     fmt.Sprint(e.PPID),
	}
}

func (r *discoveryBurstRule) GC(now time.Time) {
	for pid, s := range r.state {
		if now.Sub(s.start) > 2*r.window {
			delete(r.state, pid)
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
