package syscalls

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Call describes one system call the way strace would.
type Call struct {
	Nr   uint64 `json:"nr"`
	Name string `json:"name"`
	Args []Arg  `json:"args"`
	// Ret is the raw return value (-errno on failure), nil if not known.
	Ret    *int64 `json:"ret,omitempty"`
	Status string `json:"status"`
}

// Arg is one argument, formatted for display.
type Arg struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// signatures lists the arguments of the syscalls perch reports, as
// name:format. Formats: d int, l long, x hex, o mode, m mode with file type,
// v device, p pointer, a directory fd, f fd whose file name is captured (first
// argument only), s string, t the string perch calls the second path, u user
// or group ID, U the same where -1 means unchanged, h struct open_how, or the
// name of a set in flagSets or enums.
//
// The kernel sensor copies the strings of watched syscalls by this table, at
// most four per call.
var signatures = map[string]string{
	"open":              "pathname:s flags:open mode:o",
	"openat":            "dirfd:a pathname:s flags:open mode:o",
	"openat2":           "dirfd:a pathname:s how:h size:l",
	"creat":             "pathname:s mode:o",
	"truncate":          "path:s length:l",
	"unlink":            "pathname:s",
	"unlinkat":          "dirfd:a pathname:s flags:unlinkat",
	"rename":            "oldpath:s newpath:t",
	"renameat":          "olddirfd:a oldpath:s newdirfd:a newpath:t",
	"renameat2":         "olddirfd:a oldpath:s newdirfd:a newpath:t flags:rename",
	"chmod":             "pathname:s mode:o",
	"fchmodat":          "dirfd:a pathname:s mode:o",
	"fchmodat2":         "dirfd:a pathname:s mode:o flags:at",
	"chown":             "pathname:s owner:U group:U",
	"lchown":            "pathname:s owner:U group:U",
	"fchownat":          "dirfd:a pathname:s owner:U group:U flags:at",
	"utime":             "filename:s times:p",
	"utimes":            "filename:s times:p",
	"utimensat":         "dirfd:a pathname:s times:p flags:at",
	"futimesat":         "dirfd:a pathname:s times:p",
	"link":              "oldpath:s newpath:t",
	"linkat":            "olddirfd:a oldpath:s newdirfd:a newpath:t flags:at",
	"symlink":           "target:t linkpath:s",
	"symlinkat":         "target:t newdirfd:a linkpath:s",
	"mknod":             "pathname:s mode:m dev:v",
	"mknodat":           "dirfd:a pathname:s mode:m dev:v",
	"mkdir":             "pathname:s mode:o",
	"mkdirat":           "dirfd:a pathname:s mode:o",
	"rmdir":             "pathname:s",
	"chdir":             "path:s",
	"access":            "pathname:s mode:o",
	"readlink":          "pathname:s buf:p bufsiz:l",
	"execve":            "pathname:s argv:p envp:p",
	"execveat":          "dirfd:a pathname:s argv:p envp:p flags:at",
	"setxattr":          "path:s name:p value:p size:l flags:x",
	"lsetxattr":         "path:s name:p value:p size:l flags:x",
	"removexattr":       "path:s name:p",
	"lremovexattr":      "path:s name:p",
	"io_uring_enter":    "fd:d to_submit:d min_complete:d flags:x sig:p argsz:l",
	"ptrace":            "request:ptrace pid:d addr:p data:p",
	"init_module":       "module_image:p len:l param_values:s",
	"finit_module":      "fd:f param_values:s flags:module",
	"delete_module":     "name:s flags:delete_module",
	"memfd_create":      "name:s flags:memfd",
	"setuid":            "uid:u",
	"setgid":            "gid:u",
	"setreuid":          "ruid:U euid:U",
	"setregid":          "rgid:U egid:U",
	"setresuid":         "ruid:U euid:U suid:U",
	"setresgid":         "rgid:U egid:U sgid:U",
	"bpf":               "cmd:bpf attr:p size:d",
	"mount":             "source:s target:s filesystemtype:s mountflags:mount data:s",
	"umount2":           "target:s flags:umount",
	"move_mount":        "from_dirfd:a from_pathname:s to_dirfd:a to_pathname:s flags:move_mount",
	"chroot":            "path:s",
	"pivot_root":        "new_root:s put_old:s",
	"unshare":           "flags:clone",
	"setns":             "fd:d nstype:clone",
	"kexec_load":        "entry:p nr_segments:l segments:p flags:kexec",
	"kexec_file_load":   "kernel_fd:f initrd_fd:d cmdline_len:l cmdline:s flags:kexec_file",
	"process_vm_readv":  "pid:d local_iov:p liovcnt:l remote_iov:p riovcnt:l flags:x",
	"process_vm_writev": "pid:d local_iov:p liovcnt:l remote_iov:p riovcnt:l flags:x",
	"kill":              "pid:d sig:signal",
	"tkill":             "tid:d sig:signal",
	"tgkill":            "tgid:d tid:d sig:signal",
	"pidfd_open":        "pid:d flags:pidfd",
	"userfaultfd":       "flags:userfaultfd",
	"io_uring_setup":    "entries:d params:p",
	"personality":       "persona:x",
	"sysinfo":           "info:p",
	"syslog":            "type:d bufp:p len:d",
	"sethostname":       "name:p len:l",
	"swapon":            "path:s swapflags:x",
	"swapoff":           "path:s",
	"acct":              "filename:s",
}

type flag struct {
	bits uint64
	name string
}

// flagSets names the bits of flag arguments. A flag that contains another
// comes before it.
var flagSets = map[string][]flag{
	"open": {
		{unix.O_TMPFILE, "O_TMPFILE"}, {unix.O_SYNC, "O_SYNC"},
		{unix.O_WRONLY, "O_WRONLY"}, {unix.O_RDWR, "O_RDWR"}, {unix.O_CREAT, "O_CREAT"}, {unix.O_EXCL, "O_EXCL"},
		{unix.O_NOCTTY, "O_NOCTTY"}, {unix.O_TRUNC, "O_TRUNC"}, {unix.O_APPEND, "O_APPEND"}, {unix.O_NONBLOCK, "O_NONBLOCK"},
		{unix.O_DSYNC, "O_DSYNC"}, {unix.O_ASYNC, "O_ASYNC"}, {unix.O_DIRECT, "O_DIRECT"}, {0x8000, "O_LARGEFILE"},
		{unix.O_DIRECTORY, "O_DIRECTORY"}, {unix.O_NOFOLLOW, "O_NOFOLLOW"}, {unix.O_NOATIME, "O_NOATIME"},
		{unix.O_CLOEXEC, "O_CLOEXEC"}, {unix.O_PATH, "O_PATH"},
	},
	"at": {
		{unix.AT_SYMLINK_NOFOLLOW, "AT_SYMLINK_NOFOLLOW"}, {unix.AT_SYMLINK_FOLLOW, "AT_SYMLINK_FOLLOW"},
		{unix.AT_EMPTY_PATH, "AT_EMPTY_PATH"},
	},
	"unlinkat": {{unix.AT_REMOVEDIR, "AT_REMOVEDIR"}},
	"rename": {
		{unix.RENAME_NOREPLACE, "RENAME_NOREPLACE"}, {unix.RENAME_EXCHANGE, "RENAME_EXCHANGE"}, {unix.RENAME_WHITEOUT, "RENAME_WHITEOUT"},
	},
	"module": {
		{unix.MODULE_INIT_IGNORE_MODVERSIONS, "MODULE_INIT_IGNORE_MODVERSIONS"},
		{unix.MODULE_INIT_IGNORE_VERMAGIC, "MODULE_INIT_IGNORE_VERMAGIC"},
		{unix.MODULE_INIT_COMPRESSED_FILE, "MODULE_INIT_COMPRESSED_FILE"},
	},
	"memfd": {
		{unix.MFD_CLOEXEC, "MFD_CLOEXEC"}, {unix.MFD_ALLOW_SEALING, "MFD_ALLOW_SEALING"}, {unix.MFD_HUGETLB, "MFD_HUGETLB"},
		{unix.MFD_NOEXEC_SEAL, "MFD_NOEXEC_SEAL"}, {unix.MFD_EXEC, "MFD_EXEC"},
	},
	"mount": {
		{unix.MS_RDONLY, "MS_RDONLY"}, {unix.MS_NOSUID, "MS_NOSUID"}, {unix.MS_NODEV, "MS_NODEV"}, {unix.MS_NOEXEC, "MS_NOEXEC"},
		{unix.MS_SYNCHRONOUS, "MS_SYNCHRONOUS"}, {unix.MS_REMOUNT, "MS_REMOUNT"}, {unix.MS_MANDLOCK, "MS_MANDLOCK"},
		{unix.MS_DIRSYNC, "MS_DIRSYNC"}, {unix.MS_NOSYMFOLLOW, "MS_NOSYMFOLLOW"}, {unix.MS_NOATIME, "MS_NOATIME"},
		{unix.MS_NODIRATIME, "MS_NODIRATIME"}, {unix.MS_BIND, "MS_BIND"}, {unix.MS_MOVE, "MS_MOVE"}, {unix.MS_REC, "MS_REC"},
		{unix.MS_SILENT, "MS_SILENT"}, {unix.MS_POSIXACL, "MS_POSIXACL"}, {unix.MS_UNBINDABLE, "MS_UNBINDABLE"},
		{unix.MS_PRIVATE, "MS_PRIVATE"}, {unix.MS_SLAVE, "MS_SLAVE"}, {unix.MS_SHARED, "MS_SHARED"},
		{unix.MS_RELATIME, "MS_RELATIME"}, {unix.MS_STRICTATIME, "MS_STRICTATIME"}, {unix.MS_LAZYTIME, "MS_LAZYTIME"},
	},
	"umount": {
		{unix.MNT_FORCE, "MNT_FORCE"}, {unix.MNT_DETACH, "MNT_DETACH"}, {unix.MNT_EXPIRE, "MNT_EXPIRE"},
		{unix.UMOUNT_NOFOLLOW, "UMOUNT_NOFOLLOW"},
	},
	"move_mount": {
		{unix.MOVE_MOUNT_F_SYMLINKS, "MOVE_MOUNT_F_SYMLINKS"}, {unix.MOVE_MOUNT_F_AUTOMOUNTS, "MOVE_MOUNT_F_AUTOMOUNTS"},
		{unix.MOVE_MOUNT_F_EMPTY_PATH, "MOVE_MOUNT_F_EMPTY_PATH"}, {unix.MOVE_MOUNT_T_SYMLINKS, "MOVE_MOUNT_T_SYMLINKS"},
		{unix.MOVE_MOUNT_T_AUTOMOUNTS, "MOVE_MOUNT_T_AUTOMOUNTS"}, {unix.MOVE_MOUNT_T_EMPTY_PATH, "MOVE_MOUNT_T_EMPTY_PATH"},
		{unix.MOVE_MOUNT_SET_GROUP, "MOVE_MOUNT_SET_GROUP"},
	},
	"clone": {
		{unix.CLONE_NEWTIME, "CLONE_NEWTIME"}, {unix.CLONE_VM, "CLONE_VM"}, {unix.CLONE_FS, "CLONE_FS"},
		{unix.CLONE_FILES, "CLONE_FILES"}, {unix.CLONE_SIGHAND, "CLONE_SIGHAND"}, {unix.CLONE_THREAD, "CLONE_THREAD"},
		{unix.CLONE_NEWNS, "CLONE_NEWNS"}, {unix.CLONE_SYSVSEM, "CLONE_SYSVSEM"}, {unix.CLONE_NEWCGROUP, "CLONE_NEWCGROUP"},
		{unix.CLONE_NEWUTS, "CLONE_NEWUTS"}, {unix.CLONE_NEWIPC, "CLONE_NEWIPC"}, {unix.CLONE_NEWUSER, "CLONE_NEWUSER"},
		{unix.CLONE_NEWPID, "CLONE_NEWPID"}, {unix.CLONE_NEWNET, "CLONE_NEWNET"},
	},
	"kexec": {{unix.KEXEC_ON_CRASH, "KEXEC_ON_CRASH"}, {unix.KEXEC_PRESERVE_CONTEXT, "KEXEC_PRESERVE_CONTEXT"}},
	"kexec_file": {
		{unix.KEXEC_FILE_UNLOAD, "KEXEC_FILE_UNLOAD"}, {unix.KEXEC_FILE_ON_CRASH, "KEXEC_FILE_ON_CRASH"},
		{unix.KEXEC_FILE_NO_INITRAMFS, "KEXEC_FILE_NO_INITRAMFS"}, {unix.KEXEC_FILE_DEBUG, "KEXEC_FILE_DEBUG"},
	},
	"delete_module": {{unix.O_NONBLOCK, "O_NONBLOCK"}, {unix.O_TRUNC, "O_TRUNC"}},
	"pidfd":         {{unix.O_NONBLOCK, "PIDFD_NONBLOCK"}, {unix.O_EXCL, "PIDFD_THREAD"}},
	"userfaultfd":   {{1, "UFFD_USER_MODE_ONLY"}, {unix.O_NONBLOCK, "O_NONBLOCK"}, {unix.O_CLOEXEC, "O_CLOEXEC"}},
}

// enums names the values of arguments that take one of a list.
var enums = map[string]map[uint32]string{
	"signal": signalNames(),
	"ptrace": {
		unix.PTRACE_TRACEME: "PTRACE_TRACEME", unix.PTRACE_PEEKTEXT: "PTRACE_PEEKTEXT", unix.PTRACE_PEEKDATA: "PTRACE_PEEKDATA",
		unix.PTRACE_PEEKUSR: "PTRACE_PEEKUSER", unix.PTRACE_POKETEXT: "PTRACE_POKETEXT", unix.PTRACE_POKEDATA: "PTRACE_POKEDATA",
		unix.PTRACE_POKEUSR: "PTRACE_POKEUSER", unix.PTRACE_CONT: "PTRACE_CONT", unix.PTRACE_KILL: "PTRACE_KILL",
		unix.PTRACE_SINGLESTEP: "PTRACE_SINGLESTEP", unix.PTRACE_GETREGS: "PTRACE_GETREGS", unix.PTRACE_SETREGS: "PTRACE_SETREGS",
		unix.PTRACE_GETFPREGS: "PTRACE_GETFPREGS", unix.PTRACE_SETFPREGS: "PTRACE_SETFPREGS", unix.PTRACE_ATTACH: "PTRACE_ATTACH",
		unix.PTRACE_DETACH: "PTRACE_DETACH", unix.PTRACE_SYSCALL: "PTRACE_SYSCALL", unix.PTRACE_ARCH_PRCTL: "PTRACE_ARCH_PRCTL",
		unix.PTRACE_SYSEMU: "PTRACE_SYSEMU", unix.PTRACE_SETOPTIONS: "PTRACE_SETOPTIONS", unix.PTRACE_GETEVENTMSG: "PTRACE_GETEVENTMSG",
		unix.PTRACE_GETSIGINFO: "PTRACE_GETSIGINFO", unix.PTRACE_SETSIGINFO: "PTRACE_SETSIGINFO",
		unix.PTRACE_GETREGSET: "PTRACE_GETREGSET", unix.PTRACE_SETREGSET: "PTRACE_SETREGSET", unix.PTRACE_SEIZE: "PTRACE_SEIZE",
		unix.PTRACE_INTERRUPT: "PTRACE_INTERRUPT", unix.PTRACE_LISTEN: "PTRACE_LISTEN", unix.PTRACE_PEEKSIGINFO: "PTRACE_PEEKSIGINFO",
		unix.PTRACE_GETSIGMASK: "PTRACE_GETSIGMASK", unix.PTRACE_SETSIGMASK: "PTRACE_SETSIGMASK",
		unix.PTRACE_SECCOMP_GET_FILTER: "PTRACE_SECCOMP_GET_FILTER", unix.PTRACE_GET_SYSCALL_INFO: "PTRACE_GET_SYSCALL_INFO",
	},
	"bpf": {
		unix.BPF_MAP_CREATE: "BPF_MAP_CREATE", unix.BPF_MAP_LOOKUP_ELEM: "BPF_MAP_LOOKUP_ELEM", unix.BPF_MAP_UPDATE_ELEM: "BPF_MAP_UPDATE_ELEM",
		unix.BPF_MAP_DELETE_ELEM: "BPF_MAP_DELETE_ELEM", unix.BPF_MAP_GET_NEXT_KEY: "BPF_MAP_GET_NEXT_KEY",
		unix.BPF_PROG_LOAD: "BPF_PROG_LOAD", unix.BPF_OBJ_PIN: "BPF_OBJ_PIN", unix.BPF_OBJ_GET: "BPF_OBJ_GET",
		unix.BPF_PROG_ATTACH: "BPF_PROG_ATTACH", unix.BPF_PROG_DETACH: "BPF_PROG_DETACH", unix.BPF_PROG_TEST_RUN: "BPF_PROG_TEST_RUN",
		unix.BPF_PROG_GET_NEXT_ID: "BPF_PROG_GET_NEXT_ID", unix.BPF_MAP_GET_NEXT_ID: "BPF_MAP_GET_NEXT_ID",
		unix.BPF_PROG_GET_FD_BY_ID: "BPF_PROG_GET_FD_BY_ID", unix.BPF_MAP_GET_FD_BY_ID: "BPF_MAP_GET_FD_BY_ID",
		unix.BPF_OBJ_GET_INFO_BY_FD: "BPF_OBJ_GET_INFO_BY_FD", unix.BPF_PROG_QUERY: "BPF_PROG_QUERY",
		unix.BPF_RAW_TRACEPOINT_OPEN: "BPF_RAW_TRACEPOINT_OPEN", unix.BPF_BTF_LOAD: "BPF_BTF_LOAD",
		unix.BPF_BTF_GET_FD_BY_ID: "BPF_BTF_GET_FD_BY_ID", unix.BPF_TASK_FD_QUERY: "BPF_TASK_FD_QUERY",
		unix.BPF_MAP_LOOKUP_AND_DELETE_ELEM: "BPF_MAP_LOOKUP_AND_DELETE_ELEM", unix.BPF_MAP_FREEZE: "BPF_MAP_FREEZE",
		unix.BPF_BTF_GET_NEXT_ID: "BPF_BTF_GET_NEXT_ID", unix.BPF_MAP_LOOKUP_BATCH: "BPF_MAP_LOOKUP_BATCH",
		unix.BPF_MAP_LOOKUP_AND_DELETE_BATCH: "BPF_MAP_LOOKUP_AND_DELETE_BATCH", unix.BPF_MAP_UPDATE_BATCH: "BPF_MAP_UPDATE_BATCH",
		unix.BPF_MAP_DELETE_BATCH: "BPF_MAP_DELETE_BATCH", unix.BPF_LINK_CREATE: "BPF_LINK_CREATE", unix.BPF_LINK_UPDATE: "BPF_LINK_UPDATE",
		unix.BPF_LINK_GET_FD_BY_ID: "BPF_LINK_GET_FD_BY_ID", unix.BPF_LINK_GET_NEXT_ID: "BPF_LINK_GET_NEXT_ID",
		unix.BPF_ENABLE_STATS: "BPF_ENABLE_STATS", unix.BPF_ITER_CREATE: "BPF_ITER_CREATE", unix.BPF_LINK_DETACH: "BPF_LINK_DETACH",
		unix.BPF_PROG_BIND_MAP: "BPF_PROG_BIND_MAP", 36: "BPF_TOKEN_CREATE",
	},
}

func signalNames() map[uint32]string {
	m := map[uint32]string{}
	for n := uint32(1); n < 32; n++ {
		if name := unix.SignalName(syscall.Signal(n)); name != "" {
			m[n] = name
		}
	}
	return m
}

// StringArgs returns which arguments of a syscall are strings (bit i for
// argument i), and whether its first is an fd whose file name is wanted.
func StringArgs(name string) (strs uint8, fd bool) {
	for i, f := range strings.Fields(signatures[name]) {
		switch _, format, _ := strings.Cut(f, ":"); format {
		case "s", "t":
			strs |= 1 << i
		case "f":
			fd = true
		}
	}
	return strs, fd
}

// Describe formats a call. strs are the strings that were captured from its
// arguments, by position.
func Describe(nr uint64, args [6]uint64, strs map[int]string, ret *int64) *Call {
	return describe(nr, args, strs, nil, ret)
}

// DescribeFile formats a call on one or two paths. flags are its open flags,
// which openat2 does not have among its arguments. resolved tells that the
// paths are not what the caller passed, but what the kernel made of it.
func DescribeFile(nr uint64, args [6]uint64, path, path2 string, flags int32, resolved bool, ret *int64) *Call {
	strs := map[int]string{}
	for i, f := range strings.Fields(signatures[Name(nr)]) {
		if strings.HasSuffix(f, ":s") && path != "" {
			strs[i] = path
		} else if strings.HasSuffix(f, ":t") && path2 != "" {
			strs[i] = path2
		}
	}
	c := describe(nr, args, strs, &flags, ret)
	if resolved {
		for i := range strs {
			c.Args[i].Value += " (resolved)"
		}
	}
	return c
}

func describe(nr uint64, args [6]uint64, strs map[int]string, how *int32, ret *int64) *Call {
	c := &Call{Nr: nr, Name: Name(nr), Ret: ret, Status: Status(ret)}
	sig, ok := signatures[c.Name]
	if !ok {
		// How many arguments it takes is not known: show every register.
		sig = "arg0:x arg1:x arg2:x arg3:x arg4:x arg5:x"
	}
	for i, f := range strings.Fields(sig) {
		name, format, _ := strings.Cut(f, ":")
		if name == "mode" && (c.Name == "open" || c.Name == "openat") && args[i-1]&(unix.O_CREAT|unix.O_TMPFILE&^unix.O_DIRECTORY) == 0 {
			break // not passed
		}
		v := formatArg(format, args[i])
		if s, ok := strs[i]; ok && format == "f" {
			v += " <" + s + ">"
		} else if ok {
			v = strconv.Quote(s)
		} else if format == "h" && how != nil && args[i] != 0 {
			v = "{flags=" + formatFlags("open", uint64(uint32(*how))) + "}"
		}
		c.Args = append(c.Args, Arg{name, v})
	}
	return c
}

func formatArg(format string, v uint64) string {
	switch format {
	case "d", "f":
		return fmt.Sprint(int32(v))
	case "l":
		return fmt.Sprint(int64(v))
	case "o":
		return fmt.Sprintf("%#o", uint32(v))
	case "m":
		types := map[uint32]string{unix.S_IFREG: "S_IFREG", unix.S_IFCHR: "S_IFCHR", unix.S_IFBLK: "S_IFBLK", unix.S_IFIFO: "S_IFIFO", unix.S_IFSOCK: "S_IFSOCK"}
		if t := types[uint32(v)&unix.S_IFMT]; t != "" {
			return fmt.Sprintf("%s|%#o", t, uint32(v)&^unix.S_IFMT)
		}
		return fmt.Sprintf("%#o", uint32(v))
	case "v":
		d := uint64(uint32(v))
		return fmt.Sprintf("%d:%d", unix.Major(d), unix.Minor(d))
	case "a":
		if int32(v) == unix.AT_FDCWD {
			return "AT_FDCWD"
		}
		return fmt.Sprint(int32(v))
	case "u", "U":
		// Other IDs are not named: a container has its own users.
		switch id := uint32(v); {
		case id == 0:
			return "0 (root)"
		case id == 1<<32-1 && format == "U":
			return "-1 (unchanged)"
		default:
			return fmt.Sprint(id)
		}
	case "x":
		return fmt.Sprintf("%#x", v)
	case "p", "s", "t", "h": // strings get here if they could not be read
		if v == 0 {
			return "NULL"
		}
		return fmt.Sprintf("%#x", v)
	}
	if names, ok := enums[format]; ok {
		if n := names[uint32(v)]; n != "" {
			return n
		}
		return fmt.Sprint(int32(v))
	}
	return formatFlags(format, v)
}

func formatFlags(set string, v uint64) string {
	if set != "mount" { // the others are ints
		v = uint64(uint32(v))
	}
	var out []string
	if set == "open" && v&unix.O_ACCMODE == 0 && v&unix.O_PATH == 0 {
		out = append(out, "O_RDONLY")
	}
	for _, f := range flagSets[set] {
		if v&f.bits == f.bits {
			out = append(out, f.name)
			v &^= f.bits
		}
	}
	if len(out) == 0 && v == 0 {
		return "0"
	}
	if v != 0 {
		out = append(out, fmt.Sprintf("%#x", v))
	}
	return strings.Join(out, "|")
}

var mountSecret = regexp.MustCompile(`(?i)\b(pass(?:word|wd)?2?)=(?:[^,]|,,)*`)

// RedactMountData hides the passwords that network file systems take as mount
// options.
func RedactMountData(s string) string { return mountSecret.ReplaceAllString(s, "$1=***") }

// Failed reports whether a return value is an error.
func Failed(ret int64) bool { return ret < 0 && ret >= -4095 }

// Status puts a return value in words.
func Status(ret *int64) string {
	switch {
	case ret == nil:
		return "result unknown"
	case !Failed(*ret):
		return "succeeded"
	case *ret <= -512 && *ret >= -516: // ERESTARTSYS and the like
		return "interrupted by a signal"
	}
	e := syscall.Errno(-*ret)
	if name := unix.ErrnoName(e); name != "" {
		return "failed: " + name + " (" + e.Error() + ")"
	}
	return fmt.Sprintf("failed: error %d", -*ret)
}

func (c *Call) String() string {
	args := make([]string, len(c.Args))
	for i, a := range c.Args {
		args[i] = a.Name + "=" + a.Value
	}
	s := fmt.Sprintf("%s(%s) [nr %d]", c.Name, strings.Join(args, ", "), c.Nr)
	if c.Ret != nil {
		s += fmt.Sprintf(" = %d", *c.Ret)
	}
	return s + ", " + c.Status
}

// BPF is what the attributes of a bpf() call say.
type BPF struct {
	Cmd  uint32 `json:"cmd"`
	Type uint32 `json:"type"`           // of the program or map
	Name string `json:"name,omitempty"` // of the program or map, or the path of a pin
}

var bpfProgTypes = []string{"unspec", "socket_filter", "kprobe", "sched_cls", "sched_act", "tracepoint", "xdp", "perf_event",
	"cgroup_skb", "cgroup_sock", "lwt_in", "lwt_out", "lwt_xmit", "sock_ops", "sk_skb", "cgroup_device", "sk_msg",
	"raw_tracepoint", "cgroup_sock_addr", "lwt_seg6local", "lirc_mode2", "sk_reuseport", "flow_dissector", "cgroup_sysctl",
	"raw_tracepoint_writable", "cgroup_sockopt", "tracing", "struct_ops", "ext", "lsm", "sk_lookup", "syscall", "netfilter"}

var bpfMapTypes = []string{"unspec", "hash", "array", "prog_array", "perf_event_array", "percpu_hash", "percpu_array",
	"stack_trace", "cgroup_array", "lru_hash", "lru_percpu_hash", "lpm_trie", "array_of_maps", "hash_of_maps", "devmap",
	"sockmap", "cpumap", "xskmap", "sockhash", "cgroup_storage", "reuseport_sockarray", "percpu_cgroup_storage", "queue",
	"stack", "sk_storage", "devmap_hash", "struct_ops", "ringbuf", "inode_storage", "task_storage", "bloom_filter",
	"user_ringbuf", "cgrp_storage", "arena"}

// TypeName names the type of the program or map, "" for other commands.
func (b *BPF) TypeName() string {
	var names []string
	switch b.Cmd {
	case unix.BPF_PROG_LOAD:
		names = bpfProgTypes
	case unix.BPF_MAP_CREATE:
		names = bpfMapTypes
	default:
		return ""
	}
	if int(b.Type) < len(names) {
		return names[b.Type]
	}
	return fmt.Sprint(b.Type)
}

func (b *BPF) String() string {
	switch b.Cmd {
	case unix.BPF_PROG_LOAD:
		return fmt.Sprintf("{prog_type=%s, prog_name=%q}", b.TypeName(), b.Name)
	case unix.BPF_MAP_CREATE:
		return fmt.Sprintf("{map_type=%s, map_name=%q}", b.TypeName(), b.Name)
	}
	return fmt.Sprintf("{pathname=%q}", b.Name)
}
