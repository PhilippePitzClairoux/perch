package syscalls

import (
	"fmt"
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
// name:format. Formats: d int, l long, x flags, o mode, p pointer, a directory
// fd, f fd of the file named by the first string, s/t first/second string.
var signatures = map[string]string{
	"open":              "pathname:s flags:x mode:o",
	"openat":            "dirfd:a pathname:s flags:x mode:o",
	"openat2":           "dirfd:a pathname:s how:p size:l",
	"creat":             "pathname:s mode:o",
	"truncate":          "path:s length:l",
	"unlink":            "pathname:s",
	"unlinkat":          "dirfd:a pathname:s flags:x",
	"rename":            "oldpath:s newpath:t",
	"renameat":          "olddirfd:a oldpath:s newdirfd:a newpath:t",
	"renameat2":         "olddirfd:a oldpath:s newdirfd:a newpath:t flags:x",
	"chmod":             "pathname:s mode:o",
	"fchmodat":          "dirfd:a pathname:s mode:o",
	"fchmodat2":         "dirfd:a pathname:s mode:o flags:x",
	"chown":             "pathname:s owner:d group:d",
	"lchown":            "pathname:s owner:d group:d",
	"fchownat":          "dirfd:a pathname:s owner:d group:d flags:x",
	"utime":             "filename:s times:p",
	"utimes":            "filename:s times:p",
	"utimensat":         "dirfd:a pathname:s times:p flags:x",
	"futimesat":         "dirfd:a pathname:s times:p",
	"link":              "oldpath:s newpath:t",
	"linkat":            "olddirfd:a oldpath:s newdirfd:a newpath:t flags:x",
	"symlink":           "target:t linkpath:s",
	"symlinkat":         "target:t newdirfd:a linkpath:s",
	"mknod":             "pathname:s mode:o dev:x",
	"mknodat":           "dirfd:a pathname:s mode:o dev:x",
	"ptrace":            "request:d pid:d addr:p data:p",
	"init_module":       "module_image:p len:l param_values:p",
	"finit_module":      "fd:f param_values:p flags:x",
	"delete_module":     "name:s flags:x",
	"memfd_create":      "name:s flags:x",
	"setuid":            "uid:d",
	"setgid":            "gid:d",
	"setreuid":          "ruid:d euid:d",
	"setregid":          "rgid:d egid:d",
	"setresuid":         "ruid:d euid:d suid:d",
	"setresgid":         "rgid:d egid:d sgid:d",
	"bpf":               "cmd:d attr:p size:d",
	"mount":             "source:p target:p filesystemtype:p mountflags:x data:p",
	"umount2":           "target:p flags:x",
	"move_mount":        "from_dirfd:a from_pathname:p to_dirfd:a to_pathname:p flags:x",
	"chroot":            "path:p",
	"pivot_root":        "new_root:p put_old:p",
	"unshare":           "flags:x",
	"setns":             "fd:d nstype:x",
	"kexec_load":        "entry:p nr_segments:l segments:p flags:x",
	"kexec_file_load":   "kernel_fd:d initrd_fd:d cmdline_len:l cmdline:p flags:x",
	"process_vm_readv":  "pid:d local_iov:p liovcnt:l remote_iov:p riovcnt:l flags:x",
	"process_vm_writev": "pid:d local_iov:p liovcnt:l remote_iov:p riovcnt:l flags:x",
	"kill":              "pid:d sig:d",
	"tkill":             "tid:d sig:d",
	"tgkill":            "tgid:d tid:d sig:d",
	"pidfd_open":        "pid:d flags:x",
	"userfaultfd":       "flags:x",
	"io_uring_setup":    "entries:d params:p",
}

// Describe formats a call. s and t are the strings that were captured from
// its arguments, if any.
func Describe(nr uint64, args [6]uint64, s, t string, ret *int64) *Call {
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
		c.Args = append(c.Args, Arg{name, formatArg(format, args[i], s, t)})
	}
	return c
}

func formatArg(format string, v uint64, s, t string) string {
	switch format {
	case "d":
		return fmt.Sprint(int32(v))
	case "l":
		return fmt.Sprint(int64(v))
	case "o":
		return fmt.Sprintf("%#o", uint32(v))
	case "a":
		if int32(v) == unix.AT_FDCWD {
			return "AT_FDCWD"
		}
		return fmt.Sprint(int32(v))
	case "f":
		if s != "" {
			return fmt.Sprintf("%d <%s>", int32(v), s)
		}
		return fmt.Sprint(int32(v))
	case "s", "t":
		if format == "t" {
			s = t
		}
		if s != "" {
			return fmt.Sprintf("%q", s)
		}
	case "p":
		if v == 0 {
			return "NULL"
		}
	}
	return fmt.Sprintf("%#x", v)
}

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
