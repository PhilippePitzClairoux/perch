package syscalls

import (
	"math/bits"
	"strings"
	"testing"
)

func TestDescribe(t *testing.T) {
	ret := func(v int64) *int64 { return &v }
	for _, c := range []struct {
		name string
		args [6]uint64
		strs map[int]string
		ret  *int64
		want string
	}{
		{"finit_module", [6]uint64{3, 0x10, 1, 99}, map[int]string{0: "/tmp/x.ko", 1: ""}, ret(-8),
			`finit_module(fd=3 </tmp/x.ko>, param_values="", flags=MODULE_INIT_IGNORE_MODVERSIONS) [nr 313] = -8, failed: ENOEXEC (exec format error)`},
		{"mount", [6]uint64{1, 2, 3, 0x40005006, 0}, map[int]string{0: "/a", 1: "/b\n"}, ret(0),
			`mount(source="/a", target="/b\n", filesystemtype=0x3, mountflags=MS_NOSUID|MS_NODEV|MS_BIND|MS_REC|0x40000000, data=NULL) [nr 165] = 0, succeeded`},
		{"umount2", [6]uint64{1, 2}, map[int]string{0: "/b"}, ret(0), `umount2(target="/b", flags=MNT_DETACH) [nr 166] = 0, succeeded`},
		{"setresuid", [6]uint64{0xffffffff, 0, 1000}, nil, ret(0), "setresuid(ruid=-1 (unchanged), euid=0 (root), suid=1000) [nr 117] = 0, succeeded"},
		{"unshare", [6]uint64{0x10020000}, nil, ret(0), "unshare(flags=CLONE_NEWNS|CLONE_NEWUSER) [nr 272] = 0, succeeded"},
		{"setns", [6]uint64{4, 0}, nil, ret(0), "setns(fd=4, nstype=0) [nr 308] = 0, succeeded"},
		{"kill", [6]uint64{12, 9}, nil, ret(0), "kill(pid=12, sig=SIGKILL) [nr 62] = 0, succeeded"},
		{"kill", [6]uint64{12, 0}, nil, ret(0), "kill(pid=12, sig=0) [nr 62] = 0, succeeded"},
		{"bpf", [6]uint64{5, 1, 148}, nil, ret(3), "bpf(cmd=BPF_PROG_LOAD, attr=0x1, size=148) [nr 321] = 3, succeeded"},
		{"ptrace", [6]uint64{16, 0xffffffff}, nil, ret(-1),
			"ptrace(request=PTRACE_ATTACH, pid=-1, addr=NULL, data=NULL) [nr 101] = -1, failed: EPERM (operation not permitted)"},
		{"getpid", [6]uint64{}, nil, ret(-512), "getpid(arg0=0x0, arg1=0x0, arg2=0x0, arg3=0x0, arg4=0x0, arg5=0x0) [nr 39] = -512, interrupted by a signal"},
	} {
		nr, _ := Number(c.name)
		if got := Describe(nr, c.args, c.strs, c.ret).String(); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}

func TestDescribeFile(t *testing.T) {
	at := uint64(0xffffff9c) // AT_FDCWD as an int
	for _, c := range []struct {
		name        string
		args        [6]uint64
		path, path2 string
		flags       int32
		want        string
	}{
		{"openat", [6]uint64{at, 0x1000, 0, 0xdead}, "/etc/shadow", "", 0, `openat(dirfd=AT_FDCWD, pathname="/etc/shadow", flags=O_RDONLY)`},
		{"openat", [6]uint64{at, 0x1000, 0x80241, 0o600}, "/a", "", 0x80241, `openat(dirfd=AT_FDCWD, pathname="/a", flags=O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, mode=0600)`},
		{"openat", [6]uint64{at, 0x1000, 0x410002, 0o600}, "/a", "", 0, `openat(dirfd=AT_FDCWD, pathname="/a", flags=O_TMPFILE|O_RDWR, mode=0600)`},
		{"openat2", [6]uint64{at, 0x1000, 0x2000, 24}, "/a", "", 2, `openat2(dirfd=AT_FDCWD, pathname="/a", how={flags=O_RDWR}, size=24)`},
		{"symlink", [6]uint64{1, 2}, "/link", "/target", 0, `symlink(target="/target", linkpath="/link")`},
		{"mknod", [6]uint64{1, 0o20600, 0x103}, "/dev/x", "", 0, `mknod(pathname="/dev/x", mode=S_IFCHR|0600, dev=1:3)`},
	} {
		nr, _ := Number(c.name)
		got := DescribeFile(nr, c.args, c.path, c.path2, c.flags, false, nil).String()
		if got, _, _ = strings.Cut(got, " [nr"); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}

func TestRedactMountData(t *testing.T) {
	in := "ip=10.0.0.1,username=bob,password=a,,b,pass=x,password2=y,vers=3"
	if got := RedactMountData(in); got != "ip=10.0.0.1,username=bob,password=***,pass=***,password2=***,vers=3" {
		t.Error(got)
	}
}

func TestSignatures(t *testing.T) {
	for name, sig := range signatures {
		if _, ok := Number(name); !ok {
			t.Errorf("no syscall %q", name)
		}
		f := strings.Fields(sig)
		if len(f) > 6 {
			t.Errorf("%s: %d arguments", name, len(f))
		}
		for i, a := range f {
			_, format, _ := strings.Cut(a, ":")
			if format == "f" && i != 0 {
				t.Errorf("%s: the sensor only names the first fd", name)
			}
			if len(format) > 1 && flagSets[format] == nil && enums[format] == nil {
				t.Errorf("%s: unknown format %q", name, format)
			}
		}
		strs, fd := StringArgs(name)
		if n := bits.OnesCount8(strs); n > 4 || n == 4 && fd {
			t.Errorf("%s: more strings than the sensor copies", name)
		}
	}
}
