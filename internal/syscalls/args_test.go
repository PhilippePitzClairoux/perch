package syscalls

import (
	"strings"
	"testing"
)

func TestDescribe(t *testing.T) {
	ret := func(v int64) *int64 { return &v }
	at := uint64(0xffffff9c) // AT_FDCWD as an int
	for _, c := range []struct {
		name string
		args [6]uint64
		s, t string
		ret  *int64
		want string
	}{
		{"finit_module", [6]uint64{3, 0, 1, 99}, "/tmp/x.ko", "", ret(-8),
			"finit_module(fd=3 </tmp/x.ko>, param_values=NULL, flags=0x1) [nr 313] = -8, failed: ENOEXEC (exec format error)"},
		{"openat", [6]uint64{at, 0x1000, 0, 0xdead}, "/etc/shadow", "", ret(3),
			`openat(dirfd=AT_FDCWD, pathname="/etc/shadow", flags=0x0) [nr 257] = 3, succeeded`},
		{"openat", [6]uint64{at, 0x1000, 0x41, 0o600}, "/a", "", nil,
			`openat(dirfd=AT_FDCWD, pathname="/a", flags=0x41, mode=0600) [nr 257], result unknown`},
		{"symlink", [6]uint64{1, 2}, "/link", "/target", ret(0), `symlink(target="/target", linkpath="/link") [nr 88] = 0, succeeded`},
		{"ptrace", [6]uint64{16, 0xffffffff}, "", "", ret(-1),
			"ptrace(request=16, pid=-1, addr=NULL, data=NULL) [nr 101] = -1, failed: EPERM (operation not permitted)"},
		{"getpid", [6]uint64{}, "", "", ret(-512), "getpid(arg0=0x0, arg1=0x0, arg2=0x0, arg3=0x0, arg4=0x0, arg5=0x0) [nr 39] = -512, interrupted by a signal"},
	} {
		nr, _ := Number(c.name)
		if got := Describe(nr, c.args, c.s, c.t, c.ret).String(); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}

func TestSignatures(t *testing.T) {
	for name, sig := range signatures {
		if _, ok := Number(name); !ok {
			t.Errorf("no syscall %q", name)
		}
		if f := strings.Fields(sig); len(f) > 6 {
			t.Errorf("%s: %d arguments", name, len(f))
		}
	}
}
