package probe

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/event"
)

func encode(t testing.TB, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func setStr(dst []int8, s string) {
	for i := range len(s) {
		dst[i] = int8(s[i])
	}
}

func execRecord(t testing.TB) []byte {
	var e perchExecEvent
	e.Hdr.Type = uint32(event.TypeExec)
	e.Hdr.Pid, e.Hdr.Tid, e.Hdr.Ppid, e.Hdr.Uid, e.Hdr.Euid = 42, 42, 1, 1000, 0
	e.Hdr.TsNs = uint64(time.Second)
	setStr(e.Hdr.Comm[:], "bash")
	setStr(e.Filename[:], "/usr/bin/bash")
	args := "bash\x00-c\x00echo hi\x00"
	setStr(e.Args[:], args)
	e.ArgsLen = uint32(len(args))
	return encode(t, &e)
}

func TestDecode(t *testing.T) {
	p := &Probe{clock: clock{boot: time.Unix(1000, 0)}}

	ev, err := p.decode(execRecord(t))
	if err != nil {
		t.Fatal(err)
	}
	x, ok := ev.(*event.Exec)
	if !ok {
		t.Fatalf("got %T", ev)
	}
	if x.PID != 42 || x.PPID != 1 || x.UID != 1000 || x.EUID != 0 || x.Comm != "bash" ||
		x.Filename != "/usr/bin/bash" || x.Cmdline() != "bash -c echo hi" || !x.Time.Equal(time.Unix(1001, 0)) {
		t.Fatalf("bad exec decode: %+v", x)
	}

	var n perchNetEvent
	n.Hdr.Type = uint32(event.TypeNet)
	n.Hdr.Pid = 7
	n.Family, n.Protocol, n.Dir = unix.AF_INET, unix.IPPROTO_UDP, uint8(event.NetUDP)
	n.Sport, n.Dport = 5353, 53
	copy(n.Saddr[:], []byte{127, 0, 0, 1})
	copy(n.Daddr[:], []byte{10, 0, 0, 1})
	ev, err = p.decode(encode(t, &n))
	if err != nil {
		t.Fatal(err)
	}
	ne := ev.(*event.Net)
	if ne.Protocol != "udp" || ne.Dir != event.NetUDP || ne.Dst != netip.MustParseAddr("10.0.0.1") ||
		ne.DstPort != 53 || ne.Src != netip.MustParseAddr("127.0.0.1") || ne.SrcPort != 5353 {
		t.Fatalf("bad net decode: %+v", ne)
	}

	var s perchSyscallEvent
	s.Hdr.Type = uint32(event.TypeSyscall)
	s.Nr = 101
	s.Args[0] = 16
	s.Strs.Read = 1<<1 | 1<<3 // argument 0 could not be read
	setStr(s.Strs.Str[0][:], "x")
	setStr(s.Strs.Str[1][:], strings.Repeat("y", 127))
	ev, err = p.decode(encode(t, &s))
	if err != nil {
		t.Fatal(err)
	}
	if se := ev.(*event.Syscall); se.Name != "ptrace" || se.Args[0] != 16 || se.Str != "x" ||
		len(se.Strings) != 2 || se.Strings[1] != "x" || se.Strings[3] != strings.Repeat("y", 127)+"…" {
		t.Fatalf("bad syscall decode: %+v", se)
	}

	var f perchFileEvent
	f.Hdr.Type = uint32(event.TypeFile)
	f.Nr, f.Flags = 257, unix.O_WRONLY
	setStr(f.Path[:], "/etc/shadow")
	ev, err = p.decode(encode(t, &f))
	if err != nil {
		t.Fatal(err)
	}
	if fe := ev.(*event.File); fe.Syscall != "openat" || fe.Path != "/etc/shadow" || !fe.Write() {
		t.Fatalf("bad file decode: %+v", fe)
	}

	if _, err := p.decode(execRecord(t)[:100]); err == nil {
		t.Fatal("short record must fail")
	}
	if _, err := p.decode([]byte{99, 0, 0, 0}); err == nil {
		t.Fatal("unknown type must fail")
	}
}

func BenchmarkDecodeExec(b *testing.B) {
	p := &Probe{clock: newClock()}
	raw := execRecord(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.decode(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func TestHookProgramsExist(t *testing.T) {
	spec, err := loadPerch()
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{"lsm_check": true}
	for _, h := range hooks {
		for _, name := range append(h.fallback, h.lsm) {
			if name != "" && spec.Programs[name] == nil {
				t.Errorf("%s: no program %s", h.name, name)
			}
			used[name] = true
		}
	}
	for name := range spec.Programs {
		if (strings.HasPrefix(name, "lsm_") || strings.HasPrefix(name, "trace_")) && !used[name] {
			t.Errorf("program %s is never attached", name)
		}
	}
}

func TestInheritModes(t *testing.T) {
	m := map[string]uint8{"/a": 1, "/a/b": 2, "/a/b/c": 4, "/a/d": 2, "/b": 2}
	inheritModes(m)
	if m["/a"] != 1 || m["/a/b"] != 3 || m["/a/b/c"] != 7 || m["/a/d"] != 3 || m["/b"] != 2 {
		t.Error(m)
	}
}
