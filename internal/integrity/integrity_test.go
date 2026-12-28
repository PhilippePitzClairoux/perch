package integrity

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

type sink struct{ got map[string]*detect.Finding }

func (s *sink) raise(m detect.Meta, f *detect.Finding) { s.got[m.ID] = f }

func TestFileTamperAndCanary(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "rules.yml")
	os.WriteFile(f, []byte("a"), 0o644)
	s := &sink{got: map[string]*detect.Finding{}}
	m := New(Config{Files: ExpandFiles([]string{dir}), Interval: time.Second}, s.raise)
	m.Baseline()
	m.Check()
	if s.got[MetaFileTamper.ID] != nil {
		t.Fatal("false positive")
	}
	os.WriteFile(f, []byte("b"), 0o644)
	m.Check()
	if s.got[MetaFileTamper.ID] == nil {
		t.Fatal("modification not detected")
	}

	// Canary: fired but never seen twice -> SENSOR_BLIND; seen -> reset.
	m.fireCanary()
	m.checkCanary()
	m.fireCanary()
	m.checkCanary()
	if s.got[MetaBlind.ID] == nil {
		t.Fatal("blind sensor not reported")
	}
	delete(s.got, MetaBlind.ID)
	m.fireCanary()
	ev := &event.Exec{Header: event.Header{Type: event.TypeExec, PID: 9, PPID: uint32(os.Getpid())},
		Filename: "/bin/true", Args: []string{"/bin/true", m.nonce + "-" + itoa(m.pending)}}
	if !m.FilterCanary(ev) {
		t.Fatal("canary not recognised")
	}
	m.checkCanary()
	if s.got[MetaBlind.ID] != nil || m.misses != 0 {
		t.Fatal("seen canary still counted as miss")
	}
	if m.FilterCanary(&event.Exec{Args: []string{"/bin/true", "perch-canary-forged-1"}}) {
		t.Fatal("forged canary accepted")
	}
}

// What is lost before the baseline, while perch starts, is not normal.
func TestDropsAtStartup(t *testing.T) {
	s := &sink{got: map[string]*detect.Finding{}}
	m := New(Config{Drops: func() uint64 { return 7 }}, s.raise)
	m.Baseline()
	m.checkDrops()
	if s.got[MetaDropped.ID] == nil {
		t.Fatal("events lost at startup not reported")
	}
}

// During a burst the canary is late, which is not blindness unless it lasts.
func TestCanaryBehind(t *testing.T) {
	s := &sink{got: map[string]*detect.Finding{}}
	behind := true
	m := New(Config{Behind: func() bool { return behind }}, s.raise)
	m.pending = 1
	for range 9 {
		m.checkCanary()
	}
	if s.got[MetaBlind.ID] != nil {
		t.Fatal("reported while perch was catching up")
	}
	m.checkCanary()
	if s.got[MetaBlind.ID] == nil {
		t.Fatal("not reported although perch never caught up")
	}
	delete(s.got, MetaBlind.ID)
	m.checkCanary()
	if s.got[MetaBlind.ID] != nil {
		t.Fatal("reported twice")
	}
	m.canarySeen.Store(1)
	m.checkCanary()
	behind, m.pending = false, 2
	m.checkCanary()
	m.checkCanary()
	if s.got[MetaBlind.ID] == nil {
		t.Fatal("not reported again after it had recovered")
	}
}

func itoa(n uint64) string { return fmtUint(n) }

func TestSelfProtectionRules(t *testing.T) {
	self := uint64(os.Getpid())
	e := detect.NewEngine(proc.NewTable(), detect.Options{Dedup: time.Minute, NoBuiltin: true,
		Extra: Rules([]string{"/usr/local/bin/perch", "/etc/perch/"})})
	h := func(t event.Type, comm string) event.Header {
		return event.Header{Type: t, PID: 4242, PPID: 1, Comm: comm, Time: time.Now()}
	}
	e.Handle(&event.Syscall{Header: h(event.TypeSyscall, "pkill"), Name: "kill", Args: [6]uint64{self, 9}})
	e.Handle(&event.Syscall{Header: h(event.TypeSyscall, "gdb"), Name: "ptrace", Args: [6]uint64{16, self}})
	e.Handle(&event.Syscall{Header: h(event.TypeSyscall, "bpftool"), Name: "bpf", Args: [6]uint64{34}})
	e.Handle(&event.File{Header: h(event.TypeFile, "sed"), Op: "rename", Path: "/tmp/x", Path2: "/etc/perch/rules.yml"})
	e.Handle(&event.Enforce{Header: h(event.TypeEnforce, "evil"), Action: event.DenyExec, Name: "/tmp/evil"})
	// Harmless: signal 0, other targets.
	e.Handle(&event.Syscall{Header: h(event.TypeSyscall, "ps"), Name: "kill", Args: [6]uint64{self, 0}})
	got := map[string]int{}
	for len(e.Alerts()) > 0 {
		got[(<-e.Alerts()).Rule.ID]++
	}
	for _, id := range []string{"SELF_SIGNAL", "SELF_TRACE", "BPF_OBJECT_TAMPERING", "SELF_FILE_TAMPERED", "ENFORCEMENT_DENIED"} {
		if got[id] != 1 {
			t.Errorf("%s: %d alerts (all: %v)", id, got[id], got)
		}
	}
}

func TestTaintNames(t *testing.T) {
	n := TaintNames(1<<12 | 1<<13)
	if len(n) != 2 || n[0] != "O out-of-tree module" {
		t.Errorf("%v", n)
	}
}

func fmtUint(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestCheckReseal(t *testing.T) {
	s := &sink{got: map[string]*detect.Finding{}}
	missing := 0
	m := New(Config{Reseal: func() int { return missing }}, s.raise)

	m.checkReseal()
	if s.got[MetaMapTamper.ID] != nil {
		t.Fatal("reseal fired with nothing missing")
	}
	missing = 3
	m.checkReseal()
	if s.got[MetaMapTamper.ID] == nil {
		t.Fatal("reseal did not fire when entries were restored")
	}
}

func TestCheckDrops(t *testing.T) {
	s := &sink{got: map[string]*detect.Finding{}}
	var drops uint64
	m := New(Config{Drops: func() uint64 { return drops }}, s.raise)
	m.lastDrops = drops // baseline

	m.checkDrops()
	if s.got[MetaDropped.ID] != nil {
		t.Fatal("drops fired without growth")
	}
	drops = 42
	m.checkDrops()
	if s.got[MetaDropped.ID] == nil {
		t.Fatal("drops did not fire after growth")
	}
	// A second check with no further growth must stay quiet.
	delete(s.got, MetaDropped.ID)
	m.checkDrops()
	if s.got[MetaDropped.ID] != nil {
		t.Fatal("drops re-fired without new growth")
	}
}

func TestDiffHooks(t *testing.T) {
	old := map[string]bool{"a func": true, "b func": true, "c func": true}
	cur := map[string]bool{"b func": true, "c func": true, "d func": true}
	added, removed := diffHooks(old, cur)
	if len(added) != 1 || added[0] != "d func" {
		t.Fatalf("added = %v, want [d func]", added)
	}
	if len(removed) != 1 || removed[0] != "a func" {
		t.Fatalf("removed = %v, want [a func]", removed)
	}
	// No change → nothing.
	a2, r2 := diffHooks(cur, cur)
	if len(a2) != 0 || len(r2) != 0 {
		t.Fatalf("identical sets should diff empty: +%v -%v", a2, r2)
	}
}

func TestRemovalChecked(t *testing.T) {
	if removalChecked("/sys/kernel/tracing/enabled_functions") {
		t.Fatal("enabled_functions removals should be ignored (too churny)")
	}
	if !removalChecked("/sys/kernel/tracing/kprobe_events") {
		t.Fatal("kprobe_events removals should be checked")
	}
}
