package response

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/scan"
)

// startCopy starts a copy of sleep and returns its path and alert.
func startCopy(t *testing.T, rule string, sev detect.Severity) (string, detect.Alert, chan error) {
	t.Helper()
	src, err := os.Open("/bin/sleep")
	if err != nil {
		t.Skip(err)
	}
	defer src.Close()
	p := filepath.Join(t.TempDir(), "sleep")
	dst, _ := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o755)
	io.Copy(dst, src)
	dst.Close()
	c := exec.Command(p, "30")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- c.Wait() }()
	t.Cleanup(func() { c.Process.Kill() })
	time.Sleep(50 * time.Millisecond)
	return p, detect.Alert{Time: time.Now(), Rule: detect.Meta{ID: rule}, Severity: sev, PID: uint32(c.Process.Pid), Exe: p}, ended
}

// yes is a judge that needs a single alert.
func yes() *Judge {
	j := NewJudge(0, 0)
	j.base.Since = time.Now().Add(-time.Hour)
	return j
}

func TestOnAlert(t *testing.T) {
	inspect := func(state scan.PkgState) func(string) scan.Result {
		return func(p string) scan.Result {
			r := scan.Result{Path: p, Pkg: scan.PkgResult{State: state, Package: "coreutils"}}
			if f, err := os.Open(p); err == nil {
				defer f.Close()
				r.Key, _, _ = scan.KeyOf(f)
			}
			return r
		}
	}
	login := func(parent string, args ...string) func(*detect.Alert) {
		return func(a *detect.Alert) {
			a.Event = &event.Exec{Filename: "/bin/bash", Args: args}
			a.AncestryInfo = []detect.ProcInfo{{PID: a.PID}, {PID: 1, Exe: parent}}
		}
	}
	real, dry := Config{Kill: true, Quarantine: true}, Config{Preview: true}
	for name, c := range map[string]struct {
		cfg          Config
		judge        *Judge
		rule         string
		sev          detect.Severity
		state        scan.PkgState
		change       func(*detect.Alert)
		killed, gone bool
		kinds        string
	}{
		"any rule":           {real, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, nil, true, true, "kill,quarantine,"},
		"unpackaged":         {real, yes(), "RAW_SOCKET", detect.SevCritical, scan.PkgUnpackaged, nil, true, true, "kill,quarantine,"},
		"tampered with":      {real, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgModified, nil, true, true, "kill,quarantine,"},
		"genuine file":       {real, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgVerified, nil, true, false, "kill,spare,"},
		"below":              {real, yes(), "REVERSE_SHELL", detect.SevMedium, scan.PkgUnknown, nil, false, false, ""},
		"not enough":         {real, NewJudge(3, 0), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, nil, false, false, ""},
		"learning":           {real, NewJudge(0, time.Hour), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, nil, false, false, ""},
		"listed":             {real, NewJudge(3, time.Hour), "LISTED", detect.SevLow, scan.PkgUnknown, nil, true, false, "kill,"},
		"listed with name":   {real, NewJudge(3, time.Hour), "LISTED:X", detect.SevLow, scan.PkgUnknown, nil, true, false, "kill,"},
		"excluded":           {real, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, func(a *detect.Alert) { a.Excluded = true }, false, false, ""},
		"container":          {real, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, func(a *detect.Alert) { a.Container = &event.Containment{ID: "c"} }, true, false, "kill,"},
		"number reused":      {real, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, func(a *detect.Alert) { a.Time = a.Time.Add(-time.Minute) }, false, false, "kill,"},
		"started by perch":   {real, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, func(a *detect.Alert) { a.PPID = uint32(os.Getpid()) }, false, false, ""},
		"ssh login":          {real, yes(), "SSH_LOGIN", detect.SevHigh, scan.PkgUnknown, login("/usr/sbin/sshd", "-bash"), false, false, ""},
		"ssh login, session": {real, yes(), "SSH_LOGIN", detect.SevHigh, scan.PkgUnknown, login("/usr/lib/openssh/sshd-session", "bash", "-l"), false, false, ""},
		"ssh command":        {real, yes(), "SSH_LOGIN", detect.SevHigh, scan.PkgVerified, login("/usr/sbin/sshd", "bash", "-c", "evil"), true, false, "kill,spare,"},
		"imitated sshd":      {real, yes(), "SSH_LOGIN", detect.SevHigh, scan.PkgVerified, login("/tmp/sshd", "-bash"), true, false, "kill,spare,"},
		"preview":            {dry, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, nil, false, false, "would kill,would quarantine,"},
		"preview, genuine":   {dry, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgVerified, nil, false, false, "would kill,spare,"},
		"kill, preview":      {Config{Kill: true, Preview: true}, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, nil, true, false, "kill,would quarantine,"},
		"off":                {Config{}, yes(), "REVERSE_SHELL", detect.SevHigh, scan.PkgUnknown, nil, false, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c.cfg.Judge, c.cfg.KillRules, c.cfg.StateDir = c.judge, []string{"listed"}, t.TempDir()
			r, err := New(c.cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.SetInspect(inspect(c.state))
			path, a, ended := startCopy(t, c.rule, c.sev)
			if c.change != nil {
				c.change(&a)
			}
			acts, file := r.OnAlert(a)
			if file != nil {
				acts = append(acts, file()...)
			}
			kinds := ""
			for _, x := range acts {
				kinds += x.Kind + ","
				if b := x.Because; b == nil || len(b.PIDs) != 1 || b.PIDs[0] != a.PID || !b.Since.Equal(a.Time) || len(b.Rules) != 1 || b.Rules[0] != c.rule {
					t.Errorf("%s: because of %+v", x.Kind, b)
				}
			}
			if kinds != c.kinds {
				t.Errorf("actions: %v", acts)
			}
			killed := false
			select {
			case <-ended:
				killed = true
			case <-time.After(200 * time.Millisecond):
			}
			if _, err := os.Stat(path); killed != c.killed || (err != nil) != c.gone {
				t.Errorf("killed %v, file gone %v: %v", killed, err != nil, acts)
			}
		})
	}
}

// A script that matches a signature is taken away with the shell that runs it,
// while the genuine shell stays. A file that only has the same path does not.
func TestScriptQuarantined(t *testing.T) {
	for _, bad := range []bool{true, false} {
		r, _ := New(Config{Quarantine: true, Judge: yes(), StateDir: t.TempDir()}, nil)
		script := filepath.Join(t.TempDir(), "s.sh")
		os.WriteFile(script, []byte("evil"), 0o755)
		path, a, _ := startCopy(t, "YARA_MATCH:X", detect.SevHigh)
		a.Details = map[string]any{"path": script}
		r.SetInspect(func(p string) scan.Result {
			res := scan.Result{Path: p, Pkg: scan.PkgResult{State: scan.PkgVerified}}
			f, _ := os.Open(p)
			res.Key, _, _ = scan.KeyOf(f)
			f.Close()
			if p == script {
				res.Pkg.State = scan.PkgUnknown
				if bad {
					res.Clam = "Evil"
				}
			}
			return res
		})
		_, file := r.OnAlert(a)
		acts := file()
		_, err1 := os.Stat(script)
		_, err2 := os.Stat(path)
		if (err1 != nil) != bad || err2 != nil {
			t.Errorf("signature %v: %v", bad, acts)
		}
	}
}

func TestBlocklistedAtOnce(t *testing.T) {
	r, _ := New(Config{Quarantine: true, StateDir: t.TempDir()}, nil)
	p := filepath.Join(t.TempDir(), "x")
	os.WriteFile(p, []byte("x"), 0o755)
	f, _ := os.Open(p)
	key, _, _ := scan.KeyOf(f)
	d, _ := scan.HashReader(f)
	f.Close()
	res := scan.Result{Path: p, Key: key, Reason: "exec", Hashes: &d, Clam: "Evil"}
	if acts := r.OnScan(res); len(acts) != 0 {
		t.Errorf("a single match was enough: %v", acts)
	}
	if _, err := r.Block(BlockEntry{SHA256: d.SHA256}); err != nil {
		t.Fatal(err)
	}
	if acts := r.OnScan(res); len(acts) != 2 {
		t.Errorf("%v", acts)
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("still there")
	}
}

func TestSpared(t *testing.T) {
	if s := spared(uint32(os.Getpid())); s != "" {
		t.Error(s)
	}
	if exe, _ := os.Readlink("/proc/1/exe"); exe == "/usr/lib/systemd/systemd" && spared(1) == "" {
		t.Error("systemd is not spared")
	}
}
