package response

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/pathclass"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/scan"
)

// aboutContent reports whether a rule judges what is in a file, rather than
// what a program did or where a file is.
func aboutContent(rule string) bool {
	id, _, _ := strings.Cut(rule, ":")
	return id == scan.MetaYara.ID || id == scan.MetaClamAV.ID || id == "INTEL_FILE_HASH"
}

// OnAlert responds to a process once the Judge finds it malicious, or at the
// first alert from KillRules. It is killed at once, and its files are
// quarantined or blocked if that cannot harm the system. That part is returned
// as file (may be nil), since it can take a while.
func (r *Responder) OnAlert(a detect.Alert) (acts []Action, file func() []Action) {
	if r == nil || a.Excluded || a.PID == 0 || int(a.PID) == r.self || int(a.PPID) == r.self || r.excluded(a.Exe, a.Container) ||
		sshLogin(&a) || r.ownImage(a.PID) { // such as perch stop
		return nil, nil
	}
	id, _, _ := strings.Cut(a.Rule.ID, ":")
	listed := r.killRules[strings.ToUpper(a.Rule.ID)] || r.killRules[strings.ToUpper(id)]
	start, began := startOf(a.PID)
	gone := start == "" || began.After(a.Time.Add(time.Second)) // the clocks are not exact
	if gone {
		start = "ended"
	}
	self := image{}
	if !gone && a.Container == nil && (r.cfg.Quarantine || r.cfg.Block || r.cfg.Preview) {
		// Which file it is has to be known before the process is gone.
		self.path, self.key, _ = imageOf(a.PID)
	}
	who, origin := r.subjects(&a, start)
	at, verdict := 0, (*Verdict)(nil)
	if r.cfg.Judge != nil {
		at, verdict = r.cfg.Judge.Add(&a, who, self, r.cfg.MinSeverity)
	}
	if verdict == nil && !listed {
		return nil, nil
	}
	why := a.Rule.ID
	cause := &Cause{PIDs: []uint32{a.PID}, Since: a.Time, Rules: []string{a.Rule.ID}}
	if verdict != nil {
		if !who[at].known {
			verdict.Origin = origin
		}
		why = verdict.String()
		cause = &Cause{PIDs: verdict.PIDs, Since: verdict.Since, Rules: verdict.Rules}
	}
	culprit := who[at]
	if verdict != nil && (r.cfg.Quarantine || r.cfg.Block || r.cfg.Preview) && a.Container == nil {
		// The file of the culprit first, then those of what it started and that
		// raised alerts, then scripts and the like.
		files := []image{self}
		if at > 0 {
			var top image
			top.path, top.key, _ = imageOf(culprit.pid)
			files = []image{top}
		}
		files = append(files, verdict.images...)
		for _, p := range verdict.Files {
			if !slices.ContainsFunc(files, func(f image) bool { return f.path == p }) {
				files = append(files, image{path: p})
			}
		}
		file = func() (out []Action) {
			for i, f := range files {
				if f.path == "" || slices.Index(files, f) < i {
					continue
				}
				for _, act := range r.onFile(f.path, f.key, why) {
					if i > 0 && act.Kind == "spare" {
						continue // cat and the like, which nobody expected to be taken away
					}
					act.Because = cause
					out = append(out, act)
				}
			}
			return out
		}
	}
	if r.cfg.Kill || r.cfg.Preview {
		var act Action
		if at == 0 && gone {
			act = Action{Kind: "kill", PID: a.PID, Target: a.Exe, Detail: why, Err: "the process had already ended"}
		} else if s := spared(culprit.pid); s != "" {
			exe, deleted := proc.Image(culprit.pid)
			act = spare(exe, culprit.pid, why, s)
			act.Deleted = deleted
		} else if verdict != nil {
			act = r.killTree(culprit.process, verdict.from, why, a.Container, !r.cfg.Kill)
		} else {
			act = r.kill(a.PID, scan.FileKey{}, why, a.Container, !r.cfg.Kill)
		}
		act.Because = cause
		if act.Container = a.Container; r.cfg.Kill || act.Err == "" {
			acts = append(acts, act)
		}
	}
	return r.report(acts), file
}

// subjects returns the processes that an alert counts for, as lineage does, but
// only those that still run and may be ended. start is that of the first.
func (r *Responder) subjects(a *detect.Alert, start string) (who []subject, origin string) {
	all, origin := lineage(a)
	all[0].process = process{pid: a.PID, start: start}
	who = all[:1]
	for _, s := range all[1:] {
		pid := int(s.pid)
		if pid == r.self || r.ancestors[pid] || r.excluded(s.exe, a.Container) || r.isExcluded(s.exe, "", a.Container) || spared(s.pid) != "" ||
			a.Container != nil && firstInContainer(s.pid) {
			break
		}
		ticks, began := startOf(s.pid)
		if ticks == "" || began.After(a.Time.Add(time.Second)) {
			continue // it ended, but what started it may still be there
		}
		s.start, s.exe = ticks, ""
		who = append(who, s)
	}
	return who, origin
}

// firstInContainer reports whether a process is the one a container runs for:
// without it, the container ends.
func firstInContainer(pid uint32) bool {
	b, _ := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/status")
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "NSpid:"); ok {
			f := strings.Fields(v)
			return len(f) > 1 && f[len(f)-1] == "1"
		}
	}
	return false
}

func (r *Responder) report(acts []Action) []Action {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.once(acts)
}

// sshd is where the OpenSSH server is that starts the shell of a login.
var sshd = map[string]bool{"/usr/sbin/sshd": true, "/usr/lib/openssh/sshd-session": true, "/usr/libexec/openssh/sshd-session": true,
	"/usr/lib/ssh/sshd-session": true, "/usr/lib/ssh/sshd": true}

// sshLogin reports whether an alert is about no more than that the SSH server
// started the shell of a user who logged in. That is worth an alert for some
// accounts, but killing the shell could lock out the administrator. A command
// that is run over SSH, and what is done in the shell, is not covered.
func sshLogin(a *detect.Alert) bool {
	e, ok := a.Event.(*event.Exec)
	parent, known := a.Parent()
	if !ok || !known || a.Container != nil || !sshd[parent.Exe] || !detect.IsInterpreter(e.Filename) || len(e.Args) == 0 {
		return false
	}
	for _, arg := range e.Args[1:] {
		if arg != "-l" && arg != "-i" && arg != "--login" {
			return false
		}
	}
	return true
}

// onFile quarantines or blocks a file of a malicious process. Without a key, it
// has to match a signature itself.
func (r *Responder) onFile(path string, key scan.FileKey, rule string) []Action {
	return r.report(r.fileActions(path, key, rule))
}

func (r *Responder) fileActions(path string, key scan.FileKey, rule string) []Action {
	if r.inspect == nil {
		return []Action{spare(path, 0, rule, "file scanning is off, so perch cannot tell whether the file belongs to a package")}
	}
	res := r.inspect(path)
	switch {
	case res.Key.Ino == 0:
		return []Action{spare(path, 0, rule, res.Err)}
	case ownFile(res.Key), key.Ino == 0 && !res.Malicious():
		return nil
	case key.Ino != 0 && (res.Key.Dev != key.Dev || res.Key.Ino != key.Ino):
		return []Action{spare(path, 0, rule, "the path is another file by now")}
	case res.Pkg.State == scan.PkgVerified:
		return []Action{spare(path, 0, rule, "the file is the genuine one of package "+res.Pkg.Package)}
	case !res.Malicious() && !loose(&res):
		return []Action{spare(path, 0, rule, "a system file, and perch cannot tell whether it is genuine")}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Action
	if r.cfg.Block {
		out = append(out, r.blockInode(path, res.Key, rule))
	}
	if !r.cfg.Quarantine && r.cfg.Preview {
		out = append(out, Action{Kind: Would + "quarantine", Target: path, Detail: rule})
	}
	if r.cfg.Quarantine {
		a := Action{Kind: "quarantine", Target: path, Detail: rule}
		if e, err := r.q.AddScanned(path, res.Key, rule, "alert"); err != nil {
			a.Err = err.Error()
		} else {
			a.Detail, a.Deleted = "id "+e.ID, true
		}
		out = append(out, a)
	}
	return out
}

// spare records that something was deliberately not done.
func spare(target string, pid uint32, rule, why string) Action {
	return Action{Kind: "spare", Target: target, PID: pid, Detail: rule + ": " + why}
}

// loose reports whether a file can be taken away because of what its program
// did: it is not, or no longer, what a package delivered, or if that is not
// known, is not in a system directory. So a genuine /bin/bash stays, and one
// that was tampered with does not.
func loose(res *scan.Result) bool {
	switch res.Pkg.State {
	case scan.PkgUnpackaged, scan.PkgModified:
		return true
	case scan.PkgUnknown:
		return pathclass.Of(res.Path) != pathclass.System
	}
	return false
}

// imageOf returns the file that a process runs, unless it is deleted.
func imageOf(pid uint32) (string, scan.FileKey, bool) {
	link := "/proc/" + strconv.Itoa(int(pid)) + "/exe"
	path, err := os.Readlink(link)
	if err != nil || !filepath.IsAbs(path) || strings.HasSuffix(path, " (deleted)") {
		return "", scan.FileKey{}, false
	}
	f, err := os.Open(link)
	if err != nil {
		return "", scan.FileKey{}, false
	}
	defer f.Close()
	key, _, err := scan.KeyOf(f)
	return path, key, err == nil
}

// ownFile reports whether a file is the program of perch, which some rules for
// attack tools fit.
func ownFile(k scan.FileKey) bool {
	var st syscall.Stat_t
	return k.Ino != 0 && syscall.Stat("/proc/self/exe", &st) == nil && st.Ino == k.Ino && st.Dev == k.Dev
}

// ownImage reports whether a process runs the same file as perch.
func (r *Responder) ownImage(pid uint32) bool {
	a, err1 := os.Stat("/proc/self/exe")
	b, err2 := os.Stat("/proc/" + strconv.Itoa(int(pid)) + "/exe")
	return err1 == nil && err2 == nil && os.SameFile(a, b)
}

// spared returns why a process must stay alive: without it the computer cannot
// be used, or not be reached. "" if it can be killed.
func spared(pid uint32) string {
	exe, _ := proc.Image(pid)
	switch filepath.Dir(exe) {
	case "/usr/lib/systemd", "/lib/systemd":
		return "part of systemd"
	case "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/openssh", "/usr/libexec/openssh":
		switch b := filepath.Base(exe); b {
		case "dbus-daemon", "dbus-broker", "dbus-broker-launch", "sshd", "sshd-session", "sshd-auth":
			return "the system needs " + b
		}
	}
	return ""
}

// startOf returns when a process was started, as the kernel says it and as a
// time. "" if it is gone.
func startOf(pid uint32) (ticks string, at time.Time) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	if err != nil {
		return "", at
	}
	f := bytes.Fields(b[bytes.LastIndexByte(b, ')')+1:])
	if len(f) < 20 {
		return "", at
	}
	ticks = string(f[19])
	n, err := strconv.ParseInt(ticks, 10, 64)
	up, err2 := os.ReadFile("/proc/uptime")
	s, _, _ := strings.Cut(string(up), " ")
	uptime, err3 := strconv.ParseFloat(s, 64)
	if err != nil || err2 != nil || err3 != nil {
		return ticks, at
	}
	const hz = 100 // on every architecture Go runs on
	return ticks, time.Now().Add(-time.Duration((uptime - float64(n)/hz) * float64(time.Second)))
}
