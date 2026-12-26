package response

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
)

// A server is made to start bash, which starts another shell, which does harm
// and leaves something in the background. All go but the server.
func TestSessionKilled(t *testing.T) {
	for _, preview := range []bool{false, true} {
		// python stands in for the server; it is no one-liner to perch.
		server := exec.Command("python3", "-c", `
import subprocess,time,sys
subprocess.Popen(["bash","-c","sh -c 'echo $$ $PPID; (setsid sleep 47 & echo $!); sleep 48 & echo $!; wait'; true"])
time.sleep(60)`)
		out, _ := server.StdoutPipe()
		if err := server.Start(); err != nil {
			t.Skip(err)
		}
		in := bufio.NewScanner(out)
		var pids []uint32
		for len(pids) < 4 && in.Scan() {
			for _, f := range strings.Fields(in.Text()) {
				n, _ := strconv.Atoi(f)
				pids = append(pids, uint32(n))
			}
		}
		if len(pids) != 4 {
			t.Fatal(pids)
		}
		sh, bash, away, child := pids[0], pids[1], pids[2], pids[3]
		time.Sleep(100 * time.Millisecond)
		info := func(p uint32) []detect.ProcInfo {
			all := []detect.ProcInfo{{PID: sh, Exe: "/usr/bin/dash"}, {PID: bash, Exe: "/usr/bin/bash"}, {PID: uint32(server.Process.Pid), Exe: "/usr/sbin/nginx"}}
			if p != sh {
				all = append([]detect.ProcInfo{{PID: p, Exe: "/usr/bin/sleep"}}, all...)
			}
			return all
		}
		j := NewJudge(1, 0)
		j.base.Since = time.Now().Add(-time.Hour)
		r, err := New(Config{Kill: !preview, Preview: preview, Judge: j, MinSeverity: detect.SevHigh, StateDir: t.TempDir()}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var acts []Action
		for _, p := range []uint32{away, sh} { // one alert each
			got, _ := r.OnAlert(detect.Alert{Time: time.Now(), PID: p, Exe: info(p)[0].Exe, Severity: detect.SevHigh, Rule: detect.Meta{ID: "R"}, AncestryInfo: info(p)})
			acts = append(acts, got...)
		}
		if len(acts) != 1 || acts[0].PID != bash || len(acts[0].With) != 3 || acts[0].Preview() != preview || acts[0].Err != "" ||
			!strings.Contains(acts[0].Detail, "started by /usr/sbin/nginx") {
			t.Errorf("%+v", acts)
		}
		time.Sleep(200 * time.Millisecond)
		for name, pid := range map[string]uint32{"sh": sh, "bash": bash, "in the background": away, "child": child} {
			if runs(pid) != preview {
				t.Errorf("preview %v: %s runs: %v", preview, name, runs(pid))
			}
		}
		if !runs(uint32(server.Process.Pid)) {
			t.Error("the server was killed")
		}
		server.Process.Kill()
		server.Wait()
		for _, p := range pids {
			if runs(p) {
				syscall.Kill(int(p), syscall.SIGKILL)
			}
		}
	}
}

// runs reports whether a process exists and is not a zombie or stopped.
func runs(pid uint32) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	if err != nil {
		return false
	}
	_, rest, _ := strings.Cut(string(b), ") ")
	return !strings.HasPrefix(rest, "Z") && !strings.HasPrefix(rest, "T")
}
