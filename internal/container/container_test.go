package container

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

var (
	idA = strings.Repeat("a", 64)
	idB = strings.Repeat("b", 64)
)

func TestFromPath(t *testing.T) {
	for _, c := range []struct{ path, own, runtime, id, dir string }{
		{"/docker/" + idA, "", "docker", idA, "/docker/" + idA},
		{"/system.slice/docker-" + idA + ".scope/init.scope", "", "docker", idA, "/system.slice/docker-" + idA + ".scope"},
		{"/machine.slice/libpod-" + idA + ".scope/container", "", "podman", idA, "/machine.slice/libpod-" + idA + ".scope"},
		{"/machine.slice/libpod-conmon-" + idA + ".scope", "", "", "", ""},
		{"/kubepods.slice/x.slice/cri-containerd-" + idA + ".scope", "", "containerd", idA, "/kubepods.slice/x.slice/cri-containerd-" + idA + ".scope"},
		{"/kubepods/burstable/pod1/" + idA, "", "containerd", idA, "/kubepods/burstable/pod1/" + idA},
		{"/lxc.payload.web/init.scope", "", "lxc", "web", "/lxc.payload.web"},
		{"/machine.slice/systemd-nspawn@dev.service/payload", "", "nspawn", "dev", "/machine.slice/systemd-nspawn@dev.service"},
		// A container can only name cgroups below its own.
		{"/docker/" + idA + "/docker/" + idB, "", "docker", idA, "/docker/" + idA},
		// Below the container perch runs in, the next one counts.
		{"/docker/" + idA + "/docker/" + idB, idA, "docker", idB, "/docker/" + idA + "/docker/" + idB},
		{"/docker/" + idA + "/init.scope", idA, "", "", ""},
		{"/user.slice/user-1000.slice/session-2.scope", "", "", "", ""},
		{"/", "", "", "", ""},
	} {
		r := &Resolver{own: c.own}
		if rt, id, dir := r.fromPath(c.path); rt != c.runtime || id != c.id || dir != c.dir {
			t.Errorf("%s: got %q %q %q", c.path, rt, id, dir)
		}
	}
}

func newTest(t *testing.T) (*Resolver, *proc.Table) {
	tbl := proc.NewTable()
	r := NewResolver(tbl)
	r.own = ""
	r.engine = func(id string) (string, string, error) {
		if id == idA {
			return "web", "nginx:1", nil
		}
		return "", "", errors.New("no")
	}
	return r, tbl
}

func TestAncestry(t *testing.T) {
	r, tbl := newTest(t)
	exec := func(pid, ppid, uid uint32, file string, args ...string) *event.Containment {
		ev := &event.Exec{Header: event.Header{PID: pid, PPID: ppid, UID: uid, Comm: filepath.Base(file)},
			Filename: file, Args: append([]string{file}, args...)}
		tbl.Observe(&event.Fork{Header: event.Header{PID: pid, PPID: ppid, UID: uid}})
		r.Observe(ev)
		tbl.Observe(ev)
		return ev.Container
	}
	// A shim that is not a root-owned file, or not run by root, proves nothing:
	// its container is reported, but without the name of the one it claims.
	if c := exec(100, 1, 1000, "/home/u/containerd-shim-runc-v2", "-id", idA); c != nil {
		t.Errorf("shim itself: %+v", c)
	}
	c := exec(101, 100, 1000, "/bin/sh")
	if c == nil || c.ID != idA || c.Verified || c.Name != "" {
		t.Errorf("under a fake shim: %+v", c)
	}
	// Children inherit it, on every kind of event.
	fork := &event.Fork{Header: event.Header{PID: 102, PPID: 101}}
	r.Observe(fork)
	tbl.Observe(fork)
	file := &event.File{Header: event.Header{PID: 102, PPID: 101}}
	r.Observe(file)
	if fork.Container == nil || file.Container == nil || file.Container.ID != idA {
		t.Errorf("not inherited: %+v, %+v", fork.Container, file.Container)
	}
	if c := exec(200, 1, 0, "/usr/sbin/nginx"); c != nil {
		t.Errorf("host process: %+v", c)
	}
}

func TestCgroupIdentity(t *testing.T) {
	r, _ := newTest(t)
	r.mount = t.TempDir()
	for _, id := range []string{idA, idB} {
		os.MkdirAll(filepath.Join(r.mount, "docker", id), 0o755)
	}
	c := r.fromCgroupPath("/docker/" + idA)
	if root := os.Getuid() == 0; c == nil || c.Verified != root || (c.Name == "web") != root {
		t.Errorf("got %+v", c)
	}
	if c = r.remember(event.Containment{Runtime: "docker", ID: idA, Verified: true}, "/x"); c.Name != "web" || c.Image != "nginx:1" {
		t.Errorf("verified without a name: %+v", c)
	}
	// Cached results must keep an unverified container's identity.
	r.byCgroup[7] = &event.Containment{ID: idB}
	for range 2 {
		if c, found := r.fromCgroupID(7, 1); !found || c == nil || c.ID != idB || c.Name != "" {
			t.Errorf("cached: %+v %v", c, found)
		}
	}
}

func TestEngine(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/"+idA+"/json" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"Name":"/web","Config":{"Image":"nginx:1"}}`))
	}))
	if n, i, err := inspect(sock, idA); n != "web" || i != "nginx:1" || err != nil {
		t.Errorf("%q %q %v", n, i, err)
	}
	if _, _, err := inspect(sock, idB); err == nil {
		t.Error("unknown container found")
	}
	if os.Getuid() != 0 {
		if _, _, err := (&engines{sockets: []string{sock}}).lookup(idA); err == nil {
			t.Error("asked a user's engine")
		}
	}
}

func TestPrivateHost(t *testing.T) {
	var r *Resolver
	if r.Private(uint32(os.Getpid()), "/etc/passwd") {
		t.Error("host file called private")
	}
	if r.Private(0xfffffff, "/etc/passwd") {
		t.Error("file of a dead process called private")
	}
}

func TestRuncInit(t *testing.T) {
	init := []string{"runc", "init"}
	for _, p := range []proc.Process{
		{Exe: "/usr/bin/env"},        // another program
		{Exe: t.TempDir() + "/runc"}, // no such file
		{Exe: "/usr/bin/runc", Container: &event.Containment{ID: "x"}}, // a container's own
		{},
	} {
		if runcInit(&p, init) {
			t.Errorf("%+v accepted", p)
		}
	}
	if RootOwned("/usr/bin/runc") {
		if p := (proc.Process{Exe: "/usr/bin/runc"}); !runcInit(&p, init) || runcInit(&p, append(init, "x")) {
			t.Error("real runc misjudged")
		}
	}
}

func TestMovesTaintContainer(t *testing.T) {
	r, tbl := newTest(t)
	c := r.remember(event.Containment{ID: idA, Verified: true}, "/x")
	call := func(pid uint32, name string) bool {
		r.noteMoves(&event.Syscall{Header: event.Header{PID: pid, Container: c}, Name: name})
		return r.byID[idA].moved
	}
	tbl.Observe(&event.Exec{Header: event.Header{PID: 5}, Filename: "/proc/self/fd/6", RuncInit: true})
	tbl.Observe(&event.Fork{Header: event.Header{PID: 6, PPID: 5}})
	if call(6, "mount") || call(7, "ptrace") {
		t.Error("tainted by setup or an unrelated call")
	}
	tbl.Observe(&event.Exec{Header: event.Header{PID: 6, PPID: 5}, Filename: "/bin/sh"})
	if !call(6, "mount") {
		t.Error("a mount by the container's command went unnoticed")
	}
}
