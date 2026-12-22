package proc

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

func TestMatchContainer(t *testing.T) {
	cases := []struct {
		name, comm, cmdline string
		wantOK              bool
		wantRuntime, wantID string
	}{
		{"containerd shim", "containerd-shim", "/usr/bin/containerd-shim-runc-v2 -namespace moby -id abc123def456 -address /run/containerd/containerd.sock", true, "containerd", "abc123def456"},
		{"shim id= form", "containerd-shim", "/usr/bin/containerd-shim-runc-v2 -namespace=moby -id=xyz789", true, "containerd", "xyz789"},
		{"conmon", "conmon", "/usr/bin/conmon --api-version 1 -c deadbeefcafe -u deadbeefcafe -n web", true, "conmon", "deadbeefcafe"},
		{"nspawn", "systemd-nspawn", "/usr/bin/systemd-nspawn --machine myvm", true, "nspawn", "myvm"},
		{"host bash", "bash", "/bin/bash", false, "", ""},
		{"host sshd", "sshd", "sshd: user@pts/0", false, "", ""},
		{"comm only shim (no args)", "containerd-shim", "", true, "containerd", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := MatchContainer(c.comm, c.cmdline)
			if ok != c.wantOK {
				t.Fatalf("ok=%v want %v", ok, c.wantOK)
			}
			if ok && (got.Runtime != c.wantRuntime || got.ID != c.wantID) {
				t.Fatalf("got %+v, want runtime=%q id=%q", got, c.wantRuntime, c.wantID)
			}
		})
	}
}

func TestContainerOfAncestry(t *testing.T) {
	tbl := NewTable()
	t0 := time.Now()
	exec := func(pid, ppid uint32, comm, file string, args ...string) {
		tbl.Observe(&event.Exec{
			Header:   event.Header{PID: pid, PPID: ppid, Comm: comm, Time: t0},
			Filename: file, Args: append([]string{file}, args...),
		})
	}
	// containerd-shim (host) → container init (bash) → child (curl).
	exec(100, 1, "containerd-shim", "/usr/bin/containerd-shim-runc-v2", "-namespace", "moby", "-id", "c0ffee", "-address", "/run/x")
	exec(200, 100, "bash", "/bin/bash")
	exec(300, 200, "curl", "/usr/bin/curl", "https://x")

	c, ok := ContainerOf(tbl, 300)
	if !ok {
		t.Fatal("deep child not detected as in-container")
	}
	if c.Runtime != "containerd" || c.ID != "c0ffee" {
		t.Fatalf("got %+v, want containerd/c0ffee", c)
	}

	// A host process whose chain reaches init is not in a container.
	exec(400, 1, "nginx", "/usr/sbin/nginx")
	if _, ok := ContainerOf(tbl, 400); ok {
		t.Error("host process wrongly flagged as containerized")
	}
}
