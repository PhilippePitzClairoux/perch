package proc

import "testing"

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
