package deps

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseDpkg(t *testing.T) {
	in := `Package: bash
Status: install ok installed
Version: 5.2.37-2
Architecture: amd64
Description: shell

Package: half-installed-pkg
Status: install ok half-installed
Version: 1.0

Package: removed-pkg
Status: deinstall ok not-installed
Version: 2.0

Package: coreutils
Status: install ok installed
Architecture: amd64
Version: 9.7
`
	got := parseDpkg(strings.NewReader(in))
	if len(got) != 2 {
		t.Fatalf("want 2 installed, got %d: %+v", len(got), got)
	}
	if got[0].Name != "bash" || got[0].Version != "5.2.37-2" || got[0].Arch != "amd64" || got[0].Manager != "dpkg" {
		t.Fatalf("bash parsed wrong: %+v", got[0])
	}
	if got[1].Name != "coreutils" || got[1].Version != "9.7" {
		t.Fatalf("coreutils parsed wrong: %+v", got[1])
	}
}

func TestParseApk(t *testing.T) {
	in := "P:musl\nV:1.2.5-r0\nA:x86_64\nT:the musl c library\n\nP:busybox\nV:1.36.1-r29\nA:x86_64\n"
	got := parseApk(strings.NewReader(in))
	if len(got) != 2 || got[0].Name != "musl" || got[0].Version != "1.2.5-r0" || got[0].Arch != "x86_64" || got[0].Manager != "apk" {
		t.Fatalf("apk parse: %+v", got)
	}
	if got[1].Name != "busybox" {
		t.Fatalf("apk second: %+v", got[1])
	}
}

func TestParsePacmanDesc(t *testing.T) {
	desc := "%NAME%\nbash\n\n%VERSION%\n5.2.037-1\n\n%ARCH%\nx86_64\n"
	p, ok := parsePacmanDesc(desc)
	if !ok || p.Name != "bash" || p.Version != "5.2.037-1" || p.Arch != "x86_64" || p.Manager != "pacman" {
		t.Fatalf("pacman desc: %+v ok=%v", p, ok)
	}
	if _, ok := parsePacmanDesc("%VERSION%\n1.0\n"); ok {
		t.Fatal("desc without NAME should not parse")
	}
}

func TestParseCrictl(t *testing.T) {
	j := `{"images":[
	  {"id":"sha256:abcdef0123456789","repoTags":["registry.k8s.io/pause:3.9"],"repoDigests":["registry.k8s.io/pause@sha256:deadbeef"],"size":"514000"},
	  {"id":"sha256:ffff","repoTags":[],"repoDigests":[],"size":"100"}
	]}`
	got, err := parseCrictl([]byte(j))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2, got %d: %+v", len(got), got)
	}
	if got[0].Repository != "registry.k8s.io/pause" || got[0].Tag != "3.9" ||
		got[0].ID != "abcdef012345" || got[0].Size != 514000 || got[0].Runtime != "cri" {
		t.Fatalf("crictl image 0: %+v", got[0])
	}
	if got[0].Digest != "sha256:deadbeef" {
		t.Fatalf("digest: %q", got[0].Digest)
	}
}

func TestSplitRepoTag(t *testing.T) {
	cases := map[string][2]string{
		"nginx:1.25":                   {"nginx", "1.25"},
		"registry.k8s.io/pause:3.9":    {"registry.k8s.io/pause", "3.9"},
		"localhost:5000/app:latest":    {"localhost:5000/app", "latest"},
		"localhost:5000/app":           {"localhost:5000/app", ""},
		"ubuntu":                       {"ubuntu", ""},
		"gcr.io/proj/img@sha256:dummy": {"gcr.io/proj/img@sha256", "dummy"}, // '@' not special here; tag split on last ':'
	}
	for in, want := range cases {
		repo, tag := splitRepoTag(in)
		if repo != want[0] || tag != want[1] {
			t.Errorf("%q -> (%q,%q) want (%q,%q)", in, repo, tag, want[0], want[1])
		}
	}
}

func TestDockerAPIImages(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1.41/images/json", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`[{"Id":"sha256:aaaaaaaaaaaabbbb","RepoTags":["nginx:1.25","nginx:latest"],"RepoDigests":["nginx@sha256:cafe"],"Size":142000000,"Created":1700000000}]`))
	})
	mux.HandleFunc("/v1.41/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`[{"ImageID":"sha256:aaaaaaaaaaaabbbb","Image":"nginx:1.25"}]`))
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer srv.Close()

	imgs, err := dockerAPIImages(context.Background(), sock, "docker")
	if err != nil {
		t.Fatal(err)
	}
	if len(imgs) != 2 {
		t.Fatalf("want 2 tag rows, got %d: %+v", len(imgs), imgs)
	}
	i := imgs[0]
	if i.Runtime != "docker" || i.Repository != "nginx" || i.Tag != "1.25" ||
		i.ID != "aaaaaaaaaaaa" || i.Digest != "sha256:cafe" || i.Size != 142000000 || i.Containers != 1 {
		t.Fatalf("image0 parsed wrong: %+v", i)
	}
	if i.Created.Unix() != 1700000000 {
		t.Fatalf("created: %v", i.Created)
	}
}

func TestCollectPackagesWithRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/lib/dpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	status := "Package: bash\nStatus: install ok installed\nVersion: 5.2\nArchitecture: amd64\n\n"
	if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	// No image runtimes: pass non-nil empty socket lists and disable crictl.
	inv := Collect(context.Background(), Options{
		Root: root, DockerSockets: []string{}, PodmanSockets: []string{},
		ContainerdSockets: []string{}, DisableCrictl: true, DisableContainerd: true,
	})
	if len(inv.Packages) != 1 || inv.Packages[0].Name != "bash" {
		t.Fatalf("packages: %+v", inv.Packages)
	}
	if len(inv.Images) != 0 {
		t.Fatalf("expected no images, got %+v", inv.Images)
	}
	var haveDpkg bool
	for _, s := range inv.Sources {
		if s.Name == "dpkg" && s.Kind == "packages" && s.Available && s.Count == 1 {
			haveDpkg = true
		}
		if s.Kind == "images" {
			t.Fatalf("no image source expected, got %+v", s)
		}
	}
	if !haveDpkg {
		t.Fatalf("dpkg source missing: %+v", inv.Sources)
	}
}

func TestSourceName(t *testing.T) {
	cases := map[string]string{
		"/var/run/docker.sock":           "docker",
		"/run/docker.sock":               "docker",
		"/run/user/1000/docker.sock":     "docker (rootless uid 1000)",
		"/run/user/0/podman/podman.sock": "podman (rootless uid 0)",
	}
	for sock, want := range cases {
		base := "docker"
		if strings.Contains(sock, "podman") {
			base = "podman"
		}
		if got := sourceName(base, sock); got != want {
			t.Errorf("sourceName(%q) = %q, want %q", sock, got, want)
		}
	}
	// XDG_RUNTIME_DIR sockets are labelled rootless too.
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	if got := sourceName("docker", "/run/user/1000/docker.sock"); got != "docker (rootless uid 1000)" {
		t.Errorf("uid path wins: got %q", got)
	}
}

func TestExistingSocketsDedupAndFilter(t *testing.T) {
	dir := t.TempDir()
	// A real listening unix socket, plus a symlink to it, must collapse to one.
	sockPath := filepath.Join(dir, "docker.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	link := filepath.Join(dir, "docker-link.sock")
	if err := os.Symlink(sockPath, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	// A regular file must be rejected (not a socket), as must a missing path.
	regular := filepath.Join(dir, "notasocket")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := existingSockets([]string{sockPath, link, regular, filepath.Join(dir, "absent.sock"), ""})
	if len(got) != 1 {
		t.Fatalf("existingSockets = %v, want one socket", got)
	}
}

func TestDockerSocketCandidatesOverrideAndEnv(t *testing.T) {
	// A non-nil override is used verbatim (empty disables probing).
	if c := dockerSocketCandidates(Options{DockerSockets: []string{}}); len(c) != 0 {
		t.Errorf("empty override: got %v", c)
	}
	if c := dockerSocketCandidates(Options{DockerSockets: []string{"/x.sock"}}); len(c) != 1 || c[0] != "/x.sock" {
		t.Errorf("override: got %v", c)
	}
	// DOCKER_HOST (unix) and XDG_RUNTIME_DIR are included; tcp:// is ignored.
	t.Setenv("DOCKER_HOST", "unix:///tmp/dh.sock")
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	c := dockerSocketCandidates(Options{})
	if !contains(c, "/tmp/dh.sock") || !contains(c, "/run/user/1000/docker.sock") || !contains(c, "/run/docker.sock") {
		t.Errorf("candidates missing expected paths: %v", c)
	}
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
	if c := dockerSocketCandidates(Options{}); contains(c, "tcp://127.0.0.1:2375") {
		t.Errorf("tcp DOCKER_HOST must be ignored: %v", c)
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func TestParseCtrImages(t *testing.T) {
	out := []byte("docker.io/library/redis:7\n" +
		"registry.k8s.io/pause:3.9\n" +
		"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" +
		"\n")
	imgs := parseCtrImages("k8s.io", out)
	if len(imgs) != 3 {
		t.Fatalf("got %d images, want 3: %+v", len(imgs), imgs)
	}
	if imgs[0].Repository != "docker.io/library/redis" || imgs[0].Tag != "7" {
		t.Errorf("redis parse: %+v", imgs[0])
	}
	if imgs[0].Runtime != "containerd" || imgs[0].Namespace != "k8s.io" {
		t.Errorf("runtime/namespace: %+v", imgs[0])
	}
	if imgs[1].Repository != "registry.k8s.io/pause" || imgs[1].Tag != "3.9" {
		t.Errorf("pause parse: %+v", imgs[1])
	}
	// Bare digest ref: tracked by id, no repo/tag.
	if imgs[2].Repository != "" || imgs[2].Tag != "" || imgs[2].ID != "0123456789ab" {
		t.Errorf("digest ref: %+v", imgs[2])
	}
}

func TestDockerContextSockets(t *testing.T) {
	home := t.TempDir()
	meta := filepath.Join(home, ".docker", "contexts", "meta", "deadbeef")
	if err := os.MkdirAll(meta, 0o755); err != nil {
		t.Fatal(err)
	}
	js := `{"Name":"desktop-linux","Endpoints":{"docker":{"Host":"unix:///home/x/.docker/desktop/docker.sock","SkipTLSVerify":false}}}`
	if err := os.WriteFile(filepath.Join(meta, "meta.json"), []byte(js), 0o644); err != nil {
		t.Fatal(err)
	}
	got := dockerContextSockets(home)
	if len(got) != 1 || got[0] != "/home/x/.docker/desktop/docker.sock" {
		t.Fatalf("dockerContextSockets = %v, want the desktop socket", got)
	}
}

func TestSaveLoadInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deps.json")
	in := Inventory{
		Packages: []Package{{Name: "bash", Version: "5.2", Manager: "dpkg"}},
		Images:   []Image{{Runtime: "containerd", Namespace: "k8s.io", Repository: "registry.k8s.io/pause", Tag: "3.9"}},
		Sources:  []Source{{Name: "dpkg", Kind: "packages", Available: true, Count: 1}},
	}
	if err := Save(path, in); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// Save compresses to <path>.gz, 0600.
	fi, err := os.Stat(path + ".gz")
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stat/perm: %v %v", fi, err)
	}
	got, ok := Load(path)
	if !ok {
		t.Fatal("Load: not ok")
	}
	if len(got.Packages) != 1 || got.Packages[0].Name != "bash" ||
		len(got.Images) != 1 || got.Images[0].Namespace != "k8s.io" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	// Missing/empty paths are a clean miss, not an error.
	if _, ok := Load(filepath.Join(t.TempDir(), "absent.json")); ok {
		t.Error("missing file should not load")
	}
	if _, ok := Load(""); ok {
		t.Error("empty path should not load")
	}
	if err := Save("", in); err != nil {
		t.Errorf("Save empty path: %v", err)
	}
}
