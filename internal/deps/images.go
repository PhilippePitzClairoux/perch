package deps

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func (inv *Inventory) collectImages(ctx context.Context, opt Options) {
	for _, sock := range existingSockets(dockerSocketCandidates(opt)) {
		imgs, err := dockerAPIImages(ctx, sock, "docker")
		inv.Images = append(inv.Images, imgs...)
		inv.Sources = append(inv.Sources, Source{
			Name: sourceName("docker", sock), Kind: "images", Available: true, Count: len(imgs), Err: errString(err),
		})
	}
	for _, sock := range existingSockets(podmanSocketCandidates(opt)) {
		imgs, err := dockerAPIImages(ctx, sock, "podman")
		inv.Images = append(inv.Images, imgs...)
		inv.Sources = append(inv.Sources, Source{
			Name: sourceName("podman", sock), Kind: "images", Available: true, Count: len(imgs), Err: errString(err),
		})
	}
	if !opt.DisableCrictl {
		if _, err := exec.LookPath("crictl"); err == nil {
			imgs, cerr := crictlImages(ctx)
			inv.Images = append(inv.Images, imgs...)
			inv.Sources = append(inv.Sources, Source{
				Name: "cri", Kind: "images", Available: true, Count: len(imgs), Err: errString(cerr),
			})
		}
	}
	if !opt.DisableContainerd {
		inv.collectContainerd(ctx, opt)
	}
}

// collectContainerd inventories images straight from containerd (every
// namespace: moby, k8s.io, default, …) via the ctr CLI. This covers hosts that
// run containerd without a Docker/Podman REST socket — Kubernetes nodes, nerdctl
// and Docker's containerd image store.
func (inv *Inventory) collectContainerd(ctx context.Context, opt Options) {
	ctr, err := exec.LookPath("ctr")
	if err != nil {
		return
	}
	sock := firstExisting(containerdSocketCandidates(opt))
	if sock == "" {
		return
	}
	nss, err := ctrNamespaces(ctx, ctr, sock)
	if err != nil {
		inv.Sources = append(inv.Sources, Source{Name: "containerd", Kind: "images", Available: true, Err: errString(err)})
		return
	}
	for _, ns := range nss {
		imgs, e := ctrImages(ctx, ctr, sock, ns)
		inv.Images = append(inv.Images, imgs...)
		inv.Sources = append(inv.Sources, Source{
			Name: "containerd (" + ns + ")", Kind: "images", Available: true, Count: len(imgs), Err: errString(e),
		})
	}
}

// containerdSocketCandidates lists containerd control sockets: the
// CONTAINERD_ADDRESS override, the root socket, and each user's rootless socket.
func containerdSocketCandidates(opt Options) []string {
	if opt.ContainerdSockets != nil {
		return opt.ContainerdSockets
	}
	var c []string
	if p := os.Getenv("CONTAINERD_ADDRESS"); p != "" {
		c = append(c, strings.TrimPrefix(p, "unix://"))
	}
	c = append(c, "/run/containerd/containerd.sock")
	c = append(c, runUserSockets(filepath.Join("containerd", "containerd.sock"))...)
	return c
}

// firstExisting returns the first path that exists (any file type), or "".
func firstExisting(paths []string) string {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func ctrNamespaces(ctx context.Context, ctr, sock string) ([]string, error) {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, ctr, "--address", sock, "namespaces", "list", "-q").Output()
	if err != nil {
		return nil, err
	}
	return nonEmptyLines(out), nil
}

func ctrImages(ctx context.Context, ctr, sock, ns string) ([]Image, error) {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, ctr, "--address", sock, "--namespace", ns, "images", "list", "-q").Output()
	if err != nil {
		return nil, err
	}
	return parseCtrImages(ns, out), nil
}

// parseCtrImages turns `ctr images list -q` output (one image ref per line)
// into image records. A bare "sha256:…" ref is an untagged image tracked by id.
func parseCtrImages(ns string, out []byte) []Image {
	var imgs []Image
	for _, ref := range nonEmptyLines(out) {
		im := Image{Runtime: "containerd", Namespace: ns}
		if strings.HasPrefix(ref, "sha256:") {
			im.ID = shortID(ref)
			im.Digest = ref
		} else {
			im.Repository, im.Tag = splitRepoTag(ref)
		}
		imgs = append(imgs, im)
	}
	return imgs
}

func nonEmptyLines(b []byte) []string {
	var out []string
	for _, ln := range strings.Split(string(b), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			out = append(out, ln)
		}
	}
	return out
}

// dockerSocketCandidates lists the Docker API sockets to probe: the DOCKER_HOST
// override, the root daemon's sockets, and the rootless sockets of every user
// (XDG_RUNTIME_DIR plus /run/user/<uid>/). An explicit Options.DockerSockets is
// used verbatim (tests), so an empty non-nil slice disables Docker probing.
func dockerSocketCandidates(opt Options) []string {
	if opt.DockerSockets != nil {
		return opt.DockerSockets
	}
	var c []string
	if p := unixSocketFromEnv("DOCKER_HOST"); p != "" {
		c = append(c, p)
	}
	c = append(c, "/var/run/docker.sock", "/run/docker.sock")
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		c = append(c, filepath.Join(xdg, "docker.sock"))
	}
	c = append(c, runUserSockets("docker.sock")...)
	// Docker Desktop and rootless Docker put the engine socket under each
	// user's home, and the active endpoint may only be named by a docker
	// "context" rather than a standard path.
	for _, home := range homeDirs() {
		c = append(c,
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".docker", "desktop", "docker.sock"))
		c = append(c, dockerContextSockets(home)...)
	}
	return c
}

// homeDirs lists the home directories to search for per-user container
// runtimes: /root, every entry under /home, and $HOME (which, under sudo, is
// often the invoking user's home).
func homeDirs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	add("/root")
	if ents, err := os.ReadDir("/home"); err == nil {
		for _, e := range ents {
			add(filepath.Join("/home", e.Name()))
		}
	}
	add(os.Getenv("HOME"))
	return out
}

// dockerContextSockets reads a user's docker CLI contexts and returns the unix
// socket path of each context's endpoint. This finds Docker Desktop, whose
// engine is reached through a named context rather than /var/run/docker.sock.
func dockerContextSockets(home string) []string {
	metaDir := filepath.Join(home, ".docker", "contexts", "meta")
	ents, err := os.ReadDir(metaDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(metaDir, e.Name(), "meta.json"))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var meta struct {
			Endpoints struct {
				Docker struct {
					Host string `json:"Host"`
				} `json:"docker"`
			} `json:"Endpoints"`
		}
		if json.Unmarshal(b, &meta) != nil {
			continue
		}
		if p, ok := strings.CutPrefix(meta.Endpoints.Docker.Host, "unix://"); ok {
			out = append(out, p)
		}
	}
	return out
}

// podmanSocketCandidates lists the Podman API sockets to probe: the
// CONTAINER_HOST override, the root socket, and every user's rootless socket.
func podmanSocketCandidates(opt Options) []string {
	if opt.PodmanSockets != nil {
		return opt.PodmanSockets
	}
	var c []string
	if p := unixSocketFromEnv("CONTAINER_HOST"); p != "" {
		c = append(c, p)
	}
	c = append(c, "/run/podman/podman.sock")
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		c = append(c, filepath.Join(xdg, "podman", "podman.sock"))
	}
	c = append(c, runUserSockets(filepath.Join("podman", "podman.sock"))...)
	return c
}

// unixSocketFromEnv returns the socket path from a unix:// value in env var
// name, or "" for an unset var or a non-unix (e.g. tcp://) endpoint.
func unixSocketFromEnv(name string) string {
	v := os.Getenv(name)
	if p, ok := strings.CutPrefix(v, "unix://"); ok {
		return p
	}
	return ""
}

// runUserSockets expands /run/user/<uid>/<rel> for every per-user runtime
// directory, so a host scan (typically as root) finds each user's rootless
// container runtime.
func runUserSockets(rel string) []string {
	ents, err := os.ReadDir("/run/user")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		out = append(out, filepath.Join("/run/user", e.Name(), rel))
	}
	return out
}

// existingSockets keeps the candidates that are unix sockets, de-duplicated by
// their symlink-resolved path (so /var/run/docker.sock and /run/docker.sock,
// one a symlink to the other, are probed once).
func existingSockets(cands []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range cands {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || fi.Mode()&os.ModeSocket == 0 {
			continue
		}
		real := p
		if r, err := filepath.EvalSymlinks(p); err == nil {
			real = r
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		out = append(out, p)
	}
	return out
}

// sourceName labels a runtime source, marking rootless sockets (those under a
// per-user runtime directory) so the inventory distinguishes them from the
// root daemon.
func sourceName(base, sock string) string {
	if rest, ok := strings.CutPrefix(sock, "/run/user/"); ok {
		uid, _, _ := strings.Cut(rest, "/")
		return base + " (rootless uid " + uid + ")"
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" && strings.HasPrefix(sock, xdg+"/") {
		return base + " (rootless)"
	}
	return base
}

// unixClient makes an HTTP client that dials a unix socket. The host in the URL
// is ignored by the dialer, so any placeholder works.
func unixClient(sock string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
	}
}

// Docker REST API shapes (subset) — shared by Docker and Podman's compat API.
type apiImage struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Size        int64    `json:"Size"`
	Created     int64    `json:"Created"` // unix seconds
}

type apiContainer struct {
	ImageID string `json:"ImageID"`
	Image   string `json:"Image"`
}

func dockerAPIImages(ctx context.Context, sock, runtime string) ([]Image, error) {
	cli := unixClient(sock)
	var raw []apiImage
	if err := getJSON(ctx, cli, "http://d/v1.41/images/json", &raw); err != nil {
		return nil, err
	}
	// Count containers per image (best-effort; ignore errors).
	byImage := map[string]int{}
	var ctrs []apiContainer
	if err := getJSON(ctx, cli, "http://d/v1.41/containers/json?all=1", &ctrs); err == nil {
		for _, c := range ctrs {
			key := c.ImageID
			if key == "" {
				key = c.Image
			}
			byImage[key]++
		}
	}

	var out []Image
	for _, im := range raw {
		digest := firstDigest(im.RepoDigests)
		var created time.Time
		if im.Created > 0 {
			created = time.Unix(im.Created, 0)
		}
		if len(im.RepoTags) == 0 {
			// Untagged (dangling) image: still track it by ID/digest.
			out = append(out, Image{
				Runtime: runtime, ID: shortID(im.ID), Digest: digest,
				Size: im.Size, Containers: byImage[im.ID], Created: created,
			})
			continue
		}
		for _, rt := range im.RepoTags {
			if rt == "<none>:<none>" {
				continue
			}
			repo, tag := splitRepoTag(rt)
			out = append(out, Image{
				Runtime: runtime, Repository: repo, Tag: tag, ID: shortID(im.ID),
				Digest: digest, Size: im.Size, Containers: byImage[im.ID], Created: created,
			})
		}
	}
	return out, nil
}

func getJSON(ctx context.Context, cli *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(v)
}

// --- crictl (containerd/CRI-O, as used by Kubernetes) ---

type crictlList struct {
	Images []struct {
		ID          string   `json:"id"`
		RepoTags    []string `json:"repoTags"`
		RepoDigests []string `json:"repoDigests"`
		Size        string   `json:"size"` // bytes as a string
	} `json:"images"`
}

func crictlImages(ctx context.Context) ([]Image, error) {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "crictl", "images", "-o", "json").Output()
	if err != nil {
		return nil, err
	}
	return parseCrictl(out)
}

func parseCrictl(b []byte) ([]Image, error) {
	var list crictlList
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	var out []Image
	for _, im := range list.Images {
		digest := firstDigest(im.RepoDigests)
		size := parseInt64(im.Size)
		if len(im.RepoTags) == 0 {
			out = append(out, Image{Runtime: "cri", ID: shortID(im.ID), Digest: digest, Size: size})
			continue
		}
		for _, rt := range im.RepoTags {
			repo, tag := splitRepoTag(rt)
			out = append(out, Image{
				Runtime: "cri", Repository: repo, Tag: tag,
				ID: shortID(im.ID), Digest: digest, Size: size,
			})
		}
	}
	return out, nil
}

// --- small helpers ---

// splitRepoTag splits "repo:tag" at the final ':' that is not part of a
// registry host:port (a ':' before a '/' is a port, not a tag separator).
func splitRepoTag(s string) (repo, tag string) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 || strings.IndexByte(s[i:], '/') >= 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

func firstDigest(ds []string) string {
	for _, d := range ds {
		if i := strings.IndexByte(d, '@'); i >= 0 {
			return d[i+1:]
		}
		if d != "" {
			return d
		}
	}
	return ""
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func parseInt64(s string) int64 {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return n
		}
		n = n*10 + int64(c-'0')
	}
	return n
}
