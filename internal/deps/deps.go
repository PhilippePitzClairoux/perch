// Package deps builds a software dependency inventory of the host: the
// installed system packages (from the package manager's own database) and the
// container images known to the local runtimes (Docker, Podman, and
// containerd/Kubernetes via crictl). Everything is best-effort and bounded —
// a source that is absent or unreadable is simply reported as unavailable, and
// nothing here ever blocks indefinitely. It is read-only: it parses on-disk
// databases and queries local runtime sockets/CLIs, never mutating anything.
package deps

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Package is one installed system package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Arch    string `json:"arch,omitempty"`
	Manager string `json:"manager"`          // dpkg | rpm | apk | pacman
	Source  string `json:"source,omitempty"` // source/origin package name, when it differs (used for CVE matching)
}

// Image is one container image known to a local runtime.
type Image struct {
	Runtime    string    `json:"runtime"`             // docker | podman | cri | containerd
	Namespace  string    `json:"namespace,omitempty"` // containerd namespace (moby, k8s.io, …)
	Repository string    `json:"repository,omitempty"`
	Tag        string    `json:"tag,omitempty"`
	ID         string    `json:"id,omitempty"`
	Digest     string    `json:"digest,omitempty"`
	Size       int64     `json:"size,omitempty"`
	Containers int       `json:"containers,omitempty"` // containers using this image
	Created    time.Time `json:"created,omitempty"`
}

// Source records whether one inventory source was present and how it fared.
type Source struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // packages | images
	Available bool   `json:"available"`
	Count     int    `json:"count"`
	Err       string `json:"err,omitempty"`
}

// Inventory is the full dependency snapshot.
type Inventory struct {
	Packages  []Package   `json:"packages"`
	Images    []Image     `json:"images"`
	Sources   []Source    `json:"sources"`
	Collected time.Time   `json:"collected"`
	Vulns     *VulnReport `json:"vulns,omitempty"` // most recent vulnerability scan, if any
}

// Options tunes collection. The zero value probes the real host.
type Options struct {
	// Root overrides the filesystem root for package-database paths (tests).
	Root string
	// DockerSockets / PodmanSockets override the probed runtime sockets (tests).
	// When nil (the default) perch probes the root daemon sockets and every
	// user's rootless socket (DOCKER_HOST/CONTAINER_HOST, XDG_RUNTIME_DIR and
	// /run/user/<uid>/). A non-nil slice is used verbatim.
	DockerSockets []string
	PodmanSockets []string
	// ContainerdSockets overrides the probed containerd control sockets (tests).
	ContainerdSockets []string
	// DisableCrictl / DisableContainerd turn off the crictl (CRI/Kubernetes)
	// and ctr (containerd) image sources.
	DisableCrictl     bool
	DisableContainerd bool
}

const maxDBBytes = 64 << 20 // cap on any single package DB we read

// Collect gathers the inventory. It never returns an error; per-source failures
// are recorded in Sources. ctx bounds the runtime queries.
func Collect(ctx context.Context, opt Options) Inventory {
	inv := Inventory{Collected: time.Now()}

	// ---- system packages ----
	for _, src := range []struct {
		name    string
		collect func() ([]Package, bool, error)
	}{
		{"dpkg", func() ([]Package, bool, error) { return collectDpkg(opt.Root) }},
		{"rpm", func() ([]Package, bool, error) { return collectRpm(ctx, opt.Root) }},
		{"apk", func() ([]Package, bool, error) { return collectApk(opt.Root) }},
		{"pacman", func() ([]Package, bool, error) { return collectPacman(opt.Root) }},
	} {
		pkgs, available, err := src.collect()
		if !available {
			continue // package manager not present on this host
		}
		inv.Packages = append(inv.Packages, pkgs...)
		inv.Sources = append(inv.Sources, Source{
			Name: src.name, Kind: "packages", Available: true,
			Count: len(pkgs), Err: errString(err),
		})
	}

	// ---- container images ----
	inv.collectImages(ctx, opt)

	sort.Slice(inv.Packages, func(i, j int) bool {
		a, b := inv.Packages[i], inv.Packages[j]
		if a.Manager != b.Manager {
			return a.Manager < b.Manager
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	sort.Slice(inv.Images, func(i, j int) bool {
		a, b := inv.Images[i], inv.Images[j]
		if a.Runtime != b.Runtime {
			return a.Runtime < b.Runtime
		}
		if a.Repository != b.Repository {
			return a.Repository < b.Repository
		}
		return a.Tag < b.Tag
	})
	return inv
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// --- dpkg (Debian/Ubuntu): /var/lib/dpkg/status ---

func collectDpkg(root string) ([]Package, bool, error) {
	f, err := os.Open(filepath.Join(root+"/", "var/lib/dpkg/status"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, true, err
	}
	defer f.Close()
	return parseDpkg(f), true, nil
}

// parseDpkg reads dpkg's status file: blank-line-separated stanzas of
// "Field: value" lines. Only fully installed packages are returned.
func parseDpkg(r io.Reader) []Package {
	var out []Package
	var name, version, arch, status, source string
	flush := func() {
		// Status is "want flag state", e.g. "install ok installed"; only the
		// final word "installed" (not "half-installed", "config-files", …)
		// means the package is actually present.
		f := strings.Fields(status)
		if name != "" && len(f) > 0 && f[len(f)-1] == "installed" {
			src := source
			if src == name {
				src = ""
			}
			out = append(out, Package{Name: name, Version: version, Arch: arch, Manager: "dpkg", Source: src})
		}
		name, version, arch, status, source = "", "", "", "", ""
	}
	sc := bufio.NewScanner(io.LimitReader(r, maxDBBytes))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation line
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			name = v
		case "Version":
			version = v
		case "Architecture":
			arch = v
		case "Status":
			status = v
		case "Source":
			// "Source: openssl" or "Source: openssl (1.1.1-1)" — keep the name.
			if sp := strings.IndexByte(v, ' '); sp >= 0 {
				v = v[:sp]
			}
			source = v
		}
	}
	flush()
	return out
}

// --- apk (Alpine): /lib/apk/db/installed ---

func collectApk(root string) ([]Package, bool, error) {
	f, err := os.Open(filepath.Join(root+"/", "lib/apk/db/installed"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, true, err
	}
	defer f.Close()
	return parseApk(f), true, nil
}

// parseApk reads apk's installed DB: blank-line-separated records of "K:value"
// lines (P=name, V=version, A=arch).
func parseApk(r io.Reader) []Package {
	var out []Package
	var name, version, arch, origin string
	flush := func() {
		if name != "" {
			src := origin
			if src == name {
				src = ""
			}
			out = append(out, Package{Name: name, Version: version, Arch: arch, Manager: "apk", Source: src})
		}
		name, version, arch, origin = "", "", "", ""
	}
	sc := bufio.NewScanner(io.LimitReader(r, maxDBBytes))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			name = line[2:]
		case 'V':
			version = line[2:]
		case 'A':
			arch = line[2:]
		case 'o':
			origin = line[2:]
		}
	}
	flush()
	return out
}

// --- pacman (Arch): /var/lib/pacman/local/<name>-<ver>/desc ---

func collectPacman(root string) ([]Package, bool, error) {
	dir := filepath.Join(root+"/", "var/lib/pacman/local")
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, true, err
	}
	var out []Package
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "desc"))
		if err != nil {
			continue
		}
		if p, ok := parsePacmanDesc(string(b)); ok {
			out = append(out, p)
		}
	}
	return out, true, nil
}

// parsePacmanDesc reads one pacman "desc" file: %KEY% headers each followed by
// their value on the next line.
func parsePacmanDesc(s string) (Package, bool) {
	p := Package{Manager: "pacman"}
	lines := strings.Split(s, "\n")
	for i := 0; i < len(lines); i++ {
		switch strings.TrimSpace(lines[i]) {
		case "%NAME%":
			if i+1 < len(lines) {
				p.Name = strings.TrimSpace(lines[i+1])
			}
		case "%VERSION%":
			if i+1 < len(lines) {
				p.Version = strings.TrimSpace(lines[i+1])
			}
		case "%ARCH%":
			if i+1 < len(lines) {
				p.Arch = strings.TrimSpace(lines[i+1])
			}
		}
	}
	return p, p.Name != ""
}

// --- rpm (RHEL/Fedora/SUSE): queried via the rpm CLI, since the rpmdb format
// varies (BDB/sqlite/ndb). Only used when an rpm binary is present. ---

func collectRpm(ctx context.Context, root string) ([]Package, bool, error) {
	// Only applicable on an rpm system (and when we are not under a test root).
	if root != "" {
		return nil, false, nil
	}
	bin, err := exec.LookPath("rpm")
	if err != nil {
		return nil, false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n")
	out, err := cmd.Output()
	if err != nil {
		return nil, true, err
	}
	return parseRpm(string(out)), true, nil
}

func parseRpm(s string) []Package {
	var out []Package
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 1 || f[0] == "" {
			continue
		}
		p := Package{Name: f[0], Manager: "rpm"}
		if len(f) > 1 {
			p.Version = f[1]
		}
		if len(f) > 2 {
			p.Arch = f[2]
		}
		out = append(out, p)
	}
	return out
}
