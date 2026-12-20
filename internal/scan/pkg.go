package scan

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// PkgState is the package-manager verdict for a file.
type PkgState string

const (
	PkgUnknown    PkgState = ""           // no package database, or not checked
	PkgVerified   PkgState = "verified"   // digest matches the package database
	PkgModified   PkgState = "modified"   // owned by a package, contents differ
	PkgUnpackaged PkgState = "unpackaged" // in a system directory, owned by no package
)

// PkgResult is the package check outcome.
type PkgResult struct {
	State   PkgState `json:"state,omitempty"`
	Package string   `json:"package,omitempty"`
}

// Packages verifies files against the dpkg database (md5sums), falling back
// to "rpm -Vf" on RPM systems.
type Packages struct {
	root string // for tests; "" means /

	mu       sync.Mutex
	loaded   time.Time
	dirMtime time.Time
	sums     map[string]pkgSum // absolute path -> sum
	diverted map[string]bool
	rpm      string
}

type pkgSum struct {
	pkg string
	md5 string
}

// NewPackages returns a verifier; it detects the package manager lazily.
func NewPackages() *Packages { return &Packages{} }

func (p *Packages) path(s string) string { return filepath.Join(p.root+"/", s) }

// Available reports whether a package database was found.
func (p *Packages) Available() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshLocked()
	return p.sums != nil || p.rpm != ""
}

// systemDirs hold files that should all come from packages.
var systemDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/",
	"/lib/", "/lib64/", "/usr/libexec/"}

// SystemPath reports whether path is under a package-managed system directory.
func SystemPath(path string) bool {
	for _, d := range systemDirs {
		if strings.HasPrefix(path, d) {
			// Language package managers and DKMS write here legitimately.
			return !strings.Contains(path, "/python3/dist-packages/") && !strings.Contains(path, "/site-packages/") &&
				!strings.HasPrefix(path, "/usr/lib/node_modules/") && !strings.HasPrefix(path, "/lib/modules/") &&
				!strings.HasPrefix(path, "/usr/lib/modules/")
		}
	}
	return false
}

// usrMerged maps a path to its alternative spelling on merged-/usr systems
// (/bin/ls <-> /usr/bin/ls).
func usrMerged(path string) string {
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/libx32/"} {
		if strings.HasPrefix(path, d) {
			return "/usr" + path
		}
		if strings.HasPrefix(path, "/usr"+d) {
			return path[4:]
		}
	}
	return ""
}

// Check returns the package verdict for path whose contents hash to md5sum.
func (p *Packages) Check(path, md5sum string) PkgResult {
	p.mu.Lock()
	p.refreshLocked()
	sums, diverted, rpm := p.sums, p.diverted, p.rpm
	p.mu.Unlock()

	if sums != nil {
		if diverted[path] {
			return PkgResult{}
		}
		s, ok := sums[path]
		if !ok {
			if alt := usrMerged(path); alt != "" {
				s, ok = sums[alt]
			}
		}
		if !ok {
			// Also try the fully resolved path (alternatives symlinks).
			if real, err := filepath.EvalSymlinks(p.path(path)); err == nil && p.root == "" && real != path {
				s, ok = sums[real]
				if !ok {
					if alt := usrMerged(real); alt != "" {
						s, ok = sums[alt]
					}
				}
			}
		}
		switch {
		case ok && s.md5 == md5sum:
			return PkgResult{State: PkgVerified, Package: s.pkg}
		case ok:
			return PkgResult{State: PkgModified, Package: s.pkg}
		case SystemPath(path):
			return PkgResult{State: PkgUnpackaged}
		}
		return PkgResult{}
	}
	if rpm != "" {
		return rpmVerify(rpm, path)
	}
	return PkgResult{}
}

// refreshLocked (re)loads the dpkg index when the info directory changed,
// at most every 10 seconds.
func (p *Packages) refreshLocked() {
	if time.Since(p.loaded) < 10*time.Second {
		return
	}
	p.loaded = time.Now()
	info := p.path("/var/lib/dpkg/info")
	st, err := os.Stat(info)
	if err != nil {
		if p.rpm == "" {
			if path, err := exec.LookPath("rpm"); err == nil && p.root == "" {
				if _, err := os.Stat("/var/lib/rpm"); err == nil {
					p.rpm = path
				}
			}
		}
		return
	}
	if p.sums != nil && st.ModTime().Equal(p.dirMtime) {
		return
	}
	p.dirMtime = st.ModTime()
	files, _ := filepath.Glob(filepath.Join(info, "*.md5sums"))
	sums := make(map[string]pkgSum, 1<<16)
	for _, f := range files {
		pkg := strings.TrimSuffix(filepath.Base(f), ".md5sums")
		pkg, _, _ = strings.Cut(pkg, ":") // libc6:amd64
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for line := range bytes.SplitSeq(data, []byte{'\n'}) {
			sum, file, ok := bytes.Cut(line, []byte("  "))
			if !ok || len(sum) != 32 {
				continue
			}
			sums["/"+string(file)] = pkgSum{pkg: pkg, md5: string(sum)}
		}
	}
	p.sums = sums
	p.diverted = readDiversions(p.path("/var/lib/dpkg/diversions"))
}

// readDiversions returns the diverted-to and diverted-from paths, whose
// contents legitimately differ from the md5sums of their original package.
func readDiversions(path string) map[string]bool {
	out := map[string]bool{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for i := 0; sc.Scan(); i++ {
		if i%3 != 2 { // records are: from, to, package
			out[sc.Text()] = true
		}
	}
	return out
}

func rpmVerify(rpm, path string) PkgResult {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, rpm, "-Vf", "--nodeps", "--noscripts", "--nomtime",
		"--nouser", "--nogroup", "--nomode", "--nordev", "--nocaps", path).CombinedOutput()
	s := string(out)
	switch {
	case strings.Contains(s, "not owned by any package"):
		if SystemPath(path) {
			return PkgResult{State: PkgUnpackaged}
		}
		return PkgResult{}
	case ctx.Err() != nil:
		return PkgResult{}
	}
	for line := range strings.Lines(s) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[len(f)-1] == path && len(f[0]) >= 3 && f[0][2] == '5' {
			return PkgResult{State: PkgModified}
		}
	}
	return PkgResult{State: PkgVerified}
}
