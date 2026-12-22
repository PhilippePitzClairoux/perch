package deps

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Language-ecosystem dependency scanning (posture / supply-chain visibility).
// Pure-Go parsers read the common lockfiles and emit (ecosystem, name, version)
// tuples that match the offline OSV index the host/image scanners already use.
// These are OSV's native ecosystem names.

// LockPackage is one pinned dependency read from a lockfile.
type LockPackage struct {
	Ecosystem string `json:"ecosystem"` // OSV ecosystem: npm, PyPI, Go
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"` // lockfile it came from
}

// lockfileParsers maps a base filename to its parser.
var lockfileParsers = map[string]func([]byte) ([]LockPackage, error){
	"package-lock.json": parseNpmLock,
	"requirements.txt":  parseRequirementsTxt,
	"go.sum":            parseGoSum,
}

// ScanLockfiles walks root (bounded depth) for supported lockfiles and returns
// every pinned dependency found. Vendored/nested dependency trees under
// node_modules and vendor are skipped to avoid double counting and runaway
// walks.
func ScanLockfiles(root string) ([]LockPackage, error) {
	var out []LockPackage
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "vendor", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		parse, ok := lockfileParsers[d.Name()]
		if !ok {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		pkgs, err := parse(data)
		if err != nil {
			return nil // a malformed lockfile should not abort the whole walk
		}
		for i := range pkgs {
			pkgs[i].Source = path
		}
		out = append(out, pkgs...)
		return nil
	})
	return out, err
}

// --- npm: package-lock.json (v2/v3 "packages", and v1 "dependencies") -------

type npmLock struct {
	Packages map[string]struct {
		Version string `json:"version"`
	} `json:"packages"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

func parseNpmLock(data []byte) ([]LockPackage, error) {
	var l npmLock
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []LockPackage
	add := func(name, ver string) {
		if name == "" || ver == "" {
			return
		}
		k := name + "@" + ver
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, LockPackage{Ecosystem: "npm", Name: name, Version: ver})
	}
	// v2/v3: keys are paths like "node_modules/foo" or "node_modules/a/node_modules/b".
	for path, p := range l.Packages {
		if path == "" {
			continue // the root project itself
		}
		name := path
		if i := strings.LastIndex(path, "node_modules/"); i >= 0 {
			name = path[i+len("node_modules/"):]
		}
		add(name, p.Version)
	}
	// v1: nested "dependencies".
	var walk func(m map[string]npmV1Dep)
	walk = func(m map[string]npmV1Dep) {
		for name, d := range m {
			add(name, d.Version)
			if d.Dependencies != nil {
				walk(d.Dependencies)
			}
		}
	}
	walk(l.Dependencies)
	return out, nil
}

// --- PyPI: requirements.txt (pinned "name==version" only) -------------------

func parseRequirementsTxt(data []byte) ([]LockPackage, error) {
	var out []LockPackage
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue // comments, blanks, and pip options (-r, --hash, …)
		}
		// Strip inline comments and environment markers / extras.
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		// Only exact pins are matchable against a fixed version.
		i := strings.Index(line, "==")
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		ver := strings.TrimSpace(line[i+2:])
		// Drop extras: "name[extra]".
		if b := strings.IndexByte(name, '['); b >= 0 {
			name = name[:b]
		}
		// A trailing ".*" or environment junk makes it non-exact; skip.
		ver = strings.TrimSuffix(ver, ",")
		if name == "" || ver == "" || strings.ContainsAny(ver, " ,*") {
			continue
		}
		out = append(out, LockPackage{Ecosystem: "PyPI", Name: name, Version: ver})
	}
	return out, sc.Err()
}

// --- Go: go.sum -------------------------------------------------------------

func parseGoSum(data []byte) ([]LockPackage, error) {
	seen := map[string]bool{}
	var out []LockPackage
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		mod, ver := f[0], f[1]
		// go.sum lists each module twice (module hash + go.mod hash); the
		// version for the /go.mod line has a "/go.mod" suffix.
		ver = strings.TrimSuffix(ver, "/go.mod")
		if mod == "" || !strings.HasPrefix(ver, "v") {
			continue
		}
		// Ignore pseudo/incompatible noise beyond the base semver for matching.
		ver = strings.TrimSuffix(ver, "+incompatible")
		k := mod + "@" + ver
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, LockPackage{Ecosystem: "Go", Name: mod, Version: ver})
	}
	return out, sc.Err()
}

// MatchLockPackages matches scanned lockfile packages against the OSV index,
// returning a vulnerability report grouped by lockfile source.
func MatchLockPackages(idx *OSVIndex, pkgs []LockPackage) []TargetReport {
	if idx == nil {
		return nil
	}
	bySource := map[string][]LockPackage{}
	for _, p := range pkgs {
		bySource[p.Source] = append(bySource[p.Source], p)
	}
	var reports []TargetReport
	for src, list := range bySource {
		tr := TargetReport{Target: src, Kind: "lockfile", Summary: map[string]int{}}
		byID := map[string]bool{}
		for _, p := range list {
			for _, v := range idx.Match(p.Ecosystem, p.Name, p.Version) {
				key := v.ID + "\x00" + v.Pkg
				if byID[key] {
					continue
				}
				byID[key] = true
				v.Target = src
				tr.Vulns = append(tr.Vulns, v)
				tr.Summary[v.Severity]++
			}
		}
		sortVulns(tr.Vulns)
		reports = append(reports, tr)
	}
	return reports
}
