package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Vuln is one vulnerability finding against an installed package or image layer.
type Vuln struct {
	ID        string `json:"id"`                  // CVE-/GHSA- identifier
	Severity  string `json:"severity"`            // critical|high|medium|low|unknown
	Pkg       string `json:"pkg"`                 // affected package name
	Installed string `json:"installed,omitempty"` // version present
	Fixed     string `json:"fixed,omitempty"`     // first fixed version, if any
	Title     string `json:"title,omitempty"`
	URL       string `json:"url,omitempty"`
	Target    string `json:"target"` // image ref or "host packages"
}

// TargetReport is the set of findings for one scanned target.
type TargetReport struct {
	Target  string         `json:"target"`
	Kind    string         `json:"kind"` // image | host
	Vulns   []Vuln         `json:"vulns"`
	Summary map[string]int `json:"summary"` // by severity
	Err     string         `json:"err,omitempty"`
}

// VulnReport is the result of a vulnerability scan across the inventory.
type VulnReport struct {
	Scanner   string         `json:"scanner"` // e.g. "trivy"
	Version   string         `json:"version,omitempty"`
	Available bool           `json:"available"` // whether a scanner backend was usable
	ScannedAt time.Time      `json:"scanned_at"`
	Targets   []TargetReport `json:"targets"`
	Summary   map[string]int `json:"summary"` // totals by severity across every target
	Err       string         `json:"err,omitempty"`
}

// severityOrder ranks severities most-serious first, for sorting findings.
// "none" (a real CVSS 0.0 rating) ranks below "low" but above "unknown" (which
// means we have no rating at all); both must be listed or they would sort to
// int-zero and float above "critical".
var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "unknown": 5}

// Runner executes an external command and returns its stdout. It is injectable
// so tests can drive the parser without a real trivy binary installed.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.Output()
}

// ScanOptions tunes a vulnerability scan.
type ScanOptions struct {
	// TrivyPath overrides the trivy binary location (default: look up "trivy").
	TrivyPath string
	// Runner overrides command execution (tests). Default execs the real binary.
	Runner Runner
	// MaxImages caps how many images are scanned (0 = a built-in bound).
	MaxImages int
	// ScanHost, when true, scans the host's own package database too.
	ScanHost bool
	// PerTarget bounds a single target scan; 0 uses a default.
	PerTarget time.Duration
	// AllowPull lets trivy pull an image from a remote registry when it is not
	// present in a local image store. The default (false) restricts trivy to
	// the local docker/containerd/podman stores, so it only ever scans images
	// already on the host and never reaches out to a registry.
	AllowPull bool

	// Native selects the embedded OSV scanner instead of trivy: perch extracts
	// each local image's packages over the container socket and matches them
	// against the offline OSV index in CacheDir. No external binary is needed.
	Native bool
	// CacheDir is where the embedded scanner's OSV index lives (native mode).
	CacheDir string
	// Sockets overrides the container sockets probed for image extraction
	// (native mode). Nil probes the default docker/podman sockets.
	Sockets []string
}

// trivyMax is the default cap on images scanned in one pass, so a host with a
// large image cache cannot turn a scan into an unbounded job.
const trivyMax = 40

// Scan runs a best-effort vulnerability scan of the inventory using trivy if it
// is available. It never returns an error: a missing or failing scanner is
// reported via Available/Err, matching the rest of this package. ctx bounds the
// whole scan; each target also gets its own smaller budget.
func Scan(ctx context.Context, inv Inventory, opt ScanOptions) VulnReport {
	if opt.Native {
		return scanNative(ctx, inv, opt)
	}
	rep := VulnReport{Scanner: "trivy", ScannedAt: time.Now(), Summary: map[string]int{}}

	run := opt.Runner
	if run == nil {
		run = execRunner
	}
	bin := opt.TrivyPath
	if bin == "" {
		bin = "trivy"
	}
	if opt.Runner == nil {
		if _, err := exec.LookPath(bin); err != nil {
			rep.Err = "trivy not found on PATH (install it to enable vulnerability scanning)"
			return rep
		}
	}
	rep.Available = true
	if out, err := run(ctx, bin, "--version"); err == nil {
		rep.Version = firstLine(string(out))
	}

	perTarget := opt.PerTarget
	if perTarget <= 0 {
		perTarget = 2 * time.Minute
	}
	maxImages := opt.MaxImages
	if maxImages <= 0 {
		maxImages = trivyMax
	}

	// ---- host packages ----
	if opt.ScanHost {
		tr := scanOne(ctx, run, bin, perTarget, "host packages", "host",
			"rootfs", "--scanners", "vuln", "--pkg-types", "os", "--format", "json", "--quiet", "/")
		rep.Targets = append(rep.Targets, tr)
	}

	// ---- container images ----
	// By default trivy is pointed at the host's local image stores only, so it
	// finds and scans images already present and never pulls from a registry.
	// --image-src is omitted (trivy's default, which includes "remote") only
	// when the operator opts into pulling.
	imageArgs := []string{"image", "--scanners", "vuln", "--format", "json", "--quiet"}
	if !opt.AllowPull {
		imageArgs = append(imageArgs, "--image-src", "docker,containerd,podman")
	}
	seen := map[string]bool{}
	scanned := 0
	for _, im := range inv.Images {
		ref := imageRef(im)
		if ref == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		if scanned >= maxImages {
			rep.Err = appendErr(rep.Err, "image scan capped at "+strconv.Itoa(maxImages))
			break
		}
		scanned++
		args := append(append([]string(nil), imageArgs...), ref)
		tr := scanOne(ctx, run, bin, perTarget, ref, "image", args...)
		rep.Targets = append(rep.Targets, tr)
	}

	// ---- totals ----
	for _, t := range rep.Targets {
		for sev, n := range t.Summary {
			rep.Summary[sev] += n
		}
	}
	return rep
}

// scanOne runs trivy for a single target and parses its JSON report.
func scanOne(ctx context.Context, run Runner, bin string, budget time.Duration, target, kind string, args ...string) TargetReport {
	tr := TargetReport{Target: target, Kind: kind, Summary: map[string]int{}}
	cctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	out, err := run(cctx, bin, args...)
	if err != nil {
		// trivy exits non-zero on some conditions but may still print JSON.
		if len(out) == 0 {
			tr.Err = trimErr(err)
			return tr
		}
	}
	vulns, perr := parseTrivy(out, target)
	if perr != nil {
		tr.Err = appendErr(tr.Err, perr.Error())
		return tr
	}
	tr.Vulns = vulns
	for _, v := range vulns {
		tr.Summary[v.Severity]++
	}
	sort.SliceStable(tr.Vulns, func(i, j int) bool {
		a, b := tr.Vulns[i], tr.Vulns[j]
		if severityOrder[a.Severity] != severityOrder[b.Severity] {
			return severityOrder[a.Severity] < severityOrder[b.Severity]
		}
		return a.Pkg < b.Pkg
	})
	return tr
}

// trivyJSON is the subset of trivy's JSON report we consume.
type trivyJSON struct {
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			PrimaryURL       string `json:"PrimaryURL"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func parseTrivy(b []byte, target string) ([]Vuln, error) {
	b = trimToJSON(b)
	if len(b) == 0 {
		return nil, nil
	}
	var tj trivyJSON
	if err := json.Unmarshal(b, &tj); err != nil {
		return nil, errors.New("parsing trivy output: " + err.Error())
	}
	var out []Vuln
	for _, r := range tj.Results {
		for _, v := range r.Vulnerabilities {
			out = append(out, Vuln{
				ID:        v.VulnerabilityID,
				Severity:  normalizeSeverity(v.Severity),
				Pkg:       v.PkgName,
				Installed: v.InstalledVersion,
				Fixed:     v.FixedVersion,
				Title:     v.Title,
				URL:       v.PrimaryURL,
				Target:    target,
			})
		}
	}
	return out, nil
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "none":
		return "none"
	default:
		return "unknown"
	}
}

// imageRef renders the best trivy-scannable reference for an image: repo:tag
// when known, otherwise the id/digest.
func imageRef(im Image) string {
	if im.Repository != "" {
		if im.Repository == "<none>" {
			// Untagged/dangling image: scan by digest or id if we have one.
			return firstNonEmpty(im.Digest, im.ID)
		}
		if im.Tag != "" && im.Tag != "<none>" {
			return im.Repository + ":" + im.Tag
		}
		return im.Repository
	}
	return firstNonEmpty(im.Digest, im.ID)
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// trimToJSON drops any leading non-JSON noise (trivy may print a banner before
// the report) so json.Unmarshal sees a clean document.
func trimToJSON(b []byte) []byte {
	for i, c := range b {
		if c == '{' || c == '[' {
			return b[i:]
		}
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func trimErr(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return firstLine(string(ee.Stderr))
	}
	return err.Error()
}

func appendErr(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// ---- embedded (OSV, no-trivy) scanner ----

// scanNative matches installed packages against the offline OSV index. It
// extracts each local image's packages over the container socket in pure Go.
func scanNative(ctx context.Context, inv Inventory, opt ScanOptions) VulnReport {
	rep := VulnReport{Scanner: "osv", ScannedAt: time.Now(), Summary: map[string]int{}}
	idx, err := LoadOSV(opt.CacheDir)
	if err != nil {
		rep.Err = "no local vulnerability database — run 'perch vulndb sync' (or start with -vuln-scan, which syncs)"
		return rep
	}
	rep.Available = true
	rep.Version = fmt.Sprintf("osv: %d advisories across %s, synced %s",
		idx.Count, strings.Join(sortedEcosystems(idx.Ecosystems), ","), idx.SyncedAt.Format("2006-01-02"))

	maxImages := opt.MaxImages
	if maxImages <= 0 {
		maxImages = trivyMax
	}
	sockets := opt.Sockets
	if sockets == nil {
		sockets = existingSockets(append(dockerSocketCandidates(Options{}), podmanSocketCandidates(Options{})...))
	}

	// Host packages.
	if opt.ScanHost {
		eco := hostEcosystem()
		tr := TargetReport{Target: "host packages", Kind: "host", Summary: map[string]int{}}
		if eco == "" {
			tr.Err = "could not determine host distro from /etc/os-release"
		} else {
			matchInto(&tr, idx, eco, inv.Packages)
		}
		rep.Targets = append(rep.Targets, tr)
	}

	// Container images (docker/podman only — the socket extraction path).
	seen := map[string]bool{}
	scanned := 0
	for _, im := range inv.Images {
		if im.Runtime != "docker" && im.Runtime != "podman" {
			continue
		}
		ref := imageRef(im)
		if ref == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		if scanned >= maxImages {
			rep.Err = appendErr(rep.Err, "image scan capped at "+strconv.Itoa(maxImages))
			break
		}
		scanned++
		tr := TargetReport{Target: ref, Kind: "image", Summary: map[string]int{}}
		ic, err := extractImage(ctx, sockets, ref)
		if errors.Is(err, errNoPackages) {
			// Readable image, but nothing to match (distroless/scratch): a clean
			// result, not a failure.
			rep.Targets = append(rep.Targets, tr)
			continue
		}
		if err != nil {
			tr.Err = trimErr(err)
			rep.Targets = append(rep.Targets, tr)
			continue
		}
		if ic.Ecosystem == "" {
			tr.Err = "unrecognized distro (no OSV ecosystem); packages not matched"
			rep.Targets = append(rep.Targets, tr)
			continue
		}
		matchInto(&tr, idx, ic.Ecosystem, ic.Packages)
		rep.Targets = append(rep.Targets, tr)
	}

	for _, t := range rep.Targets {
		for sev, n := range t.Summary {
			rep.Summary[sev] += n
		}
	}
	return rep
}

// matchInto matches a package set against the index and fills a TargetReport,
// deduping findings by advisory id and sorting most-severe first.
func matchInto(tr *TargetReport, idx *OSVIndex, ecosystem string, pkgs []Package) {
	byID := map[string]Vuln{}
	for _, p := range pkgs {
		if p.Version == "" {
			continue
		}
		// OSV keys distro advisories by source/origin name; try it first, then
		// the binary name.
		names := []string{}
		if p.Source != "" {
			names = append(names, p.Source)
		}
		names = append(names, p.Name)
		for _, n := range names {
			for _, v := range idx.Match(ecosystem, n, p.Version) {
				v.Target = tr.Target
				// A finding keyed by the binary name we actually installed.
				v.Pkg = p.Name
				if _, dup := byID[v.ID]; !dup {
					byID[v.ID] = v
				}
			}
		}
	}
	for _, v := range byID {
		tr.Vulns = append(tr.Vulns, v)
		tr.Summary[v.Severity]++
	}
	sort.SliceStable(tr.Vulns, func(i, j int) bool {
		a, b := tr.Vulns[i], tr.Vulns[j]
		if severityOrder[a.Severity] != severityOrder[b.Severity] {
			return severityOrder[a.Severity] < severityOrder[b.Severity]
		}
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.ID < b.ID
	})
}

// hostEcosystem derives the OSV ecosystem for the running host.
func hostEcosystem() string {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := os.ReadFile(p); err == nil {
			if eco := ecosystemFromOSRelease(b); eco != "" {
				return eco
			}
		}
	}
	return ""
}
