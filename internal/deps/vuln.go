package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Vuln is one vulnerability finding against an installed package or image layer.
type Vuln struct {
	ID        string `json:"id"`                  // CVE-/GHSA- identifier
	Severity  string `json:"severity"`            // critical|high|medium|low|none|unknown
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

// VulnReport is the result of a vulnerability scan across the inventory. The
// matcher is always OSV; container images are enumerated either by trivy (as an
// SBOM producer) or, when trivy is absent or disabled, by perch's own pure-Go
// container-socket extraction.
type VulnReport struct {
	Scanner   string         `json:"scanner"` // always "osv"
	Version   string         `json:"version,omitempty"`
	Available bool           `json:"available"` // whether the OSV index was usable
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
	// CacheDir is where the offline OSV index lives. Required: OSV is always the
	// matcher.
	CacheDir string
	// TrivyPath overrides the trivy binary location (default: look up "trivy").
	// trivy is used only as an SBOM producer for images; its own vulnerability
	// database is never consulted.
	TrivyPath string
	// Native forces perch's pure-Go container-socket extraction for images even
	// when trivy is present. Host packages are always read in pure Go.
	Native bool
	// Runner overrides command execution (tests). Default execs the real binary.
	Runner Runner
	// MaxImages caps how many images are scanned (0 = a built-in bound).
	MaxImages int
	// ScanHost, when true, scans the host's own package database too.
	ScanHost bool
	// PerTarget bounds a single target scan; 0 uses a default.
	PerTarget time.Duration
	// AllowPull lets trivy pull an image from a remote registry when it is not
	// present in a local image store. The default (false) restricts trivy to the
	// local docker/containerd/podman stores.
	AllowPull bool
	// Sockets overrides the container sockets probed for the pure-Go extractor.
	// Nil probes the default docker/podman sockets.
	Sockets []string
	// ComposeRoot, when set, discovers docker-compose files under this directory
	// and scans each service passively: its build-context dependency lockfiles
	// and any already-local image it references (image: and Dockerfile FROM).
	// No image is ever built or pulled for compose scanning.
	ComposeRoot string
}

// trivyMax is the default cap on images scanned in one pass, so a host with a
// large image cache cannot turn a scan into an unbounded job.
const trivyMax = 40

// noDBMessage is returned when the OSV index is missing; it names the command
// that builds one.
const noDBMessage = "no local vulnerability database — run 'perch vulndb sync' (or start the daemon with -vuln-scan, which syncs automatically)"

// Scan runs a best-effort vulnerability scan of the inventory. OSV is always
// the matcher; it never returns an error — a missing index or a failing
// extractor is reported via Available/Err. ctx bounds the whole scan; each
// image also gets its own smaller budget.
func Scan(ctx context.Context, inv Inventory, opt ScanOptions) VulnReport {
	rep := VulnReport{Scanner: "osv", ScannedAt: time.Now(), Summary: map[string]int{}}

	idx, err := LoadOSV(opt.CacheDir)
	if err != nil {
		rep.Err = noDBMessage
		return rep
	}
	rep.Available = true
	rep.Version = fmt.Sprintf("osv: %d advisories across %s, synced %s",
		idx.Count, strings.Join(sortedEcosystems(idx.Ecosystems), ","), idx.SyncedAt.Format("2006-01-02"))

	perTarget := opt.PerTarget
	if perTarget <= 0 {
		perTarget = 2 * time.Minute
	}
	maxImages := opt.MaxImages
	if maxImages <= 0 {
		maxImages = trivyMax
	}

	run := opt.Runner
	if run == nil {
		run = execRunner
	}
	// Decide the image extractor: trivy as an SBOM producer when available and
	// not disabled, otherwise the pure-Go container-socket reader. Needed when
	// there are images to scan or a compose tree to walk; a host-only scan never
	// touches trivy.
	trivyBin := ""
	if len(inv.Images) > 0 || opt.ComposeRoot != "" {
		if !opt.Native {
			trivyBin = resolveTrivy(opt, run)
		}
		if trivyBin != "" {
			if out, err := run(ctx, trivyBin, "--version"); err == nil {
				rep.Version += "; images via trivy " + firstLine(string(out))
			} else {
				rep.Version += "; images via trivy SBOM"
			}
		} else {
			rep.Version += "; images via container socket"
		}
	}

	// ---- host packages (always pure-Go) ----
	if opt.ScanHost {
		tr := TargetReport{Target: "host packages", Kind: "host", Summary: map[string]int{}}
		eco := hostEcosystem()
		if eco == "" {
			tr.Err = "could not determine host distro from /etc/os-release"
		} else {
			fillTarget(&tr, idx, refsFromPackages(eco, inv.Packages))
		}
		rep.Targets = append(rep.Targets, tr)
	}

	// ---- container images ----
	var sockets []string
	if trivyBin == "" {
		sockets = opt.Sockets
		if sockets == nil {
			sockets = existingSockets(append(dockerSocketCandidates(Options{}), podmanSocketCandidates(Options{})...))
		}
	}
	// extractByRef pulls one image's components with whichever extractor is in
	// effect. Shared by the image loop and compose scanning.
	extractByRef := func(ref string) ([]pkgRef, error) {
		if trivyBin != "" {
			return trivySBOM(ctx, run, trivyBin, perTarget, ref, opt.AllowPull)
		}
		return socketRefs(ctx, sockets, ref)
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
		tr := TargetReport{Target: ref, Kind: "image", Summary: map[string]int{}}

		var refs []pkgRef
		var xerr error
		if trivyBin != "" {
			refs, xerr = trivySBOM(ctx, run, trivyBin, perTarget, ref, opt.AllowPull)
		} else {
			// The pure-Go reader only reaches docker/podman socket images.
			if im.Runtime != "docker" && im.Runtime != "podman" {
				continue
			}
			refs, xerr = socketRefs(ctx, sockets, ref)
		}
		switch {
		case errors.Is(xerr, errNoPackages):
			// Readable image with nothing to match (distroless/scratch): clean.
		case xerr != nil:
			tr.Err = trimErr(xerr)
		default:
			fillTarget(&tr, idx, refs)
		}
		rep.Targets = append(rep.Targets, tr)
	}

	// ---- docker-compose services (passive: never builds or pulls) ----
	if opt.ComposeRoot != "" {
		rep.Targets = append(rep.Targets, scanCompose(ctx, idx, opt.ComposeRoot, extractByRef)...)
	}

	for _, t := range rep.Targets {
		for sev, n := range t.Summary {
			rep.Summary[sev] += n
		}
	}
	return rep
}

// resolveTrivy returns the trivy binary to use as an SBOM producer, or "" if it
// is not usable. With an injected Runner (tests) the configured path is trusted;
// otherwise it must resolve on PATH.
func resolveTrivy(opt ScanOptions, run Runner) string {
	bin := opt.TrivyPath
	if bin == "" {
		bin = "trivy"
	}
	if opt.Runner != nil {
		return bin // test runner: trust the name
	}
	if _, err := exec.LookPath(bin); err != nil {
		return ""
	}
	return bin
}

// pkgRef is one installed component to match: an ecosystem, the installed name
// and version, and an optional alternate name (a source/origin package) that
// OSV may key the advisory under.
type pkgRef struct {
	eco, name, version, alt string
}

// refsFromPackages turns a single-ecosystem package set (host or a pure-Go
// image read) into match refs, carrying the source name as the alternate.
func refsFromPackages(eco string, pkgs []Package) []pkgRef {
	refs := make([]pkgRef, 0, len(pkgs))
	for _, p := range pkgs {
		refs = append(refs, pkgRef{eco: eco, name: p.Name, version: p.Version, alt: p.Source})
	}
	return refs
}

// socketRefs extracts an image's OS packages over the container socket.
func socketRefs(ctx context.Context, sockets []string, ref string) ([]pkgRef, error) {
	ic, err := extractImage(ctx, sockets, ref)
	if err != nil {
		return nil, err
	}
	if ic.Ecosystem == "" {
		return nil, errors.New("unrecognized distro (no OSV ecosystem); packages not matched")
	}
	return refsFromPackages(ic.Ecosystem, ic.Packages), nil
}

// fillTarget matches refs against the index and fills a TargetReport, deduping
// findings by advisory id and sorting most-severe first.
func fillTarget(tr *TargetReport, idx *OSVIndex, refs []pkgRef) {
	byID := map[string]Vuln{}
	for _, r := range refs {
		if r.version == "" {
			continue
		}
		// Try the source/origin name first (how OSV keys distro advisories),
		// then the installed binary name.
		names := make([]string, 0, 2)
		if r.alt != "" && r.alt != r.name {
			names = append(names, r.alt)
		}
		names = append(names, r.name)
		for _, n := range names {
			for _, v := range idx.Match(r.eco, n, r.version) {
				v.Target = tr.Target
				v.Pkg = r.name // label by the name actually installed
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
	sortVulns(tr.Vulns)
}

func sortVulns(vs []Vuln) {
	sort.SliceStable(vs, func(i, j int) bool {
		a, b := vs[i], vs[j]
		if severityOrder[a.Severity] != severityOrder[b.Severity] {
			return severityOrder[a.Severity] < severityOrder[b.Severity]
		}
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.ID < b.ID
	})
}

// ---- trivy SBOM extraction (CycloneDX) ----

// cyclonedxDoc is the subset of a CycloneDX SBOM we consume.
type cyclonedxDoc struct {
	Components []struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"components"`
}

// trivySBOM runs trivy as a pure SBOM producer (no vulnerability database) and
// turns its CycloneDX components into match refs. Each component's package URL
// carries the ecosystem, name and version, so one image can yield refs across
// several ecosystems (OS packages plus in-image language dependencies).
func trivySBOM(ctx context.Context, run Runner, bin string, budget time.Duration, ref string, allowPull bool) ([]pkgRef, error) {
	cctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	args := []string{"image", "--format", "cyclonedx", "--quiet"}
	if !allowPull {
		// Restrict to local image stores so a scan never pulls from a registry.
		args = append(args, "--image-src", "docker,containerd,podman")
	}
	args = append(args, ref)
	out, err := run(cctx, bin, args...)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	var doc cyclonedxDoc
	if jerr := json.Unmarshal(trimToJSON(out), &doc); jerr != nil {
		return nil, errors.New("parsing trivy SBOM: " + jerr.Error())
	}
	var refs []pkgRef
	for _, c := range doc.Components {
		if c.Purl == "" {
			continue
		}
		eco, name, version, ok := osvEcosystemFromPurl(c.Purl)
		if !ok {
			continue
		}
		if version == "" {
			version = c.Version
		}
		if name == "" {
			name = c.Name
		}
		if name == "" || version == "" {
			continue
		}
		refs = append(refs, pkgRef{eco: eco, name: name, version: version})
	}
	if len(refs) == 0 {
		return nil, errNoPackages
	}
	return refs, nil
}

// osvEcosystemFromPurl maps a package URL (purl) to an OSV ecosystem, package
// name and version. Returns ok=false for a purl whose type perch does not map.
//
//	pkg:deb/debian/bash@5.1-2?distro=debian-12  -> Debian:12, bash, 5.1-2
//	pkg:apk/alpine/musl@1.2?distro=alpine-3.19  -> Alpine:v3.19, musl, 1.2
//	pkg:npm/lodash@4.17.20                       -> npm, lodash, 4.17.20
func osvEcosystemFromPurl(purl string) (eco, name, version string, ok bool) {
	if !strings.HasPrefix(purl, "pkg:") {
		return "", "", "", false
	}
	body := purl[len("pkg:"):]
	// Split off qualifiers (?a=b&...) and subpath (#...).
	quals := map[string]string{}
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	if i := strings.IndexByte(body, '?'); i >= 0 {
		for _, kv := range strings.Split(body[i+1:], "&") {
			if p := strings.SplitN(kv, "=", 2); len(p) == 2 {
				quals[p[0]], _ = urlDecode(p[1])
			}
		}
		body = body[:i]
	}
	// body is TYPE/NAMESPACE.../NAME@VERSION
	atVer := ""
	if i := strings.LastIndexByte(body, '@'); i >= 0 {
		atVer = body[i+1:]
		body = body[:i]
	}
	segs := strings.Split(body, "/")
	if len(segs) < 2 {
		return "", "", "", false
	}
	ptype := strings.ToLower(segs[0])
	namespace := ""
	if len(segs) >= 3 {
		namespace = strings.ToLower(segs[1])
	}
	rawName := segs[len(segs)-1]
	name, _ = urlDecode(rawName)
	// Go module names keep their namespace; other types use the last segment.
	if ptype == "golang" && len(segs) >= 3 {
		name, _ = urlDecode(strings.Join(segs[1:], "/"))
	}
	version, _ = urlDecode(atVer)
	// dpkg/rpm epochs may ride in a qualifier rather than the version string.
	if ep := quals["epoch"]; ep != "" && ep != "0" && !strings.Contains(version, ":") {
		version = ep + ":" + version
	}

	switch ptype {
	case "deb":
		eco = distroEcosystem(namespace, quals["distro"])
	case "apk":
		eco = distroEcosystem("alpine", quals["distro"])
	case "rpm":
		eco = distroEcosystem(namespace, quals["distro"])
	case "npm":
		eco = "npm"
	case "pypi":
		eco = "PyPI"
	case "golang":
		eco = "Go"
	case "gem":
		eco = "RubyGems"
	case "cargo":
		eco = "crates.io"
	case "composer":
		eco = "Packagist"
	case "maven":
		eco = "Maven"
		if namespace != "" {
			name, _ = urlDecode(namespace + ":" + rawName)
		}
	case "nuget":
		eco = "NuGet"
	case "hex":
		eco = "Hex"
	case "pub":
		eco = "Pub"
	default:
		return "", "", "", false
	}
	if eco == "" {
		return "", "", "", false
	}
	return eco, name, version, true
}

// distroEcosystem builds an OSV OS ecosystem string from a purl namespace and
// the "distro" qualifier (e.g. "debian-12", "ubuntu-22.04", "alpine-3.19.1").
func distroEcosystem(namespace, distro string) string {
	ver := ""
	if i := strings.IndexByte(distro, '-'); i >= 0 {
		ver = distro[i+1:]
	}
	switch namespace {
	case "debian":
		if major, _, ok := strings.Cut(ver, "."); ok {
			return "Debian:" + major
		}
		if ver != "" {
			return "Debian:" + ver
		}
	case "ubuntu":
		return "Ubuntu:" + ver
	case "alpine":
		parts := strings.Split(ver, ".")
		if len(parts) >= 2 {
			return "Alpine:v" + parts[0] + "." + parts[1]
		}
		if ver != "" {
			return "Alpine:v" + ver
		}
	}
	return ""
}

func urlDecode(s string) (string, bool) {
	d, err := url.QueryUnescape(s)
	if err != nil {
		return s, false
	}
	return d, true
}

// ---- small helpers ----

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

// imageRef renders the best scannable reference for an image: repo:tag when
// known, otherwise the id/digest.
func imageRef(im Image) string {
	if im.Repository != "" {
		if im.Repository == "<none>" {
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
// the document) so json.Unmarshal sees a clean document.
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
