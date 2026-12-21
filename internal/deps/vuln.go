package deps

import (
	"context"
	"encoding/json"
	"errors"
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
var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}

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
}

// trivyMax is the default cap on images scanned in one pass, so a host with a
// large image cache cannot turn a scan into an unbounded job.
const trivyMax = 40

// Scan runs a best-effort vulnerability scan of the inventory using trivy if it
// is available. It never returns an error: a missing or failing scanner is
// reported via Available/Err, matching the rest of this package. ctx bounds the
// whole scan; each target also gets its own smaller budget.
func Scan(ctx context.Context, inv Inventory, opt ScanOptions) VulnReport {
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
		tr := scanOne(ctx, run, bin, perTarget, ref, "image",
			"image", "--scanners", "vuln", "--format", "json", "--quiet", ref)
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
