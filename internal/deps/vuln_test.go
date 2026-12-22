package deps

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

// cyclonedxFixture is a trivy CycloneDX SBOM for an image carrying one OS
// package (debian openssl) and one in-image language dependency (npm lodash).
const cyclonedxFixture = `Some banner trivy prints first
{
  "bomFormat": "CycloneDX",
  "components": [
    {"type":"operating-system","name":"debian","version":"13"},
    {"type":"library","name":"openssl","version":"3.0.1","purl":"pkg:deb/debian/openssl@3.0.1?arch=amd64&distro=debian-13"},
    {"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}
  ]
}`

// writeTestIndex builds an on-disk OSV index with the given entries.
func writeTestIndex(t *testing.T, entries map[string][]OSVEntry) string {
	t.Helper()
	dir := t.TempDir()
	idx := &OSVIndex{Format: osvFormat, Ecosystems: []string{"Debian", "npm"}, Entries: entries}
	for k := range entries {
		idx.Count += len(entries[k])
	}
	if err := writeIndex(dir, idx); err != nil {
		t.Fatal(err)
	}
	return dir
}

// argsContain reports whether flag appears immediately before value in args.
func argsContain(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func TestScanTrivySBOMMatchedByOSV(t *testing.T) {
	dir := writeTestIndex(t, map[string][]OSVEntry{
		osvKey("Debian:13", "openssl"): {{ID: "CVE-2024-1111", Severity: "critical", Ranges: []OSVInterval{{Introduced: "0", Fixed: "3.0.2"}}}},
		osvKey("npm", "lodash"):        {{ID: "GHSA-lodash", Severity: "high", Ranges: []OSVInterval{{Introduced: "0", Fixed: "4.17.21"}}}},
	})
	inv := Inventory{Images: []Image{{Runtime: "docker", Repository: "perchtest", Tag: "latest", ID: "abc"}}}
	var sbomArgs []string
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--version" {
			return []byte("Version: 0.50.0\n"), nil
		}
		sbomArgs = args
		if got := args[len(args)-1]; got != "perchtest:latest" {
			t.Errorf("expected image ref perchtest:latest, got %q", got)
		}
		return []byte(cyclonedxFixture), nil
	}
	rep := Scan(context.Background(), inv, ScanOptions{Runner: run, TrivyPath: "trivy", CacheDir: dir})

	if !rep.Available || rep.Scanner != "osv" {
		t.Fatalf("expected available osv scanner, got %+v", rep)
	}
	// trivy is invoked as an SBOM producer, restricted to local image stores.
	if !argsContain(sbomArgs, "--format", "cyclonedx") {
		t.Errorf("expected cyclonedx SBOM invocation, got %v", sbomArgs)
	}
	if !argsContain(sbomArgs, "--image-src", "docker,containerd,podman") {
		t.Errorf("expected local-only --image-src, got %v", sbomArgs)
	}
	if len(rep.Targets) != 1 {
		t.Fatalf("expected 1 image target, got %d", len(rep.Targets))
	}
	tr := rep.Targets[0]
	// Both the OS package and the in-image npm dependency should be matched.
	ids := map[string]bool{}
	for _, v := range tr.Vulns {
		ids[v.ID] = true
	}
	if !ids["CVE-2024-1111"] || !ids["GHSA-lodash"] {
		t.Fatalf("expected both OS and npm findings, got %+v", tr.Vulns)
	}
	if tr.Vulns[0].Severity != "critical" {
		t.Errorf("expected most-severe first, got %+v", tr.Vulns[0])
	}
}

func TestScanImageSourceLocalVsPull(t *testing.T) {
	dir := writeTestIndex(t, map[string][]OSVEntry{})
	inv := Inventory{Images: []Image{{Runtime: "docker", Repository: "alpine", Tag: "3.19", ID: "abc"}}}
	mk := func(allowPull bool) []string {
		var captured []string
		run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--version" {
				return []byte("v\n"), nil
			}
			captured = args
			return []byte(`{"components":[]}`), nil
		}
		Scan(context.Background(), inv, ScanOptions{Runner: run, TrivyPath: "trivy", CacheDir: dir, AllowPull: allowPull})
		return captured
	}
	if local := mk(false); !argsContain(local, "--image-src", "docker,containerd,podman") {
		t.Errorf("default scan should restrict to local image stores, got %v", local)
	}
	pull := mk(true)
	for i, a := range pull {
		if a == "--image-src" {
			t.Errorf("AllowPull should not pass --image-src, found at %d in %v", i, pull)
		}
	}
}

func TestScanHostPureGo(t *testing.T) {
	// Host packages are matched in pure Go against the host's own ecosystem; no
	// trivy is invoked for the host. Keyed to the test machine's real ecosystem
	// so the assertion is deterministic wherever os-release is present.
	eco := hostEcosystem()
	if eco == "" {
		t.Skip("no host ecosystem (os-release) on this machine")
	}
	dir := writeTestIndex(t, map[string][]OSVEntry{
		osvKey(eco, "curl"): {{ID: "CVE-HOST", Severity: "high", Ranges: []OSVInterval{{Introduced: "0", Fixed: "9.9.9"}}}},
	})
	inv := Inventory{Packages: []Package{{Name: "curl", Version: "7.0", Manager: "dpkg"}}}
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		t.Errorf("trivy must not run for host packages, got %v", args)
		return nil, nil
	}
	rep := Scan(context.Background(), inv, ScanOptions{Runner: run, TrivyPath: "trivy", CacheDir: dir, ScanHost: true})
	if len(rep.Targets) != 1 || rep.Targets[0].Kind != "host" {
		t.Fatalf("host target missing: %+v", rep.Targets)
	}
	if rep.Summary["high"] != 1 {
		t.Errorf("host high count: %+v (findings %+v)", rep.Summary, rep.Targets[0].Vulns)
	}
}

func TestScanNoDB(t *testing.T) {
	rep := Scan(context.Background(), Inventory{}, ScanOptions{CacheDir: t.TempDir()})
	if rep.Available {
		t.Fatal("expected unavailable with no OSV index")
	}
	if rep.Scanner != "osv" || !strings.Contains(rep.Err, "vulndb sync") {
		t.Errorf("expected guidance to sync, got scanner=%q err=%q", rep.Scanner, rep.Err)
	}
}

func TestScanTrivyAbsentIsNonFatal(t *testing.T) {
	// With a valid index but trivy missing, the scan is still available — trivy
	// absence just means the pure-Go image extractor is used for images. An
	// image in the inventory surfaces the socket-extractor note.
	dir := writeTestIndex(t, map[string][]OSVEntry{})
	inv := Inventory{Images: []Image{{Runtime: "cri", Repository: "k8s.io/pause", Tag: "3.9"}}}
	rep := Scan(context.Background(), inv, ScanOptions{TrivyPath: "trivy-does-not-exist-xyz", CacheDir: dir})
	if !rep.Available {
		t.Fatalf("trivy absence should not disable the OSV scanner: %+v", rep)
	}
	if !strings.Contains(rep.Version, "container socket") {
		t.Errorf("expected socket-extractor note in version, got %q", rep.Version)
	}
}

func TestScanNativeLoadsIndex(t *testing.T) {
	dir := t.TempDir()
	doc := `{"id":"CVE-2024-9","affected":[{"package":{"ecosystem":"Alpine:v3.10","name":"x"},
	  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"}]}]}]}`
	get := func(ctx context.Context, url string) (io.ReadCloser, error) {
		if strings.Contains(url, "/Alpine/") {
			return io.NopCloser(bytes.NewReader(makeOSVZip(t, doc))), nil
		}
		return io.NopCloser(bytes.NewReader(makeOSVZip(t))), nil
	}
	if _, err := SyncOSV(context.Background(), dir, []string{"Alpine"}, get); err != nil {
		t.Fatal(err)
	}
	rep := Scan(context.Background(), Inventory{}, ScanOptions{Native: true, CacheDir: dir})
	if !rep.Available || rep.Scanner != "osv" {
		t.Fatalf("expected available osv scanner, got %+v", rep)
	}
	if len(rep.Targets) != 0 {
		t.Errorf("empty inventory should yield no targets, got %d", len(rep.Targets))
	}
	if !strings.Contains(rep.Version, "advisories") {
		t.Errorf("version line missing advisory count: %q", rep.Version)
	}
}

func TestFillTargetSourceName(t *testing.T) {
	// A binary package whose source name differs is matched by the source name
	// (how OSV keys distro advisories), labelled by the installed binary name.
	idx := &OSVIndex{Entries: map[string][]OSVEntry{
		osvKey("Debian:13", "openssl"): {{ID: "CVE-2024-X", Severity: "high", Ranges: []OSVInterval{{Introduced: "0", Fixed: "3.0.2"}}}},
	}}
	tr := TargetReport{Target: "img", Kind: "image", Summary: map[string]int{}}
	fillTarget(&tr, idx, refsFromPackages("Debian:13", []Package{{Name: "libssl3", Source: "openssl", Version: "3.0.1", Manager: "dpkg"}}))
	if len(tr.Vulns) != 1 || tr.Vulns[0].ID != "CVE-2024-X" || tr.Vulns[0].Pkg != "libssl3" {
		t.Fatalf("source-name match failed: %+v", tr.Vulns)
	}
}

func TestOSVEcosystemFromPurl(t *testing.T) {
	cases := []struct {
		purl               string
		eco, name, version string
		ok                 bool
	}{
		{"pkg:deb/debian/openssl@3.0.1?arch=amd64&distro=debian-13", "Debian:13", "openssl", "3.0.1", true},
		{"pkg:deb/ubuntu/bash@5.1-2?distro=ubuntu-22.04", "Ubuntu:22.04", "bash", "5.1-2", true},
		{"pkg:apk/alpine/musl@1.2.3-r0?distro=alpine-3.19.1", "Alpine:v3.19", "musl", "1.2.3-r0", true},
		{"pkg:npm/lodash@4.17.20", "npm", "lodash", "4.17.20", true},
		{"pkg:pypi/django@2.0", "PyPI", "django", "2.0", true},
		{"pkg:golang/github.com%2Ffoo%2Fbar@1.2.3", "Go", "github.com/foo/bar", "1.2.3", true},
		{"pkg:deb/debian/tar@1.34?epoch=1", "Debian:13", "", "", false}, // no distro -> no eco
		{"pkg:unknowntype/x@1.0", "", "", "", false},
		{"not-a-purl", "", "", "", false},
	}
	for _, c := range cases {
		eco, name, version, ok := osvEcosystemFromPurl(c.purl)
		if ok != c.ok {
			t.Errorf("%s: ok=%v want %v (eco=%q name=%q ver=%q)", c.purl, ok, c.ok, eco, name, version)
			continue
		}
		if !ok {
			continue
		}
		if eco != c.eco || name != c.name || version != c.version {
			t.Errorf("%s: got (%q,%q,%q) want (%q,%q,%q)", c.purl, eco, name, version, c.eco, c.name, c.version)
		}
	}
}

func TestPurlEpochQualifier(t *testing.T) {
	// A dpkg epoch carried as a qualifier is folded into the version string.
	eco, name, version, ok := osvEcosystemFromPurl("pkg:deb/debian/apt@2.6.1?epoch=1&distro=debian-13")
	if !ok || eco != "Debian:13" || name != "apt" || version != "1:2.6.1" {
		t.Fatalf("epoch qualifier: eco=%q name=%q ver=%q ok=%v", eco, name, version, ok)
	}
}
