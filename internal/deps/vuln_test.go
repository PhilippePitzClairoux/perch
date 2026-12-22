package deps

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

const trivyFixture = `Some banner line trivy prints first
{
  "SchemaVersion": 2,
  "ArtifactName": "perchtest:latest",
  "Results": [
    {
      "Target": "perchtest:latest (debian 13)",
      "Class": "os-pkgs",
      "Vulnerabilities": [
        {"VulnerabilityID":"CVE-2024-1111","PkgName":"openssl","InstalledVersion":"3.0.1","FixedVersion":"3.0.2","Severity":"CRITICAL","Title":"openssl flaw","PrimaryURL":"https://x/CVE-2024-1111"},
        {"VulnerabilityID":"CVE-2024-2222","PkgName":"zlib","InstalledVersion":"1.2.11","FixedVersion":"","Severity":"MEDIUM","Title":"zlib flaw"},
        {"VulnerabilityID":"CVE-2024-3333","PkgName":"bash","InstalledVersion":"5.2","Severity":"low"}
      ]
    }
  ]
}`

// argsContain reports whether flag appears immediately before value in args.
func argsContain(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func TestScanParsesTrivy(t *testing.T) {
	inv := Inventory{Images: []Image{{Runtime: "docker", Repository: "perchtest", Tag: "latest", ID: "abc"}}}
	calls := 0
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls++
		if len(args) > 0 && args[0] == "--version" {
			return []byte("Version: 0.50.0\n"), nil
		}
		// Assert we scan the right image ref.
		if got := args[len(args)-1]; got != "perchtest:latest" {
			t.Errorf("expected image ref perchtest:latest, got %q", got)
		}
		// By default, trivy is restricted to local image stores (no registry pull).
		if !argsContain(args, "--image-src", "docker,containerd,podman") {
			t.Errorf("expected local-only --image-src, got args %v", args)
		}
		return []byte(trivyFixture), nil
	}

	rep := Scan(context.Background(), inv, ScanOptions{Runner: run, TrivyPath: "trivy"})
	if !rep.Available {
		t.Fatalf("expected available scanner, err=%q", rep.Err)
	}
	if rep.Version != "Version: 0.50.0" {
		t.Errorf("version: %q", rep.Version)
	}
	if len(rep.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(rep.Targets))
	}
	tr := rep.Targets[0]
	if len(tr.Vulns) != 3 {
		t.Fatalf("expected 3 vulns, got %d", len(tr.Vulns))
	}
	// Sorted most-severe first.
	if tr.Vulns[0].Severity != "critical" || tr.Vulns[0].ID != "CVE-2024-1111" {
		t.Errorf("sort order wrong: %+v", tr.Vulns[0])
	}
	if tr.Vulns[0].Fixed != "3.0.2" {
		t.Errorf("fixed version lost: %+v", tr.Vulns[0])
	}
	if rep.Summary["critical"] != 1 || rep.Summary["medium"] != 1 || rep.Summary["low"] != 1 {
		t.Errorf("summary wrong: %+v", rep.Summary)
	}
}

func TestScanImageSourceLocalVsPull(t *testing.T) {
	inv := Inventory{Images: []Image{{Runtime: "docker", Repository: "alpine", Tag: "3.19", ID: "abc"}}}
	mk := func(allowPull bool) []string {
		var captured []string
		run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--version" {
				return []byte("v\n"), nil
			}
			captured = args
			return []byte(`{"Results":[]}`), nil
		}
		Scan(context.Background(), inv, ScanOptions{Runner: run, TrivyPath: "trivy", AllowPull: allowPull})
		return captured
	}
	// Default: local image stores only.
	if local := mk(false); !argsContain(local, "--image-src", "docker,containerd,podman") {
		t.Errorf("default scan should restrict to local image stores, got %v", local)
	}
	// AllowPull: no --image-src restriction, so trivy's default (incl. remote) applies.
	pull := mk(true)
	for i, a := range pull {
		if a == "--image-src" {
			t.Errorf("AllowPull should not pass --image-src, found at %d in %v", i, pull)
		}
	}
}

func TestScanHostIncluded(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "--version" {
			return []byte("v1\n"), nil
		}
		if args[0] != "rootfs" {
			t.Errorf("expected rootfs scan for host, got %v", args)
		}
		return []byte(`{"Results":[{"Target":"host","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"curl","Severity":"HIGH"}]}]}`), nil
	}
	rep := Scan(context.Background(), Inventory{}, ScanOptions{Runner: run, ScanHost: true})
	if len(rep.Targets) != 1 || rep.Targets[0].Kind != "host" {
		t.Fatalf("host target missing: %+v", rep.Targets)
	}
	if rep.Summary["high"] != 1 {
		t.Errorf("host high count: %+v", rep.Summary)
	}
}

func TestScanNativeNoDB(t *testing.T) {
	rep := Scan(context.Background(), Inventory{}, ScanOptions{Native: true, CacheDir: t.TempDir()})
	if rep.Available {
		t.Fatal("expected unavailable with no OSV index")
	}
	if rep.Scanner != "osv" || !strings.Contains(rep.Err, "vulndb sync") {
		t.Errorf("expected guidance to sync, got scanner=%q err=%q", rep.Scanner, rep.Err)
	}
}

func TestScanNativeLoadsIndex(t *testing.T) {
	// Build a tiny index on disk via the fixture sync, then scan an empty
	// inventory: the scanner should be available with zero targets.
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

func TestMatchIntoSourceName(t *testing.T) {
	// A binary package whose source name differs is matched by the source name
	// (how OSV keys distro advisories), and the finding is labelled by the
	// binary name actually installed.
	idx := &OSVIndex{Entries: map[string][]OSVEntry{
		osvKey("Debian:13", "openssl"): {{ID: "CVE-2024-X", Severity: "high", Ranges: []OSVInterval{{Introduced: "0", Fixed: "3.0.2"}}}},
	}}
	tr := TargetReport{Target: "img", Kind: "image", Summary: map[string]int{}}
	matchInto(&tr, idx, "Debian:13", []Package{{Name: "libssl3", Source: "openssl", Version: "3.0.1", Manager: "dpkg"}})
	if len(tr.Vulns) != 1 || tr.Vulns[0].ID != "CVE-2024-X" || tr.Vulns[0].Pkg != "libssl3" {
		t.Fatalf("source-name match failed: %+v", tr.Vulns)
	}
}

func TestScanTrivyAbsent(t *testing.T) {
	// No Runner + a binary name that cannot exist exercises the LookPath guard.
	rep := Scan(context.Background(), Inventory{}, ScanOptions{TrivyPath: "trivy-does-not-exist-xyz"})
	if rep.Available {
		t.Fatal("expected unavailable when binary missing")
	}
	if !strings.Contains(rep.Err, "not found") {
		t.Errorf("expected not-found error, got %q", rep.Err)
	}
}

func TestImageRef(t *testing.T) {
	cases := []struct {
		im   Image
		want string
	}{
		{Image{Repository: "nginx", Tag: "1.25"}, "nginx:1.25"},
		{Image{Repository: "<none>", Tag: "<none>", ID: "sha256:abc"}, "sha256:abc"},
		{Image{Repository: "redis"}, "redis"},
		{Image{ID: "deadbeef"}, "deadbeef"},
	}
	for _, c := range cases {
		if got := imageRef(c.im); got != c.want {
			t.Errorf("imageRef(%+v)=%q want %q", c.im, got, c.want)
		}
	}
}
