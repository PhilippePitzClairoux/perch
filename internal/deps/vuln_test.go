package deps

import (
	"context"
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
