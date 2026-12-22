package deps

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseNpmLockV3(t *testing.T) {
	data := []byte(`{
	  "name":"app","lockfileVersion":3,
	  "packages":{
	    "":{"name":"app","version":"1.0.0"},
	    "node_modules/lodash":{"version":"4.17.19"},
	    "node_modules/a/node_modules/minimist":{"version":"1.2.5"}
	  }
	}`)
	pkgs, err := parseNpmLock(data)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range pkgs {
		if p.Ecosystem != "npm" {
			t.Errorf("ecosystem = %q", p.Ecosystem)
		}
		got[p.Name] = p.Version
	}
	if got["lodash"] != "4.17.19" || got["minimist"] != "1.2.5" {
		t.Fatalf("npm parse = %v", got)
	}
	if _, ok := got["app"]; ok {
		t.Error("root project should be skipped")
	}
}

func TestParseRequirementsTxt(t *testing.T) {
	data := []byte("# comment\nDjango==3.2.4\nrequests==2.25.1  # inline\nflask[async]==2.0.1\nnumpy>=1.0\n-r other.txt\nurllib3==1.26.5 ; python_version < '3.7'\n")
	pkgs, _ := parseRequirementsTxt(data)
	got := map[string]string{}
	for _, p := range pkgs {
		got[p.Name] = p.Version
	}
	if got["Django"] != "3.2.4" || got["requests"] != "2.25.1" || got["flask"] != "2.0.1" || got["urllib3"] != "1.26.5" {
		t.Fatalf("requirements parse = %v", got)
	}
	if _, ok := got["numpy"]; ok {
		t.Error(">= is not an exact pin and should be skipped")
	}
}

func TestParseGoSum(t *testing.T) {
	data := []byte(`github.com/foo/bar v1.2.3 h1:abc=
github.com/foo/bar v1.2.3/go.mod h1:def=
golang.org/x/net v0.17.0 h1:xyz=
golang.org/x/net v0.17.0/go.mod h1:uvw=
`)
	pkgs, _ := parseGoSum(data)
	got := map[string]string{}
	for _, p := range pkgs {
		if p.Ecosystem != "Go" {
			t.Errorf("ecosystem = %q", p.Ecosystem)
		}
		got[p.Name] = p.Version
	}
	if got["github.com/foo/bar"] != "v1.2.3" || got["golang.org/x/net"] != "v0.17.0" {
		t.Fatalf("go.sum parse = %v", got)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 unique modules (dedup go.mod lines), got %d", len(got))
	}
}

func TestScanLockfilesAndMatch(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("django==2.2.0\n"), 0o644)
	// A vendored lockfile that must be skipped.
	os.MkdirAll(filepath.Join(dir, "node_modules", "x"), 0o755)
	os.WriteFile(filepath.Join(dir, "node_modules", "x", "requirements.txt"), []byte("evil==0.0.1\n"), 0o644)

	pkgs, err := ScanLockfiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "django" {
		t.Fatalf("expected only the top-level django, got %v", pkgs)
	}

	// Match against a tiny OSV index: django < 2.2.1 is vulnerable.
	idx := &OSVIndex{Entries: map[string][]OSVEntry{
		osvKey("PyPI", "django"): {{ID: "CVE-2019-1", Severity: "high", Ranges: []OSVInterval{{Introduced: "0", Fixed: "2.2.1"}}}},
	}}
	reports := MatchLockPackages(idx, pkgs)
	if len(reports) != 1 || len(reports[0].Vulns) != 1 || reports[0].Vulns[0].ID != "CVE-2019-1" {
		t.Fatalf("expected one django vuln, got %+v", reports)
	}
}
