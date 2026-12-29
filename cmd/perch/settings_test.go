package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/perch/perch/internal/config"
)

func ptr(s string) *string { return &s }

func load(t *testing.T, args ...string) (*settings, *runFlags, error) {
	t.Helper()
	fset, o := newRunFlags(flag.ContinueOnError)
	if err := fset.Parse(args); err != nil {
		t.Fatal(err)
	}
	s, err := loadSettings(fset, o)
	return s, o, err
}

func TestEveryFlagHasAPlace(t *testing.T) {
	seen := map[string]int{}
	for _, g := range settingGroups {
		for _, n := range g.names {
			seen[n]++
		}
	}
	for _, n := range oneShotFlags {
		seen[n]++
	}
	fset, _ := newRunFlags(flag.ContinueOnError)
	fset.VisitAll(func(f *flag.Flag) {
		if seen[f.Name] != 1 {
			t.Errorf("flag -%s is listed %d times in settingGroups and oneShotFlags", f.Name, seen[f.Name])
		}
		delete(seen, f.Name)
	})
	for n := range seen {
		t.Errorf("no such flag: %s", n)
	}
	for _, n := range slices.Concat(listSettings, pathLists) {
		if !isSetting(n) {
			t.Errorf("no such setting: %s", n)
		}
	}
}

func TestLoadSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "perch.yml")
	os.WriteFile(path, []byte("gui: true\ndedup: 5m\nrules: ["+dir+", /does/not/exist]\nsyscall-rate: 7\n"), 0o600)

	s, o, err := load(t, "-config", path, "-dedup", "2m")
	if err != nil {
		t.Fatal(err)
	}
	if !*o.timeline.gui || o.core.dedup.String() != "2m0s" || *o.core.rateLimit != 7 {
		t.Error("the file must apply, and the command line must win")
	}
	if *o.rules.ruleFiles != dir || len(s.notices) != 1 {
		t.Errorf("missing rule path: rules=%q notices=%q", *o.rules.ruleFiles, s.notices)
	}

	os.WriteFile(path, []byte("timeline-addr: 0.0.0.0:99\n"), 0o600)
	if s, o, err := load(t, "-config", path); err != nil || *o.timeline.addr != "127.0.0.1:99" || len(s.notices) != 1 {
		t.Errorf("an address of all networks: %v", err)
	} else if s.checkFile([]byte("timeline-addr: 0.0.0.0:99\n")) == nil {
		t.Error("it can be set again")
	}

	for content, want := range map[string]string{
		"gui: maybe\n": "gui", "nonsense: 1\n": "nonsense", "validate: true\n": "validate",
		"integrity-interval: 0s\n": "integrity-interval", "respond: [explode]\n": "explode", "gui-user: no such user\n": "gui-user", "gui-name: a b\n": "gui-name",
	} {
		os.WriteFile(path, []byte(content), 0o600)
		if _, _, err := load(t, "-config", path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", content, err)
		}
	}
	if _, _, err := load(t, "-config", filepath.Join(dir, "none.yml")); err == nil {
		t.Error("a named file that is missing must be an error")
	}
	if s, _, err := load(t, "-config", ""); err != nil || s.path != "" {
		t.Errorf("no file: %v", err)
	}
}

func TestDefaultConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perch.yml")
	config.Write(path, config.Default)
	_, o, err := load(t, "-config", path)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]bool{"show-excluded": *o.core.showExcluded, "timeline-compress": *o.timeline.compress,
		"timeline": *o.timeline.enabled, "suggest-exclusions": *o.behavior.suggest, "protect": *o.respond.protect,
		"resolve-hosts": *o.core.resolveHosts, "vuln-scan": *o.vuln.scan, "browser": *o.core.trackBrowser, "gui": *o.timeline.gui} {
		if !v {
			t.Errorf("%s is off", name)
		}
	}
	d, _ := config.Parse(config.Default)
	v, _ := d.Values()
	if v["rules"] != "/var/lib/perch/rules/" || v["yara"] != "/var/lib/perch/rules/yara" || v["clamav"] != "/var/lib/perch/clamav" ||
		v["sigma"] != "/var/lib/perch/sigma/sigma/rules/linux/" {
		t.Errorf("paths: %v", v)
	}
}

func TestSaveSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perch.yml")
	os.WriteFile(path, []byte("# mine\ngui: true\ntop: 3\n"), 0o600)
	s, _, err := load(t, "-config", path, "-dedup", "2m")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	for name, v := range map[string]*string{"dedup": ptr("1m"), "nope": ptr("1"), "config": ptr("/x"), "top": ptr("many"),
		"scan-workers": ptr("0"), "rules": ptr("/does/not/exist"), "gui-user": ptr("a\nprotect: false")} {
		if _, err := s.Save(map[string]*string{name: v}); err == nil {
			t.Errorf("%s = %q was accepted", name, *v)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatalf("a refused change was written:\n%s", after)
	}

	done, err := s.Save(map[string]*string{"protect": ptr("true"), "top": nil, "respond": ptr("kill,block")})
	if err != nil || len(done) != 3 {
		t.Fatalf("%q, %v", done, err)
	}
	b, _ := os.ReadFile(path)
	if want := "# mine\ngui: true\n"; !strings.HasPrefix(string(b), want) || strings.Contains(string(b), "top") || !strings.Contains(string(b), "  - kill\n  - block\n") {
		t.Errorf("file:\n%s", b)
	}
	v := s.View().(settingsView)
	if !v.Pending || v.Error != "" {
		t.Errorf("view: %+v", v)
	}
	for _, g := range v.Groups {
		for _, x := range g.Settings {
			if want := x.Name == "protect" || x.Name == "top" || x.Name == "respond"; x.Pending != want {
				t.Errorf("%s: pending = %v", x.Name, x.Pending)
			}
			if x.Fixed != (x.Name == "dedup") {
				t.Errorf("%s: fixed = %v", x.Name, x.Fixed)
			}
		}
	}
}

func TestFolderPrefixes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/usr", filepath.Join(dir, "site")); err != nil {
		t.Fatal(err)
	}
	got := folderPrefixes([]string{"/srv/www/", "/srv/www", dir + "/site", "/"})
	if want := []string{"/srv/www/", dir + "/site/", "/usr/"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestWebPathsAreChecked(t *testing.T) {
	for v, ok := range map[string]bool{"/srv/www": true, "": true, "/": false, "www": false, "/srv/..": false} {
		if _, o, err := load(t, "-config", "", "-web-paths", v); err != nil || (o.check() == nil) != ok {
			t.Errorf("%q: accepted %v, want %v (%v)", v, !ok, ok, err)
		}
	}
}
