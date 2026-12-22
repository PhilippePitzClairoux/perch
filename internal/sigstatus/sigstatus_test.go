package sigstatus

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/rules"
)

const sigmaOK = `title: Test Exec
id: 11111111-1111-1111-1111-111111111111
level: high
tags: [attack.execution, attack.t1059.004]
logsource: {product: linux, category: process_creation}
detection:
  sel: {Image: /bin/evil}
  condition: sel
`

func write(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func engine(t *testing.T, r Report, key string) Engine {
	t.Helper()
	for _, e := range r.Engines {
		if e.Key == key {
			return e
		}
	}
	t.Fatalf("no engine %s", key)
	return Engine{}
}

func loadSigma(t *testing.T, dir string, cfg Config) *Tracker {
	t.Helper()
	cfg.SigmaPaths = []string{dir}
	tr := New(cfg)
	set, err := rules.LoadSigma(cfg.SigmaPaths, rules.SigmaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr.SetRules(set)
	return tr
}

func TestSigmaStates(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "ok.yml"), sigmaOK)
	// Out of scope: must not turn the engine to warning.
	write(t, filepath.Join(dir, "win.yml"), strings.NewReplacer("linux", "windows", "1111-1111", "1111-2222").Replace(sigmaOK))
	r := loadSigma(t, dir, Config{}).Report()
	e := engine(t, r, Sigma)
	if e.State != Active || e.Loaded != 1 || e.ByDesign != 1 || e.Failed != 0 {
		t.Fatalf("by-design skip: %+v", e)
	}
	if got := r.Rules[0]; got.Severity != "high" || len(got.Tags) != 2 || len(got.MITRE) != 1 {
		t.Fatalf("rule: %+v", got)
	}
	for _, key := range []string{Native, Clam, Yara} {
		if e := engine(t, r, key); e.State != Off {
			t.Fatalf("%s: %+v", key, e)
		}
	}

	// A field perch cannot evaluate is a coverage gap.
	write(t, filepath.Join(dir, "gap.yml"), strings.NewReplacer("Image:", "Nope:", "1111-1111", "1111-3333").Replace(sigmaOK))
	if e := engine(t, loadSigma(t, dir, Config{}).Report(), Sigma); e.State != Warning || e.Failed != 1 {
		t.Fatalf("gap: %+v", e)
	}
}

func TestInactive(t *testing.T) {
	if e := engine(t, loadSigma(t, t.TempDir(), Config{}).Report(), Sigma); e.State != Inactive {
		t.Fatalf("empty directory: %+v", e)
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "ok.yml"), sigmaOK)
	for _, cfg := range []Config{
		{MinSeverity: detect.SevCritical},
		{Disabled: []string{"sigma-11111111-1111-1111-1111-111111111111"}},
	} {
		r := loadSigma(t, dir, cfg).Report()
		if e := engine(t, r, Sigma); e.State != Inactive || r.Rules[0].Muted == "" {
			t.Fatalf("%+v: %+v", cfg, e)
		}
	}
}

func TestChanges(t *testing.T) {
	dir := t.TempDir()
	f := write(t, filepath.Join(dir, "ok.yml"), sigmaOK)
	gone := write(t, filepath.Join(dir, "gone.yml"), "")
	tr := loadSigma(t, dir, Config{})
	now := time.Now()
	tr.now = func() time.Time { return now }
	check := func(want ...Change) {
		t.Helper()
		now = now.Add(changesTTL)
		if got := engine(t, tr.Report(), Sigma).Changes; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("changes = %v, want %v", got, want)
		}
	}
	check()
	os.Chtimes(f, now, now.Add(time.Hour)) // touched, same content
	check()
	// Same size, different content.
	write(t, f, strings.Replace(sigmaOK, "evil", "evip", 1))
	os.Chtimes(f, now, now.Add(2*time.Hour))
	os.Remove(gone)
	added := write(t, filepath.Join(dir, "new.yaml"), "")
	write(t, filepath.Join(dir, "notes.txt"), "not a rule")
	want := []Change{{gone, "removed"}, {added, "added"}, {f, "changed"}}
	check(want...)
	check(want...) // the cached verdict holds

	if e := engine(t, tr.Report(), Sigma); e.State != Warning {
		t.Fatalf("state: %+v", e)
	}
	write(t, f, sigmaOK) // reverted
	os.Chtimes(f, now, now.Add(3*time.Hour))
	check(want[:2]...)
}

func TestClam(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "own.hdb"), "0123456789abcdef0123456789abcdef:*:Bad\n")
	load := func(scan bool) (*Tracker, *clamav.DB) {
		tr := New(Config{ClamPaths: []string{dir}, Scan: scan})
		db, err := clamav.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		tr.SetClam(db)
		return tr, db
	}
	tr, _ := load(true)
	if e := engine(t, tr.Report(), Clam); e.State != Active || e.Loaded != 1 || len(e.Databases) != 1 {
		t.Fatalf("active: %+v", e)
	}
	tr, _ = load(false)
	if e := engine(t, tr.Report(), Clam); e.State != Inactive {
		t.Fatalf("scanner off: %+v", e)
	}

	// Only the daily database goes stale.
	tr, _ = load(true)
	now := time.Now()
	old := clamav.FileInfo{Path: "/db/main.cvd", Built: now.Add(-400 * 24 * time.Hour), Stats: clamav.Stats{MD5: 1}}
	tr.clam = []clamav.FileInfo{old}
	if e := engine(t, tr.Report(), Clam); e.State != Active {
		t.Fatalf("old main: %+v", e)
	}
	old.Path, old.Built = "/db/daily.cld", now.Add(-8*24*time.Hour)
	tr.clam = []clamav.FileInfo{old}
	if e := engine(t, tr.Report(), Clam); e.State != Warning || !e.Databases[0].Stale {
		t.Fatalf("stale daily: %+v", e)
	}
	old.Built = now.Add(-6 * 24 * time.Hour)
	tr.clam = []clamav.FileInfo{old}
	if e := engine(t, tr.Report(), Clam); e.State != Active {
		t.Fatalf("fresh daily: %+v", e)
	}
}

func TestNilTracker(t *testing.T) {
	var tr *Tracker
	tr.SetRules(&rules.Set{})
	tr.SetYara(nil)
	tr.SetClam(nil)
	tr.SetFeedResult(errors.New("x"))
	tr.YaraRefreshFailed()
	if r := tr.Report(); r.Rules == nil || len(r.Engines) != 0 {
		t.Fatalf("%+v", r)
	}
}
