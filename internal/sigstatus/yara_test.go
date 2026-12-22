//go:build yara

package sigstatus

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/scan"
)

func TestYara(t *testing.T) {
	dir := t.TempDir()
	f := write(t, filepath.Join(dir, "a.yar"), `
private rule Helper { condition: true }
rule Bad : tag1 { meta: severity = "critical" description = "is bad" condition: Helper }`)
	tr := New(Config{YaraPaths: []string{dir}, Scan: true})
	feed := []intel.YaraRule{{Name: "x", Source: "feed:f", Text: "rule FromFeed { condition: false }"}}
	y, err := scan.LoadYara([]string{dir}, feed)
	if err != nil {
		t.Fatal(err)
	}
	tr.SetYara(y)
	r := tr.Report()
	if e := engine(t, r, Yara); e.State != Active || e.Loaded != 3 {
		t.Fatalf("%+v", e)
	}
	byName := map[string]Rule{}
	for _, x := range r.Rules {
		byName[x.Name] = x
	}
	bad := byName["Bad"]
	if bad.ID != "YARA_MATCH:Bad" || bad.Severity != "critical" || bad.Description != "is bad" || bad.Source != f || len(bad.Tags) != 1 {
		t.Fatalf("Bad: %+v", bad)
	}
	if byName["Helper"].Muted == "" || byName["FromFeed"].Source != "feed:f:x" {
		t.Fatalf("%+v", byName)
	}

	// Failures warn without leaking the feed URL, and clear on success.
	tr.SetFeedResult(errors.New("Get https://feed/?key=SECRET"))
	tr.YaraRefreshFailed()
	e := engine(t, tr.Report(), Yara)
	if e.State != Warning || len(e.Problems) != 2 || strings.Contains(strings.Join(e.Problems, " "), "SECRET") {
		t.Fatalf("%+v", e)
	}
	tr.SetFeedResult(nil)
	tr.SetYara(y)
	if e := engine(t, tr.Report(), Yara); e.State != Active {
		t.Fatalf("%+v", e)
	}
}
