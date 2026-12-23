//go:build yara

package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/perch/perch/internal/mitre"
)

func xor(s string, key byte) string {
	b := []byte(s)
	for i := range b {
		b[i] ^= key
	}
	return string(b)
}

func TestToolRules(t *testing.T) {
	y, err := LoadYara([]string{"../../rules/yara"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer y.Close()
	if len(y.Skipped()) > 0 {
		t.Fatalf("not compiled: %v", y.Skipped())
	}
	catalog := map[string]bool{}
	for _, tech := range mitre.Catalog() {
		catalog[tech.ID] = true
	}
	for _, r := range y.Rules() {
		if r.Meta["description"] == "" || r.Meta["severity"] == "" {
			t.Errorf("%s has no description or severity", r.Name)
		}
		for _, id := range r.AlertMeta().MITRE {
			if !catalog[id] {
				t.Errorf("%s: %s is not a technique for Linux", r.Name, id)
			}
		}
	}

	const elf = "\x7fELF\x02\x01\x01\x00"
	s := New(Config{Yara: y})
	for _, tc := range []struct{ content, want string }{
		{elf + "GET /\x00Mozilla/4.0 (Hydra)\x00", "Hydra"},
		{elf + "path\tgithub.com/jpillora/chisel\nmod\t", "Chisel"},
		{elf + "\x00\x00\x00\x00\xff\xff\xff\xffUUUU\xaa\xaa\xaa\xaa\x81\x63\xc8\xd2\xc7\x7c\xb2\x17\x5f\x4f\xce\xc9\x49\x2d\x52\x21", "Iodine"},
		{elf + xor("CLEANUP_LOGS", 0xfe) + "\x00" + xor("ld.so.preload", 0xfe), "Azazel_Rootkit"},
		{elf + xor("beurkroot", 0x41), "BEURK_Rootkit"},
		{"#!/usr/bin/python3\nimport sys\nfrom nxc.netexec import main\nsys.exit(main())\n", "NetExec"},
		{"from impacket import version\nclass GetUserSPNs:\n  pass\n", "Impacket_Kerberos"},
		{`<?php $k="5ebe2294";$kh="ecd0e0f08eab";$kf="7690d2a6ee69";$p="x";`, "Weevely"},
		{"config['customising'] = {'useragent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) jwt_tool'}", "JWT_Tool"},
		// An OAuth server that is called hydra as well, and a library that others use
		{elf + "Run and manage Ory Hydra\x00github.com/ory/hydra/cmd", ""},
		{elf + "path\tgithub.com/a/b\ndep\tgithub.com/jpillora/chisel\tv1.0.0", ""},
		{"from impacket import smb\nprint('backup')\n", ""},
		{"curl -A 'Mozilla/5.0 (X11; Linux x86_64)' https://example.com\n", ""},
	} {
		path := filepath.Join(t.TempDir(), "updater")
		if err := os.WriteFile(path, []byte(tc.content), 0o755); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, m := range s.ScanPath(path).Yara {
			got = append(got, strings.TrimPrefix(m.Rule, "PERCH_Tool_"))
		}
		if tc.want == "" && len(got) > 0 || tc.want != "" && !slices.Contains(got, tc.want) {
			t.Errorf("%.60q: %v, want %q", tc.content, got, tc.want)
		}
	}
}
