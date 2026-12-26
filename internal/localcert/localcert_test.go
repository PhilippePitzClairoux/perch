package localcert

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	load := func(name string) *tls.Certificate {
		c, err := Load(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := load("perch.local")
	file := filepath.Join(dir, "console.pem")
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", st.Mode())
	}
	same := func(b *tls.Certificate) bool { return bytes.Equal(a.Certificate[0], b.Certificate[0]) }
	if !same(load("perch.local")) {
		t.Error("a new certificate at every start")
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.Leaf)
	for name, want := range map[string]bool{"perch.local": true, "localhost": true, "127.0.0.1": true, "example.com": false} {
		if _, err := a.Leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool}); (err == nil) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if a.Leaf.IsCA || a.Leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("the certificate can vouch for other sites")
	}
	if b := load("other.local"); same(b) || b.Leaf.VerifyHostname("perch.local") == nil {
		t.Error("the certificate is not for the new name alone")
	}
	// A key that others could read is not used again.
	b := load("")
	os.Chmod(file, 0o644)
	if c := load(""); bytes.Equal(b.Certificate[0], c.Certificate[0]) {
		t.Error("an exposed key is still in use")
	}
	os.WriteFile(file, []byte("broken"), 0o600)
	load("")
}

func TestTrust(t *testing.T) {
	dir, bin := t.TempDir(), t.TempDir()
	defer func(s []store, p []string) { stores, sbin = s, p }(stores, sbin)
	stores, sbin = []store{{dir + "/none", "update"}, {dir, "update"}}, []string{bin + "/"}
	ran := filepath.Join(bin, "ran")
	script := func(exit string) {
		os.WriteFile(filepath.Join(bin, "update"), []byte("#!/bin/sh\necho x >> "+ran+"\nexit "+exit+"\n"), 0o755)
	}
	c, err := Load(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	script("1")
	if _, _, err := Trust(ctx, c); err == nil {
		t.Error("the failure was lost")
	}
	script("0")
	file, changed, err := Trust(ctx, c)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if b, _ := os.ReadFile(file); bytes.Contains(b, []byte("PRIVATE")) || !bytes.Contains(b, []byte("BEGIN CERTIFICATE")) {
		t.Errorf("%s", b)
	}
	if _, changed, err := Trust(ctx, c); changed || err != nil {
		t.Error("done again", err)
	}
	if changed, err := Distrust(ctx); !changed || err != nil {
		t.Error(changed, err)
	}
	if changed, err := Distrust(ctx); changed || err != nil {
		t.Error(changed, err)
	}
	if b, _ := os.ReadFile(ran); len(b) != 6 {
		t.Errorf("the store was updated %d times, want 3", len(b)/2)
	}
}
