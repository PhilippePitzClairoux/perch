// Package localcert makes the certificate of the web console, and has this
// computer trust it.
//
// It is a certificate for a server and not for an authority: whoever steals its
// key can pretend to be the console, but no other site.
package localcert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	validFor = 5 * 365 * 24 * time.Hour
	renewAt  = 90 * 24 * time.Hour // before the end; only looked at when perch starts
	fileName = "perch-web-console.crt"
)

// Load returns the certificate kept in dir, for localhost, 127.0.0.1 and name
// (may be empty). It makes a new one, with a new key, if there is none that
// fits. The key is readable only by the user perch runs as, and never leaves dir.
func Load(dir, name string) (*tls.Certificate, error) {
	names := []string{"localhost"}
	if name != "" {
		names = append(names, name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// One file, so that key and certificate always belong together.
	file := filepath.Join(dir, "console.pem")
	if st, err := os.Lstat(file); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o077 == 0 {
		if c, err := tls.LoadX509KeyPair(file, file); err == nil && fits(c.Leaf, names) {
			return &c, nil
		}
	}
	text, err := create(names)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".console-*") // mode 0600
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(text)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair(text, text)
	return &c, err
}

func fits(c *x509.Certificate, names []string) bool {
	now := time.Now()
	if now.Before(c.NotBefore) || now.Add(renewAt).After(c.NotAfter) || c.VerifyHostname("127.0.0.1") != nil {
		return false
	}
	for _, n := range names {
		if c.VerifyHostname(n) != nil {
			return false
		}
	}
	return len(c.DNSNames) == len(names)
}

func create(names []string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "perch web console"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(validFor),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, // and IsCA false
		DNSNames:              names, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...), nil
}

// store is where a family of distributions keeps the certificates that the
// administrator trusts, and what makes them take effect.
type store struct{ dir, command string }

var stores = []store{
	{"/etc/pki/trust/anchors", "update-ca-certificates"},             // SUSE
	{"/etc/pki/ca-trust/source/anchors", "update-ca-trust"},          // Fedora, Red Hat
	{"/etc/ca-certificates/trust-source/anchors", "update-ca-trust"}, // Arch
	{"/usr/local/share/ca-certificates", "update-ca-certificates"},   // Debian, Ubuntu, Alpine
}

var sbin = []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"}

func find() (store, string, error) {
	for _, s := range stores {
		if st, err := os.Stat(s.dir); err != nil || !st.IsDir() {
			continue
		}
		for _, bin := range sbin {
			if _, err := os.Stat(bin + s.command); err == nil {
				return s, bin + s.command, nil
			}
		}
	}
	return store{}, "", errors.New("the trust store of this system was not found (is ca-certificates installed?)")
}

// Trust adds the certificate, without its key, to those that this computer
// trusts, in place of an earlier one. It returns the file it is in, and whether
// anything had to be changed.
func Trust(ctx context.Context, c *tls.Certificate) (file string, changed bool, err error) {
	s, command, err := find()
	if err != nil {
		return "", false, err
	}
	file = filepath.Join(s.dir, fileName)
	text := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
	if old, err := os.ReadFile(file); err == nil && bytes.Equal(old, text) {
		return file, false, nil
	}
	if err := os.WriteFile(file, text, 0o644); err != nil {
		return "", false, err
	}
	if err := os.Chmod(file, 0o644); err != nil { // whatever the umask is
		return "", false, err
	}
	if err := update(ctx, command); err != nil {
		os.Remove(file) // so that the next start tries again
		return "", false, err
	}
	return file, true, nil
}

// Distrust takes the certificate out again, if it is there.
func Distrust(ctx context.Context) (changed bool, err error) {
	s, command, err := find()
	if err != nil {
		return false, nil
	}
	file := filepath.Join(s.dir, fileName)
	if err := os.Remove(file); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// Debian leaves the links to it behind: one by its name, and one by a hash
	// that leads to the first.
	const links = "/etc/ssl/certs/"
	pem := strings.TrimSuffix(fileName, ".crt") + ".pem"
	entries, _ := os.ReadDir(links)
	for _, e := range entries {
		if to, err := os.Readlink(links + e.Name()); err == nil && (to == file || to == pem) {
			os.Remove(links + e.Name())
		}
	}
	return true, update(ctx, command)
}

func update(ctx context.Context, command string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, command)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", command, err, bytes.TrimSpace(out))
	}
	return nil
}
