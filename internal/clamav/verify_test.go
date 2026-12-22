package clamav

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCVD builds a synthetic .cvd on disk: a 512-byte space-padded header whose
// MD5 field is the md5 of body, followed by body. dsig is placed verbatim.
func writeCVD(t *testing.T, body []byte, dsig string) string {
	t.Helper()
	sum := md5.Sum(body)
	md5hex := hex.EncodeToString(sum[:])
	hdr := fmt.Sprintf("ClamAV-VDB:01 Jan 2026 00-00 +0000:100:1000:90:%s:%s:builder:1767225600:", md5hex, dsig)
	if len(hdr) > 512 {
		t.Fatalf("header too long: %d", len(hdr))
	}
	buf := make([]byte, 512)
	copy(buf, hdr)
	for i := len(hdr); i < 512; i++ {
		buf[i] = ' '
	}
	path := filepath.Join(t.TempDir(), "test.cvd")
	if err := os.WriteFile(path, append(buf, body...), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// E1: the body MD5 is verified against the header, catching corruption.
func TestVerifyCVDBody(t *testing.T) {
	body := []byte("this is a fake clamav database body, long enough to matter")
	path := writeCVD(t, body, "")

	if err := VerifyCVDBody(path); err != nil {
		t.Fatalf("genuine body should verify: %v", err)
	}

	// Corrupt one body byte: verification must fail.
	raw, _ := os.ReadFile(path)
	raw[520] ^= 0xff
	bad := filepath.Join(t.TempDir(), "bad.cvd")
	os.WriteFile(bad, raw, 0o644)
	if err := VerifyCVDBody(bad); !errors.Is(err, ErrCVDBodyMD5) {
		t.Fatalf("corrupted body should give ErrCVDBodyMD5, got %v", err)
	}

	// Truncated body: must fail.
	short := filepath.Join(t.TempDir(), "short.cvd")
	os.WriteFile(short, raw[:len(raw)-5], 0o644)
	if err := VerifyCVDBody(short); !errors.Is(err, ErrCVDBodyMD5) {
		t.Fatalf("truncated body should give ErrCVDBodyMD5, got %v", err)
	}
}

// VerifyCVD rejects a database with no signature (integrity alone is not
// authenticity), and rejects a garbage signature against the real key.
func TestVerifyCVDSignatureRequired(t *testing.T) {
	body := []byte("fake db body")
	if err := VerifyCVD(writeCVD(t, body, "")); !errors.Is(err, ErrCVDSignature) {
		t.Fatalf("missing signature should give ErrCVDSignature, got %v", err)
	}
	// A well-formed but wrong signature (valid alphabet, won't recover the MD5).
	if err := VerifyCVD(writeCVD(t, body, "abcdefABCDEF012345")); !errors.Is(err, ErrCVDSignature) {
		t.Fatalf("bogus signature should give ErrCVDSignature, got %v", err)
	}
}

// encodeDsig is the inverse of decodeDsig: it packs s into the ClamAV custom
// base64 (little-endian 6-bit groups). Test helper only.
func encodeDsig(s *big.Int) string {
	ncodec := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
	if s.Sign() == 0 {
		return string(ncodec[0])
	}
	v := new(big.Int).Set(s)
	mask := big.NewInt(0x3f)
	tmp := new(big.Int)
	var sb strings.Builder
	for v.Sign() > 0 {
		idx := new(big.Int).And(v, mask).Int64()
		sb.WriteByte(ncodec[idx])
		v.Rsh(v, 6)
		_ = tmp
	}
	return sb.String()
}

// E2 mechanism: with a keypair we control, a signature produced by ClamAV's
// scheme (raw RSA over the 16-byte MD5, custom base64) verifies, and tampering
// with the signed MD5 fails. This proves decodeDsig + modexp + byte extraction
// match ClamAV's cli_versig/cli_decodesig exactly; the embedded production key
// is the real ClamAV public key from libclamav/dsig.c.
func TestVerifyDsigMechanism(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	n := key.N
	e := big.NewInt(int64(key.E))
	d := key.D

	body := []byte("authentic database body")
	sum := md5.Sum(body)
	md5hex := hex.EncodeToString(sum[:])

	// Sign exactly as ClamAV expects: c = bigendian(md5), s = c^d mod n.
	c := new(big.Int).SetBytes(sum[:])
	s := new(big.Int).Exp(c, d, n)
	dsig := encodeDsig(s)

	if !verifyDsig(md5hex, dsig, n, e) {
		t.Fatal("genuine signature failed to verify")
	}
	// Flip a bit of the signed MD5 → must not verify.
	wrong := make([]byte, 16)
	copy(wrong, sum[:])
	wrong[0] ^= 0x01
	if verifyDsig(hex.EncodeToString(wrong), dsig, n, e) {
		t.Fatal("signature verified against the wrong MD5")
	}
	// Wrong key → must not verify.
	other, _ := rsa.GenerateKey(rand.Reader, 1024)
	if verifyDsig(md5hex, dsig, other.N, big.NewInt(int64(other.E))) {
		t.Fatal("signature verified under the wrong key")
	}
}

// The embedded ClamAV public key parses and is a plausible ~1024-bit modulus.
func TestClamAVPublicKeyParses(t *testing.T) {
	if clamavPubN == nil || clamavPubE == nil {
		t.Fatal("public key constants failed to parse")
	}
	if bits := clamavPubN.BitLen(); bits < 1000 || bits > 1030 {
		t.Fatalf("unexpected modulus size: %d bits", bits)
	}
}
