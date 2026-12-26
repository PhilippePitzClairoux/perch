package clamav

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
)

// Verification errors for a downloaded signature database.
var (
	// ErrCVDBodyMD5 means the archive body did not match the MD5 recorded in the
	// CVD header: the file was truncated, corrupted, or tampered with in transit.
	ErrCVDBodyMD5 = errors.New("clamav: CVD body MD5 does not match header")
	// ErrCVDSignature means the header's RSA digital signature over the body MD5
	// did not verify against ClamAV's public key: the database is not authentic.
	ErrCVDSignature = errors.New("clamav: CVD digital signature invalid")
)

// ClamAV's legacy CVD signing key. This is a *public* key (modulus and
// exponent), published in the ClamAV source (libclamav/dsig.c, CLI_NSTR /
// CLI_ESTR), so embedding it is safe; it is what freshclam uses to authenticate
// a .cvd/.cld header signature. Verifying against it means a poisoned mirror or
// a TLS-stripping attacker cannot silently swap in a forged signature database.
const (
	clamavPubNStr = "118640995551645342603070001658453189751527774412027743746599405743243142607464144767361060640655844749760788890022283424922762488917565551002467771109669598189410434699034532232228621591089508178591428456220796841621637175567590476666928698770143328137383952820383197532047771780196576957695822641224262693037"
	clamavPubEStr = "100001027"
)

var (
	clamavPubN, _ = new(big.Int).SetString(clamavPubNStr, 10)
	clamavPubE, _ = new(big.Int).SetString(clamavPubEStr, 10)
)

// CVDHeader is the parsed 512-byte ASCII header of a .cvd/.cld container.
type CVDHeader struct {
	BuildTime string
	Version   int
	Sigs      int
	FLevel    int
	MD5       string // hex MD5 of the archive body (everything after the 512-byte header)
	DSig      string // RSA signature over MD5 (ClamAV's custom base64)
	Builder   string
}

// ParseCVDHeader parses the colon-separated header:
// "ClamAV-VDB:<buildtime>:<version>:<sigs>:<flevel>:<md5>:<dsig>:<builder>:<buildsecs>".
func ParseCVDHeader(hdr []byte) (CVDHeader, error) {
	s := string(hdr)
	if !strings.HasPrefix(s, "ClamAV-VDB:") {
		return CVDHeader{}, fmt.Errorf("clamav: not a CVD/CLD header")
	}
	parts := strings.Split(s, ":")
	if len(parts) < 8 {
		return CVDHeader{}, fmt.Errorf("clamav: malformed CVD header (%d fields)", len(parts))
	}
	h := CVDHeader{
		BuildTime: strings.TrimSpace(parts[1]),
		MD5:       strings.TrimSpace(parts[5]),
		DSig:      strings.TrimSpace(parts[6]),
		Builder:   strings.TrimSpace(parts[7]),
	}
	fmt.Sscanf(parts[2], "%d", &h.Version)
	fmt.Sscanf(parts[3], "%d", &h.Sigs)
	fmt.Sscanf(parts[4], "%d", &h.FLevel)
	if len(h.MD5) != 32 || !isHex(h.MD5) {
		return CVDHeader{}, fmt.Errorf("clamav: malformed MD5 field in CVD header")
	}
	return h, nil
}

// VerifyCVD authenticates a .cvd/.cld file on disk: it recomputes the MD5 of the
// archive body and checks it against the header (catching corruption and
// tampering), then verifies the header's RSA signature over that MD5 against
// ClamAV's public key (proving authenticity). A missing signature field is a
// verification failure; use VerifyCVDBody to check integrity only.
func VerifyCVD(path string) error {
	h, sum, err := cvdHeaderAndBodyMD5(path)
	if err != nil {
		return err
	}
	if sum != strings.ToLower(h.MD5) {
		return fmt.Errorf("%w (have %s, header says %s)", ErrCVDBodyMD5, sum, h.MD5)
	}
	if h.DSig == "" {
		return fmt.Errorf("%w: no signature present", ErrCVDSignature)
	}
	if !verifyDsig(h.MD5, h.DSig, clamavPubN, clamavPubE) {
		return ErrCVDSignature
	}
	return nil
}

// VerifyCVDBody checks only that the archive body matches the header MD5 (no
// signature check). Useful where authenticity is established by other means
// (e.g. a pinned mirror) but integrity still matters.
func VerifyCVDBody(path string) error {
	h, sum, err := cvdHeaderAndBodyMD5(path)
	if err != nil {
		return err
	}
	if sum != strings.ToLower(h.MD5) {
		return fmt.Errorf("%w (have %s, header says %s)", ErrCVDBodyMD5, sum, h.MD5)
	}
	return nil
}

func cvdHeaderAndBodyMD5(path string) (CVDHeader, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return CVDHeader{}, "", err
	}
	defer f.Close()
	hdr := make([]byte, 512)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return CVDHeader{}, "", fmt.Errorf("clamav: short container header: %w", err)
	}
	h, err := ParseCVDHeader(hdr)
	if err != nil {
		return CVDHeader{}, "", err
	}
	md := md5.New()
	if _, err := io.Copy(md, f); err != nil {
		return CVDHeader{}, "", err
	}
	return h, hex.EncodeToString(md.Sum(nil)), nil
}

// --- ClamAV legacy digital-signature verification (pure Go) ----------------
//
// Faithful port of libclamav/dsig.c cli_versig/cli_decodesig: the signature is a
// custom base64 string whose 6-bit groups are packed little-endian into an
// integer c; the signed value is recovered as p = c^e mod n and compared, as a
// right-aligned 16-byte big-endian block, to the raw MD5 digest.

// ndecode maps a ClamAV signature character to its 6-bit value. The alphabet is
// a-z (0-25), A-Z (26-51), 0-9 (52-61), '+' (62), '/' (63) — lowercase first,
// unlike standard base64.
func ndecode(ch byte) (uint, bool) {
	switch {
	case ch >= 'a' && ch <= 'z':
		return uint(ch - 'a'), true
	case ch >= 'A' && ch <= 'Z':
		return uint(ch-'A') + 26, true
	case ch >= '0' && ch <= '9':
		return uint(ch-'0') + 52, true
	case ch == '+':
		return 62, true
	case ch == '/':
		return 63, true
	}
	return 0, false
}

// decodeDsig turns a ClamAV signature string into the integer c.
func decodeDsig(sig string) (*big.Int, bool) {
	c := new(big.Int)
	r := new(big.Int)
	for i := 0; i < len(sig); i++ {
		dec, ok := ndecode(sig[i])
		if !ok {
			return nil, false
		}
		r.SetUint64(uint64(dec))
		r.Lsh(r, uint(6*i)) // little-endian: group i is the i-th 6-bit place
		c.Add(c, r)
	}
	return c, true
}

// verifyDsig returns whether dsig is a valid signature over the hex md5 under
// public key (n, e). plen is 16 (an MD5 digest).
func verifyDsig(md5hex, dsig string, n, e *big.Int) bool {
	if n == nil || e == nil {
		return false
	}
	c, ok := decodeDsig(dsig)
	if !ok {
		return false
	}
	p := new(big.Int).Exp(c, e, n)
	b := p.Bytes() // big-endian, no leading zeros
	if len(b) > 16 {
		// Recovered block larger than an MD5: cannot match (mirrors ClamAV).
		return false
	}
	plain := make([]byte, 16)
	copy(plain[16-len(b):], b) // right-align, left zero-pad
	return hex.EncodeToString(plain) == strings.ToLower(md5hex)
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
