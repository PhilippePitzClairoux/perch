package rules

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// This file implements optional, signed provenance for rule packs. perch's
// integrity monitor hashes rule files against a baseline captured at startup,
// which catches changes *after* launch; provenance closes the complementary
// gap — an attacker who swaps a rule file *before* perch starts, so the bad
// file is what gets baselined. When a public key is configured, perch verifies
// a signed manifest of per-file SHA-256 hashes before loading any rule, and
// fails closed on a swapped, added or missing file. It is off by default:
// operators who want it generate a key and sign their pack.

// ManifestVersion is the manifest schema version.
const ManifestVersion = 1

// Manifest is the signed inventory of a rule pack: each rule file's SHA-256.
type Manifest struct {
	Version int               `json:"version"`
	Created time.Time         `json:"created"`
	Files   map[string]string `json:"files"` // rule file path → hex SHA-256
}

// SignedManifest is a Manifest with an ed25519 signature over its canonical
// JSON. PubKey is the hex public key, recorded for identification (verification
// still requires the operator to supply the trusted key out of band).
type SignedManifest struct {
	Manifest Manifest `json:"manifest"`
	PubKey   string   `json:"pubkey"`
	Sig      string   `json:"sig"`
}

// canonicalManifest is the exact byte string that is signed and verified. Go's
// json.Marshal sorts map keys and emits struct fields in declaration order, so
// the encoding is deterministic.
func canonicalManifest(m Manifest) ([]byte, error) { return json.Marshal(m) }

// BuildManifest hashes every rule file reachable from paths (the same
// *.yml/*.yaml enumeration Load uses) into a manifest.
func BuildManifest(paths []string) (Manifest, error) {
	files, err := ruleFiles(paths)
	if err != nil {
		return Manifest{}, err
	}
	m := Manifest{Version: ManifestVersion, Created: time.Now().UTC(), Files: map[string]string{}}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Manifest{}, err
		}
		sum := sha256.Sum256(data)
		m.Files[f] = hex.EncodeToString(sum[:])
	}
	return m, nil
}

// SignRules builds and signs a manifest for paths with an ed25519 private key.
func SignRules(paths []string, priv ed25519.PrivateKey) (*SignedManifest, error) {
	m, err := BuildManifest(paths)
	if err != nil {
		return nil, err
	}
	cm, err := canonicalManifest(m)
	if err != nil {
		return nil, err
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	return &SignedManifest{
		Manifest: m,
		PubKey:   hex.EncodeToString(pub),
		Sig:      hex.EncodeToString(ed25519.Sign(priv, cm)),
	}, nil
}

// VerifyRules verifies that the rule files reachable from paths exactly match a
// signed manifest authenticated by pub. It fails closed on a bad signature, a
// changed hash, a missing file, or an unexpected extra rule file (a planted
// rule). pub must be the trusted key the operator supplied — the key embedded in
// the manifest is not trusted for verification, only for identification.
func VerifyRules(paths []string, pub ed25519.PublicKey, sm *SignedManifest) error {
	cm, err := canonicalManifest(sm.Manifest)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(sm.Sig)
	if err != nil {
		return fmt.Errorf("rules: manifest signature not hex: %w", err)
	}
	if !ed25519.Verify(pub, cm, sig) {
		return fmt.Errorf("rules: manifest signature does not verify against the supplied key")
	}
	cur, err := BuildManifest(paths)
	if err != nil {
		return err
	}
	var problems []string
	for f, want := range sm.Manifest.Files {
		got, ok := cur.Files[f]
		switch {
		case !ok:
			problems = append(problems, "missing: "+f)
		case got != want:
			problems = append(problems, "changed: "+f)
		}
	}
	for f := range cur.Files {
		if _, ok := sm.Manifest.Files[f]; !ok {
			problems = append(problems, "unexpected: "+f)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("rules: provenance check failed:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

// LoadSignedManifest reads a SignedManifest JSON file.
func LoadSignedManifest(path string) (*SignedManifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sm SignedManifest
	if err := json.Unmarshal(b, &sm); err != nil {
		return nil, fmt.Errorf("rules: parsing signed manifest %s: %w", path, err)
	}
	return &sm, nil
}

// ParsePublicKey decodes a hex ed25519 public key (as written by `rules keygen`).
func ParsePublicKey(hexKey string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil {
		return nil, fmt.Errorf("rules: public key not hex: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("rules: public key must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey decodes a hex ed25519 private-key seed.
func ParsePrivateKey(hexSeed string) (ed25519.PrivateKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(hexSeed))
	if err != nil {
		return nil, fmt.Errorf("rules: private key not hex: %w", err)
	}
	if len(b) != ed25519.SeedSize {
		return nil, fmt.Errorf("rules: private key seed must be %d bytes", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(b), nil
}
