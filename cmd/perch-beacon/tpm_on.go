//go:build tpm

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/perch/perch/internal/attest"
)

// newTPMState opens the TPM and returns a hook that folds a fresh PCR quote into
// each heartbeat, plus a close function. Compiled only with -tags tpm.
func newTPMState(device string, pcrs []uint) (add func(map[string]any) error, closeFn func() error, err error) {
	q, err := attest.OpenTPMQuoter(device)
	if err != nil {
		return nil, nil, err
	}
	add = func(d map[string]any) error {
		nonce := make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		quote, err := q.Quote(nonce, pcrs)
		if err != nil {
			return err
		}
		d["tpm"] = map[string]any{
			"nonce":  hex.EncodeToString(nonce),
			"ak_fp":  quote.AKFingerprint(),
			"ak_pub": hex.EncodeToString(quote.AKPub),
			"attest": hex.EncodeToString(quote.Attest),
			"sig_r":  hex.EncodeToString(quote.SigR),
			"sig_s":  hex.EncodeToString(quote.SigS),
			"pcrs":   pcrs,
		}
		return nil
	}
	return add, q.Close, nil
}

// tpmVerifier verifies each heartbeat's TPM quote and pins the attestation-key
// fingerprint and PCR digest on first sight (trust on first use), alarming when
// either changes or a quote fails to verify.
type tpmVerifier struct {
	pinnedAK  string
	pinnedPCR string
}

// newQuoteChecker (tpm build) returns a real quote verifier.
func newQuoteChecker() quoteChecker { return &tpmVerifier{} }

func (t *tpmVerifier) check(block map[string]any) (string, error) {
	str := func(k string) string { s, _ := block[k].(string); return s }
	nonce, err := hex.DecodeString(str("nonce"))
	if err != nil {
		return "", fmt.Errorf("malformed nonce: %w", err)
	}
	akPub, err := hex.DecodeString(str("ak_pub"))
	if err != nil {
		return "", fmt.Errorf("malformed ak_pub: %w", err)
	}
	att, err := hex.DecodeString(str("attest"))
	if err != nil {
		return "", fmt.Errorf("malformed attest: %w", err)
	}
	sigR, err := hex.DecodeString(str("sig_r"))
	if err != nil {
		return "", fmt.Errorf("malformed sig_r: %w", err)
	}
	sigS, err := hex.DecodeString(str("sig_s"))
	if err != nil {
		return "", fmt.Errorf("malformed sig_s: %w", err)
	}
	q := &attest.TPMQuote{AKPub: akPub, Attest: att, SigR: sigR, SigS: sigS}
	pcrDigest, err := attest.VerifyQuote(q, nonce)
	if err != nil {
		return "", err
	}
	akfp := q.AKFingerprint()
	pcrHex := hex.EncodeToString(pcrDigest)
	if t.pinnedAK == "" {
		t.pinnedAK, t.pinnedPCR = akfp, pcrHex
		return fmt.Sprintf("TPM: pinned AK %s… PCR-digest %s…", akfp[:16], pcrHex[:16]), nil
	}
	if akfp != t.pinnedAK {
		return "", fmt.Errorf("attestation key changed (pinned %s… now %s…) — not the same TPM", t.pinnedAK[:16], akfp[:16])
	}
	if pcrHex != t.pinnedPCR {
		return "", fmt.Errorf("PCR digest changed (pinned %s… now %s…) — measured state differs; re-pin only if expected (reboot/update)", t.pinnedPCR[:16], pcrHex[:16])
	}
	return "", nil
}
