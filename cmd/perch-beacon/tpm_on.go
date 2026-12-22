//go:build tpm

package main

import (
	"crypto/rand"
	"encoding/hex"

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
