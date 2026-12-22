//go:build tpm

package main

import (
	"encoding/hex"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/perch/perch/internal/attest"
)

// swtpmSocket launches swtpm in socket mode and returns its socket path, or
// skips the test if swtpm is unavailable.
func swtpmSocket(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("swtpm not installed; skipping TPM verify test")
	}
	dir := t.TempDir()
	sock := dir + "/sock"
	cmd := exec.Command("swtpm", "socket", "--tpm2",
		"--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock,
		"--ctrl", "type=unixio,path="+dir+"/ctrl",
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start swtpm: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	deadline := time.Now().Add(3 * time.Second)
	for {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("swtpm socket never appeared")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return sock
}

// quoteBlock produces a heartbeat "tpm" block from a live quote, as runBeacon
// would embed it.
func quoteBlock(t *testing.T, sock string, nonceStr string) map[string]any {
	t.Helper()
	q, err := attest.OpenTPMQuoter(sock)
	if err != nil {
		t.Fatalf("OpenTPMQuoter: %v", err)
	}
	defer q.Close()
	quote, err := q.Quote([]byte(nonceStr), []uint{0, 1, 7})
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	return map[string]any{
		"nonce":  hex.EncodeToString([]byte(nonceStr)),
		"ak_fp":  quote.AKFingerprint(),
		"ak_pub": hex.EncodeToString(quote.AKPub),
		"attest": hex.EncodeToString(quote.Attest),
		"sig_r":  hex.EncodeToString(quote.SigR),
		"sig_s":  hex.EncodeToString(quote.SigS),
	}
}

func TestQuoteCheckerPinAndTamper(t *testing.T) {
	sock := swtpmSocket(t)
	qc := newQuoteChecker()

	block := quoteBlock(t, sock, "nonce-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

	// First sight pins the AK + PCR digest and returns a note, no error.
	note, err := qc.check(block)
	if err != nil {
		t.Fatalf("first check: %v", err)
	}
	if note == "" {
		t.Fatal("first check should report the pinned values")
	}

	// A fresh quote from the SAME TPM with the same PCR state verifies silently.
	block2 := quoteBlock(t, sock, "nonce-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if note, err := qc.check(block2); err != nil || note != "" {
		t.Fatalf("same-TPM check: note=%q err=%v", note, err)
	}

	// A bad signature (flipped sig_r byte) must fail verification.
	bad := clone(block2)
	r, _ := hex.DecodeString(bad["sig_r"].(string))
	r[len(r)-1] ^= 0xff
	bad["sig_r"] = hex.EncodeToString(r)
	if _, err := qc.check(bad); err == nil {
		t.Fatal("a tampered signature must fail the quote check")
	}

	// A nonce mismatch (the chained nonce doesn't match the attested one) fails.
	wrongNonce := clone(block2)
	wrongNonce["nonce"] = hex.EncodeToString([]byte("some-other-nonce-value-000000000"))
	if _, err := qc.check(wrongNonce); err == nil {
		t.Fatal("a nonce mismatch must fail (replay protection)")
	}
}

func TestQuoteCheckerDetectsAKChange(t *testing.T) {
	sock1 := swtpmSocket(t)
	sock2 := swtpmSocket(t) // a different TPM → different attestation key
	qc := newQuoteChecker()

	if _, err := qc.check(quoteBlock(t, sock1, "nonce-1111111111111111111111111")); err != nil {
		t.Fatalf("pin first TPM: %v", err)
	}
	if _, err := qc.check(quoteBlock(t, sock2, "nonce-2222222222222222222222222")); err == nil {
		t.Fatal("a quote from a different TPM (different AK) must be rejected")
	}
}

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
