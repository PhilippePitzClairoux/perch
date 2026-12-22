//go:build tpm

package attest

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// startSwtpm launches a software TPM (swtpm) in socket mode and returns a
// transport over it. It skips the test if swtpm is not installed.
func startSwtpm(t *testing.T) transport.TPM {
	t.Helper()
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("swtpm not installed; skipping TPM quote test")
	}
	dir := t.TempDir()
	sock := dir + "/sock"
	ctrl := dir + "/ctrl"
	cmd := exec.Command("swtpm", "socket", "--tpm2",
		"--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock,
		"--ctrl", "type=unixio,path="+ctrl,
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start swtpm: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("swtpm socket never appeared")
		}
		time.Sleep(20 * time.Millisecond)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial swtpm: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return transport.FromReadWriter(conn)
}

func TestTPMQuoteRoundTrip(t *testing.T) {
	tpm := startSwtpm(t)
	q, err := newQuoter(tpm)
	if err != nil {
		t.Fatalf("newQuoter: %v", err)
	}
	defer q.Close()

	nonce := []byte("challenge-nonce-0123456789abcdef")
	quote, err := q.Quote(nonce, []uint{0, 1, 7})
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}

	// A correct nonce verifies and yields a PCR digest.
	digest, err := VerifyQuote(quote, nonce)
	if err != nil {
		t.Fatalf("VerifyQuote: %v", err)
	}
	if len(digest) == 0 {
		t.Fatal("empty PCR digest")
	}

	// A wrong nonce is rejected (replay / challenge mismatch).
	if _, err := VerifyQuote(quote, []byte("different-nonce")); err == nil {
		t.Fatal("wrong nonce must be rejected")
	}

	// A tampered attest blob fails the signature check.
	bad := *quote
	bad.Attest = append([]byte(nil), quote.Attest...)
	bad.Attest[len(bad.Attest)-1] ^= 0xff
	if _, err := VerifyQuote(&bad, nonce); err == nil {
		t.Fatal("tampered attest must fail the signature check")
	}

	// The AK fingerprint is stable across quotes (so a verifier can pin it).
	quote2, err := q.Quote(nonce, []uint{0, 1, 7})
	if err != nil {
		t.Fatal(err)
	}
	if quote.AKFingerprint() != quote2.AKFingerprint() {
		t.Fatal("AK fingerprint should be stable across quotes")
	}
}

func TestTPMQuoteReflectsPCRChange(t *testing.T) {
	tpm := startSwtpm(t)
	q, err := newQuoter(tpm)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	nonce := []byte("nonce-pcr-change")
	before, err := q.Quote(nonce, []uint{7})
	if err != nil {
		t.Fatal(err)
	}
	dBefore, err := VerifyQuote(before, nonce)
	if err != nil {
		t.Fatal(err)
	}

	// Extend PCR 7 — simulating a measured-boot / runtime state change.
	_, err = tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(7), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256,
			Digest:  make([]byte, 32),
		}}},
	}.Execute(tpm)
	if err != nil {
		t.Fatalf("PCRExtend: %v", err)
	}

	after, err := q.Quote(nonce, []uint{7})
	if err != nil {
		t.Fatal(err)
	}
	dAfter, err := VerifyQuote(after, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(dBefore, dAfter) {
		t.Fatal("PCR digest must change after the PCR is extended (TOFU would alarm)")
	}
}
