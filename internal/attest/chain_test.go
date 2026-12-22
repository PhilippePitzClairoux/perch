package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func mustSeed(t *testing.T) []byte {
	t.Helper()
	s, err := NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func payload(i int) []byte {
	b, _ := json.Marshal(map[string]any{"n": i, "ok": true})
	return b
}

// A clean run of N entries verifies end to end, including the wire round-trip.
func TestChainVerifyRoundTrip(t *testing.T) {
	seed := mustSeed(t)
	c, err := NewChain(seed, Options{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		e, err := c.Append(payload(i))
		if err != nil {
			t.Fatal(err)
		}
		line, err := e.MarshalLine()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.ContainsRune(line, '\n') {
			t.Fatalf("entry line contains newline")
		}
		got, err := ParseEntry(line)
		if err != nil {
			t.Fatalf("parse entry %d: %v", i, err)
		}
		if err := v.Verify(got); err != nil {
			t.Fatalf("verify entry %d: %v", i, err)
		}
	}
	if v.Next() != 50 {
		t.Fatalf("expected next seq 50, got %d", v.Next())
	}
}

// ed25519 signatures verify when the verifier holds the public key.
func TestChainWithSignature(t *testing.T) {
	seed := mustSeed(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c, _ := NewChain(seed, Options{Signer: priv})
	v, _ := NewVerifier(seed, pub)
	for i := 0; i < 10; i++ {
		e, _ := c.Append(payload(i))
		if len(e.Sig) == 0 {
			t.Fatal("expected a signature")
		}
		if err := v.Verify(e); err != nil {
			t.Fatalf("verify %d: %v", i, err)
		}
	}
	// A verifier with the wrong public key must reject.
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	c2, _ := NewChain(seed, Options{Signer: priv})
	vbad, _ := NewVerifier(seed, wrongPub)
	e, _ := c2.Append(payload(0))
	if err := vbad.Verify(e); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected ErrSignature, got %v", err)
	}
}

// Altering any field of an entry breaks MAC verification.
func TestTamperDetected(t *testing.T) {
	seed := mustSeed(t)
	mk := func() Entry {
		c, _ := NewChain(seed, Options{})
		e, _ := c.Append(payload(42))
		return e
	}
	cases := map[string]func(*Entry){
		"payload": func(e *Entry) { e.Payload = payload(43) },
		"mac":     func(e *Entry) { e.MAC[0] ^= 0xff },
		"time":    func(e *Entry) { e.UnixNano += 1 },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := mk()
			mut(&e)
			v, _ := NewVerifier(seed, nil)
			if err := v.Verify(e); err == nil {
				t.Fatalf("tampered %s verified", name)
			}
		})
	}
}

// Dropping an entry is caught as a sequence gap.
func TestSequenceGapDetected(t *testing.T) {
	seed := mustSeed(t)
	c, _ := NewChain(seed, Options{})
	e0, _ := c.Append(payload(0))
	_, _ = c.Append(payload(1)) // dropped in transit
	e2, _ := c.Append(payload(2))

	v, _ := NewVerifier(seed, nil)
	if err := v.Verify(e0); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(e2); !errors.Is(err, ErrSequence) {
		t.Fatalf("expected ErrSequence on gap, got %v", err)
	}
}

// Forward security: an attacker who captures the chain's CURRENT key at time n
// cannot forge or alter any entry before n. We model capture by snapshotting the
// live key, then checking that no earlier entry can be re-created under it.
func TestForwardSecurity(t *testing.T) {
	seed := mustSeed(t)
	c, _ := NewChain(seed, Options{})

	// Produce and record 5 genuine entries.
	var genuine []Entry
	for i := 0; i < 5; i++ {
		e, _ := c.Append(payload(i))
		genuine = append(genuine, e)
	}

	// Capture the key the host holds now (for entry seq 5 onward).
	c.mu.Lock()
	captured := c.key
	capturedSeq := c.seq
	c.mu.Unlock()
	if capturedSeq != 5 {
		t.Fatalf("expected captured seq 5, got %d", capturedSeq)
	}

	// The attacker tries to forge a replacement for a PAST entry (seq 2) using
	// the only key they have. A correct MAC for seq 2 requires k_2, which was
	// ratcheted away; k_5 cannot produce it.
	forgedKey := captured // best the attacker can do is use/advance the captured key
	// No amount of forward ratcheting from k_5 yields k_2 (H is one-way), and
	// k_5 itself is the wrong key for seq 2. Verify that a MAC under the captured
	// key fails for the past sequence number.
	e := genuine[2]
	badMAC := macUnder(forgedKey[:], e)
	v, _ := NewVerifier(seed, nil)
	// fast-forward verifier to just before seq 2 by replaying 0,1
	_ = v.Verify(genuine[0])
	_ = v.Verify(genuine[1])
	tampered := e
	tampered.MAC = badMAC
	if err := v.Verify(tampered); !errors.Is(err, ErrMAC) {
		t.Fatalf("forged past entry should fail MAC, got %v", err)
	}
	// And the captured key must differ from every earlier key (keys are wiped).
	for i := 0; i < 5; i++ {
		if keyForSeq(seed, uint64(i)) == captured {
			t.Fatalf("captured key equals k_%d; ratchet did not advance", i)
		}
	}
}

// macUnder recomputes a MAC for e's head under an arbitrary key (test helper).
func macUnder(key []byte, e Entry) []byte {
	ph := sha256.Sum256(e.Payload)
	m := hmac.New(sha256.New, key)
	m.Write(macHead(e.Seq, e.UnixNano, e.Prev, ph))
	return m.Sum(nil)
}

// keyForSeq derives k_seq directly from the seed (test helper, mirrors the
// producer's schedule).
func keyForSeq(seed []byte, seq uint64) [32]byte {
	k := deriveKey(seed)
	for i := uint64(0); i < seq; i++ {
		ratchet(&k)
	}
	return k
}

func TestSilent(t *testing.T) {
	seed := mustSeed(t)
	c, _ := NewChain(seed, Options{})
	v, _ := NewVerifier(seed, nil)
	e, _ := c.Append(payload(0))
	if err := v.Verify(e); err != nil {
		t.Fatal(err)
	}
	last := v.LastTime()
	if v.Silent(last.Add(30*time.Second), time.Minute, 10*time.Second, time.Time{}) {
		t.Fatal("should not be silent within interval+grace")
	}
	if !v.Silent(last.Add(2*time.Minute), time.Minute, 10*time.Second, time.Time{}) {
		t.Fatal("should be silent past interval+grace")
	}
}
