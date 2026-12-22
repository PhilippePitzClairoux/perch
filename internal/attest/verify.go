package attest

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// Verification errors. Consumers distinguish a benign gap (entries still in
// flight) from evidence of tampering.
var (
	// ErrSequence means the entry's sequence number was not the expected next
	// one: entries were dropped, reordered, replayed, or the chain was spliced.
	ErrSequence = errors.New("attest: unexpected sequence number")
	// ErrChain means the entry did not chain onto its predecessor's hash.
	ErrChain = errors.New("attest: broken hash chain")
	// ErrMAC means the entry's MAC did not verify under the expected ratchet
	// key: the entry was forged or altered.
	ErrMAC = errors.New("attest: MAC verification failed")
	// ErrSignature means the optional ed25519 signature did not verify.
	ErrSignature = errors.New("attest: signature verification failed")
)

// Verifier replays a chain from its seed, authenticating each entry in order.
// It holds the key schedule the producer used, so it must run off the monitored
// host (the point of the seed being shared out of band). Not safe for
// concurrent use.
type Verifier struct {
	key    [32]byte
	seq    uint64
	prev   [32]byte
	pub    ed25519.PublicKey
	lastTS int64
}

// NewVerifier builds a verifier from the same seed the producer was enrolled
// with. If pub is non-nil, each entry's ed25519 signature is also checked.
func NewVerifier(seed []byte, pub ed25519.PublicKey) (*Verifier, error) {
	if len(seed) < SeedLen {
		return nil, fmt.Errorf("attest: seed must be at least %d bytes", SeedLen)
	}
	return &Verifier{key: deriveKey(seed), prev: genesisPrev(seed), pub: pub}, nil
}

// Next returns the sequence number the verifier expects to see next.
func (v *Verifier) Next() uint64 { return v.seq }

// LastTime reports the wall-clock time of the last successfully verified entry
// (zero before any).
func (v *Verifier) LastTime() time.Time {
	if v.lastTS == 0 {
		return time.Time{}
	}
	return time.Unix(0, v.lastTS)
}

// Verify authenticates e as the next entry in the chain and, on success,
// advances the verifier. On any error the verifier is left unchanged so the
// caller can decide whether to resynchronize. Timestamps must not go backwards.
func (v *Verifier) Verify(e Entry) error {
	if e.Seq != v.seq {
		return fmt.Errorf("%w: got %d, want %d", ErrSequence, e.Seq, v.seq)
	}
	if e.Prev != v.prev {
		return ErrChain
	}
	if e.UnixNano < v.lastTS {
		return fmt.Errorf("%w: timestamp went backwards", ErrSequence)
	}
	ph := sha256.Sum256(e.Payload)
	mac := hmac.New(sha256.New, v.key[:])
	mac.Write(macHead(e.Seq, e.UnixNano, e.Prev, ph))
	want := mac.Sum(nil)
	if !hmac.Equal(want, e.MAC) {
		return ErrMAC
	}
	eh := entryHash(e.Seq, e.UnixNano, e.Prev, ph, e.MAC)
	if v.pub != nil {
		if len(e.Sig) == 0 || !ed25519.Verify(v.pub, eh[:], e.Sig) {
			return ErrSignature
		}
	}
	// Advance in lockstep with the producer's ratchet.
	ratchet(&v.key)
	v.seq = e.Seq + 1
	v.prev = eh
	v.lastTS = e.UnixNano
	return nil
}

// Silent reports whether more than interval+grace has elapsed since the last
// verified entry (or since ref, when nothing has verified yet). A true result
// is the dead-man's-switch firing: the producer has gone quiet.
func (v *Verifier) Silent(now time.Time, interval, grace time.Duration, since time.Time) bool {
	last := v.LastTime()
	if last.IsZero() {
		last = since
	}
	if last.IsZero() {
		return false
	}
	return now.Sub(last) > interval+grace
}
