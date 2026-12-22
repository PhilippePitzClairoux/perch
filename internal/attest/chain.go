// Package attest implements perch's tamper-evident "dead-man's-switch"
// heartbeat: a forward-secure, hash-chained log of signed state digests.
//
// The design assumes the adversary may eventually gain kernel (ring-0) control
// of the monitored host and concedes that such an adversary can stop perch from
// producing further heartbeats. What it cannot do is produce them *quietly*:
//
//   - Forward security. Each entry is authenticated with a one-time ratchet key
//     k_seq; after use the key is advanced (k_{seq+1} = H(k_seq)) and the old key
//     is wiped from memory. Recovering k_n (e.g. by reading perch's memory) does
//     not reveal any earlier key, so an attacker who compromises the host at time
//     n cannot forge or alter any entry before n.
//   - Chaining + monotonic counter. Each entry commits to the hash of its
//     predecessor and carries a strictly increasing sequence number, so dropping,
//     reordering or splicing entries is detectable by a verifier.
//   - Off-box verification. Entries are emitted to an out-of-band sink (remote
//     syslog, an append-only store, a peer). Silence, a sequence gap, or a MAC
//     mismatch is itself the alarm — raised by the verifier, which the on-box
//     adversary does not control.
//
// The long-term secret (the seed) is held only in memory on the monitored host
// and shared with the verifier out of band at enrollment; it is deliberately
// never written to that host's disk, because an attacker who reads the seed could
// recompute the whole key schedule and rewrite history. The package is pure Go
// (standard-library crypto only) with no architecture-specific code, so it builds
// and runs on small ARM hosts such as a Raspberry Pi.
package attest

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Domain-separation tags keep each hash/MAC input unambiguous across uses.
var (
	domainSeed    = []byte("perch-attest-seed-v1\x00")
	domainGenesis = []byte("perch-attest-genesis-v1\x00")
	domainRatchet = []byte("perch-attest-ratchet-v1\x00")
	domainMAC     = []byte("perch-attest-mac-v1\x00")
	domainEntry   = []byte("perch-attest-entry-v1\x00")
)

// SeedLen is the length in bytes of a chain seed.
const SeedLen = 32

// NewSeed returns a fresh random seed. Treat it as a long-term secret: share it
// with the verifier out of band and do not persist it on the monitored host.
func NewSeed() ([]byte, error) {
	s := make([]byte, SeedLen)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

// deriveKey computes the initial ratchet key k_0 from the seed.
func deriveKey(seed []byte) [32]byte {
	h := sha256.New()
	h.Write(domainSeed)
	h.Write(seed)
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// genesisPrev is the public commitment used as the predecessor hash of entry 0.
// It binds the chain to its seed without revealing the key.
func genesisPrev(seed []byte) [32]byte {
	h := sha256.New()
	h.Write(domainGenesis)
	h.Write(seed)
	var p [32]byte
	copy(p[:], h.Sum(nil))
	return p
}

// ratchet advances the key and wipes the old one in place.
func ratchet(k *[32]byte) {
	h := sha256.New()
	h.Write(domainRatchet)
	h.Write(k[:])
	next := h.Sum(nil)
	for i := range k {
		k[i] = next[i]
	}
	// next is a fresh slice; clear it too.
	for i := range next {
		next[i] = 0
	}
}

// macHead is the deterministic byte string authenticated by a key, independent
// of any JSON field ordering.
func macHead(seq uint64, unixNano int64, prev, payloadHash [32]byte) []byte {
	b := make([]byte, 0, len(domainMAC)+8+8+32+32)
	b = append(b, domainMAC...)
	b = binary.BigEndian.AppendUint64(b, seq)
	b = binary.BigEndian.AppendUint64(b, uint64(unixNano))
	b = append(b, prev[:]...)
	b = append(b, payloadHash[:]...)
	return b
}

// entryHash is the predecessor commitment the next entry chains onto.
func entryHash(seq uint64, unixNano int64, prev, payloadHash [32]byte, mac []byte) [32]byte {
	h := sha256.New()
	h.Write(domainEntry)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], seq)
	h.Write(num[:])
	binary.BigEndian.PutUint64(num[:], uint64(unixNano))
	h.Write(num[:])
	h.Write(prev[:])
	h.Write(payloadHash[:])
	h.Write(mac)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Chain produces a forward-secure, hash-chained sequence of entries. It is safe
// for concurrent use; appends are serialized.
type Chain struct {
	mu     sync.Mutex
	key    [32]byte // k_seq: the one-time key for the NEXT entry
	seq    uint64   // sequence number of the next entry
	prev   [32]byte // hash of the previous entry (genesis commitment before entry 0)
	signer ed25519.PrivateKey
	closed bool
}

// Options configure a Chain.
type Options struct {
	// Signer, if set, adds an ed25519 signature over each entry hash, letting a
	// verifier that holds only the public key authenticate entries without the
	// seed. The MAC chain is always present regardless.
	Signer ed25519.PrivateKey
}

// NewChain starts a chain from seed. The seed is used to derive the key
// schedule and the genesis commitment; the chain retains only the current
// ratchet key, not the seed.
func NewChain(seed []byte, opt Options) (*Chain, error) {
	if len(seed) < SeedLen {
		return nil, fmt.Errorf("attest: seed must be at least %d bytes", SeedLen)
	}
	return &Chain{key: deriveKey(seed), prev: genesisPrev(seed), signer: opt.Signer}, nil
}

// Append authenticates payload as the next entry, advances the ratchet, and
// returns the entry. payload is stored verbatim; callers that want structured
// payloads pass JSON. The returned entry's bytes are what should be emitted to
// sinks.
func (c *Chain) Append(payload []byte) (Entry, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return Entry{}, errors.New("attest: chain closed")
	}
	seq := c.seq
	ts := time.Now().UnixNano()
	ph := sha256.Sum256(payload)
	mac := hmac.New(sha256.New, c.key[:])
	mac.Write(macHead(seq, ts, c.prev, ph))
	macSum := mac.Sum(nil)

	eh := entryHash(seq, ts, c.prev, ph, macSum)

	e := Entry{
		Seq:      seq,
		UnixNano: ts,
		Prev:     c.prev,
		Payload:  append([]byte(nil), payload...),
		MAC:      macSum,
		hash:     eh,
	}
	if c.signer != nil {
		e.Sig = ed25519.Sign(c.signer, eh[:])
	}

	// Advance and wipe: the key just used can never be recovered.
	ratchet(&c.key)
	c.seq = seq + 1
	c.prev = eh
	return e, nil
}

// Checkpoint is the minimal state needed to resume a chain across a restart. It
// holds only the CURRENT ratchet key (for the next entry), never the seed, so
// persisting it does not let an attacker who reads it forge any PAST entry — the
// earlier keys were already ratcheted away. Protect it like a secret all the
// same (0600): it does permit forging future entries, exactly as reading perch's
// live memory would.
type Checkpoint struct {
	Seq  uint64   `json:"seq"`
	Key  [32]byte `json:"key"`
	Prev [32]byte `json:"prev"`
}

// Checkpoint snapshots the chain's current state.
func (c *Chain) Checkpoint() Checkpoint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Checkpoint{Seq: c.seq, Key: c.key, Prev: c.prev}
}

// ResumeChain restarts a chain from a checkpoint, so entries continue from where
// a previous run left off (same sequence, unbroken hash chain).
func ResumeChain(cp Checkpoint, opt Options) *Chain {
	return &Chain{key: cp.Key, seq: cp.Seq, prev: cp.Prev, signer: opt.Signer}
}

// Close wipes the live key. After Close, Append fails.
func (c *Chain) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.key {
		c.key[i] = 0
	}
	c.closed = true
}
