package attest

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Entry is one authenticated link in the heartbeat chain. It is emitted to
// sinks as a single compact JSON line (see MarshalLine) and verified off-box.
type Entry struct {
	Seq      uint64   // strictly increasing, starts at 0
	UnixNano int64    // wall-clock time the entry was produced
	Prev     [32]byte // hash of the previous entry (genesis commitment for Seq 0)
	Payload  []byte   // verbatim state digest (JSON by convention)
	MAC      []byte   // HMAC-SHA256 over the canonical head, keyed by k_Seq
	Sig      []byte   // optional ed25519 signature over the entry hash

	hash [32]byte // cached entry hash (producer side); recomputed on verify
}

// wireEntry is the on-the-wire JSON form with hex-encoded binary fields.
type wireEntry struct {
	Seq      uint64          `json:"seq"`
	UnixNano int64           `json:"t"`
	Prev     string          `json:"prev"`
	Payload  json.RawMessage `json:"payload"`
	MAC      string          `json:"mac"`
	Sig      string          `json:"sig,omitempty"`
}

// MarshalLine encodes the entry as one newline-free JSON object. The payload is
// embedded verbatim when it is valid JSON, otherwise hex-wrapped as a string so
// the line always parses.
func (e Entry) MarshalLine() ([]byte, error) {
	w := wireEntry{
		Seq:      e.Seq,
		UnixNano: e.UnixNano,
		Prev:     hex.EncodeToString(e.Prev[:]),
		MAC:      hex.EncodeToString(e.MAC),
	}
	if len(e.Sig) > 0 {
		w.Sig = hex.EncodeToString(e.Sig)
	}
	if json.Valid(e.Payload) {
		w.Payload = json.RawMessage(e.Payload)
	} else {
		q, err := json.Marshal(hex.EncodeToString(e.Payload))
		if err != nil {
			return nil, err
		}
		w.Payload = q
	}
	return json.Marshal(w)
}

// ParseEntry decodes a line produced by MarshalLine. The payload bytes are
// returned exactly as they appeared on the wire, so hashing them reproduces the
// producer's payload hash.
func ParseEntry(line []byte) (Entry, error) {
	var w wireEntry
	if err := json.Unmarshal(line, &w); err != nil {
		return Entry{}, err
	}
	prev, err := hex.DecodeString(w.Prev)
	if err != nil || len(prev) != 32 {
		return Entry{}, fmt.Errorf("attest: bad prev hash")
	}
	mac, err := hex.DecodeString(w.MAC)
	if err != nil {
		return Entry{}, fmt.Errorf("attest: bad mac")
	}
	e := Entry{Seq: w.Seq, UnixNano: w.UnixNano, Payload: []byte(w.Payload), MAC: mac}
	copy(e.Prev[:], prev)
	if w.Sig != "" {
		if e.Sig, err = hex.DecodeString(w.Sig); err != nil {
			return Entry{}, fmt.Errorf("attest: bad sig")
		}
	}
	return e, nil
}
