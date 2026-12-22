package attest

import "time"

// Watcher is the peer side of a mutual-watch pair: it consumes a peer's
// heartbeat chain, authenticating each new entry and tracking liveness, so that
// one perch/beacon can alarm when a peer goes silent or its chain is tampered
// with. It wraps a Verifier with a last-progress clock and is independent of any
// transport — the caller supplies the entries it has seen.
type Watcher struct {
	v        *Verifier
	interval time.Duration
	grace    time.Duration
	last     time.Time // wall-clock of the most recent newly-verified entry
	started  time.Time // when watching began (silence is measured from here until the first entry)
}

// NewWatcher builds a watcher over v. interval is the peer's expected heartbeat
// period and grace is the extra slack before silence is declared. now seeds the
// start time so silence can be detected even before the first entry arrives.
func NewWatcher(v *Verifier, interval, grace time.Duration, now time.Time) *Watcher {
	return &Watcher{v: v, interval: interval, grace: grace, started: now}
}

// Observe verifies every entry at or beyond the next expected sequence number,
// in order, advancing the watcher. Entries already consumed (seq < Next) are
// skipped, so the caller may re-pass the whole chain each poll. It returns the
// count newly verified and the first verification error encountered (tamper or
// a broken chain); on error the already-verified progress stands.
//
// Liveness is tracked by each entry's own authenticated timestamp — not the
// wall-clock when it was read — so re-reading a stale chain does not make a
// long-dead peer look alive.
func (w *Watcher) Observe(entries []Entry) (newlyVerified int, err error) {
	for _, e := range entries {
		if e.Seq < w.v.Next() {
			continue // already consumed
		}
		if e.Seq != w.v.Next() {
			// A gap: the entry we expected next is missing from what we were
			// given. Report it as a sequence error (do not skip ahead).
			return newlyVerified, ErrSequence
		}
		if verr := w.v.Verify(e); verr != nil {
			return newlyVerified, verr
		}
		newlyVerified++
		if ts := time.Unix(0, e.UnixNano); ts.After(w.last) {
			w.last = ts
		}
	}
	return newlyVerified, nil
}

// Silent reports whether the peer has gone quiet: the most recent verified
// heartbeat is older than interval+grace relative to now (or, before any entry,
// the watch has been running that long).
func (w *Watcher) Silent(now time.Time) bool {
	ref := w.last
	if ref.IsZero() {
		ref = w.started
	}
	return now.Sub(ref) > w.interval+w.grace
}

// LastBeat is the timestamp of the most recent verified heartbeat, or the zero
// time before any entry has been observed.
func (w *Watcher) LastBeat() time.Time { return w.last }

// Next is the sequence number the watcher expects next (0 before any entry).
func (w *Watcher) Next() uint64 { return w.v.Next() }
