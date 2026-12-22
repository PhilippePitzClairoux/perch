package attest

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/perch/perch/internal/detect"
)

// Rule metadata raised by the producer. The dead-man's-switch's primary alarm
// (silence or divergence) fires on the VERIFIER, off-box; locally the producer
// can only report that its own off-box channel has failed — which is itself a
// strong signal when it coincides with other tamper indicators.
var (
	MetaSinkDown = detect.Meta{ID: "ATTEST_SINK_UNREACHABLE",
		Name:     "perch heartbeat could not reach its out-of-band sink",
		Severity: detect.SevHigh, MITRE: []string{"T1562.001", "T1562.006"}}
	MetaSinkRecovered = detect.Meta{ID: "ATTEST_SINK_RECOVERED",
		Name:     "perch heartbeat sink reachable again",
		Severity: detect.SevInfo, MITRE: []string{"T1562.001"}}
)

// Metas lists the producer's rules (for rule listings / coverage reports).
func Metas() []detect.Meta { return []detect.Meta{MetaSinkDown, MetaSinkRecovered} }

// StateFunc returns the content of the next heartbeat payload. It must return
// JSON-serializable data and should be cheap: it runs every interval. Returning
// an error skips that beat (and is logged) rather than killing the producer.
type StateFunc func() (any, error)

// Config configures a Producer.
type Config struct {
	// Interval between heartbeats. Default 60s — deliberately light so the
	// producer is negligible on small hosts such as a Raspberry Pi.
	Interval time.Duration
	// Chain authenticates each beat. Required.
	Chain *Chain
	// Sink receives each entry. Required.
	Sink Sink
	// State builds each beat's payload. Required.
	State StateFunc
}

// Producer emits an authenticated heartbeat every interval.
type Producer struct {
	cfg   Config
	raise func(detect.Meta, *detect.Finding)

	mu   sync.Mutex
	down bool // whether the sink was unreachable at the last beat
	last time.Time
}

// New builds a producer. raise may be nil (no findings); it mirrors the
// integrity monitor's callback shape.
func New(cfg Config, raise func(detect.Meta, *detect.Finding)) *Producer {
	if cfg.Interval <= 0 {
		cfg.Interval = 60 * time.Second
	}
	if raise == nil {
		raise = func(detect.Meta, *detect.Finding) {}
	}
	return &Producer{cfg: cfg, raise: raise}
}

// LastBeat reports when the last heartbeat was produced (zero before the first).
func (p *Producer) LastBeat() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// beat builds, chains and emits one heartbeat.
func (p *Producer) beat(ctx context.Context) {
	v, err := p.cfg.State()
	if err != nil {
		slog.Warn("attest: state digest failed; skipping beat", "err", err)
		return
	}
	payload, err := json.Marshal(v)
	if err != nil {
		slog.Warn("attest: marshal payload failed; skipping beat", "err", err)
		return
	}
	e, err := p.cfg.Chain.Append(payload)
	if err != nil {
		slog.Warn("attest: chain append failed", "err", err)
		return
	}
	p.mu.Lock()
	p.last = time.Now()
	p.mu.Unlock()

	if err := p.cfg.Sink.Emit(ctx, e); err != nil {
		p.mu.Lock()
		wasDown := p.down
		p.down = true
		p.mu.Unlock()
		if !wasDown {
			slog.Error("attest: heartbeat sink unreachable", "seq", e.Seq, "err", err)
		}
		p.raise(MetaSinkDown, &detect.Finding{
			Message:  "heartbeat entry " + itoa(e.Seq) + " could not be delivered: " + err.Error(),
			Key:      "attest-sink",
			Severity: detect.SevHigh,
			Details:  map[string]any{"seq": e.Seq, "error": err.Error()},
		})
		return
	}
	p.mu.Lock()
	wasDown := p.down
	p.down = false
	p.mu.Unlock()
	if wasDown {
		slog.Info("attest: heartbeat sink reachable again", "seq", e.Seq)
		p.raise(MetaSinkRecovered, &detect.Finding{
			Message: "heartbeat sink reachable again at entry " + itoa(e.Seq),
			Key:     "attest-sink",
			Details: map[string]any{"seq": e.Seq},
		})
	}
}

// Beat produces, chains and emits a single heartbeat now. Run calls it on a
// timer; callers that drive their own loop (e.g. to checkpoint between beats)
// can call it directly.
func (p *Producer) Beat(ctx context.Context) { p.beat(ctx) }

// Run emits a heartbeat immediately, then every interval until ctx is done.
func (p *Producer) Run(ctx context.Context) {
	p.beat(ctx)
	t := time.NewTicker(p.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.beat(ctx)
		}
	}
}

func itoa(u uint64) string {
	if u == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for u > 0 {
		i--
		b[i] = byte('0' + u%10)
		u /= 10
	}
	return string(b[i:])
}
