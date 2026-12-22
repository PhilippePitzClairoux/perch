package attest

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/perch/perch/internal/store"
)

// Sink receives heartbeat entries. An Emit error signals that the off-box
// record may be incomplete — itself worth alerting on, since a ring-0 adversary
// cutting the channel is exactly what the dead-man's-switch guards against.
type Sink interface {
	Emit(ctx context.Context, e Entry) error
	Close() error
}

// MultiSink fans an entry out to several sinks. Emit tries them all and returns
// the first error, so one dead channel does not stop the others.
type MultiSink []Sink

func (m MultiSink) Emit(ctx context.Context, e Entry) error {
	var first error
	for _, s := range m {
		if err := s.Emit(ctx, e); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (m MultiSink) Close() error {
	var first error
	for _, s := range m {
		if err := s.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// StoreSink appends entries to a rotating, compressed perch store log. It is the
// on-box, append-only record (useful for a separate verifier and forensics); on
// its own it cannot defeat a ring-0 attacker who deletes it, so pair it with an
// off-box sink.
type StoreSink struct{ log *store.Log }

// NewStoreSink opens (or creates) a heartbeat log named "attest" under db.
func NewStoreSink(db *store.DB) (*StoreSink, error) {
	lg, err := db.Log("attest", store.LogConfig{})
	if err != nil {
		return nil, err
	}
	return &StoreSink{log: lg}, nil
}

func (s *StoreSink) Emit(_ context.Context, e Entry) error {
	line, err := e.MarshalLine()
	if err != nil {
		return err
	}
	return s.log.Append(store.Event{Time: time.Unix(0, e.UnixNano), Kind: "attest", Raw: line})
}

func (s *StoreSink) Close() error { return s.log.Close() }

// FileSink appends entries as JSON lines to a single append-only file. It is the
// dependency-light local record for small hosts (e.g. a Raspberry Pi) that are
// not running the full store.
type FileSink struct {
	mu sync.Mutex
	f  *os.File
}

// NewFileSink opens path for appending, creating it 0600.
func NewFileSink(path string) (*FileSink, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &FileSink{f: f}, nil
}

func (s *FileSink) Emit(_ context.Context, e Entry) error {
	line, err := e.MarshalLine()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.f.Write(append(line, '\n')); err != nil {
		return err
	}
	return s.f.Sync()
}

func (s *FileSink) Close() error { return s.f.Close() }

// SyslogSink streams entries to a remote collector as RFC 5424 messages over a
// TLS-protected TCP connection. This is the off-box channel whose silence or
// divergence the verifier turns into an alarm. The connection is re-dialled on
// demand so a transient outage self-heals (and surfaces as an Emit error while
// it lasts).
type SyslogSink struct {
	addr    string
	tlsConf *tls.Config
	appName string
	hostnm  string
	timeout time.Duration

	mu   sync.Mutex
	conn net.Conn
}

// SyslogConfig configures a SyslogSink.
type SyslogConfig struct {
	Addr      string      // host:port of the collector (required)
	TLS       *tls.Config // TLS config; nil uses the system roots with ServerName from Addr
	AppName   string      // RFC 5424 APP-NAME (default "perch-attest")
	Hostname  string      // RFC 5424 HOSTNAME (default os.Hostname)
	Timeout   time.Duration
	Plaintext bool // dial without TLS (discouraged; for a trusted local relay only)
}

// NewSyslogSink validates cfg and returns a sink. It does not dial until the
// first Emit.
func NewSyslogSink(cfg SyslogConfig) (*SyslogSink, error) {
	if cfg.Addr == "" {
		return nil, fmt.Errorf("attest: syslog sink needs an address")
	}
	if cfg.AppName == "" {
		cfg.AppName = "perch-attest"
	}
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "-"
		}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	s := &SyslogSink{addr: cfg.Addr, appName: cfg.AppName, hostnm: cfg.Hostname, timeout: cfg.Timeout}
	if !cfg.Plaintext {
		s.tlsConf = cfg.TLS
		if s.tlsConf == nil {
			host, _, err := net.SplitHostPort(cfg.Addr)
			if err != nil {
				return nil, fmt.Errorf("attest: syslog address %q: %w", cfg.Addr, err)
			}
			s.tlsConf = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		}
	}
	return s, nil
}

func (s *SyslogSink) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: s.timeout}
	if s.tlsConf == nil {
		return d.DialContext(ctx, "tcp", s.addr)
	}
	td := tls.Dialer{NetDialer: &d, Config: s.tlsConf}
	return td.DialContext(ctx, "tcp", s.addr)
}

func (s *SyslogSink) Emit(ctx context.Context, e Entry) error {
	line, err := e.MarshalLine()
	if err != nil {
		return err
	}
	frame := s.frame(e, line)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		c, err := s.dial(ctx)
		if err != nil {
			return err
		}
		s.conn = c
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.timeout))
	if _, err := s.conn.Write(frame); err != nil {
		// Drop the connection so the next Emit redials.
		s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

// frame builds an RFC 5424 octet-counted message carrying the entry line as the
// structured MSG. PRI 13 = facility 1 (user) severity 5 (notice).
func (s *SyslogSink) frame(e Entry, line []byte) []byte {
	ts := time.Unix(0, e.UnixNano).UTC().Format(time.RFC3339Nano)
	msg := fmt.Sprintf("<13>1 %s %s %s %d - - %s\n", ts, s.hostnm, s.appName, os.Getpid(), line)
	// Octet counting (RFC 6587) frames each message with its length so a stream
	// reader can split reliably.
	return append([]byte(fmt.Sprintf("%d ", len(msg))), msg...)
}

func (s *SyslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}
