package timeline

import (
	"bufio"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// listen returns a listener on addr, which has to be on this computer only.
func listen(addr string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if host != "127.0.0.1" && host != "localhost" {
		return nil, errors.New("the web console can only be on 127.0.0.1, not on " + addr)
	}
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
}

// serveTLS serves srv with cert. A browser that comes with http:// is sent on
// to https:// at the same port, so that old bookmarks work.
func serveTLS(srv *http.Server, ln net.Listener, cert *tls.Certificate, hostOK func(string) bool) error {
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
	// A browser that does not trust the certificate is not worth a message each time.
	srv.ErrorLog = slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)
	secure, plain := newBranch(ln), newBranch(ln)
	redirect := &http.Server{ReadHeaderTimeout: 10 * time.Second, ErrorLog: srv.ErrorLog, Handler: redirectHandler(hostOK)}
	redirect.SetKeepAlivesEnabled(false)
	go redirect.Serve(plain)
	go func() {
		defer secure.Close()
		defer plain.Close()
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			} else if err != nil {
				time.Sleep(50 * time.Millisecond) // out of file descriptors, for example
				continue
			}
			go func() {
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				r := bufio.NewReaderSize(c, 16)
				first, err := r.Peek(1)
				if err != nil {
					c.Close()
					return
				}
				c.SetReadDeadline(time.Time{})
				to := plain
				if first[0] == 0x16 { // a TLS handshake
					to = secure
				}
				to.give(&peekedConn{c, r})
			}()
		}
	}()
	return srv.ServeTLS(secure, "", "")
}

func redirectHandler(hostOK func(string) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "" || !hostOK(r.Host) {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "use https", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusFound)
	}
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// branch is a listener for some of the connections of another one.
type branch struct {
	parent net.Listener
	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
}

func newBranch(l net.Listener) *branch {
	return &branch{parent: l, conns: make(chan net.Conn), done: make(chan struct{})}
}

func (b *branch) give(c net.Conn) {
	select {
	case b.conns <- c:
	case <-b.done:
		c.Close()
	}
}

func (b *branch) Accept() (net.Conn, error) {
	select {
	case c := <-b.conns:
		return c, nil
	case <-b.done:
		return nil, net.ErrClosed
	}
}

func (b *branch) Addr() net.Addr { return b.parent.Addr() }

// Close ends the parent too: the branches are only of use together.
func (b *branch) Close() error {
	b.once.Do(func() { close(b.done) })
	return b.parent.Close()
}
