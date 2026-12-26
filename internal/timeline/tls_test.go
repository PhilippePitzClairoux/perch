package timeline

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/localcert"
)

func TestHTTPS(t *testing.T) {
	st, err := New(Config{Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cert, err := localcert.Load(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := NewServer(st, "127.0.0.1:0", Options{Cert: cert}).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	idle, _ := net.Dial("tcp", addr) // says nothing, and must not hold up others
	defer idle.Close()
	for _, url := range []string{"https://" + addr + "/api/stats", "http://" + addr + "/api/stats?a=b"} {
		r, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 200 || r.TLS == nil || r.Request.URL.Scheme != "https" || strings.Contains(url, "?") != (r.Request.URL.RawQuery == "a=b") {
			t.Errorf("%s: %s from %s", url, r.Status, r.Request.URL)
		}
	}
	if r, err := c.Post("http://"+addr+"/api/login", "application/json", strings.NewReader("{}")); err != nil || r.StatusCode != 403 {
		t.Errorf("a password over http: %v %v", r, err)
	}
	req, _ := http.NewRequest("GET", "http://"+addr+"/", nil)
	req.Host = "evil.example.com"
	if r, err := c.Do(req); err != nil || r.StatusCode != 403 {
		t.Errorf("redirect for another host: %v %v", r, err)
	}
	cancel()
	for i := 0; ; i++ {
		n, err := net.Dial("tcp", addr)
		if err != nil {
			break
		}
		n.Close()
		if i > 100 {
			t.Fatal("still listening")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOnlyLocal(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0", "example.com:0"} {
		if l, err := listen(a); err == nil {
			l.Close()
			t.Errorf("%s was accepted", a)
		}
	}
	l, err := listen("localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !l.Addr().(*net.TCPAddr).IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Error(l.Addr())
	}
}
