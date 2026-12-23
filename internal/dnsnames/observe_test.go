package dnsnames

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/perch/perch/internal/event"
)

func answer(t *testing.T, name string, rcode dnsmessage.RCode, ttl uint32, addrs ...[4]byte) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(name + ".")
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true, RCode: rcode},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	for _, a := range addrs {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: ttl},
			Body: &dnsmessage.AResource{A: a}})
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decoded(t *testing.T, msg []byte) *event.DNS {
	t.Helper()
	e, response, _, ok := Parse(msg)
	if !ok || !response {
		t.Fatal("not a response")
	}
	return e
}

func random(i, n int) string {
	s := sha256.Sum256(fmt.Append(nil, i))
	return strings.ToLower(base32.StdEncoding.EncodeToString(s[:]))[:n]
}

func TestWatcher(t *testing.T) {
	now := time.Now()
	count := func(kind Kind, n int, msg func(i int) []byte, step time.Duration) (hits int) {
		w := NewWatcher()
		for i := range n {
			for range 2 { // a local resolver makes each reply appear twice
				for _, o := range w.Add(decoded(t, msg(i)), "curl", now.Add(time.Duration(i)*step)) {
					if o.Kind != kind {
						t.Errorf("unexpected %+v", o)
					}
					hits++
				}
			}
		}
		return
	}
	nx, ok := dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess
	if n := count(Generated, 60, func(i int) []byte { return answer(t, random(i, 14)+".com", nx, 0) }, time.Second); n != 1 {
		t.Errorf("generated domains: %d alerts", n)
	}
	words := []string{"exampleshop", "mistypedname", "gardeningtips", "weatherreport", "localnewspaper", "footballresults", "cookingrecipes", "travelagency", "photography", "bookstoreonline", "musicfestival", "carinsurance"}
	if n := count(Generated, len(words), func(i int) []byte { return answer(t, words[i]+".com", nx, 0) }, time.Second); n != 0 {
		t.Errorf("ordinary words: %d alerts", n)
	}
	if n := count(Generated, 40, func(i int) []byte { return answer(t, random(i, 14)+".com", nx, 0) }, time.Minute); n != 0 {
		t.Errorf("rare failures: %d alerts", n)
	}
	if n := count(Tunnel, 60, func(i int) []byte { return answer(t, random(i, 40)+".t.evil.co.uk", ok, 0) }, time.Second/2); n != 1 {
		t.Errorf("tunnel: %d alerts", n)
	}
	if n := count(Tunnel, 60, func(i int) []byte { return answer(t, fmt.Sprintf("img%d.cdn.example.com", i), ok, 60) }, time.Second/2); n != 0 {
		t.Errorf("many short names: %d alerts", n)
	}
	if n := count(Flux, 20, func(i int) []byte { return answer(t, "bad.example.com", ok, 60, [4]byte{byte(20 + i), byte(i), 1, 1}) }, time.Minute/2); n != 1 {
		t.Errorf("fast flux: %d alerts", n)
	}
	if n := count(Flux, 20, func(i int) []byte { return answer(t, "cdn.example.com", ok, 60, [4]byte{142, 250, byte(i), 1}) }, time.Minute/2); n != 0 {
		t.Errorf("one network: %d alerts", n)
	}
	if _, _, _, ok := Parse([]byte("garbage")); ok {
		t.Error("garbage was parsed")
	}
	w := NewWatcher() // ten programs with one failure each are not one with ten
	for i := range 20 {
		if o := w.Add(decoded(t, answer(t, random(i, 14)+".com", nx, 0)), fmt.Sprint("p", i), now); len(o) > 0 {
			t.Errorf("different programs: %+v", o)
		}
	}
}
