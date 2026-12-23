package dnsnames

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
)

// Kind is a suspicious way of using DNS.
type Kind int

const (
	// Generated: many lookups of random-looking domains that do not exist.
	// Malware tries generated names until one belongs to its operator.
	Generated Kind = iota
	// Flux: one name that leads to many addresses in unrelated networks.
	Flux
	// Tunnel: data carried in the names below one domain.
	Tunnel
)

// Observation is something noticed in the DNS replies. Which program asked is
// not known.
type Observation struct {
	Kind    Kind
	Domain  string // what it is about; an example for Generated
	Message string
}

const (
	window       = time.Minute
	genNames     = 10
	fluxWindow   = 30 * time.Minute
	fluxNets     = 12 // distinct /16 (or /32 for IPv6) networks
	fluxTTL      = 600
	tunnelNames  = 40
	tunnelBytes  = 24 // average length of the part below the domain
	maxTracked   = 4096
	repeatWithin = time.Hour
)

type seenSet struct {
	start time.Time
	items map[string]struct{}
	bytes int
	fired time.Time
}

func (s *seenSet) add(item string, now time.Time, window time.Duration) bool {
	if s.items == nil || now.Sub(s.start) > window {
		s.start, s.items, s.bytes = now, map[string]struct{}{}, 0
	}
	if _, ok := s.items[item]; ok || len(s.items) >= 1024 {
		return false
	}
	s.items[item] = struct{}{}
	return true
}

func (s *seenSet) fire(now time.Time) bool {
	if !s.fired.IsZero() && now.Sub(s.fired) < repeatWithin {
		return false
	}
	s.fired = now
	return true
}

// Watcher looks for suspicious use of DNS. It is not safe for concurrent use.
type Watcher struct {
	generated seenSet
	flux      map[string]*seenSet
	tunnel    map[string]*seenSet
}

func NewWatcher() *Watcher {
	return &Watcher{flux: map[string]*seenSet{}, tunnel: map[string]*seenSet{}}
}

func track(m map[string]*seenSet, key string, now time.Time, window time.Duration) *seenSet {
	s := m[key]
	if s == nil {
		if len(m) >= maxTracked {
			for k, v := range m {
				if now.Sub(v.start) > window && now.Sub(v.fired) > repeatWithin {
					delete(m, k)
				}
			}
			if len(m) >= maxTracked {
				clear(m)
			}
		}
		s = &seenSet{}
		m[key] = s
	}
	return s
}

// Add examines a DNS response.
func (w *Watcher) Add(msg []byte, now time.Time) []Observation {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return nil
	}
	name := normalize(qs[0].Name)
	if strings.HasSuffix(name, ".arpa") || strings.HasSuffix(name, ".local") || !strings.Contains(name, ".") {
		return nil
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return nil
	}
	var out []Observation
	if h.RCode == dnsmessage.RCodeNameError {
		if randomLabel(domain[:strings.IndexByte(domain, '.')]) && w.generated.add(domain, now, window) &&
			len(w.generated.items) >= genNames && w.generated.fire(now) {
			out = append(out, Observation{Generated, domain,
				fmt.Sprintf("%d random-looking domains that do not exist were looked up within a minute, such as %s", genNames, domain)})
		}
	}
	if sub := strings.TrimSuffix(strings.TrimSuffix(name, domain), "."); sub != "" {
		s := track(w.tunnel, domain, now, window)
		if s.add(sub, now, window) {
			s.bytes += len(sub)
			if n := len(s.items); n >= tunnelNames && s.bytes/n >= tunnelBytes && s.fire(now) {
				out = append(out, Observation{Tunnel, domain,
					fmt.Sprintf("%d different long names below %s were looked up within a minute", n, domain)})
			}
		}
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return out
	}
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			return out
		}
		var a netip.Addr
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return out
			}
			a = netip.AddrFrom4(r.A)
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return out
			}
			a = netip.AddrFrom16(r.AAAA).Unmap()
		default:
			if p.SkipAnswer() != nil {
				return out
			}
			continue
		}
		if rh.TTL > fluxTTL {
			continue
		}
		bits := 16
		if a.Is6() {
			bits = 32
		}
		pfx, _ := a.Prefix(bits)
		s := track(w.flux, name, now, fluxWindow)
		if s.add(pfx.String(), now, fluxWindow) && len(s.items) >= fluxNets && s.fire(now) {
			out = append(out, Observation{Flux, name,
				fmt.Sprintf("%s led to addresses in %d unrelated networks within %d minutes", name, len(s.items), int(fluxWindow.Minutes()))})
		}
	}
}

// randomLabel reports whether a domain label looks generated: long, and hard
// to pronounce or mixed with digits.
func randomLabel(l string) bool {
	if len(l) < 10 || strings.HasPrefix(l, "xn--") || strings.Contains(l, "-") {
		return false
	}
	vowels, digits, run, longest, switches := 0, 0, 0, 0, 0
	digit := false
	for i, c := range l {
		isDigit := c >= '0' && c <= '9'
		if i > 0 && isDigit != digit {
			switches++
		}
		digit = isDigit
		switch {
		case isDigit:
			digits++
			run = 0
		case strings.ContainsRune("aeiouy", c):
			vowels++
			run = 0
		default:
			run++
			longest = max(longest, run)
		}
	}
	letters := len(l) - digits
	return longest >= 5 || switches >= 3 || letters >= 8 && float64(vowels) < 0.22*float64(letters)
}
