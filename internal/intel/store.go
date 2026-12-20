// Package intel loads threat-intelligence indicators of compromise (IoCs)
// from feeds and files, and matches telemetry against them.
//
// Sources: AlienVault OTX (API, subscribed pulses), STIX 2.1 bundles, MISP
// event exports, OTX pulse exports, and plain-text / CSV lists such as the
// abuse.ch feeds. YARA rules carried by feeds (OTX "YARA" indicators, MISP
// "yara" attributes) are collected for the file scanner.
package intel

import (
	"net/netip"
	"slices"
	"strings"
)

// Kind is an indicator type.
type Kind string

const (
	KindIP     Kind = "ip"
	KindCIDR   Kind = "cidr"
	KindDomain Kind = "domain"
	KindURL    Kind = "url"
	KindMD5    Kind = "md5"
	KindSHA1   Kind = "sha1"
	KindSHA256 Kind = "sha256"
)

// Indicator is one IoC.
type Indicator struct {
	Kind   Kind     `json:"kind"`
	Value  string   `json:"value"`
	Source string   `json:"source"`          // feed name: "otx", "misp:<file>", ...
	Ref    string   `json:"ref,omitempty"`   // pulse / event / report name
	Tags   []string `json:"tags,omitempty"`  // malware families, labels
	MITRE  []string `json:"mitre,omitempty"` // ATT&CK techniques from the feed
}

// YaraRule is a YARA rule distributed by a feed.
type YaraRule struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	Text   string `json:"text"`
}

// Store indexes indicators for lookup. It is safe for concurrent reads
// once built; Add must not race with lookups.
type Store struct {
	ips      map[netip.Addr][]*Indicator
	prefixes []prefixIndicator
	domains  map[string][]*Indicator
	urls     map[string][]*Indicator
	hashes   map[string][]*Indicator
	Yara     []YaraRule
	count    map[Kind]int
}

type prefixIndicator struct {
	p   netip.Prefix
	ind *Indicator
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{
		ips: map[netip.Addr][]*Indicator{}, domains: map[string][]*Indicator{},
		urls: map[string][]*Indicator{}, hashes: map[string][]*Indicator{}, count: map[Kind]int{},
	}
}

// Add normalises and indexes an indicator. Invalid values are ignored and
// reported as false.
func (s *Store) Add(ind Indicator) bool {
	v := strings.TrimSpace(ind.Value)
	switch ind.Kind {
	case KindIP, KindCIDR:
		if p, err := netip.ParsePrefix(v); err == nil {
			p = p.Masked()
			if p.IsSingleIP() {
				return s.addIP(p.Addr(), ind)
			}
			if p.Bits() < 8 && p.Addr().Is4() || p.Bits() < 16 && p.Addr().Is6() {
				return false // refuse absurdly wide ranges
			}
			ind.Kind, ind.Value = KindCIDR, p.String()
			s.prefixes = append(s.prefixes, prefixIndicator{p, &ind})
			s.count[KindCIDR]++
			return true
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return false
		}
		return s.addIP(a, ind)
	case KindDomain:
		v = normDomain(v)
		if !validDomain(v) {
			return false
		}
		ind.Value = v
		s.domains[v] = append(s.domains[v], &ind)
	case KindURL:
		v = normURL(v)
		if v == "" {
			return false
		}
		ind.Value = v
		s.urls[v] = append(s.urls[v], &ind)
	case KindMD5, KindSHA1, KindSHA256:
		v = strings.ToLower(v)
		if hashKind(v) != ind.Kind {
			return false
		}
		ind.Value = v
		s.hashes[v] = append(s.hashes[v], &ind)
	default:
		return false
	}
	s.count[ind.Kind]++
	return true
}

func (s *Store) addIP(a netip.Addr, ind Indicator) bool {
	a = a.Unmap()
	// Sinkhole / placeholder addresses in hosts-file style feeds.
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return false
	}
	ind.Kind, ind.Value = KindIP, a.String()
	s.ips[a] = append(s.ips[a], &ind)
	s.count[KindIP]++
	return true
}

// MatchIP returns indicators for an address (exact or within a CIDR).
func (s *Store) MatchIP(a netip.Addr) []*Indicator {
	if s == nil || !a.IsValid() {
		return nil
	}
	a = a.Unmap()
	out := s.ips[a]
	for _, p := range s.prefixes {
		if p.p.Contains(a) {
			out = append(slices.Clip(out), p.ind)
		}
	}
	return out
}

// MatchDomain returns indicators for host or any parent domain of it
// (an indicator for evil.com matches a.b.evil.com).
func (s *Store) MatchDomain(host string) []*Indicator {
	if s == nil {
		return nil
	}
	host = normDomain(host)
	for {
		if m := s.domains[host]; len(m) > 0 {
			return m
		}
		i := strings.IndexByte(host, '.')
		if i < 0 || !strings.Contains(host[i+1:], ".") {
			return nil
		}
		host = host[i+1:]
	}
}

// MatchURL returns indicators for a URL.
func (s *Store) MatchURL(u string) []*Indicator {
	if s == nil {
		return nil
	}
	return s.urls[normURL(u)]
}

// MatchHash returns indicators for a hex digest (MD5, SHA-1 or SHA-256).
func (s *Store) MatchHash(h string) []*Indicator {
	if s == nil {
		return nil
	}
	return s.hashes[strings.ToLower(h)]
}

// Counts returns the number of indicators per kind.
func (s *Store) Counts() map[Kind]int {
	if s == nil {
		return nil
	}
	return s.count
}

// Len returns the total number of indicators.
func (s *Store) Len() int {
	n := 0
	for _, c := range s.Counts() {
		n += c
	}
	return n
}

func normDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func validDomain(d string) bool {
	if len(d) < 4 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	labels := strings.Split(d, ".")
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	if !strings.HasPrefix(tld, "xn--") && strings.Trim(tld, "abcdefghijklmnopqrstuvwxyz") != "" {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// normURL lower-cases scheme and host and drops a trailing slash and
// fragment, so trivially different spellings compare equal.
func normURL(u string) string {
	u = strings.TrimSpace(u)
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok || rest == "" {
		return ""
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	host, path, _ := strings.Cut(rest, "/")
	out := strings.ToLower(scheme) + "://" + strings.ToLower(host)
	if path = strings.TrimSuffix(path, "/"); path != "" {
		out += "/" + path
	}
	return out
}

func hashKind(h string) Kind {
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	switch len(h) {
	case 32:
		return KindMD5
	case 40:
		return KindSHA1
	case 64:
		return KindSHA256
	}
	return ""
}

// Classify guesses the kind of a bare indicator string ("" if none).
func Classify(v string) Kind {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if k := hashKind(strings.ToLower(v)); k != "" {
		return k
	}
	if strings.Contains(v, "://") {
		if normURL(v) != "" {
			return KindURL
		}
		return ""
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		if p.IsSingleIP() {
			return KindIP
		}
		return KindCIDR
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return KindIP
	}
	if validDomain(normDomain(v)) && !allDigitsAndDots(v) {
		return KindDomain
	}
	return ""
}

func allDigitsAndDots(s string) bool {
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
