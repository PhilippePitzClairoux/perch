package dnsnames

import (
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/perch/perch/internal/event"
)

const (
	maxAnswers = 64
	maxText    = 1024 // of one record
)

var typeNames = map[dnsmessage.Type]string{
	dnsmessage.TypeA: "A", dnsmessage.TypeAAAA: "AAAA", dnsmessage.TypeCNAME: "CNAME", dnsmessage.TypeMX: "MX",
	dnsmessage.TypeNS: "NS", dnsmessage.TypePTR: "PTR", dnsmessage.TypeTXT: "TXT", dnsmessage.TypeSRV: "SRV",
	dnsmessage.TypeSOA: "SOA", dnsmessage.TypeHINFO: "HINFO", dnsmessage.TypeALL: "ANY", dnsmessage.TypeAXFR: "AXFR",
	10: "NULL", 35: "NAPTR", 39: "DNAME", 43: "DS", 44: "SSHFP", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 52: "TLSA",
	64: "SVCB", 65: "HTTPS", 251: "IXFR", 257: "CAA",
}

func typeName(t dnsmessage.Type) string {
	if n := typeNames[t]; n != "" {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

var rcodeNames = []string{event.NoError, "FORMERR", "SERVFAIL", event.NXDomain, "NOTIMP", "REFUSED"}

func rcodeName(c dnsmessage.RCode) string {
	if int(c) < len(rcodeNames) {
		return rcodeNames[c]
	}
	return fmt.Sprintf("RCODE%d", c)
}

// printable escapes what a name or text may contain but should not.
func printable(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) < 0 {
		return s
	}
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c < ' ' || c > '~' {
			fmt.Fprintf(&b, `\%03d`, c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func name(n dnsmessage.Name) string { return printable(normalize(n)) }

// Parse decodes a DNS message with one question. For a response, it fills in
// the status and the answers, as far as the message goes if it was cut off.
func Parse(msg []byte) (e *event.DNS, response, truncated, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.OpCode != 0 {
		return nil, false, false, false
	}
	q, err := p.Question()
	if err != nil || p.SkipAllQuestions() != nil {
		return nil, false, false, false
	}
	e = &event.DNS{ID: h.ID, Query: name(q.Name), RecordType: typeName(q.Type)}
	if e.Query == "" {
		e.Query = "."
	}
	if !h.Response {
		return e, false, false, true
	}
	e.Status = rcodeName(h.RCode)
	for len(e.Answers) < maxAnswers {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		data, err := recordData(&p, rh.Type)
		if err != nil {
			break
		}
		if len(data) > maxText {
			data = data[:maxText] + "…"
		}
		e.Answers = append(e.Answers, event.DNSRecord{Type: typeName(rh.Type), Data: data, TTL: rh.TTL})
	}
	return e, true, h.Truncated, true
}

func recordData(p *dnsmessage.Parser, t dnsmessage.Type) (string, error) {
	switch t {
	case dnsmessage.TypeA:
		r, err := p.AResource()
		return netip.AddrFrom4(r.A).String(), err
	case dnsmessage.TypeAAAA:
		r, err := p.AAAAResource()
		return netip.AddrFrom16(r.AAAA).Unmap().String(), err
	case dnsmessage.TypeCNAME:
		r, err := p.CNAMEResource()
		return name(r.CNAME), err
	case dnsmessage.TypeNS:
		r, err := p.NSResource()
		return name(r.NS), err
	case dnsmessage.TypePTR:
		r, err := p.PTRResource()
		return name(r.PTR), err
	case dnsmessage.TypeMX:
		r, err := p.MXResource()
		return fmt.Sprintf("%d %s", r.Pref, name(r.MX)), err
	case dnsmessage.TypeSRV:
		r, err := p.SRVResource()
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, name(r.Target)), err
	case dnsmessage.TypeTXT:
		r, err := p.TXTResource()
		return printable(strings.Join(r.TXT, "")), err
	case dnsmessage.TypeSOA:
		r, err := p.SOAResource()
		return name(r.NS) + " " + name(r.MBox), err
	}
	r, err := p.UnknownResource()
	return fmt.Sprintf("(%d bytes)", len(r.Data)), err
}
