package event

import (
	"fmt"
	"net/netip"
	"strings"
)

// DNS is a name that a program looked up, with the answer.
type DNS struct {
	Header
	// Program is the name of the process; Comm is only that of the thread.
	Program    string `json:"program,omitempty"`
	Query      string `json:"query"`
	RecordType string `json:"record_type"` // A, AAAA, TXT, ..., or AnyAddress
	// Status is the response code, like NOERROR or NXDOMAIN, or NoAnswer.
	Status  string      `json:"status"`
	Answers []DNSRecord `json:"answers,omitempty"`
	// Server is the DNS server asked; not valid if the C library did not send
	// a DNS message itself.
	Server     netip.Addr `json:"server"`
	Protocol   string     `json:"protocol"` // udp, tcp or getaddrinfo
	DurationMS float64    `json:"duration_ms"`
	// AskedBy is the process this lookup was made for, if the program is a
	// local DNS service that passes on a question.
	AskedBy string `json:"asked_by,omitempty"`
	// Repeats counts the same lookups of the process, with the same answer,
	// that were not reported since the last one.
	Repeats int `json:"repeats,omitempty"`

	ID uint16 `json:"-"` // of the DNS message
}

// DNSRecord is one record of an answer.
type DNSRecord struct {
	Type string `json:"type"`
	Data string `json:"data"`
	TTL  uint32 `json:"ttl"`
}

const (
	// AnyAddress is the RecordType of getaddrinfo, which asks for IPv4 and
	// IPv6 addresses.
	AnyAddress = "A+AAAA"
	NoAnswer   = "NOANSWER"
	NoError    = "NOERROR"
	NXDomain   = "NXDOMAIN"
)

// Who names the program.
func (e *DNS) Who() string {
	if e.Program != "" {
		return e.Program
	}
	return e.Comm
}

// Values returns the data of the answers.
func (e *DNS) Values() []string {
	out := make([]string, len(e.Answers))
	for i, a := range e.Answers {
		out[i] = a.Data
	}
	return out
}

func (e *DNS) String() string {
	s := fmt.Sprintf("DNS     %s %s %s -> ", e.prefix(), e.RecordType, e.Query)
	switch {
	case len(e.Answers) > 0:
		s += strings.Join(e.Values(), ", ")
	case e.Status == NoError:
		s += "no such record"
	default:
		s += e.Status
	}
	if e.Server.IsValid() {
		s += " server=" + e.Server.String()
	}
	if e.AskedBy != "" {
		s += " for=" + e.AskedBy
	}
	return s
}
