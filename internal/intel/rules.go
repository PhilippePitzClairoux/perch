package intel

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/philonitor/philonitor/internal/detect"
	"github.com/philonitor/philonitor/internal/event"
)

// Rules returns the engine rules matching telemetry against m's indicators.
func Rules(m *Manager) []detect.Rule {
	return []detect.Rule{&netRule{m}, &cmdlineRule{m}}
}

// Finding converts indicator matches into a finding; used by the file
// scanner for hash matches as well.
func Finding(what string, matches []*Indicator, key string) *detect.Finding {
	ind := matches[0]
	var sources, refs, tags, mitre []string
	for _, m := range matches {
		sources = appendUniq(sources, m.Source)
		if m.Ref != "" {
			refs = appendUniq(refs, m.Ref)
		}
		for _, t := range m.Tags {
			tags = appendUniq(tags, t)
		}
		for _, t := range m.MITRE {
			mitre = appendUniq(mitre, t)
		}
	}
	msg := fmt.Sprintf("%s matches %s indicator %s (%s)", what, ind.Kind, ind.Value, strings.Join(sources, ", "))
	if len(refs) > 0 {
		msg += ": " + strings.Join(first(refs, 3), "; ")
	}
	d := map[string]any{"indicator": ind.Value, "kind": string(ind.Kind), "sources": sources}
	if len(refs) > 0 {
		d["reports"] = refs
	}
	if len(tags) > 0 {
		d["tags"] = tags
	}
	if len(mitre) > 0 {
		d["mitre"] = mitre
	}
	return &detect.Finding{Message: msg, Key: key, Details: d}
}

func appendUniq(xs []string, x string) []string {
	if slices.Contains(xs, x) {
		return xs
	}
	return append(xs, x)
}

func first(xs []string, n int) []string {
	if len(xs) > n {
		return append(xs[:n:n], fmt.Sprintf("+%d more", len(xs)-n))
	}
	return xs
}

// MetaHash describes alerts for executed files whose hash is a known IoC.
var MetaHash = detect.Meta{ID: "INTEL_FILE_HASH", Name: "Executed file matches a threat-intel hash",
	Severity: detect.SevCritical, MITRE: []string{"T1204.002"}}

type netRule struct{ m *Manager }

func (*netRule) Meta() detect.Meta {
	return detect.Meta{ID: "INTEL_NETWORK", Name: "Connection to a threat-intel IP address",
		Severity: detect.SevHigh, MITRE: []string{"T1071", "T1041"}}
}

func (r *netRule) OnNet(c *detect.Ctx, e *event.Net) *detect.Finding {
	if e.Dir == event.NetListen {
		return nil
	}
	// The remote end is Dst for outbound traffic; for accepted connections
	// check both ends (the local address is never an indicator in practice).
	st := r.m.Store()
	peer, port := e.Dst, e.DstPort
	ms := st.MatchIP(peer)
	if len(ms) == 0 && e.Dir == event.NetAccept {
		peer, port = e.Src, e.SrcPort
		ms = st.MatchIP(peer)
	}
	if len(ms) == 0 {
		return nil
	}
	return Finding(fmt.Sprintf("%s %s %s", e.Comm, e.Dir, netip.AddrPortFrom(peer, port)), ms,
		fmt.Sprintf("%d|%s", e.PID, peer))
}

type cmdlineRule struct{ m *Manager }

func (*cmdlineRule) Meta() detect.Meta {
	return detect.Meta{ID: "INTEL_CMDLINE", Name: "Command line references a threat-intel domain, URL or IP",
		Severity: detect.SevHigh, MITRE: []string{"T1105", "T1071.001"}}
}

var (
	urlRe  = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s'"<>|;]+`)
	hostRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b`)
	ipRe   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

func (r *cmdlineRule) OnExec(c *detect.Ctx, e *event.Exec) *detect.Finding {
	s := r.m.Store()
	if s.Len() == 0 {
		return nil
	}
	cl := e.Cmdline()
	for _, u := range urlRe.FindAllString(cl, 8) {
		if ms := s.MatchURL(u); len(ms) > 0 {
			return Finding(fmt.Sprintf("%s command line URL", e.Comm), ms, fmt.Sprintf("%d|%s", e.PID, u))
		}
	}
	for _, h := range hostRe.FindAllString(cl, 16) {
		if ms := s.MatchDomain(h); len(ms) > 0 {
			return Finding(fmt.Sprintf("%s command line host %s", e.Comm, h), ms, fmt.Sprintf("%d|%s", e.PID, h))
		}
	}
	for _, ip := range ipRe.FindAllString(cl, 8) {
		if a, err := netip.ParseAddr(ip); err == nil {
			if ms := s.MatchIP(a); len(ms) > 0 {
				return Finding(fmt.Sprintf("%s command line address", e.Comm), ms, fmt.Sprintf("%d|%s", e.PID, ip))
			}
		}
	}
	return nil
}
