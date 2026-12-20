package intel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Parse reads indicators from data, detecting the format: STIX 2.1 bundle,
// MISP event export, OTX pulse (export or API page), or plain text / CSV.
// source labels every indicator.
func Parse(data []byte, source string) ([]Indicator, []YaraRule, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &probe); err == nil {
			switch {
			case probe["type"] != nil && strings.Contains(string(probe["type"]), "bundle"):
				return parseSTIX(trimmed, source)
			case probe["Event"] != nil || probe["response"] != nil:
				return parseMISP(trimmed, source)
			case probe["indicators"] != nil || probe["results"] != nil:
				return parseOTX(trimmed, source)
			}
			return nil, nil, fmt.Errorf("%s: unrecognised JSON format (want STIX bundle, MISP event or OTX pulse)", source)
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err == nil {
			// A list of MISP events or OTX pulses.
			var inds []Indicator
			var yara []YaraRule
			for _, item := range arr {
				i, y, err := Parse(item, source)
				if err != nil {
					return nil, nil, err
				}
				inds, yara = append(inds, i...), append(yara, y...)
			}
			return inds, yara, nil
		}
	}
	inds, err := parseText(bytes.NewReader(data), source)
	return inds, nil, err
}

// parseText reads one or more indicators per line. Every field of a
// CSV/TSV/whitespace separated line that looks like an IoC is taken, so
// abuse.ch CSV exports and hosts files work as well as bare lists.
func parseText(r io.Reader, source string) ([]Indicator, error) {
	var out []Indicator
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//") {
			continue
		}
		for _, f := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == '\t' || r == ' ' || r == '|'
		}) {
			f = strings.Trim(f, `"'[]()`)
			if k := Classify(f); k != "" {
				out = append(out, Indicator{Kind: k, Value: f, Source: source})
			}
		}
	}
	return out, sc.Err()
}

// ------------------------------------------------------------------- STIX

var stixComparison = regexp.MustCompile(`([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'`)

func parseSTIX(data []byte, source string) ([]Indicator, []YaraRule, error) {
	var bundle struct {
		Objects []struct {
			Type            string            `json:"type"`
			Name            string            `json:"name"`
			Pattern         string            `json:"pattern"`
			PatternType     string            `json:"pattern_type"`
			Labels          []string          `json:"labels"`
			Value           string            `json:"value"`
			Hashes          map[string]string `json:"hashes"`
			KillChainPhases []struct {
				PhaseName string `json:"phase_name"`
			} `json:"kill_chain_phases"`
			ExternalReferences []struct {
				SourceName string `json:"source_name"`
				ExternalID string `json:"external_id"`
			} `json:"external_references"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, nil, fmt.Errorf("%s: STIX: %w", source, err)
	}
	var out []Indicator
	var yara []YaraRule
	for _, o := range bundle.Objects {
		var mitre []string
		for _, r := range o.ExternalReferences {
			if r.SourceName == "mitre-attack" && strings.HasPrefix(r.ExternalID, "T") {
				mitre = append(mitre, r.ExternalID)
			}
		}
		base := Indicator{Source: source, Ref: o.Name, Tags: o.Labels, MITRE: mitre}
		switch o.Type {
		case "indicator":
			if o.PatternType == "yara" {
				yara = append(yara, YaraRule{Name: o.Name, Source: source, Text: o.Pattern})
				continue
			}
			for _, m := range stixComparison.FindAllStringSubmatch(o.Pattern, -1) {
				obj, prop, val := m[1], strings.Trim(m[2], "'"), strings.ReplaceAll(m[3], `\'`, "'")
				if k := stixKind(obj, prop); k != "" {
					ind := base
					ind.Kind, ind.Value = k, val
					out = append(out, ind)
				}
			}
		case "ipv4-addr", "ipv6-addr":
			ind := base
			ind.Kind, ind.Value = KindIP, o.Value
			out = append(out, ind)
		case "domain-name":
			ind := base
			ind.Kind, ind.Value = KindDomain, o.Value
			out = append(out, ind)
		case "url":
			ind := base
			ind.Kind, ind.Value = KindURL, o.Value
			out = append(out, ind)
		case "file":
			for algo, h := range o.Hashes {
				if k := hashKind(strings.ToLower(h)); k != "" && hashAlgoMatches(algo, k) {
					ind := base
					ind.Kind, ind.Value = k, h
					out = append(out, ind)
				}
			}
		}
	}
	return out, yara, nil
}

func stixKind(obj, prop string) Kind {
	switch obj {
	case "ipv4-addr", "ipv6-addr":
		if prop == "value" {
			return KindIP
		}
	case "domain-name":
		if prop == "value" {
			return KindDomain
		}
	case "url":
		if prop == "value" {
			return KindURL
		}
	case "file":
		p := strings.ToUpper(strings.ReplaceAll(prop, "'", ""))
		switch p {
		case "HASHES.MD5":
			return KindMD5
		case "HASHES.SHA-1", "HASHES.SHA1":
			return KindSHA1
		case "HASHES.SHA-256", "HASHES.SHA256":
			return KindSHA256
		}
	}
	return ""
}

func hashAlgoMatches(algo string, k Kind) bool {
	a := strings.ToUpper(strings.ReplaceAll(algo, "-", ""))
	return a == "MD5" && k == KindMD5 || a == "SHA1" && k == KindSHA1 || a == "SHA256" && k == KindSHA256
}

// ------------------------------------------------------------------- MISP

type mispAttr struct {
	Type    string `json:"type"`
	Value   string `json:"value"`
	Comment string `json:"comment"`
	ToIDS   *bool  `json:"to_ids"`
}

type mispEvent struct {
	Info      string     `json:"info"`
	Attribute []mispAttr `json:"Attribute"`
	Object    []struct {
		Attribute []mispAttr `json:"Attribute"`
	} `json:"Object"`
	Tag []struct {
		Name string `json:"name"`
	} `json:"Tag"`
}

var mitreTag = regexp.MustCompile(`\b(T\d{4}(?:\.\d{3})?)\b`)

func parseMISP(data []byte, source string) ([]Indicator, []YaraRule, error) {
	var doc struct {
		Event    *mispEvent `json:"Event"`
		Response []struct {
			Event mispEvent `json:"Event"`
		} `json:"response"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("%s: MISP: %w", source, err)
	}
	var events []mispEvent
	if doc.Event != nil {
		events = append(events, *doc.Event)
	}
	for _, r := range doc.Response {
		events = append(events, r.Event)
	}
	var out []Indicator
	var yara []YaraRule
	for _, ev := range events {
		var tags, mitre []string
		for _, t := range ev.Tag {
			if m := mitreTag.FindString(t.Name); m != "" && strings.Contains(t.Name, "attack") {
				mitre = append(mitre, m)
			} else {
				tags = append(tags, t.Name)
			}
		}
		attrs := ev.Attribute
		for _, o := range ev.Object {
			attrs = append(attrs, o.Attribute...)
		}
		for _, a := range attrs {
			if a.ToIDS != nil && !*a.ToIDS {
				continue
			}
			base := Indicator{Source: source, Ref: ev.Info, Tags: tags, MITRE: mitre}
			if a.Type == "yara" {
				yara = append(yara, YaraRule{Name: firstNonEmpty(a.Comment, ev.Info), Source: source, Text: a.Value})
				continue
			}
			for _, kv := range mispValues(a.Type, a.Value) {
				ind := base
				ind.Kind, ind.Value = kv.k, kv.v
				out = append(out, ind)
			}
		}
	}
	return out, yara, nil
}

type kindValue struct {
	k Kind
	v string
}

// mispValues maps a MISP attribute to indicators; composite types such as
// "domain|ip" and "filename|sha256" carry several values.
func mispValues(typ, val string) []kindValue {
	parts := strings.Split(typ, "|")
	vals := strings.Split(val, "|")
	var out []kindValue
	for i, p := range parts {
		if i >= len(vals) {
			break
		}
		var k Kind
		switch p {
		case "ip-src", "ip-dst", "ip":
			k = KindIP
		case "domain", "hostname":
			k = KindDomain
		case "url", "uri", "link":
			k = KindURL
		case "md5":
			k = KindMD5
		case "sha1":
			k = KindSHA1
		case "sha256":
			k = KindSHA256
		}
		if k != "" {
			out = append(out, kindValue{k, vals[i]})
		}
	}
	return out
}

// -------------------------------------------------------------------- OTX

// otxPulse is a pulse as returned by the OTX API and pulse exports.
type otxPulse struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Modified        string   `json:"modified"`
	Tags            []string `json:"tags"`
	MalwareFamilies []struct {
		DisplayName string `json:"display_name"`
	} `json:"malware_families"`
	AttackIDs []struct {
		ID string `json:"id"`
	} `json:"attack_ids"`
	Indicators []struct {
		Indicator string `json:"indicator"`
		Type      string `json:"type"`
		Content   string `json:"content"`
		IsActive  *int   `json:"is_active"`
	} `json:"indicators"`
}

func parseOTX(data []byte, source string) ([]Indicator, []YaraRule, error) {
	var page struct {
		Results []otxPulse `json:"results"`
	}
	var single otxPulse
	if err := json.Unmarshal(data, &page); err != nil || page.Results == nil {
		if err := json.Unmarshal(data, &single); err != nil {
			return nil, nil, fmt.Errorf("%s: OTX: %w", source, err)
		}
		page.Results = []otxPulse{single}
	}
	var out []Indicator
	var yara []YaraRule
	for _, p := range page.Results {
		i, y := otxIndicators(p, source)
		out, yara = append(out, i...), append(yara, y...)
	}
	return out, yara, nil
}

func otxIndicators(p otxPulse, source string) ([]Indicator, []YaraRule) {
	tags := append([]string(nil), p.Tags...)
	for _, m := range p.MalwareFamilies {
		tags = append(tags, m.DisplayName)
	}
	var mitre []string
	for _, a := range p.AttackIDs {
		mitre = append(mitre, a.ID)
	}
	var out []Indicator
	var yara []YaraRule
	for _, ind := range p.Indicators {
		if ind.IsActive != nil && *ind.IsActive == 0 {
			continue
		}
		var k Kind
		switch ind.Type {
		case "IPv4", "IPv6":
			k = KindIP
		case "CIDR":
			k = KindCIDR
		case "domain", "hostname":
			k = KindDomain
		case "URL", "URI":
			k = KindURL
		case "FileHash-MD5":
			k = KindMD5
		case "FileHash-SHA1":
			k = KindSHA1
		case "FileHash-SHA256":
			k = KindSHA256
		case "YARA":
			if ind.Content != "" {
				yara = append(yara, YaraRule{Name: ind.Indicator, Source: source + ":" + p.Name, Text: ind.Content})
			}
			continue
		default:
			continue
		}
		out = append(out, Indicator{Kind: k, Value: ind.Indicator, Source: source, Ref: p.Name, Tags: tags, MITRE: mitre})
	}
	return out, yara
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
