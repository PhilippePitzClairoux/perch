package scan

import (
	"strings"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/mitre"
)

// YaraRuleInfo describes one compiled YARA rule.
type YaraRuleInfo struct {
	Name    string
	Source  string // rule file, or "<feed>:<name>" for feed-distributed rules
	Feed    bool   // came from a threat-intel feed
	Private bool   // only usable by other rules, never reported
	Tags    []string
	Meta    map[string]string
}

// YaraSkip is a YARA source that failed to compile.
type YaraSkip struct{ Source, Reason string }

func (s YaraSkip) String() string { return s.Source + ": " + s.Reason }

// yaraMeta is the alert identity of the YARA rule name with metadata meta.
func yaraMeta(name string, meta map[string]string) detect.Meta {
	m := MetaYara
	m.ID = MetaYara.ID + ":" + name
	m.Name = "Matches YARA rule " + name
	if s, err := detect.ParseSeverity(meta["severity"]); err == nil {
		m.Severity = s
	}
	if ids := strings.FieldsFunc(meta["mitre"], func(r rune) bool { return r == ',' || r == ' ' }); len(ids) > 0 {
		m.MITRE = mitre.CanonicalAll(ids)
	}
	return m
}

// AlertMeta is the metadata an alert from this rule carries.
func (i YaraRuleInfo) AlertMeta() detect.Meta { return yaraMeta(i.Name, i.Meta) }
