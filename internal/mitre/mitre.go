// Package mitre holds the MITRE ATT&CK (Enterprise) techniques that apply to
// Linux hosts, and computes which of them the loaded rules cover. Coverage
// can be printed or exported as an ATT&CK Navigator layer.
package mitre

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Tactic is an ATT&CK tactic, in kill-chain order.
type Tactic struct {
	ID, Name, Short string
}

var Tactics = []Tactic{
	{"TA0001", "Initial Access", "initial-access"},
	{"TA0002", "Execution", "execution"},
	{"TA0003", "Persistence", "persistence"},
	{"TA0004", "Privilege Escalation", "privilege-escalation"},
	{"TA0005", "Stealth", "stealth"},
	{"TA0112", "Defense Impairment", "defense-impairment"},
	{"TA0006", "Credential Access", "credential-access"},
	{"TA0007", "Discovery", "discovery"},
	{"TA0008", "Lateral Movement", "lateral-movement"},
	{"TA0009", "Collection", "collection"},
	{"TA0011", "Command and Control", "command-and-control"},
	{"TA0010", "Exfiltration", "exfiltration"},
	{"TA0040", "Impact", "impact"},
}

// Technique is an ATT&CK technique or sub-technique.
type Technique struct {
	ID      string
	Name    string
	Tactics []string // short tactic names
}

// Unseen says why perch cannot detect a technique, or "" if it could.
func Unseen(id string) string { return unseen[id] }

// Canonical returns the id that replaced id if ATT&CK revoked it, or else id
// itself, in upper case.
func Canonical(id string) string {
	id = strings.ToUpper(strings.TrimSpace(id))
	for range 4 { // a replacement may be revoked in turn
		to, ok := revoked[id]
		if !ok {
			break
		}
		id = to
	}
	return id
}

// CanonicalAll applies Canonical to a list and removes duplicates.
func CanonicalAll(ids []string) []string {
	var out []string
	for _, id := range ids {
		if id = Canonical(id); !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

var idRe = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// ValidID reports whether s is syntactically an ATT&CK technique id.
func ValidID(s string) bool { return idRe.MatchString(s) }

// Parent returns the parent technique of a sub-technique ("T1059.004" ->
// "T1059"), or id itself.
func Parent(id string) string {
	if i := strings.IndexByte(id, '.'); i > 0 {
		return id[:i]
	}
	return id
}

// Lookup returns a technique of the catalog. Revoked ids find their
// replacement.
func Lookup(id string) (Technique, bool) {
	t, ok := byID[Canonical(id)]
	return t, ok
}

// Catalog returns the techniques sorted by id.
func Catalog() []Technique {
	out := slices.Collect(maps.Values(byID))
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Rule is the part of a detection rule coverage needs.
type Rule struct {
	ID         string
	Techniques []string
}

// Coverage maps technique ids to the rules that detect them.
type Coverage struct {
	ByTechnique map[string][]string
	// Unknown lists technique ids used by rules that are not in the
	// catalog (typos, or techniques of other platforms).
	Unknown map[string][]string
}

// Compute builds coverage from rules. A sub-technique also counts for its
// parent.
func Compute(rules []Rule) Coverage {
	c := Coverage{ByTechnique: map[string][]string{}, Unknown: map[string][]string{}}
	add := func(m map[string][]string, id, rule string) {
		if !slices.Contains(m[id], rule) {
			m[id] = append(m[id], rule)
		}
	}
	for _, r := range rules {
		for _, id := range r.Techniques {
			id = Canonical(id)
			if _, ok := byID[id]; !ok {
				add(c.Unknown, id, r.ID)
				continue
			}
			add(c.ByTechnique, id, r.ID)
			if p := Parent(id); p != id {
				add(c.ByTechnique, p, r.ID)
			}
		}
	}
	return c
}

// Counts returns how many techniques of the catalog have a rule, how many
// lack one although perch could see them, and how many perch cannot see.
func (c Coverage) Counts() (covered, gaps, notSeen int) {
	for id := range byID {
		switch {
		case len(c.ByTechnique[id]) > 0:
			covered++
		case unseen[id] != "":
			notSeen++
		default:
			gaps++
		}
	}
	return
}

// Report writes a per-tactic coverage table. With showGaps it also lists the
// techniques without a rule, and why perch cannot see them if that is known.
func (c Coverage) Report(w io.Writer, showGaps bool) {
	cat := Catalog()
	for _, tac := range Tactics {
		var lines []string
		n, covered := 0, 0
		for _, t := range cat {
			if !slices.Contains(t.Tactics, tac.Short) {
				continue
			}
			n++
			rules := c.ByTechnique[t.ID]
			switch {
			case len(rules) > 0:
				covered++
				lines = append(lines, fmt.Sprintf("  [x] %-10s %-55s %s", t.ID, t.Name, strings.Join(first(rules, 4), ", ")))
			case showGaps && unseen[t.ID] != "":
				lines = append(lines, fmt.Sprintf("  [-] %-10s %-55s %s", t.ID, t.Name, unseen[t.ID]))
			case showGaps:
				lines = append(lines, fmt.Sprintf("  [ ] %-10s %s", t.ID, t.Name))
			}
		}
		fmt.Fprintf(w, "%s %s: %d/%d techniques\n", tac.ID, tac.Name, covered, n)
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}
	covered, gaps, notSeen := c.Counts()
	fmt.Fprintf(w, "\nATT&CK v%s has %d techniques for Linux and containers: %d have a rule, %d do not, and %d cannot be seen from the host\n",
		Version, len(cat), covered, gaps, notSeen)
	if !showGaps && gaps+notSeen > 0 {
		fmt.Fprintln(w, "-gaps lists those without a rule")
	}
	if len(c.Unknown) > 0 {
		fmt.Fprintf(w, "technique ids not in the Linux catalog: %s\n", strings.Join(slices.Sorted(maps.Keys(c.Unknown)), ", "))
	}
}

func first(xs []string, n int) []string {
	if len(xs) <= n {
		return xs
	}
	return append(slices.Clone(xs[:n]), fmt.Sprintf("+%d more", len(xs)-n))
}

// Layer writes an ATT&CK Navigator layer (https://mitre-attack.github.io/attack-navigator/)
// scoring each technique by the number of rules that cover it.
func (c Coverage) Layer(w io.Writer, name string) error {
	type tech struct {
		TechniqueID string `json:"techniqueID"`
		Score       int    `json:"score"`
		Comment     string `json:"comment"`
		Enabled     bool   `json:"enabled"`
	}
	layer := map[string]any{
		"name":         name,
		"versions":     map[string]string{"attack": strings.Split(Version, ".")[0], "layer": "4.5", "navigator": "5.1.0"},
		"domain":       "enterprise-attack",
		"description":  "Techniques detected by perch rules (score = number of rules)",
		"filters":      map[string][]string{"platforms": {"Linux", "Containers"}},
		"gradient":     map[string]any{"colors": []string{"#ffe766", "#8ec843"}, "minValue": 1, "maxValue": 10},
		"hideDisabled": false,
	}
	var techs []tech
	for _, id := range slices.Sorted(maps.Keys(c.ByTechnique)) {
		rules := c.ByTechnique[id]
		techs = append(techs, tech{TechniqueID: id, Score: len(rules), Comment: strings.Join(rules, ", "), Enabled: true})
	}
	layer["techniques"] = techs
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(layer)
}

var byID = map[string]Technique{}

func init() {
	for _, t := range catalog {
		byID[t.ID] = t
	}
}

// purposes says in plain words what an attacker wants to achieve with each
// tactic. defense-evasion is what older versions of ATT&CK called "stealth" and
// "defense-impairment" together.
var purposes = map[string]string{
	"reconnaissance":       "to collect information about a target",
	"resource-development": "to prepare tools for an attack",
	"initial-access":       "to get into a system",
	"execution":            "to run their own commands or programs",
	"persistence":          "to keep access even after a restart",
	"privilege-escalation": "to get root or other extra rights",
	"defense-evasion":      "to avoid being noticed",
	"stealth":              "to avoid being noticed",
	"defense-impairment":   "to weaken protection and monitoring",
	"credential-access":    "to steal passwords or keys",
	"discovery":            "to find out more about the system and its surroundings",
	"lateral-movement":     "to spread to other machines",
	"collection":           "to gather data worth stealing",
	"command-and-control":  "to control the machine from outside",
	"exfiltration":         "to copy data out",
	"impact":               "to destroy or misuse the system or its data",
}

// Purpose says what an attacker wants with the given tactics (short names), as
// in "Attackers do this to ...". It is "" if none is known.
func Purpose(tactics []string) string {
	var out []string
	for _, t := range tactics {
		if p := purposes[t]; p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	switch n := len(out); n {
	case 0:
		return ""
	case 1:
		return "Attackers do this " + out[0] + "."
	default:
		return "Attackers do this " + strings.Join(out[:n-1], ", ") + " or " + out[n-1] + "."
	}
}
