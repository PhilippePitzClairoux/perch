// Package mitre holds the MITRE ATT&CK (Enterprise) techniques that apply to
// Linux hosts, and computes which of them the loaded rules cover. Coverage
// can be printed or exported as an ATT&CK Navigator layer.
package mitre

import (
	"encoding/json"
	"fmt"
	"io"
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
	{"TA0005", "Defense Evasion", "defense-evasion"},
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
	// Observable is false for techniques host telemetry cannot see (e.g.
	// phishing delivery); they are listed but not counted as gaps.
	Observable bool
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

// Lookup returns a technique of the catalog.
func Lookup(id string) (Technique, bool) {
	t, ok := byID[id]
	return t, ok
}

// Catalog returns the techniques sorted by id.
func Catalog() []Technique {
	out := slices.Collect(func(yield func(Technique) bool) {
		for _, t := range byID {
			if !yield(t) {
				return
			}
		}
	})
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
			id = strings.ToUpper(strings.TrimSpace(id))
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

// Report writes a per-tactic coverage table.
func (c Coverage) Report(w io.Writer, showGaps bool) {
	cat := Catalog()
	total, covered := 0, 0
	for _, tac := range Tactics {
		var lines []string
		tn, tc := 0, 0
		for _, t := range cat {
			if !slices.Contains(t.Tactics, tac.Short) || !t.Observable {
				continue
			}
			tn++
			rules := c.ByTechnique[t.ID]
			if len(rules) > 0 {
				tc++
				lines = append(lines, fmt.Sprintf("  [x] %-10s %-55s %s", t.ID, t.Name, strings.Join(first(rules, 4), ", ")))
			} else if showGaps {
				lines = append(lines, fmt.Sprintf("  [ ] %-10s %s", t.ID, t.Name))
			}
		}
		total += tn
		covered += tc
		fmt.Fprintf(w, "%s %s: %d/%d techniques\n", tac.ID, tac.Name, tc, tn)
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}
	fmt.Fprintf(w, "\ncovered %d of %d observable Linux technique entries (tactic-technique pairs)\n", covered, total)
	if len(c.Unknown) > 0 {
		ids := slices.Sorted(func(yield func(string) bool) {
			for k := range c.Unknown {
				if !yield(k) {
					return
				}
			}
		})
		fmt.Fprintf(w, "technique ids not in the Linux catalog: %s\n", strings.Join(ids, ", "))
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
		"versions":     map[string]string{"layer": "4.5", "navigator": "5.1.0"},
		"domain":       "enterprise-attack",
		"description":  "Techniques detected by perch rules (score = number of rules)",
		"filters":      map[string][]string{"platforms": {"Linux"}},
		"gradient":     map[string]any{"colors": []string{"#ffe766", "#8ec843"}, "minValue": 1, "maxValue": 10},
		"hideDisabled": false,
	}
	var techs []tech
	for _, id := range slices.Sorted(func(yield func(string) bool) {
		for k := range c.ByTechnique {
			if !yield(k) {
				return
			}
		}
	}) {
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

// t builds a catalog entry; tactics are given by short name initials below.
func t(id, name string, tactics ...string) Technique {
	return Technique{ID: id, Name: name, Tactics: tactics, Observable: true}
}

// u is a technique host telemetry cannot observe.
func u(id, name string, tactics ...string) Technique {
	return Technique{ID: id, Name: name, Tactics: tactics}
}

const (
	ia  = "initial-access"
	ex  = "execution"
	pe  = "persistence"
	pr  = "privilege-escalation"
	de  = "defense-evasion"
	ca  = "credential-access"
	di  = "discovery"
	lm  = "lateral-movement"
	co  = "collection"
	c2  = "command-and-control"
	exf = "exfiltration"
	im  = "impact"
)

// catalog: Enterprise ATT&CK techniques with Linux in their platforms.
var catalog = []Technique{
	// Initial access
	t("T1190", "Exploit Public-Facing Application", ia),
	t("T1133", "External Remote Services", ia, pe),
	t("T1078", "Valid Accounts", ia, pe, pr, de),
	t("T1078.001", "Default Accounts", ia, pe, pr, de),
	t("T1078.003", "Local Accounts", ia, pe, pr, de),
	t("T1195", "Supply Chain Compromise", ia),
	t("T1195.002", "Compromise Software Supply Chain", ia),
	u("T1566", "Phishing", ia),
	u("T1189", "Drive-by Compromise", ia),
	u("T1200", "Hardware Additions", ia),

	// Execution
	t("T1059", "Command and Scripting Interpreter", ex),
	t("T1059.004", "Unix Shell", ex),
	t("T1059.006", "Python", ex),
	t("T1059.007", "JavaScript", ex),
	t("T1053", "Scheduled Task/Job", ex, pe, pr),
	t("T1053.002", "At", ex, pe, pr),
	t("T1053.003", "Cron", ex, pe, pr),
	t("T1053.006", "Systemd Timers", ex, pe, pr),
	t("T1203", "Exploitation for Client Execution", ex),
	t("T1204", "User Execution", ex),
	t("T1204.002", "Malicious File", ex),
	t("T1106", "Native API", ex),
	t("T1129", "Shared Modules", ex),
	t("T1610", "Deploy Container", ex, de),
	t("T1609", "Container Administration Command", ex),
	t("T1072", "Software Deployment Tools", ex, lm),
	t("T1569", "System Services", ex),

	// Persistence
	t("T1098", "Account Manipulation", pe, pr),
	t("T1098.004", "SSH Authorized Keys", pe, pr),
	t("T1136", "Create Account", pe),
	t("T1136.001", "Local Account", pe),
	t("T1037", "Boot or Logon Initialization Scripts", pe, pr),
	t("T1037.004", "RC Scripts", pe, pr),
	t("T1543", "Create or Modify System Process", pe, pr),
	t("T1543.002", "Systemd Service", pe, pr),
	t("T1546", "Event Triggered Execution", pe, pr),
	t("T1546.004", "Unix Shell Configuration Modification", pe, pr),
	t("T1546.005", "Trap", pe, pr),
	t("T1546.016", "Installer Packages", pe, pr),
	t("T1546.017", "Udev Rules", pe, pr),
	t("T1547", "Boot or Logon Autostart Execution", pe, pr),
	t("T1547.006", "Kernel Modules and Extensions", pe, pr),
	t("T1547.013", "XDG Autostart Entries", pe, pr),
	t("T1556", "Modify Authentication Process", ca, de, pe),
	t("T1556.003", "Pluggable Authentication Modules", ca, de, pe),
	t("T1574", "Hijack Execution Flow", pe, pr, de),
	t("T1574.006", "Dynamic Linker Hijacking", pe, pr, de),
	t("T1574.007", "Path Interception by PATH Environment Variable", pe, pr, de),
	t("T1505", "Server Software Component", pe),
	t("T1505.003", "Web Shell", pe),
	t("T1554", "Compromise Host Software Binary", pe),
	t("T1176", "Software Extensions", pe),

	// Privilege escalation
	t("T1548", "Abuse Elevation Control Mechanism", pr, de),
	t("T1548.001", "Setuid and Setgid", pr, de),
	t("T1548.003", "Sudo and Sudo Caching", pr, de),
	t("T1068", "Exploitation for Privilege Escalation", pr),
	t("T1611", "Escape to Host", pr),
	t("T1055", "Process Injection", de, pr),
	t("T1055.008", "Ptrace System Calls", de, pr),
	t("T1055.009", "Proc Memory", de, pr),

	// Defense evasion
	t("T1070", "Indicator Removal", de),
	t("T1070.002", "Clear Linux or Mac System Logs", de),
	t("T1070.003", "Clear Command History", de),
	t("T1070.004", "File Deletion", de),
	t("T1070.006", "Timestomp", de),
	t("T1562", "Impair Defenses", de),
	t("T1562.001", "Disable or Modify Tools", de),
	t("T1562.003", "Impair Command History Logging", de),
	t("T1562.004", "Disable or Modify System Firewall", de),
	t("T1562.006", "Indicator Blocking", de),
	t("T1562.012", "Disable or Modify Linux Audit System", de),
	t("T1036", "Masquerading", de),
	t("T1036.004", "Masquerade Task or Service", de),
	t("T1036.005", "Match Legitimate Name or Location", de),
	t("T1036.006", "Space after Filename", de),
	t("T1027", "Obfuscated Files or Information", de),
	t("T1027.002", "Software Packing", de),
	t("T1027.004", "Compile After Delivery", de),
	t("T1027.011", "Fileless Storage", de),
	t("T1140", "Deobfuscate/Decode Files or Information", de),
	t("T1222", "File and Directory Permissions Modification", de),
	t("T1222.002", "Linux and Mac File and Directory Permissions Modification", de),
	t("T1564", "Hide Artifacts", de),
	t("T1564.001", "Hidden Files and Directories", de),
	t("T1014", "Rootkit", de),
	t("T1620", "Reflective Code Loading", de),
	t("T1542", "Pre-OS Boot", de, pe),
	t("T1542.003", "Bootkit", de, pe),
	t("T1497", "Virtualization/Sandbox Evasion", de, di),
	t("T1497.001", "System Checks", de, di),
	t("T1553", "Subvert Trust Controls", de),
	t("T1553.004", "Install Root Certificate", de),
	t("T1202", "Indirect Command Execution", de),
	t("T1211", "Exploitation for Defense Evasion", de),

	// Credential access
	t("T1003", "OS Credential Dumping", ca),
	t("T1003.007", "Proc Filesystem", ca),
	t("T1003.008", "/etc/passwd and /etc/shadow", ca),
	t("T1552", "Unsecured Credentials", ca),
	t("T1552.001", "Credentials In Files", ca),
	t("T1552.003", "Bash History", ca),
	t("T1552.004", "Private Keys", ca),
	t("T1552.005", "Cloud Instance Metadata API", ca),
	t("T1552.007", "Container API", ca),
	t("T1528", "Steal Application Access Token", ca),
	t("T1110", "Brute Force", ca),
	t("T1110.001", "Password Guessing", ca),
	t("T1110.002", "Password Cracking", ca),
	t("T1555", "Credentials from Password Stores", ca),
	t("T1555.003", "Credentials from Web Browsers", ca),
	t("T1056", "Input Capture", co, ca),
	t("T1056.001", "Keylogging", co, ca),
	t("T1557", "Adversary-in-the-Middle", ca, co),
	t("T1040", "Network Sniffing", ca, di),
	t("T1212", "Exploitation for Credential Access", ca),
	t("T1539", "Steal Web Session Cookie", ca),

	// Discovery
	t("T1082", "System Information Discovery", di),
	t("T1033", "System Owner/User Discovery", di),
	t("T1087", "Account Discovery", di),
	t("T1087.001", "Local Account", di),
	t("T1069", "Permission Groups Discovery", di),
	t("T1069.001", "Local Groups", di),
	t("T1016", "System Network Configuration Discovery", di),
	t("T1049", "System Network Connections Discovery", di),
	t("T1057", "Process Discovery", di),
	t("T1083", "File and Directory Discovery", di),
	t("T1046", "Network Service Discovery", di),
	t("T1018", "Remote System Discovery", di),
	t("T1518", "Software Discovery", di),
	t("T1518.001", "Security Software Discovery", di),
	t("T1124", "System Time Discovery", di),
	t("T1201", "Password Policy Discovery", di),
	t("T1007", "System Service Discovery", di),
	t("T1613", "Container and Resource Discovery", di),
	t("T1614", "System Location Discovery", di),

	// Lateral movement
	t("T1021", "Remote Services", lm),
	t("T1021.004", "SSH", lm),
	t("T1570", "Lateral Tool Transfer", lm),
	t("T1563", "Remote Service Session Hijacking", lm),
	t("T1563.001", "SSH Hijacking", lm),
	t("T1210", "Exploitation of Remote Services", lm),

	// Collection
	t("T1005", "Data from Local System", co),
	t("T1560", "Archive Collected Data", co),
	t("T1560.001", "Archive via Utility", co),
	t("T1074", "Data Staged", co),
	t("T1074.001", "Local Data Staging", co),
	t("T1113", "Screen Capture", co),
	t("T1115", "Clipboard Data", co),
	t("T1123", "Audio Capture", co),
	t("T1125", "Video Capture", co),
	t("T1119", "Automated Collection", co),

	// Command and control
	t("T1071", "Application Layer Protocol", c2),
	t("T1071.001", "Web Protocols", c2),
	t("T1071.004", "DNS", c2),
	t("T1095", "Non-Application Layer Protocol", c2),
	t("T1571", "Non-Standard Port", c2),
	t("T1572", "Protocol Tunneling", c2),
	t("T1090", "Proxy", c2),
	t("T1090.003", "Multi-hop Proxy", c2),
	t("T1105", "Ingress Tool Transfer", c2),
	t("T1219", "Remote Access Software", c2),
	t("T1573", "Encrypted Channel", c2),
	t("T1573.002", "Asymmetric Cryptography", c2),
	t("T1132", "Data Encoding", c2),
	t("T1132.001", "Standard Encoding", c2),
	t("T1568", "Dynamic Resolution", c2),
	t("T1102", "Web Service", c2),

	// Exfiltration
	t("T1048", "Exfiltration Over Alternative Protocol", exf),
	t("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol", exf),
	t("T1041", "Exfiltration Over C2 Channel", exf),
	t("T1567", "Exfiltration Over Web Service", exf),
	t("T1567.002", "Exfiltration to Cloud Storage", exf),
	t("T1029", "Scheduled Transfer", exf),
	t("T1030", "Data Transfer Size Limits", exf),

	// Impact
	t("T1485", "Data Destruction", im),
	t("T1486", "Data Encrypted for Impact", im),
	t("T1490", "Inhibit System Recovery", im),
	t("T1489", "Service Stop", im),
	t("T1496", "Resource Hijacking", im),
	t("T1529", "System Shutdown/Reboot", im),
	t("T1531", "Account Access Removal", im),
	t("T1561", "Disk Wipe", im),
	t("T1561.001", "Disk Content Wipe", im),
	t("T1561.002", "Disk Structure Wipe", im),
	t("T1499", "Endpoint Denial of Service", im),
	t("T1565", "Data Manipulation", im),
	t("T1565.001", "Stored Data Manipulation", im),
	t("T1491", "Defacement", im),
	t("T1491.001", "Internal Defacement", im),
}

// purposes says in plain words what an attacker wants to achieve with each
// tactic. "stealth" and "defense-impairment" are the parts that newer versions
// of ATT&CK split defense-evasion into.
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
