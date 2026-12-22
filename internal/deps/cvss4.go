package deps

import "strings"

// cvss4Qualitative maps a CVSS v4.0 vector to a qualitative severity using the
// official MacroVector lookup (see cvss4_table.go). It computes the six
// Equivalence-Class digits (EQ1..EQ6) exactly as the CVSS v4.0 specification
// defines them, concatenates them into the macrovector key, and reads the
// cell's base score. That score is the cell's upper bound — the full v4 metric
// interpolates downward within the cell — so the rating errs toward higher
// severity, which is the safe direction for a scanner. We surface only the
// qualitative bucket, never a precise score, to avoid implying more precision
// than the macrovector gives.
//
// Returns ok=false for anything that is not a parseable CVSS v4.0 base vector.
func cvss4Qualitative(vector string) (score float64, sev string, ok bool) {
	vector = strings.TrimSpace(vector)
	if !strings.HasPrefix(vector, "CVSS:4.0/") {
		return 0, "", false
	}
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if kv := strings.SplitN(part, ":", 2); len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	// All eleven base metrics are mandatory in a v4.0 base vector.
	for _, k := range []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"} {
		if m[k] == "" {
			return 0, "", false
		}
	}
	// Threat / environmental metrics default to "not defined" (X), which the EQ
	// rules below treat as the worst case (E→Attacked, CR/IR/AR→High).
	get := func(k, def string) string {
		if v, in := m[k]; in && v != "X" {
			return v
		}
		return def
	}
	av, ac, at := m["AV"], m["AC"], m["AT"]
	pr, ui := m["PR"], m["UI"]
	vc, vi, va := m["VC"], m["VI"], m["VA"]
	sc, si, sa := m["SC"], m["SI"], m["SA"]
	e := get("E", "A")
	cr, ir, ar := get("CR", "H"), get("IR", "H"), get("AR", "H")

	// EQ1: Exploitability (AV, PR, UI).
	eq1 := 2
	switch {
	case av == "N" && pr == "N" && ui == "N":
		eq1 = 0
	case (av == "N" || pr == "N" || ui == "N") && av != "P":
		eq1 = 1
	}

	// EQ2: Attack complexity / requirements.
	eq2 := 1
	if ac == "L" && at == "N" {
		eq2 = 0
	}

	// EQ3: Vulnerable-system impact (VC, VI, VA).
	eq3 := 2
	switch {
	case vc == "H" && vi == "H":
		eq3 = 0
	case vc == "H" || vi == "H" || va == "H":
		eq3 = 1
	}

	// EQ4: Subsequent-system impact (SC, SI, SA). A base vector never carries
	// the Safety ("S") level, so this is 1 or 2 in practice.
	eq4 := 2
	switch {
	case si == "S" || sa == "S":
		eq4 = 0
	case sc == "H" || si == "H" || sa == "H":
		eq4 = 1
	}

	// EQ5: Exploit maturity.
	eq5 := 0
	switch e {
	case "P":
		eq5 = 1
	case "U":
		eq5 = 2
	}

	// EQ6: Environmental impact (CR/IR/AR paired with VC/VI/VA).
	eq6 := 1
	if (cr == "H" && vc == "H") || (ir == "H" && vi == "H") || (ar == "H" && va == "H") {
		eq6 = 0
	}

	key := string(rune('0'+eq1)) + string(rune('0'+eq2)) + string(rune('0'+eq3)) +
		string(rune('0'+eq4)) + string(rune('0'+eq5)) + string(rune('0'+eq6))
	s, found := cvss4Lookup[key]
	if !found {
		return 0, "", false
	}
	return s, severityForScore(s), true
}
