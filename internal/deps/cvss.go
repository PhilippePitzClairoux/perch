package deps

import (
	"math"
	"strings"
)

// cvssQualitative maps a CVSS v3.x vector string to a base score and the
// qualitative severity (critical/high/medium/low) OSV records expose. OSV
// Alpine records carry a CVSS vector but no qualitative rating, so we compute
// it. Returns ok=false for an unparseable or non-v3 vector.
//
// The formula is the published CVSS v3.1 base-score specification; it is
// deterministic, so the result matches other v3.1 scorers.
func cvssQualitative(vector string) (score float64, sev string, ok bool) {
	vector = strings.TrimSpace(vector)
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return 0, "", false
	}
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if kv := strings.SplitN(part, ":", 2); len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	scopeChanged := m["S"] == "C"
	var pr float64
	if scopeChanged {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}[m["PR"]]
	} else {
		pr = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	}
	imp := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.00}
	c, cok := imp[m["C"]]
	i, iok := imp[m["I"]]
	a, aok := imp[m["A"]]
	if av == 0 || ac == 0 || ui == 0 || pr == 0 || !cok || !iok || !aok {
		return 0, "", false
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploit := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, "none", true
	}
	sum := impact + exploit
	if scopeChanged {
		sum = 1.08 * sum
	}
	score = roundUp1(math.Min(sum, 10))
	return score, severityForScore(score), true
}

// roundUp1 implements the CVSS v3.1 "Roundup" to one decimal place.
func roundUp1(x float64) float64 {
	intInput := math.Round(x * 100000)
	if math.Mod(intInput, 10000) == 0 {
		return intInput / 100000
	}
	return (math.Floor(intInput/10000) + 1) / 10
}

func severityForScore(s float64) string {
	switch {
	case s >= 9.0:
		return "critical"
	case s >= 7.0:
		return "high"
	case s >= 4.0:
		return "medium"
	case s > 0.0:
		return "low"
	default:
		return "none"
	}
}
