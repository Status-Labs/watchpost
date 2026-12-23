package osv

import (
	"math"
	"strings"
)

// CVSS v3.x weights, per
// https://www.first.org/cvss/v3.1/specification-document#7-1-Base-Metrics-Equations
var (
	attackVector     = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	attackComplexity = map[string]float64{"L": 0.77, "H": 0.44}
	userInteraction  = map[string]float64{"N": 0.85, "R": 0.62}
	impactWeight     = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	// Privileges required, by scope.
	privileges = map[string]map[string]float64{
		"U": {"N": 0.85, "L": 0.62, "H": 0.27},
		"C": {"N": 0.85, "L": 0.68, "H": 0.5},
	}
)

// cvss3BaseScore scores a CVSS 3.0 or 3.1 vector. ok is false for other
// versions and malformed vectors.
func cvss3BaseScore(vector string) (score float64, ok bool) {
	prefix, rest, _ := strings.Cut(vector, "/")
	if prefix != "CVSS:3.0" && prefix != "CVSS:3.1" {
		return 0, false
	}
	metrics := map[string]string{}
	for part := range strings.SplitSeq(rest, "/") {
		if kv := strings.Split(part, ":"); len(kv) > 1 && kv[0] != "" && kv[1] != "" {
			metrics[kv[0]] = kv[1]
		}
	}

	ok = true
	pick := func(weights map[string]float64, metric string) float64 {
		w, found := weights[metrics[metric]]
		ok = ok && found
		return w
	}
	av, ac, ui := pick(attackVector, "AV"), pick(attackComplexity, "AC"), pick(userInteraction, "UI")
	// An unknown scope has no weights, so it fails here too.
	pr := pick(privileges[metrics["S"]], "PR")
	c, i, a := pick(impactWeight, "C"), pick(impactWeight, "I"), pick(impactWeight, "A")
	if !ok {
		return 0, false
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	impact, scale := 6.42*iss, 1.0
	if metrics["S"] == "C" {
		impact, scale = 7.52*(iss-0.029)-3.25*math.Pow(iss-0.02, 15), 1.08
	}
	if impact <= 0 {
		return 0, true
	}
	return roundUp(min(scale*(impact+8.22*av*ac*pr*ui), 10)), true
}

// roundUp is the spec's Roundup, which avoids floating point surprises like
// 4.000001 -> 4.1.
func roundUp(v float64) float64 {
	scaled := int(math.Round(v * 100_000))
	if scaled%10_000 == 0 {
		return float64(scaled) / 100_000
	}
	return float64(scaled/10_000+1) / 10
}

// severityFromScore is "" for a score of 0.
func severityFromScore(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return ""
}
