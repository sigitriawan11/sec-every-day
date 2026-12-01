package finding

import "fmt"

// PriorityInputs are the facts that turn a reported severity into a ranking.
//
// Severity alone is a poor queue: a CVSS 9.8 in a library that is never called,
// on an internal service with no route from the internet, is not the most
// urgent thing anybody has to do today.
type PriorityInputs struct {
	// Severity as reported by the scanner.
	Severity Severity
	// KEV reports membership of the CISA Known Exploited Vulnerabilities
	// catalogue — evidence of exploitation in the wild, not a prediction.
	KEV bool
	// EPSS is the exploit prediction score, 0 to 1.
	EPSS float64
	// Internet reports whether the affected asset is reachable publicly.
	Internet bool
	// Criticality is the asset's label: high, medium, or low.
	Criticality string
}

var severityBase = map[Severity]int{
	SeverityCritical: 70,
	SeverityHigh:     50,
	SeverityMedium:   30,
	SeverityLow:      15,
	SeverityInfo:     5,
}

// ComputePriority returns a 0-100 ranking and the reasons for it.
//
// The reasons are returned, not discarded: "critical because it is in KEV and
// internet-facing" is something an operator can act on, whereas an unexplained
// 94 invites the question rather than answering it.
func ComputePriority(in PriorityInputs) (int, []string) {
	score, ok := severityBase[in.Severity]
	if !ok {
		score = severityBase[SeverityInfo]
	}
	why := []string{fmt.Sprintf("severity %s (%d)", in.Severity, score)}

	if in.KEV {
		score += 25
		why = append(why, "+25 listed in CISA KEV (exploited in the wild)")
	}
	if in.EPSS > 0 {
		bump := int(in.EPSS*15 + 0.5)
		if bump > 0 {
			score += bump
			why = append(why, fmt.Sprintf("+%d EPSS %.2f", bump, in.EPSS))
		}
	}
	if in.Internet {
		score += 10
		why = append(why, "+10 asset is internet-facing")
	}
	switch in.Criticality {
	case "high":
		score += 10
		why = append(why, "+10 asset criticality high")
	case "low":
		score -= 10
		why = append(why, "-10 asset criticality low")
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return score, why
}

// ApplyPriority recomputes f's priority in place. Priority is derived, so it is
// recalculated whenever an input changes — a CVE entering KEV should re-rank
// findings that were ingested weeks earlier. Severity is never touched.
func (f *Finding) ApplyPriority(in PriorityInputs) {
	in.Severity = f.Severity
	f.Priority, f.PriorityWhy = ComputePriority(in)
}
