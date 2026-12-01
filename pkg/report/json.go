package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/baseline"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// Document is the machine-readable form, for piping into something else.
type Document struct {
	GeneratedAt    time.Time             `json:"generated_at"`
	Passed         bool                  `json:"passed"`
	ExitCode       int                   `json:"exit_code"`
	Summary        string                `json:"summary"`
	Blocking       []finding.Finding     `json:"blocking"`
	Advisory       []finding.Finding     `json:"advisory"`
	Waived         []baseline.Waived     `json:"waived"`
	ExpiredWaivers []baseline.Waiver     `json:"expired_waivers"`
	UnusedWaivers  []baseline.Waiver     `json:"unused_waivers"`
	Resolved       []baseline.Entry      `json:"resolved"`
	FailedScans    []finding.ScanOutcome `json:"failed_scans"`
}

// JSON writes the machine-readable report.
func JSON(w io.Writer, res baseline.Result, at time.Time) error {
	doc := Document{
		GeneratedAt:    at,
		Passed:         !res.Failed(),
		ExitCode:       res.ExitCode(),
		Summary:        res.Summary(),
		Blocking:       nonNilFindings(res.Blocking),
		Advisory:       nonNilFindings(res.Advisory),
		Waived:         res.Waived,
		ExpiredWaivers: res.ExpiredWaivers,
		UnusedWaivers:  res.UnusedWaivers,
		Resolved:       res.Resolved,
		FailedScans:    res.FailedScans,
	}
	if doc.Waived == nil {
		doc.Waived = []baseline.Waived{}
	}
	if doc.ExpiredWaivers == nil {
		doc.ExpiredWaivers = []baseline.Waiver{}
	}
	if doc.UnusedWaivers == nil {
		doc.UnusedWaivers = []baseline.Waiver{}
	}
	if doc.Resolved == nil {
		doc.Resolved = []baseline.Entry{}
	}
	if doc.FailedScans == nil {
		doc.FailedScans = []finding.ScanOutcome{}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// nonNilFindings keeps empty arrays as [] rather than null, so consumers do
// not have to special-case a missing list.
func nonNilFindings(fs []finding.Finding) []finding.Finding {
	if fs == nil {
		return []finding.Finding{}
	}
	return fs
}
