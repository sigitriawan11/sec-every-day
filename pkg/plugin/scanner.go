package plugin

import (
	"context"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// Tier declares how intrusive a scanner is. The Registry enforces the ceiling;
// an adapter cannot opt itself out.
type Tier int

const (
	// TierPassive only reads: configuration, headers, versions, manifests.
	TierPassive Tier = 0
	// TierActive probes without attempting to exploit: version detection,
	// detection-mode templates, endpoint discovery.
	TierActive Tier = 1
	// TierIntrusive attempts real exploitation to confirm a finding. It can
	// break things, so it requires explicit opt-in per run.
	TierIntrusive Tier = 2
	// TierPostExploitation is privilege escalation and lateral movement. It is
	// never automated by this project; the constant exists so that the
	// Registry can refuse it by name.
	TierPostExploitation Tier = 3
)

func (t Tier) String() string {
	switch t {
	case TierPassive:
		return "passive"
	case TierActive:
		return "active"
	case TierIntrusive:
		return "intrusive"
	case TierPostExploitation:
		return "post-exploitation"
	}
	return "unknown"
}

// ScannerMeta describes an adapter's capabilities so the core can schedule,
// filter and constrain it without running it first.
type ScannerMeta struct {
	ID         string          // "gitleaks", "trivy-image", "exec"
	APIVersion int             // must equal APIVersion
	Classes    []finding.Class // what it can emit
	Kinds      []TargetKind    // what it can scan
	Tier       Tier            // intrusiveness
	NeedsNet   bool            // informs air-gapped and offline runs
	Typical    time.Duration   // for scheduling; not a timeout
}

// Emit receives one finding. Returning an error aborts the scan, which is how
// the core applies back-pressure and cancellation.
type Emit func(finding.Raw) error

// Scanner produces findings from a target.
//
// Results stream through emit rather than being returned as a slice: a
// container image scan can produce tens of thousands of findings, and
// materialising all of them before the core sees any is needless memory
// pressure that also delays the first result.
type Scanner interface {
	Meta() ScannerMeta
	Supports(t Target) bool
	Scan(ctx context.Context, t Target, emit Emit) error
}
