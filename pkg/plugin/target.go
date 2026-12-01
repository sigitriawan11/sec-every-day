package plugin

import "strings"

// TargetKind enumerates the things that can be scanned.
type TargetKind string

const (
	TargetRepo     TargetKind = "repo"
	TargetHost     TargetKind = "host"
	TargetImage    TargetKind = "image"
	TargetSite     TargetKind = "site"
	TargetManifest TargetKind = "manifest" // infrastructure-as-code files
)

// Valid reports whether k is a known kind.
func (k TargetKind) Valid() bool {
	switch k {
	case TargetRepo, TargetHost, TargetImage, TargetSite, TargetManifest:
		return true
	}
	return false
}

// Target is a plain struct, not an interface.
//
// An earlier sketch made it an interface. That was wrong: a target is a value
// that gets stored, serialised, sent over the wire and compared, and an
// interface for a pure data type buys nothing while making persistence
// awkward.
type Target struct {
	// ID is stable across scans and becomes FindingIdentity.TargetID.
	ID string `json:"id"`
	// Kind selects which scanners apply.
	Kind TargetKind `json:"kind"`
	// Ref is the concrete handle: a path, hostname, image reference, or URL.
	Ref string `json:"ref"`
	// Labels describe the asset. The core interprets the reserved keys listed
	// below; everything else is passed through untouched.
	Labels map[string]string `json:"labels,omitempty"`
	// Internet reports public reachability, which feeds prioritisation. A
	// critical vulnerability behind a firewall is not the same as one exposed.
	Internet bool `json:"internet"`
}

// Reserved label keys interpreted by the core. Everything else is free-form.
const (
	LabelEnvironment = "env"         // prod | staging | dev
	LabelTeam        = "team"        // ownership, used for notification routing
	LabelCriticality = "criticality" // high | medium | low
)

// Criticality returns the asset's criticality label, defaulting to medium when
// unset or unrecognised.
func (t Target) Criticality() string {
	switch strings.ToLower(t.Labels[LabelCriticality]) {
	case "high":
		return "high"
	case "low":
		return "low"
	default:
		return "medium"
	}
}

// IsProduction reports whether the target is labelled as production. The
// Registry uses this to cap intrusiveness regardless of other configuration.
func (t Target) IsProduction() bool {
	return strings.EqualFold(t.Labels[LabelEnvironment], "prod") ||
		strings.EqualFold(t.Labels[LabelEnvironment], "production")
}
