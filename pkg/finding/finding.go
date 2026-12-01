// Package finding defines the core finding model: identity, lifecycle,
// severity, and priority.
//
// The rules implemented here are not incidental — see
// docs/adr/0001-finding-model.md for the reasoning. Two of them matter more
// than the rest:
//
//   - Adapters never compute fingerprints. They supply a normalised Identity
//     and the core hashes it, so two scanners describing the same issue in the
//     same place agree by construction and deduplication is structural.
//   - A finding may only be marked fixed when the scan that failed to observe
//     it actually succeeded. Otherwise one broken credential silently reports
//     a clean estate at the moment the system has gone blind.
package finding

import (
	"errors"
	"fmt"
	"time"
)

// Class is the kind of issue a finding describes. Each class has its own
// fingerprint rule; see fingerprint.go.
type Class string

const (
	ClassSecret     Class = "secret"
	ClassDependency Class = "dependency"
	ClassContainer  Class = "container"
	ClassHost       Class = "host"
	ClassWeb        Class = "web"
	ClassIaC        Class = "iac"
	ClassCode       Class = "code"
)

// Valid reports whether c is a known class.
func (c Class) Valid() bool {
	switch c {
	case ClassSecret, ClassDependency, ClassContainer, ClassHost, ClassWeb, ClassIaC, ClassCode:
		return true
	}
	return false
}

// Severity is as reported by the scanner, normalised to a fixed scale. It is
// never mutated by the core; see Priority for the computed ranking.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

var severityOrder = []Severity{
	SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical,
}

// Rank returns the position of s on the severity scale, lowest first.
// An unknown severity ranks as info.
func (s Severity) Rank() int {
	for i, v := range severityOrder {
		if v == s {
			return i
		}
	}
	return 0
}

// Valid reports whether s is a known severity.
func (s Severity) Valid() bool {
	for _, v := range severityOrder {
		if v == s {
			return true
		}
	}
	return false
}

// Escalate returns the severity one step above s, saturating at critical.
// A regression is reported one level up: something that was fixed and came
// back means a control failed, which deserves more attention than a newly
// discovered issue.
func (s Severity) Escalate() Severity {
	r := s.Rank()
	if r >= len(severityOrder)-1 {
		return SeverityCritical
	}
	return severityOrder[r+1]
}

// State is where a finding sits in its lifecycle.
type State string

const (
	// StateOpen means present in the latest successful scan, not acted on.
	StateOpen State = "open"
	// StateAccepted means a human accepted the risk. AcceptedUntil is required.
	StateAccepted State = "accepted"
	// StateFalsePositive means a human judged it not real. Suppression is keyed
	// to the evidence hash, so material changes resurface it.
	StateFalsePositive State = "false_positive"
	// StateFixed means absent from the latest *successful* scan of the target.
	StateFixed State = "fixed"
	// StateRegressed means it was fixed and has been seen again.
	StateRegressed State = "regressed"
)

// Valid reports whether s is a known state.
func (s State) Valid() bool {
	switch s {
	case StateOpen, StateAccepted, StateFalsePositive, StateFixed, StateRegressed:
		return true
	}
	return false
}

// Identity is the normalised, scanner-independent description of an issue in a
// place. Adapters construct one through the helpers in fingerprint.go rather
// than populating it directly, which is what keeps the per-class exclusion
// rules from being quietly forgotten.
type Identity struct {
	Class     Class  `json:"class"`
	RuleID    string `json:"rule_id"`
	TargetID  string `json:"target_id"`
	Locator   string `json:"locator"`
	Qualifier string `json:"qualifier,omitempty"`
}

// Evidence is what makes a finding believable. It is mandatory: a finding
// without it is rejected at ingest.
type Evidence struct {
	Kind    string `json:"kind"` // snippet | output | http
	Content string `json:"content"`
	Hash    string `json:"hash"` // keys false-positive suppression
}

// Raw is what an adapter emits. It carries no fingerprint, no priority, and no
// state — those are the core's to assign.
type Raw struct {
	Identity Identity          `json:"identity"`
	Title    string            `json:"title"`
	Severity Severity          `json:"severity"`
	Evidence Evidence          `json:"evidence"`
	Fix      string            `json:"fix,omitempty"`
	Source   string            `json:"source"` // scanner id
	GroupKey string            `json:"group_key,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
}

// ErrNoEvidence is returned when an adapter emits a finding with no evidence.
var ErrNoEvidence = errors.New("finding: evidence is required")

// Validate checks the invariants every adapter must satisfy. The conformance
// suite calls this on every emitted finding.
func (r Raw) Validate() error {
	if !r.Identity.Class.Valid() {
		return fmt.Errorf("finding: unknown class %q", r.Identity.Class)
	}
	if r.Identity.RuleID == "" {
		return errors.New("finding: rule id is required")
	}
	if r.Identity.TargetID == "" {
		return errors.New("finding: target id is required")
	}
	if r.Identity.Locator == "" {
		return errors.New("finding: locator is required")
	}
	if !r.Severity.Valid() {
		return fmt.Errorf("finding: unknown severity %q", r.Severity)
	}
	if r.Title == "" {
		return errors.New("finding: title is required")
	}
	if r.Source == "" {
		return errors.New("finding: source scanner id is required")
	}
	if r.Evidence.Content == "" {
		return ErrNoEvidence
	}
	return nil
}

// Finding is the stored, core-owned record.
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	GroupKey    string `json:"group_key"`

	Class    Class  `json:"class"`
	RuleID   string `json:"rule_id"`
	TargetID string `json:"target_id"`
	Title    string `json:"title"`

	Severity    Severity `json:"severity"`
	Priority    int      `json:"priority"`
	PriorityWhy []string `json:"priority_why,omitempty"`

	State         State      `json:"state"`
	AcceptedUntil *time.Time `json:"accepted_until,omitempty"`

	Sources  []string `json:"sources"`
	Evidence Evidence `json:"evidence"`
	Fix      string   `json:"fix,omitempty"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Merge folds another report of the same issue into f. Two scanners reporting
// the same CVE in the same package produce one finding with two sources, not
// two alerts — this is deduplication, and it is structural rather than a
// heuristic applied afterwards.
//
// Merging a finding with a different fingerprint is a programming error and
// returns an error rather than silently corrupting the record.
func (f *Finding) Merge(other Raw, at time.Time) error {
	fp := other.Identity.Fingerprint()
	if fp != f.Fingerprint {
		return fmt.Errorf("finding: cannot merge %s into %s", fp, f.Fingerprint)
	}
	if !containsString(f.Sources, other.Source) {
		f.Sources = append(f.Sources, other.Source)
	}
	// Scanners disagree about severity. Take the highest: under-reporting is
	// the more expensive mistake.
	if other.Severity.Rank() > f.Severity.Rank() {
		f.Severity = other.Severity
	}
	if f.Fix == "" {
		f.Fix = other.Fix
	}
	if at.After(f.LastSeen) {
		f.LastSeen = at
	}
	return nil
}

func containsString(haystack []string, needle string) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}

// New builds a Finding from a Raw observation. It assigns the fingerprint and
// the group key; priority and state are applied separately so that both can be
// recomputed without rebuilding the record.
func New(r Raw, at time.Time) (Finding, error) {
	if err := r.Validate(); err != nil {
		return Finding{}, err
	}
	group := r.GroupKey
	if group == "" {
		group = r.Identity.RuleID
	}
	return Finding{
		Fingerprint: r.Identity.Fingerprint(),
		GroupKey:    group,
		Class:       r.Identity.Class,
		RuleID:      r.Identity.RuleID,
		TargetID:    r.Identity.TargetID,
		Title:       r.Title,
		Severity:    r.Severity,
		State:       StateOpen,
		Sources:     []string{r.Source},
		Evidence:    r.Evidence,
		Fix:         r.Fix,
		FirstSeen:   at,
		LastSeen:    at,
	}, nil
}
