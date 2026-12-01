package plugin

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// Observation is a list of things seen on a target: open ports, DNS records,
// certificate fingerprints, installed packages.
//
// Kind names what was looked at, and is the key the previous observation is
// found under.
type Observation struct {
	Kind  string
	Items []string
}

// Change is what moved between two observations.
type Change struct {
	Kind string
	// Added appeared since the previous observation.
	Added []string
	// Removed were there before and are not now. This is a signal too: a
	// service that vanished is either an outage somebody should know about or
	// a machine that is no longer the one it was.
	Removed []string
	// First reports that there was no previous observation.
	//
	// An Observer must not raise findings on a first observation. Everything
	// looks new the first time, and a tool that greets a new installation
	// with a hundred "this changed" alerts gets switched off that afternoon.
	First bool
	// Since is when the previous observation was taken.
	Since time.Time
}

// Empty reports whether nothing moved.
func (c Change) Empty() bool { return len(c.Added) == 0 && len(c.Removed) == 0 }

// Reportable reports whether this change should produce findings: something
// moved, and there was a previous state for it to have moved from.
func (c Change) Reportable() bool { return !c.First && !c.Empty() }

// Describe renders a change for a report.
func (c Change) Describe() string {
	var parts []string
	if len(c.Added) > 0 {
		parts = append(parts, "appeared: "+strings.Join(c.Added, ", "))
	}
	if len(c.Removed) > 0 {
		parts = append(parts, "gone: "+strings.Join(c.Removed, ", "))
	}
	if len(parts) == 0 {
		return "no change"
	}
	out := strings.Join(parts, "; ")
	if !c.Since.IsZero() {
		out += fmt.Sprintf(" (since %s)", c.Since.Format(time.RFC3339))
	}
	return out
}

// Observer is a scanner whose output is better expressed as what changed than
// as what is wrong.
//
// An open port is not a finding. An open port that was not there last week,
// and that nobody deployed, is. The same shape covers DNS records,
// certificate fingerprints, package sets, and authorized_keys — which is why
// the comparison lives in the core rather than being written six times.
//
// It does not embed Scanner: an observer has nothing to say about a target it
// has never seen, and making it implement a Scan that always returns nothing
// would be a lie told to satisfy a type.
type Observer interface {
	Meta() ScannerMeta
	Supports(t Target) bool
	// Observe records what is there now.
	Observe(ctx context.Context, t Target) ([]Observation, error)
	// Changed turns a diff into findings. The core knows what moved; the
	// observer knows what it means.
	Changed(t Target, c Change) []finding.Raw
}
