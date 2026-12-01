package baseline

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"gopkg.in/yaml.v3"
)

// WaiverVersion is the waiver file format version.
const WaiverVersion = 1

// Waiver suppresses a finding at the gate for a stated reason, until a stated
// date.
//
// Both the reason and the expiry are mandatory, and a file that omits either
// fails to parse rather than loading with a default. An exception without an
// expiry becomes permanent and nobody remembers why it was granted, so there
// is deliberately no way to express one.
type Waiver struct {
	// Fingerprint waives one exact finding.
	Fingerprint string `yaml:"fingerprint,omitempty"`
	// Rule waives a rule, optionally narrowed to one target. Useful before a
	// fingerprint exists, such as waiving a CVE across a repository.
	//
	// It is matched against the tool's own rule as well as the identity's.
	// Secret identities use a constant rule id so that one credential found by
	// two rules deduplicates, which would otherwise make "rule: aws-access-token"
	// silently match nothing — the single most confusing failure a waiver can
	// have, because it looks correct and does nothing.
	Rule   string `yaml:"rule,omitempty"`
	Target string `yaml:"target,omitempty"`

	Reason string    `yaml:"reason"`
	Until  time.Time `yaml:"until"`
	By     string    `yaml:"by,omitempty"`
}

// WaiverFile is the on-disk document.
type WaiverFile struct {
	Version int      `yaml:"version"`
	Waivers []Waiver `yaml:"waivers"`
}

// Validate enforces the rules that make a waiver auditable.
func (w Waiver) Validate(i int) error {
	if w.Fingerprint == "" && w.Rule == "" {
		return fmt.Errorf("waiver[%d]: needs either a fingerprint or a rule", i)
	}
	if w.Fingerprint != "" && w.Rule != "" {
		return fmt.Errorf("waiver[%d]: set a fingerprint or a rule, not both", i)
	}
	if strings.TrimSpace(w.Reason) == "" {
		return fmt.Errorf("waiver[%d]: a reason is required — an unexplained exception is unreviewable", i)
	}
	if w.Until.IsZero() {
		return fmt.Errorf("waiver[%d]: an expiry date is required — permanent exceptions are not supported", i)
	}
	return nil
}

// Expired reports whether the waiver has lapsed.
func (w Waiver) Expired(now time.Time) bool { return !now.Before(w.Until) }

// Matches reports whether this waiver covers f, ignoring expiry.
func (w Waiver) Matches(f finding.Finding) bool {
	if w.Fingerprint != "" {
		return w.Fingerprint == f.Fingerprint
	}
	if w.Rule != f.RuleID && w.Rule != f.GroupKey {
		return false
	}
	return w.Target == "" || w.Target == f.TargetID
}

// Describe renders the waiver for a report.
func (w Waiver) Describe() string {
	what := w.Fingerprint
	if what == "" {
		what = w.Rule
		if w.Target != "" {
			what += " on " + w.Target
		}
	}
	return fmt.Sprintf("%s until %s (%s)", what, w.Until.Format("2006-01-02"), w.Reason)
}

// LoadWaivers reads a waiver file. A missing file yields no waivers, which is
// not an error: most repositories have none.
func LoadWaivers(path string) ([]Waiver, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("waivers: %w", err)
	}

	var wf WaiverFile
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, fmt.Errorf("waivers: parsing %s: %w", path, err)
	}
	if wf.Version != WaiverVersion {
		return nil, fmt.Errorf("waivers: %s is format v%d, this build reads v%d", path, wf.Version, WaiverVersion)
	}
	for i, w := range wf.Waivers {
		if err := w.Validate(i); err != nil {
			return nil, fmt.Errorf("waivers: %s: %w", path, err)
		}
	}
	return wf.Waivers, nil
}
