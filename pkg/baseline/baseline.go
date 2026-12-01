// Package baseline records what a target already looked like, so that a CI
// gate can fail on what a change introduced rather than on what it inherited.
//
// This is the difference between a gate teams keep and a gate teams disable. A
// team with three hundred pre-existing findings will never adopt a check that
// is red on the first run; they will set continue-on-error and the tool
// becomes decoration. Failing only on the delta is what makes the gate
// survivable, and that in turn is what makes the stable fingerprints of
// ADR-0001 a prerequisite rather than a nicety.
package baseline

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// Version is the baseline file format. It is separate from the fingerprint
// scheme version, which travels inside each fingerprint.
const Version = 1

// Entry is one remembered finding. It carries enough context for a human to
// read a baseline diff in a pull request and understand what changed, and no
// more: a baseline is deliberately dumb and diffable, not a second database.
type Entry struct {
	Fingerprint string           `json:"fingerprint"`
	Class       finding.Class    `json:"class"`
	RuleID      string           `json:"rule_id"`
	TargetID    string           `json:"target_id"`
	Severity    finding.Severity `json:"severity"`
	Title       string           `json:"title"`
	FirstSeen   time.Time        `json:"first_seen"`
}

// Baseline is the accepted state of the world.
type Baseline struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Entries   []Entry   `json:"entries"`
}

// New builds a baseline from a set of findings.
func New(fs []finding.Finding, at time.Time) Baseline {
	b := Baseline{Version: Version, CreatedAt: at, Entries: make([]Entry, 0, len(fs))}
	for _, f := range fs {
		b.Entries = append(b.Entries, Entry{
			Fingerprint: f.Fingerprint,
			Class:       f.Class,
			RuleID:      f.RuleID,
			TargetID:    f.TargetID,
			Severity:    f.Severity,
			Title:       f.Title,
			FirstSeen:   f.FirstSeen,
		})
	}
	b.sort()
	return b
}

// sort orders entries by fingerprint so that writing the same set twice
// produces byte-identical output. A baseline that reorders itself generates
// noise in every pull request and quickly stops being reviewed.
func (b *Baseline) sort() {
	sort.Slice(b.Entries, func(i, j int) bool {
		return b.Entries[i].Fingerprint < b.Entries[j].Fingerprint
	})
}

// index returns the entries keyed by fingerprint.
func (b Baseline) index() map[string]Entry {
	m := make(map[string]Entry, len(b.Entries))
	for _, e := range b.Entries {
		m[e.Fingerprint] = e
	}
	return m
}

// Has reports whether the baseline already contains this fingerprint.
func (b Baseline) Has(fingerprint string) bool {
	for _, e := range b.Entries {
		if e.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}

// Write serialises the baseline deterministically.
func (b Baseline) Write(w io.Writer) error {
	b.sort()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

// Save writes the baseline to path, creating parent directories as needed.
func (b Baseline) Save(path string) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("baseline: %w", err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	defer f.Close()
	return b.Write(f)
}

// Load reads a baseline. A missing file is not an error: the first run of a
// repository has nothing to compare against, and every finding is new.
func Load(path string) (Baseline, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Baseline{Version: Version}, nil
	}
	if err != nil {
		return Baseline{}, fmt.Errorf("baseline: %w", err)
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return Baseline{}, fmt.Errorf("baseline: parsing %s: %w", path, err)
	}
	if b.Version != Version {
		return Baseline{}, fmt.Errorf("baseline: %s is format v%d, this build reads v%d", path, b.Version, Version)
	}
	b.sort()
	return b, nil
}

// Diff is the comparison of a scan against a baseline.
type Diff struct {
	// Added appeared in this scan and not in the baseline. These are what a
	// gate fails on.
	Added []finding.Finding
	// Unchanged were already known.
	Unchanged []finding.Finding
	// Resolved are baseline entries this scan no longer sees. They are
	// reported but never fail a gate: fixing something must not break a build.
	Resolved []Entry
}

// Compare diffs a scan result against a baseline.
//
// It takes the findings observed, not an opinion about whether the scan
// succeeded — that judgement belongs to the gate, which has the scan outcomes.
func Compare(b Baseline, observed []finding.Finding) Diff {
	known := b.index()
	seen := make(map[string]bool, len(observed))

	var d Diff
	for _, f := range observed {
		seen[f.Fingerprint] = true
		if _, ok := known[f.Fingerprint]; ok {
			d.Unchanged = append(d.Unchanged, f)
		} else {
			d.Added = append(d.Added, f)
		}
	}
	for _, e := range b.Entries {
		if !seen[e.Fingerprint] {
			d.Resolved = append(d.Resolved, e)
		}
	}

	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].Fingerprint < d.Added[j].Fingerprint })
	sort.Slice(d.Unchanged, func(i, j int) bool { return d.Unchanged[i].Fingerprint < d.Unchanged[j].Fingerprint })
	return d
}
