// Package state remembers when each target was last scanned successfully.
//
// It exists for one check: noticing that a target has stopped reporting.
//
// Silencing the monitor is the cheapest way to silence the monitoring. A host
// removed from the config, a credential that expired, a scanner that has been
// failing for a week — each of these produces no findings, and no findings is
// what a healthy estate also produces. The only way to tell them apart is to
// track the absence itself.
//
// # A limitation worth knowing
//
// This file has to survive between runs. On a host running scheduled scans it
// does. In CI it does not, unless the runner's cache is used or the file is
// committed — and without persistence every run looks like the first one, so
// nothing is ever stale. The check belongs properly to `secday serve`; this is
// the part of it that works today.
package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// Version is the state file format.
const Version = 1

// Target is what is remembered about one target.
type Target struct {
	ID string `json:"id"`
	// LastSuccess is the last scan that actually completed. Nil means no scan
	// of this target has ever succeeded.
	//
	// A pointer rather than a zero time.Time: omitempty does not apply to
	// structs, so a zero time serialises as "0001-01-01T00:00:00Z" — which
	// anybody reading this file would have to decode before realising it
	// means "never".
	LastSuccess *time.Time `json:"last_success,omitempty"`
	// LastAttempt is the last time a scan ran at all, successful or not.
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	// LastError is why the most recent attempt failed, if it did.
	LastError string `json:"last_error,omitempty"`
}

// State is the whole file.
type State struct {
	Version int               `json:"version"`
	Targets map[string]Target `json:"targets"`
}

// New returns empty state.
func New() State { return State{Version: Version, Targets: map[string]Target{}} }

// Load reads the state file. A missing file is not an error: the first run of
// a project has no history, and nothing can be stale yet.
func Load(path string) (State, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return New(), nil
	}
	if err != nil {
		return State{}, fmt.Errorf("state: %w", err)
	}

	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, fmt.Errorf("state: parsing %s: %w", path, err)
	}
	if s.Version != Version {
		return State{}, fmt.Errorf("state: %s is format v%d, this build reads v%d", path, s.Version, Version)
	}
	if s.Targets == nil {
		s.Targets = map[string]Target{}
	}
	return s, nil
}

// Save writes the state file.
func (s State) Save(path string) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("state: %w", err)
		}
	}
	s.Version = Version

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	// Write then rename: an interrupted run must not leave truncated state
	// that the next run would read as "never seen".
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	return os.Rename(tmp, path)
}

// Record folds a run's outcomes into the state.
//
// A target counts as successfully scanned when every scanner that ran against
// it completed. One failing scanner means the picture is partial, and a
// partial picture recorded as a success is how a target goes unexamined for
// weeks while looking fine.
func (s *State) Record(outcomes []finding.ScanOutcome, now time.Time) {
	if s.Targets == nil {
		s.Targets = map[string]Target{}
	}

	failures := map[string]string{}
	attempted := map[string]bool{}
	for _, o := range outcomes {
		attempted[o.TargetID] = true
		if !o.OK {
			if _, seen := failures[o.TargetID]; !seen {
				failures[o.TargetID] = o.Scanner + ": " + o.Err
			}
		}
	}

	for id := range attempted {
		t := s.Targets[id]
		t.ID = id
		t.LastAttempt = now
		if why, failed := failures[id]; failed {
			t.LastError = why
		} else {
			success := now
			t.LastSuccess = &success
			t.LastError = ""
		}
		s.Targets[id] = t
	}
}

// Stale describes a target that has stopped reporting.
type Stale struct {
	TargetID string
	// LastSuccess is zero when no scan has ever succeeded.
	LastSuccess time.Time
	// Age is measured from the last success, or from the first attempt when
	// there has never been one.
	Age time.Duration
	// Never reports that this target has no successful scan on record.
	Never bool
	// LastError is the most recent failure, which is usually the answer.
	LastError string
}

// Stale lists targets whose last successful scan is older than after.
//
// A target with no record at all is not stale: it has never been scanned, so
// there is nothing to have stopped. A target that has been attempted and has
// never succeeded is stale once those attempts have been failing for longer
// than the threshold — which is the case this check exists for.
func (s State) Stale(after time.Duration, now time.Time) []Stale {
	if after <= 0 {
		return nil
	}

	var out []Stale
	for id, t := range s.Targets {
		switch {
		case t.LastSuccess != nil:
			if age := now.Sub(*t.LastSuccess); age > after {
				out = append(out, Stale{
					TargetID: id, LastSuccess: *t.LastSuccess, Age: age, LastError: t.LastError,
				})
			}
		case !t.LastAttempt.IsZero():
			if age := now.Sub(t.LastAttempt); age > after {
				out = append(out, Stale{
					TargetID: id, Age: age, Never: true, LastError: t.LastError,
				})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].TargetID < out[j].TargetID })
	return out
}

// Describe renders a stale target for a report.
func (s Stale) Describe() string {
	if s.Never {
		return fmt.Sprintf("%s has never been scanned successfully (attempts failing for %s)",
			s.TargetID, s.Age.Round(time.Minute))
	}
	return fmt.Sprintf("%s last scanned successfully %s ago", s.TargetID, s.Age.Round(time.Minute))
}

// Forget drops targets that are no longer configured, so a removed host does
// not go on being reported as stale forever.
//
// This is a deliberate hole: deleting a target from the config silences its
// staleness alert, which is exactly how somebody could hide a host. The config
// is reviewable in version control precisely so that removal is visible to a
// person, and the same cannot be said of a database row.
func (s *State) Forget(configured []string) {
	keep := make(map[string]bool, len(configured))
	for _, id := range configured {
		keep[id] = true
	}
	for id := range s.Targets {
		if !keep[id] {
			delete(s.Targets, id)
		}
	}
}
