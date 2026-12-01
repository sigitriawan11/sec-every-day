// Package schedule decides when each target is next due.
//
// The policy is separated from the loop on purpose. Deciding what is due is
// pure arithmetic over a clock, and therefore testable without waiting; the
// loop that sleeps and calls a scan function is thin enough to read in one
// go. A scheduler written as one long function with time.Sleep in the middle
// is a scheduler nobody can test the interesting parts of.
package schedule

import (
	"fmt"
	"hash/fnv"
	"path"
	"strings"
	"time"
)

// Rule says how often a group of targets should be scanned.
type Rule struct {
	// Targets are glob patterns matched against target ids, such as "repo:*".
	Targets []string `yaml:"targets"`
	// Every is the interval between scans.
	Every time.Duration `yaml:"every"`
	// Window optionally restricts when a scan may start, as "01:00-05:00" in
	// the host's local time. A window that ends before it begins wraps around
	// midnight.
	Window string `yaml:"window"`
}

// Schedule is the whole policy.
type Schedule struct {
	Rules []Rule `yaml:"rules"`
}

// Validate checks the policy and rejects what cannot work.
func (s Schedule) Validate() error {
	for i, r := range s.Rules {
		if len(r.Targets) == 0 {
			return fmt.Errorf("schedule: rules[%d]: no targets", i)
		}
		if r.Every <= 0 {
			return fmt.Errorf("schedule: rules[%d]: every must be positive", i)
		}
		// A minute is already far more often than anything here needs, and a
		// typo of "1s" would hammer the systems this is meant to look after.
		if r.Every < time.Minute {
			return fmt.Errorf("schedule: rules[%d]: every is %s; the minimum is 1m", i, r.Every)
		}
		for _, p := range r.Targets {
			if _, err := path.Match(p, "probe"); err != nil {
				return fmt.Errorf("schedule: rules[%d]: pattern %q: %w", i, p, err)
			}
		}
		if _, err := parseWindow(r.Window); err != nil {
			return fmt.Errorf("schedule: rules[%d]: window: %w", i, err)
		}
	}
	return nil
}

// For returns the first rule matching a target id.
//
// First rather than most specific: ordering in the file is something an
// operator can see and reason about, where a specificity ranking is something
// they have to be told about and will guess wrong.
func (s Schedule) For(targetID string) (Rule, bool) {
	for _, r := range s.Rules {
		for _, p := range r.Targets {
			if ok, err := path.Match(p, targetID); err == nil && ok {
				return r, true
			}
		}
	}
	return Rule{}, false
}

// window is a time of day range.
type window struct {
	from, to int // minutes past midnight
	set      bool
}

func parseWindow(s string) (window, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return window{}, nil
	}

	from, to, ok := strings.Cut(s, "-")
	if !ok {
		return window{}, fmt.Errorf("want HH:MM-HH:MM, got %q", s)
	}
	f, err := parseClock(from)
	if err != nil {
		return window{}, err
	}
	t, err := parseClock(to)
	if err != nil {
		return window{}, err
	}
	if f == t {
		return window{}, fmt.Errorf("%q is an empty window", s)
	}
	return window{from: f, to: t, set: true}, nil
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("want HH:MM, got %q", strings.TrimSpace(s))
	}
	return t.Hour()*60 + t.Minute(), nil
}

// contains reports whether an instant falls inside the window. A window whose
// end is before its start wraps around midnight, which is how every
// out-of-hours window anybody actually wants is written.
func (w window) contains(t time.Time) bool {
	if !w.set {
		return true
	}
	m := t.Hour()*60 + t.Minute()
	if w.from < w.to {
		return m >= w.from && m < w.to
	}
	return m >= w.from || m < w.to
}

// nextOpen returns when the window next admits a scan.
func (w window) nextOpen(t time.Time) time.Time {
	if w.contains(t) {
		return t
	}
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	start := day.Add(time.Duration(w.from) * time.Minute)
	if !start.After(t) {
		start = start.Add(24 * time.Hour)
	}
	return start
}

// jitterFraction is how much a target's due time is spread either side of its
// interval.
//
// Without it, an installation watching forty targets starts forty scans on
// the same second after every restart, which is the one moment it should be
// gentlest.
const jitterFraction = 0.1

// jitter returns a stable offset for a target: the same target always gets
// the same shift, so due times do not wander between runs.
func jitter(targetID string, every time.Duration) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(targetID))

	span := float64(every) * jitterFraction
	// Map the hash onto [-span, +span].
	f := float64(h.Sum32()%2001)/1000.0 - 1.0
	return time.Duration(f * span)
}
