package schedule

import (
	"sort"
	"time"
)

// Planner tracks when each target last ran and decides what is due.
//
// It holds no clock of its own: every method takes the instant to reason
// about, so a test can cover a week in a loop.
type Planner struct {
	schedule Schedule
	last     map[string]time.Time
}

// NewPlanner returns a planner for a schedule.
func NewPlanner(s Schedule) *Planner {
	return &Planner{schedule: s, last: map[string]time.Time{}}
}

// Seed records when a target last ran, from whatever the store remembers, so
// a restart does not scan everything immediately.
func (p *Planner) Seed(targetID string, at time.Time) {
	if !at.IsZero() {
		p.last[targetID] = at
	}
}

// Record notes that a target has just run.
func (p *Planner) Record(targetID string, at time.Time) { p.last[targetID] = at }

// dueAt returns when a target is next permitted to run, and whether it is
// scheduled at all.
func (p *Planner) dueAt(targetID string) (time.Time, window, bool) {
	rule, ok := p.schedule.For(targetID)
	if !ok {
		return time.Time{}, window{}, false
	}
	w, err := parseWindow(rule.Window)
	if err != nil {
		// Validate has already rejected this; treat it as no window rather
		// than refusing to schedule anything.
		w = window{}
	}

	last, ran := p.last[targetID]
	if !ran {
		// Never scanned. Due immediately, subject to the window: an operator
		// adding a target wants to know about it now, not in six hours.
		return time.Time{}, w, true
	}
	return last.Add(rule.Every + jitter(targetID, rule.Every)), w, true
}

// Due returns the targets that should run now, in a stable order.
func (p *Planner) Due(targetIDs []string, now time.Time) []string {
	var out []string
	for _, id := range targetIDs {
		at, w, scheduled := p.dueAt(id)
		if !scheduled {
			continue
		}
		if now.Before(at) {
			continue
		}
		if !w.contains(now) {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// NextWake returns when the planner next has something to do.
//
// The zero time means nothing is scheduled at all, which a caller should
// treat as "sleep until the configuration changes" rather than as "run now".
func (p *Planner) NextWake(targetIDs []string, now time.Time) time.Time {
	var next time.Time
	for _, id := range targetIDs {
		at, w, scheduled := p.dueAt(id)
		if !scheduled {
			continue
		}
		if at.Before(now) {
			at = now
		}
		// A target due inside a closed window waits for the window, not for
		// its interval.
		at = w.nextOpen(at)

		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	return next
}
