package schedule

import (
	"context"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/halt"
)

// Runner is the loop. It is deliberately thin: everything worth testing lives
// in Planner, and everything here is sleeping and calling.
type Runner struct {
	// Planner decides what is due.
	Planner *Planner
	// HaltPath is the kill switch, checked before every scan.
	HaltPath string
	// Targets returns the current target ids, read each cycle so a
	// configuration reload is picked up without a restart.
	Targets func() []string
	// Scan runs the given targets. An error is reported and the loop
	// continues: a failing scan is a finding about the estate, not a reason
	// to stop watching it.
	Scan func(ctx context.Context, targetIDs []string) error
	// OnEvent reports what the loop did, for logging.
	OnEvent func(Event)

	// Now and Sleep are injectable so the loop can be tested without waiting.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error

	// MaxSleep bounds how long the loop goes without looking at the world
	// again. A long sleep would otherwise ignore a halt file, a configuration
	// change, and a newly added target until the next due time, which could
	// be hours away.
	MaxSleep time.Duration
}

// EventKind says what happened in one cycle.
type EventKind string

const (
	EventScanned EventKind = "scanned"
	EventHalted  EventKind = "halted"
	EventFailed  EventKind = "failed"
	EventIdle    EventKind = "idle"
)

// Event is one thing the loop did.
type Event struct {
	Kind    EventKind
	At      time.Time
	Targets []string
	Halt    halt.Status
	Err     error
	Sleep   time.Duration
}

const defaultMaxSleep = 5 * time.Minute

// Run loops until the context is cancelled.
func (r *Runner) Run(ctx context.Context) error {
	now := r.Now
	if now == nil {
		now = time.Now
	}
	sleep := r.Sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	maxSleep := r.MaxSleep
	if maxSleep <= 0 {
		maxSleep = defaultMaxSleep
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		at := now()
		targets := r.Targets()

		// The kill switch is checked before anything else, every cycle. It is
		// needed when things are going wrong, and a check buried after other
		// work is a check that does not run when the other work hangs.
		if st := halt.Check(r.HaltPath); st.Engaged {
			r.emit(Event{Kind: EventHalted, At: at, Halt: st, Sleep: maxSleep})
			if err := sleep(ctx, maxSleep); err != nil {
				return err
			}
			continue
		}

		if due := r.Planner.Due(targets, at); len(due) > 0 {
			err := r.Scan(ctx, due)
			// Recorded whether or not the scan succeeded. Retrying a failing
			// target every cycle would turn one broken credential into a
			// tight loop against somebody's SSH daemon.
			for _, id := range due {
				r.Planner.Record(id, at)
			}
			if err != nil {
				r.emit(Event{Kind: EventFailed, At: at, Targets: due, Err: err})
			} else {
				r.emit(Event{Kind: EventScanned, At: at, Targets: due})
			}
			continue
		}

		wait := maxSleep
		if next := r.Planner.NextWake(targets, at); !next.IsZero() {
			if d := next.Sub(at); d < wait {
				wait = d
			}
		}
		if wait < 0 {
			wait = 0
		}
		r.emit(Event{Kind: EventIdle, At: at, Sleep: wait})
		if err := sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (r *Runner) emit(e Event) {
	if r.OnEvent != nil {
		r.OnEvent(e)
	}
}

// sleepCtx waits, or returns early when the context is cancelled.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
