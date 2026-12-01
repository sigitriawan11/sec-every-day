package finding

import "time"

// ScanOutcome reports whether a scan of a target actually completed. It exists
// because of the single most dangerous failure mode this system has.
//
// A scanner that crashes, times out, or cannot authenticate reports nothing.
// If "reported nothing" were read as "found nothing", one broken SSH key would
// mark every finding on that host as fixed, and the system would report a
// clean estate at the exact moment it had gone blind. So: no lifecycle state
// advances on the strength of a scan that did not succeed.
type ScanOutcome struct {
	TargetID string
	// Scanner names which adapter produced this outcome. A report that can
	// only say "the scan failed" leaves the operator guessing which of five
	// tools to go and fix.
	Scanner string
	OK      bool
	Err     string
}

// Transition is the result of applying one observation to a finding.
type Transition struct {
	From     State
	To       State
	Changed  bool
	Notify   bool
	Severity Severity // the severity to notify at, which regressions escalate
	Reason   string
}

// Advance applies one scan observation to f and mutates it accordingly.
//
// seen reports whether this finding appeared in the scan described by outcome.
// It is ignored entirely when the scan did not succeed.
func (f *Finding) Advance(seen bool, outcome ScanOutcome, now time.Time) Transition {
	from := f.State

	if !outcome.OK {
		return Transition{
			From:   from,
			To:     from,
			Reason: "scan did not succeed; no state advanced",
		}
	}

	// A dismissed finding stays dismissed, but the dismissal is keyed to the
	// evidence. Changed evidence is handled at ingest, not here.
	if from == StateFalsePositive {
		if seen {
			f.LastSeen = now
		}
		return Transition{From: from, To: from, Reason: "suppressed as false positive"}
	}

	if seen {
		f.LastSeen = now

		// An acceptance without an expiry becomes permanent and nobody
		// remembers why, so there is no way to express one. When the date
		// passes, the risk returns to the queue.
		if from == StateAccepted && f.acceptanceExpired(now) {
			f.State = StateOpen
			f.AcceptedUntil = nil
			return Transition{
				From: from, To: StateOpen, Changed: true, Notify: true,
				Severity: f.Severity,
				Reason:   "acceptance expired",
			}
		}

		if from == StateAccepted {
			return Transition{From: from, To: from, Reason: "risk accepted"}
		}

		// Fixed, and back again. A control failed, which is a stronger signal
		// than a newly discovered issue — so it notifies one severity higher.
		if from == StateFixed {
			f.State = StateRegressed
			return Transition{
				From: from, To: StateRegressed, Changed: true, Notify: true,
				Severity: f.Severity.Escalate(),
				Reason:   "regressed: previously fixed, seen again",
			}
		}

		return Transition{From: from, To: from, Reason: "still present"}
	}

	// Absent from a scan that did succeed.
	if from == StateFixed {
		return Transition{From: from, To: from, Reason: "still absent"}
	}
	f.State = StateFixed
	return Transition{
		From: from, To: StateFixed, Changed: true, Notify: true,
		Severity: f.Severity,
		Reason:   "no longer present in a successful scan",
	}
}

func (f *Finding) acceptanceExpired(now time.Time) bool {
	return f.AcceptedUntil == nil || !now.Before(*f.AcceptedUntil)
}

// Accept records a human decision to carry the risk until a date. The expiry
// is mandatory: Accept with a zero or past time is refused.
func (f *Finding) Accept(until time.Time, now time.Time) error {
	if !until.After(now) {
		return errAcceptExpiry
	}
	f.State = StateAccepted
	u := until
	f.AcceptedUntil = &u
	return nil
}

// Dismiss records a human judgement that the finding is not real. The evidence
// hash is retained by the caller so that materially changed evidence can
// resurface it.
func (f *Finding) Dismiss() {
	f.State = StateFalsePositive
	f.AcceptedUntil = nil
}

// Reopen returns a dismissed finding to the queue, used when its evidence has
// changed materially.
func (f *Finding) Reopen() {
	f.State = StateOpen
	f.AcceptedUntil = nil
}
