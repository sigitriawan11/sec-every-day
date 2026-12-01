package baseline

import (
	"fmt"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// Policy is what the gate enforces.
type Policy struct {
	// FailOn is the lowest severity that blocks. Findings below it are
	// reported but do not fail the run.
	FailOn finding.Severity
	// MinPriority optionally raises the bar further: a finding must also reach
	// this computed priority to block. Zero disables it.
	MinPriority int
	// RequireScansSucceeded fails the gate when any scan did not complete.
	//
	// Default on, and it should stay on. A scanner that crashed reports
	// nothing; without this, a build goes green precisely because the check
	// did not run. Silence is this system's most dangerous failure mode, and a
	// gate is exactly where it does the most damage.
	RequireScansSucceeded bool
}

// DefaultPolicy blocks on high and critical findings and refuses to pass a run
// in which a scan failed.
func DefaultPolicy() Policy {
	return Policy{FailOn: finding.SeverityHigh, RequireScansSucceeded: true}
}

// Waived pairs a suppressed finding with the waiver that suppressed it, so a
// report can always say who allowed what and until when.
type Waived struct {
	Finding finding.Finding
	Waiver  Waiver
}

// Result is the gate's verdict.
type Result struct {
	// Blocking are new findings that meet the policy and are not waived.
	Blocking []finding.Finding
	// Advisory are new findings below the bar.
	Advisory []finding.Finding
	// Waived were suppressed by an active waiver.
	Waived []Waived
	// ExpiredWaivers lapsed and therefore suppressed nothing. They are
	// surfaced rather than ignored: a lapsed exception is a decision that has
	// quietly run out, and somebody should either renew it or fix the thing.
	ExpiredWaivers []Waiver
	// UnusedWaivers matched nothing in this run — either the finding is gone
	// and the waiver can be deleted, or it was written against something that
	// never existed.
	UnusedWaivers []Waiver
	// FailedScans are targets whose scan did not complete.
	FailedScans []finding.ScanOutcome
	// Resolved are baseline entries no longer seen. Never blocking.
	Resolved []Entry
}

// Failed reports the gate's overall verdict.
func (r Result) Failed() bool {
	return len(r.Blocking) > 0 || len(r.FailedScans) > 0
}

// ExitCode returns the process exit code: 0 clean, 1 blocked, 2 a scan failed.
//
// A failed scan is given its own code because it is a different problem with a
// different fix, and conflating "we found something" with "we could not look"
// is how people learn to ignore both.
func (r Result) ExitCode() int {
	if len(r.FailedScans) > 0 {
		return 2
	}
	if len(r.Blocking) > 0 {
		return 1
	}
	return 0
}

// Summary renders a one-line verdict.
func (r Result) Summary() string {
	if len(r.FailedScans) > 0 {
		return fmt.Sprintf("%d scan(s) did not complete — the result is unknown, not clean", len(r.FailedScans))
	}
	if len(r.Blocking) > 0 {
		return fmt.Sprintf("%d new finding(s) above the threshold", len(r.Blocking))
	}
	return fmt.Sprintf("no new findings above the threshold (%d advisory, %d waived)", len(r.Advisory), len(r.Waived))
}

// Evaluate applies the policy to a diff.
func Evaluate(d Diff, waivers []Waiver, outcomes []finding.ScanOutcome, p Policy, now time.Time) Result {
	res := Result{Resolved: d.Resolved}

	if p.RequireScansSucceeded {
		for _, o := range outcomes {
			if !o.OK {
				res.FailedScans = append(res.FailedScans, o)
			}
		}
	}

	used := make(map[int]bool, len(waivers))
	expired := make(map[int]bool, len(waivers))

	for _, f := range d.Added {
		if i, w, ok := matchWaiver(waivers, f, now, used, expired); ok {
			res.Waived = append(res.Waived, Waived{Finding: f, Waiver: w})
			used[i] = true
			continue
		}
		if blocks(f, p) {
			res.Blocking = append(res.Blocking, f)
		} else {
			res.Advisory = append(res.Advisory, f)
		}
	}

	for i, w := range waivers {
		switch {
		case expired[i]:
			res.ExpiredWaivers = append(res.ExpiredWaivers, w)
		case !used[i]:
			res.UnusedWaivers = append(res.UnusedWaivers, w)
		}
	}
	return res
}

// matchWaiver finds an active waiver covering f. An expired waiver is recorded
// as expired and suppresses nothing.
func matchWaiver(ws []Waiver, f finding.Finding, now time.Time, used, expired map[int]bool) (int, Waiver, bool) {
	for i, w := range ws {
		if !w.Matches(f) {
			continue
		}
		if w.Expired(now) {
			expired[i] = true
			continue
		}
		return i, w, true
	}
	return 0, Waiver{}, false
}

func blocks(f finding.Finding, p Policy) bool {
	if f.Severity.Rank() < p.FailOn.Rank() {
		return false
	}
	if p.MinPriority > 0 && f.Priority < p.MinPriority {
		return false
	}
	return true
}
