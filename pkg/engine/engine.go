// Package engine runs the registered scanners over the configured targets and
// assembles the result.
//
// It owns two things adapters must not: how much work runs at once, and what
// happens when a scanner fails.
package engine

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/enrich"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/snapshot"
)

// Lookup supplies exploitation context for a vulnerability identifier. It is
// optional: without it, priority is computed from severity and the asset
// alone.
type Lookup interface {
	Lookup(vulnID string) (enrich.Data, bool)
}

// Engine runs scans.
type Engine struct {
	reg *plugin.Registry
	// Enrich adds KEV membership and EPSS scores to the priority calculation.
	// Nil disables it.
	Enrich Lookup

	// Snapshots holds what observers saw last time. Nil disables observers
	// entirely: without somewhere to remember the previous state there is
	// nothing to compare against, and reporting every observation as new
	// would be worse than saying nothing.
	Snapshots *snapshot.Store

	// Concurrency bounds simultaneous scans.
	//
	// The ceiling is low on purpose. These scanners reach out to hosts and
	// registries, and a monitoring tool that saturates the systems it watches
	// is an outage with good intentions.
	Concurrency int
}

// New returns an engine with a conservative default concurrency.
func New(reg *plugin.Registry) *Engine {
	n := runtime.NumCPU()
	if n > 4 {
		n = 4
	}
	if n < 1 {
		n = 1
	}
	return &Engine{reg: reg, Concurrency: n}
}

// Result is everything one run produced.
type Result struct {
	// Findings are deduplicated across scanners: two tools reporting the same
	// issue in the same place arrive as one finding with two sources.
	Findings []finding.Finding
	// Outcomes records one entry per scanner per target, including the ones
	// that failed. A run with no findings and three failed scans is not a
	// clean run, and the caller needs both halves to tell the difference.
	Outcomes []finding.ScanOutcome
}

// Failed reports whether any scan did not complete.
func (r Result) Failed() bool {
	for _, o := range r.Outcomes {
		if !o.OK {
			return true
		}
	}
	return false
}

type job struct {
	target  plugin.Target
	scanner plugin.Scanner
}

type watch struct {
	target   plugin.Target
	observer plugin.Observer
}

// Run scans every target with every scanner that applies to it.
//
// A scanner failing on one target never aborts the run: the other targets
// still get scanned, and the failure is recorded so the gate can refuse to
// call the result clean.
func (e *Engine) Run(ctx context.Context, targets []plugin.Target, now time.Time) Result {
	var jobs []job
	for _, t := range targets {
		for _, s := range e.reg.ScannersFor(t) {
			jobs = append(jobs, job{target: t, scanner: s})
		}
	}

	conc := e.Concurrency
	if conc < 1 {
		conc = 1
	}

	var (
		mu       sync.Mutex
		merged   = map[string]*finding.Finding{}
		outcomes []finding.ScanOutcome
		wg       sync.WaitGroup
		sem      = make(chan struct{}, conc)
	)

	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var raws []finding.Raw
			err := j.scanner.Scan(ctx, j.target, func(r finding.Raw) error {
				raws = append(raws, r)
				return nil
			})

			out := finding.ScanOutcome{
				TargetID: j.target.ID,
				Scanner:  j.scanner.Meta().ID,
				OK:       err == nil,
			}
			if err != nil {
				out.Err = err.Error()
			}

			mu.Lock()
			defer mu.Unlock()
			outcomes = append(outcomes, out)
			if err != nil {
				// Nothing a failed scan emitted is trustworthy, so none of it
				// is kept. A partial result read as complete is how a target
				// gets reported clean while half of it was never examined.
				return
			}
			for _, r := range raws {
				e.absorb(merged, r, j.target, now)
			}
		}(j)
	}
	wg.Wait()

	// Observers run after the scanners, sequentially. They are few, they are
	// cheap, and they write to the shared snapshot store — concurrency here
	// would buy nothing and cost a mutex around every comparison.
	if e.reg != nil && e.Snapshots != nil {
		for _, t := range targets {
			for _, o := range e.reg.ObserversFor(t) {
				out, raws := e.observe(ctx, o, t, now)
				outcomes = append(outcomes, out)
				for _, r := range raws {
					e.absorb(merged, r, t, now)
				}
			}
		}
	}

	res := Result{Outcomes: outcomes}
	for _, f := range merged {
		res.Findings = append(res.Findings, *f)
	}
	sort.Slice(res.Findings, func(i, j int) bool {
		// Highest priority first, then a stable tiebreak so two runs print in
		// the same order.
		if res.Findings[i].Priority != res.Findings[j].Priority {
			return res.Findings[i].Priority > res.Findings[j].Priority
		}
		return res.Findings[i].Fingerprint < res.Findings[j].Fingerprint
	})
	sort.Slice(res.Outcomes, func(i, j int) bool {
		if res.Outcomes[i].TargetID != res.Outcomes[j].TargetID {
			return res.Outcomes[i].TargetID < res.Outcomes[j].TargetID
		}
		return res.Outcomes[i].Scanner < res.Outcomes[j].Scanner
	})
	return res
}

// absorb folds one raw finding into the merged set, deduplicating by
// fingerprint and assigning priority from the target's properties.
func (e *Engine) absorb(merged map[string]*finding.Finding, r finding.Raw, t plugin.Target, now time.Time) {
	fp := r.Identity.Fingerprint()
	if existing, ok := merged[fp]; ok {
		// Already reported by another scanner. Merge rather than duplicate.
		_ = existing.Merge(r, now)
		existing.ApplyPriority(e.priorityInputs(t, r.Identity.RuleID))
		return
	}
	f, err := finding.New(r, now)
	if err != nil {
		// An adapter that emits an invalid finding is a bug in the adapter,
		// caught by the conformance suite. Dropping it here keeps one bad
		// adapter from poisoning a whole run.
		return
	}
	f.ApplyPriority(e.priorityInputs(t, r.Identity.RuleID))
	merged[fp] = &f
}

// priorityInputs gathers what is known about a finding's urgency: the asset
// from the target, and exploitation evidence from the feeds.
func (e *Engine) priorityInputs(t plugin.Target, vulnID string) finding.PriorityInputs {
	in := finding.PriorityInputs{
		Internet:    t.Internet,
		Criticality: t.Criticality(),
	}
	if e.Enrich == nil {
		return in
	}
	if d, ok := e.Enrich.Lookup(vulnID); ok {
		in.KEV = d.KEV
		in.EPSS = d.EPSS
	}
	return in
}

// Describe renders a one-line summary of what ran.
func (r Result) Describe() string {
	var failed int
	for _, o := range r.Outcomes {
		if !o.OK {
			failed++
		}
	}
	return fmt.Sprintf("%d scan(s), %d failed, %d finding(s)", len(r.Outcomes), failed, len(r.Findings))
}

// observe runs one observer and turns what moved into findings.
func (e *Engine) observe(ctx context.Context, o plugin.Observer, t plugin.Target, now time.Time) (finding.ScanOutcome, []finding.Raw) {
	out := finding.ScanOutcome{TargetID: t.ID, Scanner: o.Meta().ID, OK: true}

	observations, err := o.Observe(ctx, t)
	if err != nil {
		// Nothing is recorded from a failed observation. Writing a partial
		// one would make the next run report everything it could not reach
		// as having disappeared.
		out.OK = false
		out.Err = err.Error()
		return out, nil
	}

	var raws []finding.Raw
	for _, obs := range observations {
		fresh := snapshot.Snapshot{Kind: obs.Kind, TakenAt: now, Items: obs.Items}
		change := e.Snapshots.Compare(t.ID, fresh)
		if change.Reportable() {
			raws = append(raws, o.Changed(t, change)...)
		}
		e.Snapshots.Put(t.ID, fresh)
	}
	return out, raws
}
