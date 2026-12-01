package schedule

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/halt"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func sched(rules ...Rule) Schedule { return Schedule{Rules: rules} }

func TestValidation(t *testing.T) {
	cases := map[string]Schedule{
		"no targets":   sched(Rule{Every: time.Hour}),
		"no interval":  sched(Rule{Targets: []string{"repo:*"}}),
		"too frequent": sched(Rule{Targets: []string{"repo:*"}, Every: 30 * time.Second}),
		"bad window":   sched(Rule{Targets: []string{"repo:*"}, Every: time.Hour, Window: "nonsense"}),
		"empty window": sched(Rule{Targets: []string{"repo:*"}, Every: time.Hour, Window: "03:00-03:00"}),
		"bad pattern":  sched(Rule{Targets: []string{"[a-"}, Every: time.Hour}),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if err := s.Validate(); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}

	ok := sched(Rule{Targets: []string{"repo:*", "site:api"}, Every: 6 * time.Hour, Window: "01:00-05:00"})
	if err := ok.Validate(); err != nil {
		t.Fatalf("a valid schedule was refused: %v", err)
	}
}

// Ordering in the file is something an operator can see; a specificity
// ranking is something they have to be told about and will guess wrong.
func TestFirstMatchingRuleWins(t *testing.T) {
	s := sched(
		Rule{Targets: []string{"site:api"}, Every: time.Hour},
		Rule{Targets: []string{"site:*"}, Every: 24 * time.Hour},
	)

	r, ok := s.For("site:api")
	if !ok || r.Every != time.Hour {
		t.Fatalf("got %v %v", r.Every, ok)
	}
	r, _ = s.For("site:www")
	if r.Every != 24*time.Hour {
		t.Fatalf("fallback rule = %v", r.Every)
	}
	if _, ok := s.For("repo:unlisted"); ok {
		t.Fatal("an unmatched target was scheduled")
	}
}

// An operator adding a target wants to know about it now, not in six hours.
func TestNeverScannedIsDueImmediately(t *testing.T) {
	p := NewPlanner(sched(Rule{Targets: []string{"*"}, Every: 6 * time.Hour}))
	if due := p.Due([]string{"repo:api"}, now); len(due) != 1 {
		t.Fatalf("due = %v", due)
	}
}

func TestIntervalIsRespected(t *testing.T) {
	p := NewPlanner(sched(Rule{Targets: []string{"*"}, Every: 6 * time.Hour}))
	p.Record("repo:api", now)

	// Well inside the interval, jitter included.
	if due := p.Due([]string{"repo:api"}, now.Add(4*time.Hour)); len(due) != 0 {
		t.Fatalf("ran early: %v", due)
	}
	// Well past it.
	if due := p.Due([]string{"repo:api"}, now.Add(8*time.Hour)); len(due) != 1 {
		t.Fatal("did not run after the interval elapsed")
	}
}

// A restart should not scan everything at once.
func TestSeedPreventsAStampedeOnRestart(t *testing.T) {
	p := NewPlanner(sched(Rule{Targets: []string{"*"}, Every: 6 * time.Hour}))
	p.Seed("repo:api", now.Add(-time.Hour))

	if due := p.Due([]string{"repo:api"}, now); len(due) != 0 {
		t.Fatalf("a recently scanned target ran again on restart: %v", due)
	}
}

// Forty targets must not start forty scans on the same second.
func TestJitterSpreadsTargetsButIsStable(t *testing.T) {
	every := 6 * time.Hour

	a, b := jitter("repo:api", every), jitter("repo:web", every)
	if a == b {
		t.Fatal("two targets got the same offset")
	}
	if a != jitter("repo:api", every) {
		t.Fatal("a target's offset moved between calls")
	}

	limit := time.Duration(float64(every) * jitterFraction)
	for _, id := range []string{"a", "b", "c", "repo:api", "site:www", "host:db01"} {
		if j := jitter(id, every); j > limit || j < -limit {
			t.Errorf("%s offset %s exceeds %s", id, j, limit)
		}
	}
}

func TestWindowRestrictsStart(t *testing.T) {
	p := NewPlanner(sched(Rule{Targets: []string{"*"}, Every: time.Hour, Window: "01:00-05:00"}))

	at := func(h int) time.Time {
		return time.Date(2026, 12, 1, h, 0, 0, 0, time.UTC)
	}
	if due := p.Due([]string{"repo:api"}, at(12)); len(due) != 0 {
		t.Fatal("ran outside the window")
	}
	if due := p.Due([]string{"repo:api"}, at(3)); len(due) != 1 {
		t.Fatal("did not run inside the window")
	}
}

// Every out-of-hours window anybody actually wants is written this way.
func TestWindowWrapsAroundMidnight(t *testing.T) {
	w, err := parseWindow("22:00-02:00")
	if err != nil {
		t.Fatal(err)
	}
	at := func(h int) time.Time { return time.Date(2026, 12, 1, h, 0, 0, 0, time.UTC) }

	for _, h := range []int{22, 23, 0, 1} {
		if !w.contains(at(h)) {
			t.Errorf("%02d:00 should be inside 22:00-02:00", h)
		}
	}
	for _, h := range []int{2, 12, 21} {
		if w.contains(at(h)) {
			t.Errorf("%02d:00 should be outside 22:00-02:00", h)
		}
	}
}

// A target due inside a closed window waits for the window, not its interval.
func TestNextWakeWaitsForTheWindow(t *testing.T) {
	p := NewPlanner(sched(Rule{Targets: []string{"*"}, Every: time.Hour, Window: "01:00-05:00"}))
	noon := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	next := p.NextWake([]string{"repo:api"}, noon)
	if next.IsZero() {
		t.Fatal("nothing scheduled")
	}
	if next.Hour() != 1 || next.Day() != 2 {
		t.Fatalf("next wake = %s, want 01:00 tomorrow", next)
	}
}

func TestNextWakeIsZeroWhenNothingIsScheduled(t *testing.T) {
	p := NewPlanner(sched(Rule{Targets: []string{"site:*"}, Every: time.Hour}))
	if next := p.NextWake([]string{"repo:api"}, now); !next.IsZero() {
		t.Fatalf("an unscheduled target produced a wake time: %s", next)
	}
}

// --- the loop -------------------------------------------------------------

type fakeClock struct {
	t     time.Time
	slept []time.Duration
}

func (c *fakeClock) now() time.Time { return c.t }

func (c *fakeClock) sleep(ctx context.Context, d time.Duration) error {
	c.slept = append(c.slept, d)
	c.t = c.t.Add(d)
	return ctx.Err()
}

func TestRunnerScansWhatIsDue(t *testing.T) {
	clock := &fakeClock{t: now}
	var scanned [][]string

	ctx, cancel := context.WithCancel(context.Background())
	r := &Runner{
		Planner:  NewPlanner(sched(Rule{Targets: []string{"*"}, Every: 6 * time.Hour})),
		HaltPath: filepath.Join(t.TempDir(), "HALT"),
		Targets:  func() []string { return []string{"repo:api", "repo:web"} },
		Scan: func(context.Context, []string) error {
			cancel() // one cycle is enough
			return nil
		},
		Now:   clock.now,
		Sleep: clock.sleep,
	}
	r.OnEvent = func(e Event) {
		if e.Kind == EventScanned {
			scanned = append(scanned, e.Targets)
		}
	}

	_ = r.Run(ctx)
	if len(scanned) != 1 || len(scanned[0]) != 2 {
		t.Fatalf("scanned = %v", scanned)
	}
}

// The gesture the documentation promises has to actually stop the loop.
func TestRunnerHonoursTheKillSwitch(t *testing.T) {
	dir := t.TempDir()
	haltPath := filepath.Join(dir, "HALT")
	if err := halt.Engage(haltPath, "incident 42"); err != nil {
		t.Fatal(err)
	}

	clock := &fakeClock{t: now}
	ctx, cancel := context.WithCancel(context.Background())
	var halted int

	r := &Runner{
		Planner:  NewPlanner(sched(Rule{Targets: []string{"*"}, Every: time.Hour})),
		HaltPath: haltPath,
		Targets:  func() []string { return []string{"repo:api"} },
		Scan: func(context.Context, []string) error {
			t.Error("a scan ran while the kill switch was engaged")
			return nil
		},
		Now:   clock.now,
		Sleep: clock.sleep,
		OnEvent: func(e Event) {
			if e.Kind == EventHalted {
				halted++
				if e.Halt.Reason != "incident 42" {
					t.Errorf("reason = %q", e.Halt.Reason)
				}
				cancel()
			}
		},
	}
	_ = r.Run(ctx)
	if halted == 0 {
		t.Fatal("the kill switch was not reported")
	}
}

// A failing scan is a finding about the estate, not a reason to stop watching
// it — but the attempt still counts, or one broken credential becomes a tight
// loop against somebody's SSH daemon.
func TestFailedScanIsRecordedAndDoesNotStopTheLoop(t *testing.T) {
	clock := &fakeClock{t: now}
	ctx, cancel := context.WithCancel(context.Background())

	var attempts int
	r := &Runner{
		Planner:  NewPlanner(sched(Rule{Targets: []string{"*"}, Every: 6 * time.Hour})),
		HaltPath: filepath.Join(t.TempDir(), "HALT"),
		Targets:  func() []string { return []string{"repo:api"} },
		Scan: func(context.Context, []string) error {
			attempts++
			if attempts >= 2 {
				cancel()
			}
			return errors.New("ssh: handshake failed")
		},
		Now:   clock.now,
		Sleep: clock.sleep,
	}

	var failures int
	r.OnEvent = func(e Event) {
		if e.Kind == EventFailed {
			failures++
		}
	}
	_ = r.Run(ctx)

	if failures == 0 {
		t.Fatal("the failure was not reported")
	}
	// The second attempt only happened because the clock advanced past the
	// interval, not because the failure retried immediately.
	if attempts > 2 {
		t.Fatalf("%d attempts: a failing target is being retried in a tight loop", attempts)
	}
}

// A long sleep would ignore a halt file, a configuration change and a newly
// added target until the next due time, which could be hours away.
func TestSleepIsBounded(t *testing.T) {
	clock := &fakeClock{t: now}
	ctx, cancel := context.WithCancel(context.Background())

	r := &Runner{
		Planner:  NewPlanner(sched(Rule{Targets: []string{"*"}, Every: 24 * time.Hour})),
		HaltPath: filepath.Join(t.TempDir(), "HALT"),
		Targets:  func() []string { return []string{"repo:api"} },
		Scan:     func(context.Context, []string) error { return nil },
		Now:      clock.now,
		Sleep:    clock.sleep,
		MaxSleep: time.Minute,
	}

	cycles := 0
	r.OnEvent = func(e Event) {
		if e.Kind == EventIdle {
			if e.Sleep > time.Minute {
				t.Errorf("slept %s, above the bound", e.Sleep)
			}
			cycles++
			if cycles >= 2 {
				cancel()
			}
		}
	}
	_ = r.Run(ctx)
}
