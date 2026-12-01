package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type fake struct {
	id   string
	emit []finding.Raw
	err  error
	// calls is incremented from several goroutines at once, since the engine
	// scans targets concurrently.
	calls *atomic.Int64
}

func (f fake) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID: f.id, APIVersion: plugin.APIVersion,
		Classes: []finding.Class{finding.ClassHost, finding.ClassDependency},
		Kinds:   []plugin.TargetKind{plugin.TargetHost},
		Tier:    plugin.TierPassive,
	}
}
func (f fake) Supports(plugin.Target) bool { return true }
func (f fake) Scan(_ context.Context, _ plugin.Target, emit plugin.Emit) error {
	if f.calls != nil {
		f.calls.Add(1)
	}
	for _, r := range f.emit {
		if err := emit(r); err != nil {
			return err
		}
	}
	return f.err
}

func hostFinding(target, check string, sev finding.Severity, source string) finding.Raw {
	return finding.Raw{
		Identity: finding.HostIdentity(target, check),
		Title:    check,
		Severity: sev,
		Evidence: finding.NewEvidence("output", check+" observed"),
		Source:   source,
	}
}

func registry(t *testing.T, scanners ...plugin.Scanner) *plugin.Registry {
	t.Helper()
	r, err := plugin.NewRegistry(plugin.TierPassive)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scanners {
		if err := r.RegisterScanner(s); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func host(id string) plugin.Target {
	return plugin.Target{ID: id, Kind: plugin.TargetHost, Ref: id}
}

// Nothing a failed scan emitted is trustworthy, so none of it is kept.
func TestFailedScanContributesNoFindings(t *testing.T) {
	bad := fake{
		id:   "broken",
		emit: []finding.Raw{hostFinding("host:a", "ssh.root", finding.SeverityHigh, "broken")},
		err:  errors.New("ssh: handshake failed"),
	}
	res := New(registry(t, bad)).Run(context.Background(), []plugin.Target{host("host:a")}, now)

	if len(res.Findings) != 0 {
		t.Fatalf("kept %d findings from a scan that failed", len(res.Findings))
	}
	if len(res.Outcomes) != 1 || res.Outcomes[0].OK {
		t.Fatalf("outcome not recorded as failed: %+v", res.Outcomes)
	}
	if res.Outcomes[0].Scanner != "broken" {
		t.Fatalf("outcome does not name the scanner: %+v", res.Outcomes[0])
	}
	if !res.Failed() {
		t.Fatal("Result.Failed() is false after a failed scan")
	}
}

// One broken scanner must not stop the others from running.
func TestOneFailureDoesNotAbortTheRun(t *testing.T) {
	bad := fake{id: "broken", err: errors.New("nope")}
	good := fake{id: "working", emit: []finding.Raw{
		hostFinding("host:a", "ssh.root", finding.SeverityHigh, "working"),
	}}
	res := New(registry(t, bad, good)).Run(context.Background(), []plugin.Target{host("host:a")}, now)

	if len(res.Findings) != 1 {
		t.Fatalf("got %d findings, want the working scanner's", len(res.Findings))
	}
	if len(res.Outcomes) != 2 {
		t.Fatalf("got %d outcomes, want one per scanner", len(res.Outcomes))
	}
}

func TestDuplicateAcrossScannersBecomesOneFinding(t *testing.T) {
	a := fake{id: "osv", emit: []finding.Raw{{
		Identity: finding.DependencyIdentity("host:a", "CVE-2024-1", "npm", "lodash"),
		Title:    "Prototype pollution", Severity: finding.SeverityMedium,
		Evidence: finding.NewEvidence("snippet", "lodash"), Source: "osv",
	}}}
	b := fake{id: "trivy", emit: []finding.Raw{{
		Identity: finding.DependencyIdentity("host:a", "CVE-2024-1", "NPM", "LoDash"),
		Title:    "Prototype pollution", Severity: finding.SeverityHigh,
		Evidence: finding.NewEvidence("snippet", "lodash"), Source: "trivy",
	}}}

	res := New(registry(t, a, b)).Run(context.Background(), []plugin.Target{host("host:a")}, now)

	if len(res.Findings) != 1 {
		t.Fatalf("got %d findings, want one merged", len(res.Findings))
	}
	if len(res.Findings[0].Sources) != 2 {
		t.Fatalf("sources = %v, want both scanners", res.Findings[0].Sources)
	}
	if res.Findings[0].Severity != finding.SeverityHigh {
		t.Fatalf("severity = %q, want the higher of the two", res.Findings[0].Severity)
	}
}

// Priority comes from the target, which is the only place that knows whether
// the asset is exposed or important.
func TestPriorityUsesTargetProperties(t *testing.T) {
	s := fake{id: "s", emit: []finding.Raw{
		hostFinding("host:a", "ssh.root", finding.SeverityHigh, "s"),
	}}
	tgt := host("host:a")
	tgt.Internet = true
	tgt.Labels = map[string]string{plugin.LabelCriticality: "high"}

	res := New(registry(t, s)).Run(context.Background(), []plugin.Target{tgt}, now)
	if len(res.Findings) != 1 {
		t.Fatal("no finding")
	}
	// 50 high + 10 internet + 10 criticality
	if res.Findings[0].Priority != 70 {
		t.Fatalf("priority = %d, want 70", res.Findings[0].Priority)
	}
	if len(res.Findings[0].PriorityWhy) != 3 {
		t.Fatalf("reasons = %v", res.Findings[0].PriorityWhy)
	}
}

func TestFindingsAreSortedByPriority(t *testing.T) {
	s := fake{id: "s", emit: []finding.Raw{
		hostFinding("host:a", "low.check", finding.SeverityLow, "s"),
		hostFinding("host:a", "crit.check", finding.SeverityCritical, "s"),
		hostFinding("host:a", "med.check", finding.SeverityMedium, "s"),
	}}
	res := New(registry(t, s)).Run(context.Background(), []plugin.Target{host("host:a")}, now)

	if len(res.Findings) != 3 {
		t.Fatalf("got %d findings", len(res.Findings))
	}
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i-1].Priority < res.Findings[i].Priority {
			t.Fatal("findings are not ordered by priority")
		}
	}
}

func TestEveryTargetIsScanned(t *testing.T) {
	var calls atomic.Int64
	s := fake{id: "s", calls: &calls}
	targets := []plugin.Target{host("host:a"), host("host:b"), host("host:c")}

	res := New(registry(t, s)).Run(context.Background(), targets, now)
	if n := calls.Load(); n != 3 {
		t.Fatalf("scanner ran %d times, want once per target", n)
	}
	if len(res.Outcomes) != 3 {
		t.Fatalf("got %d outcomes", len(res.Outcomes))
	}
}

// A monitoring tool that saturates the systems it watches is an outage with
// good intentions.
func TestDefaultConcurrencyIsBounded(t *testing.T) {
	e := New(registry(t))
	if e.Concurrency < 1 || e.Concurrency > 4 {
		t.Fatalf("default concurrency = %d, want between 1 and 4", e.Concurrency)
	}
}
