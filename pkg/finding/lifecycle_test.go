package finding

import (
	"testing"
	"time"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func sample(t *testing.T) Finding {
	t.Helper()
	raw := Raw{
		Identity: HostIdentity("host:web01", "ssh.permit_root_login"),
		Title:    "Root login permitted over SSH",
		Severity: SeverityHigh,
		Evidence: NewEvidence("output", "PermitRootLogin yes"),
		Source:   "ssh-audit",
	}
	f, err := New(raw, now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

// The most important test in this package.
//
// A scanner that crashes reports nothing. If that were read as "found
// nothing", one broken credential would mark an entire host clean at the
// moment the system went blind.
func TestFailedScanNeverMarksAnythingFixed(t *testing.T) {
	f := sample(t)
	tr := f.Advance(false, ScanOutcome{TargetID: "host:web01", OK: false, Err: "ssh: handshake failed"}, now)

	if f.State != StateOpen {
		t.Fatalf("a failed scan changed state to %s", f.State)
	}
	if tr.Changed || tr.Notify {
		t.Fatal("a failed scan produced a transition")
	}
}

func TestAbsentFromSuccessfulScanIsFixed(t *testing.T) {
	f := sample(t)
	tr := f.Advance(false, ScanOutcome{TargetID: "host:web01", OK: true}, now)
	if f.State != StateFixed {
		t.Fatalf("state = %s, want fixed", f.State)
	}
	if !tr.Notify {
		t.Fatal("a fix should be reported")
	}
}

// Fixed and back again means a control failed, which is a stronger signal than
// a newly discovered issue.
func TestRegressionEscalatesSeverity(t *testing.T) {
	f := sample(t)
	f.Advance(false, ScanOutcome{OK: true}, now)
	if f.State != StateFixed {
		t.Fatalf("setup failed: state %s", f.State)
	}

	later := now.Add(24 * time.Hour)
	tr := f.Advance(true, ScanOutcome{OK: true}, later)

	if f.State != StateRegressed {
		t.Fatalf("state = %s, want regressed", f.State)
	}
	if !tr.Notify {
		t.Fatal("a regression must notify")
	}
	if tr.Severity != SeverityCritical {
		t.Fatalf("regression notified at %s, want escalation from high to critical", tr.Severity)
	}
}

func TestEscalateSaturatesAtCritical(t *testing.T) {
	if got := SeverityCritical.Escalate(); got != SeverityCritical {
		t.Fatalf("critical escalated to %s", got)
	}
}

// An acceptance without an expiry becomes permanent and nobody remembers why,
// so there is no way to express one.
func TestAcceptanceRequiresAFutureExpiry(t *testing.T) {
	f := sample(t)
	if err := f.Accept(now.Add(-time.Hour), now); err == nil {
		t.Fatal("a past expiry was accepted")
	}
	if err := f.Accept(time.Time{}, now); err == nil {
		t.Fatal("a zero expiry was accepted")
	}
	if err := f.Accept(now.Add(30*24*time.Hour), now); err != nil {
		t.Fatalf("a valid acceptance was refused: %v", err)
	}
	if f.State != StateAccepted {
		t.Fatalf("state = %s, want accepted", f.State)
	}
}

func TestExpiredAcceptanceReturnsToTheQueue(t *testing.T) {
	f := sample(t)
	if err := f.Accept(now.Add(7*24*time.Hour), now); err != nil {
		t.Fatal(err)
	}

	// Still inside the window: quiet.
	tr := f.Advance(true, ScanOutcome{OK: true}, now.Add(24*time.Hour))
	if tr.Notify || f.State != StateAccepted {
		t.Fatalf("accepted finding surfaced early: state %s notify %v", f.State, tr.Notify)
	}

	// Past it: back to open, and say so.
	tr = f.Advance(true, ScanOutcome{OK: true}, now.Add(30*24*time.Hour))
	if f.State != StateOpen {
		t.Fatalf("state = %s, want open after expiry", f.State)
	}
	if !tr.Notify {
		t.Fatal("an expired acceptance must notify")
	}
	if f.AcceptedUntil != nil {
		t.Fatal("expiry was not cleared")
	}
}

func TestDismissedFindingStaysQuiet(t *testing.T) {
	f := sample(t)
	f.Dismiss()
	tr := f.Advance(true, ScanOutcome{OK: true}, now)
	if f.State != StateFalsePositive || tr.Notify {
		t.Fatalf("a dismissed finding resurfaced: state %s notify %v", f.State, tr.Notify)
	}
}

func TestMergeDeduplicatesAcrossScanners(t *testing.T) {
	id := DependencyIdentity("repo:api", "CVE-2024-1234", "npm", "lodash")
	first, err := New(Raw{
		Identity: id, Title: "Prototype pollution", Severity: SeverityMedium,
		Evidence: NewEvidence("snippet", "lodash@4.17.20"), Source: "osv",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	second := Raw{
		Identity: DependencyIdentity("repo:api", "CVE-2024-1234", "NPM", "LoDash"),
		Title:    "Prototype pollution", Severity: SeverityHigh,
		Evidence: NewEvidence("snippet", "lodash@4.17.20"), Source: "trivy",
		Fix: "upgrade to 4.17.21",
	}
	if err := first.Merge(second, now.Add(time.Minute)); err != nil {
		t.Fatalf("merge: %v", err)
	}

	if len(first.Sources) != 2 {
		t.Fatalf("sources = %v, want both scanners on one finding", first.Sources)
	}
	// Scanners disagree; under-reporting is the more expensive mistake.
	if first.Severity != SeverityHigh {
		t.Fatalf("severity = %s, want the higher of the two", first.Severity)
	}
	if first.Fix == "" {
		t.Fatal("remediation from the second scanner was dropped")
	}
}

func TestMergeRefusesADifferentFinding(t *testing.T) {
	f := sample(t)
	other := Raw{
		Identity: HostIdentity("host:web01", "ssh.password_authentication"),
		Title:    "Password authentication enabled", Severity: SeverityHigh,
		Evidence: NewEvidence("output", "PasswordAuthentication yes"), Source: "ssh-audit",
	}
	if err := f.Merge(other, now); err == nil {
		t.Fatal("merged two different findings")
	}
}

func TestEvidenceIsMandatory(t *testing.T) {
	_, err := New(Raw{
		Identity: HostIdentity("host:web01", "ssh.permit_root_login"),
		Title:    "Root login permitted", Severity: SeverityHigh, Source: "ssh-audit",
	}, now)
	if err == nil {
		t.Fatal("a finding without evidence was accepted")
	}
}

func TestPriorityIsExplainable(t *testing.T) {
	// Chosen to stay clear of the clamp, so this tests explanation rather
	// than saturation; clamping has its own test.
	score, why := ComputePriority(PriorityInputs{
		Severity: SeverityHigh, KEV: true, EPSS: 0.8, Internet: true,
	})
	if score != 97 {
		t.Fatalf("score = %d, want 50+25+12+10", score)
	}
	if len(why) != 4 {
		t.Fatalf("got %d reasons, want one per contributing factor: %v", len(why), why)
	}
}

func TestPriorityIsClamped(t *testing.T) {
	high, _ := ComputePriority(PriorityInputs{
		Severity: SeverityCritical, KEV: true, EPSS: 1, Internet: true, Criticality: "high",
	})
	if high != 100 {
		t.Fatalf("score = %d, want clamping at 100", high)
	}
	low, _ := ComputePriority(PriorityInputs{Severity: SeverityInfo, Criticality: "low"})
	if low < 0 {
		t.Fatalf("score = %d, want clamping at 0", low)
	}
}
