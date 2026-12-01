package baseline

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// The property that decides whether anyone keeps the gate switched on: an
// inherited problem must not fail a build that did not cause it.
func TestOnlyNewFindingsBlock(t *testing.T) {
	inherited := mk(t, "CVE-2024-0001", "repo:api", finding.SeverityCritical)
	introduced := mk(t, "CVE-2024-0002", "repo:api", finding.SeverityHigh)

	b := New([]finding.Finding{inherited}, now)
	d := Compare(b, []finding.Finding{inherited, introduced})
	res := Evaluate(d, nil, okScans(), DefaultPolicy(), now)

	if len(res.Blocking) != 1 || res.Blocking[0].RuleID != "CVE-2024-0002" {
		t.Fatalf("blocking = %v, want only the newly introduced finding", ruleIDs(res.Blocking))
	}
	if res.ExitCode() != 1 {
		t.Fatalf("exit code = %d, want 1", res.ExitCode())
	}
}

func TestFindingsBelowTheThresholdAreAdvisory(t *testing.T) {
	low := mk(t, "CVE-2024-0003", "repo:api", finding.SeverityLow)
	res := Evaluate(Compare(Baseline{Version: Version}, []finding.Finding{low}), nil, okScans(), DefaultPolicy(), now)

	if len(res.Blocking) != 0 {
		t.Fatalf("a low-severity finding blocked the build")
	}
	if len(res.Advisory) != 1 {
		t.Fatal("the finding was dropped rather than reported as advisory")
	}
	if res.ExitCode() != 0 {
		t.Fatalf("exit code = %d, want 0", res.ExitCode())
	}
}

// A scanner that crashed found nothing. Passing the build on that basis is the
// most dangerous thing this system could do.
func TestAFailedScanFailsTheGate(t *testing.T) {
	res := Evaluate(
		Compare(Baseline{Version: Version}, nil),
		nil,
		[]finding.ScanOutcome{{TargetID: "repo:api", OK: false, Err: "clone failed"}},
		DefaultPolicy(), now,
	)

	if !res.Failed() {
		t.Fatal("a run in which the scan failed was reported as clean")
	}
	if res.ExitCode() != 2 {
		t.Fatalf("exit code = %d, want 2 — a failed scan is a different problem from a finding", res.ExitCode())
	}
}

func TestActiveWaiverSuppresses(t *testing.T) {
	f := mk(t, "CVE-2024-0002", "repo:api", finding.SeverityCritical)
	w := Waiver{
		Rule: "CVE-2024-0002", Target: "repo:api",
		Reason: "no upstream patch; mitigated at the proxy",
		Until:  now.Add(30 * 24 * time.Hour), By: "sigit",
	}

	res := Evaluate(Compare(Baseline{Version: Version}, []finding.Finding{f}), []Waiver{w}, okScans(), DefaultPolicy(), now)

	if len(res.Blocking) != 0 {
		t.Fatal("an actively waived finding still blocked")
	}
	if len(res.Waived) != 1 || res.Waived[0].Waiver.Reason == "" {
		t.Fatal("the waiver that suppressed the finding was not recorded")
	}
}

// A lapsed exception is a decision that quietly ran out.
func TestExpiredWaiverSuppressesNothingAndIsReported(t *testing.T) {
	f := mk(t, "CVE-2024-0002", "repo:api", finding.SeverityCritical)
	w := Waiver{
		Rule: "CVE-2024-0002", Reason: "waiting on upstream",
		Until: now.Add(-24 * time.Hour),
	}

	res := Evaluate(Compare(Baseline{Version: Version}, []finding.Finding{f}), []Waiver{w}, okScans(), DefaultPolicy(), now)

	if len(res.Blocking) != 1 {
		t.Fatal("an expired waiver still suppressed a finding")
	}
	if len(res.ExpiredWaivers) != 1 {
		t.Fatal("the expired waiver was silently ignored instead of reported")
	}
}

func TestWaiverThatMatchesNothingIsReported(t *testing.T) {
	w := Waiver{Rule: "CVE-1999-0001", Reason: "historical", Until: now.Add(time.Hour)}
	res := Evaluate(Compare(Baseline{Version: Version}, nil), []Waiver{w}, okScans(), DefaultPolicy(), now)
	if len(res.UnusedWaivers) != 1 {
		t.Fatal("a waiver matching nothing was not surfaced for cleanup")
	}
}

func TestFingerprintWaiverIsExact(t *testing.T) {
	a := mk(t, "CVE-2024-0002", "repo:api", finding.SeverityCritical)
	b := mk(t, "CVE-2024-0002", "repo:web", finding.SeverityCritical)
	w := Waiver{Fingerprint: a.Fingerprint, Reason: "accepted for the api service", Until: now.Add(time.Hour)}

	res := Evaluate(Compare(Baseline{Version: Version}, []finding.Finding{a, b}), []Waiver{w}, okScans(), DefaultPolicy(), now)
	if len(res.Waived) != 1 || len(res.Blocking) != 1 {
		t.Fatalf("fingerprint waiver was not exact: waived %d blocking %d", len(res.Waived), len(res.Blocking))
	}
}

func TestResolvedFindingsNeverFailTheGate(t *testing.T) {
	gone := mk(t, "CVE-2024-0001", "repo:api", finding.SeverityCritical)
	res := Evaluate(Compare(New([]finding.Finding{gone}, now), nil), nil, okScans(), DefaultPolicy(), now)
	if res.Failed() {
		t.Fatal("fixing something broke the build")
	}
	if len(res.Resolved) != 1 {
		t.Fatal("the resolved finding was not reported")
	}
}

// --- waiver file parsing --------------------------------------------------

func writeWaivers(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "waivers.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWaiverWithoutExpiryIsRefused(t *testing.T) {
	p := writeWaivers(t, "version: 1\nwaivers:\n  - rule: CVE-2024-0002\n    reason: forever please\n")
	if _, err := LoadWaivers(p); err == nil {
		t.Fatal("a waiver with no expiry was accepted — permanent exceptions must be impossible to express")
	}
}

func TestWaiverWithoutReasonIsRefused(t *testing.T) {
	p := writeWaivers(t, "version: 1\nwaivers:\n  - rule: CVE-2024-0002\n    until: 2027-01-01T00:00:00Z\n")
	if _, err := LoadWaivers(p); err == nil {
		t.Fatal("a waiver with no reason was accepted")
	}
}

func TestValidWaiverFileLoads(t *testing.T) {
	p := writeWaivers(t, `version: 1
waivers:
  - rule: CVE-2024-0002
    target: repo:api
    reason: no upstream patch; mitigated at the proxy
    until: 2027-01-01T00:00:00Z
    by: sigit
`)
	ws, err := LoadWaivers(p)
	if err != nil {
		t.Fatalf("a valid waiver file was refused: %v", err)
	}
	if len(ws) != 1 || ws[0].By != "sigit" {
		t.Fatalf("parsed %+v", ws)
	}
}

func TestMissingWaiverFileIsNotAnError(t *testing.T) {
	ws, err := LoadWaivers(filepath.Join(t.TempDir(), "none.yaml"))
	if err != nil || ws != nil {
		t.Fatalf("a missing waiver file was an error: %v", err)
	}
}

func okScans() []finding.ScanOutcome {
	return []finding.ScanOutcome{{TargetID: "repo:api", OK: true}}
}

// Secret identities carry a constant rule id, so a waiver written against the
// tool's rule would match nothing without this.
func TestWaiverMatchesTheToolRuleForSecrets(t *testing.T) {
	f, err := finding.New(finding.Raw{
		Identity: finding.SecretIdentity("repo:api", "config/app.yaml", "EXAMPLEVALUE"),
		Title:    "AWS key committed",
		Severity: finding.SeverityCritical,
		Evidence: finding.NewEvidence("output", "config/app.yaml:12 redacted"),
		Source:   "gitleaks",
		GroupKey: "aws-access-token",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if f.RuleID != "secret" {
		t.Fatalf("precondition: identity rule = %q", f.RuleID)
	}

	w := Waiver{
		Rule:   "aws-access-token",
		Reason: "rotated; history rewrite scheduled",
		Until:  now.Add(24 * time.Hour),
	}
	res := Evaluate(Compare(Baseline{Version: Version}, []finding.Finding{f}), []Waiver{w}, okScans(), DefaultPolicy(), now)

	if len(res.Waived) != 1 {
		t.Fatal("a waiver written against the tool rule matched nothing")
	}
	if len(res.Blocking) != 0 {
		t.Fatal("the waived finding still blocked")
	}
}
