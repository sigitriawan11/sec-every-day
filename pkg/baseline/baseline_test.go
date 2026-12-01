package baseline

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func mk(t *testing.T, rule, target string, sev finding.Severity) finding.Finding {
	t.Helper()
	f, err := finding.New(finding.Raw{
		Identity: finding.DependencyIdentity(target, rule, "npm", "lodash"),
		Title:    rule + " in lodash",
		Severity: sev,
		Evidence: finding.NewEvidence("snippet", "lodash@4.17.20"),
		Source:   "osv",
	}, now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

// A baseline that reorders itself produces noise in every pull request and
// stops being reviewed.
func TestBaselineOutputIsDeterministic(t *testing.T) {
	a := mk(t, "CVE-2024-0001", "repo:api", finding.SeverityHigh)
	b := mk(t, "CVE-2024-0002", "repo:api", finding.SeverityLow)

	var first, second bytes.Buffer
	if err := New([]finding.Finding{a, b}, now).Write(&first); err != nil {
		t.Fatal(err)
	}
	if err := New([]finding.Finding{b, a}, now).Write(&second); err != nil {
		t.Fatal(err)
	}
	if first.String() != second.String() {
		t.Fatal("the same findings in a different order produced different files")
	}
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "baseline.json")
	want := New([]finding.Finding{mk(t, "CVE-2024-0001", "repo:api", finding.SeverityHigh)}, now)
	if err := want.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Fingerprint != want.Entries[0].Fingerprint {
		t.Fatalf("round trip lost the entry: %+v", got.Entries)
	}
}

// The first run of a repository has nothing to compare against.
func TestMissingBaselineIsNotAnError(t *testing.T) {
	b, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("a missing baseline was an error: %v", err)
	}
	if len(b.Entries) != 0 {
		t.Fatal("a missing baseline produced entries")
	}
}

func TestCompareSplitsAddedUnchangedAndResolved(t *testing.T) {
	known := mk(t, "CVE-2024-0001", "repo:api", finding.SeverityHigh)
	gone := mk(t, "CVE-2024-0002", "repo:api", finding.SeverityHigh)
	fresh := mk(t, "CVE-2024-0003", "repo:api", finding.SeverityCritical)

	b := New([]finding.Finding{known, gone}, now)
	d := Compare(b, []finding.Finding{known, fresh})

	if len(d.Added) != 1 || d.Added[0].RuleID != "CVE-2024-0003" {
		t.Fatalf("Added = %v", ruleIDs(d.Added))
	}
	if len(d.Unchanged) != 1 || d.Unchanged[0].RuleID != "CVE-2024-0001" {
		t.Fatalf("Unchanged = %v", ruleIDs(d.Unchanged))
	}
	if len(d.Resolved) != 1 || d.Resolved[0].RuleID != "CVE-2024-0002" {
		t.Fatalf("Resolved = %d entries", len(d.Resolved))
	}
}

func ruleIDs(fs []finding.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return out
}
