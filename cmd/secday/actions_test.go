package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

func actionStore(t *testing.T) (*store.DB, finding.Finding) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "secday.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	f, err := finding.New(finding.Raw{
		Identity: finding.DependencyIdentity("repo:api", "CVE-2024-0001", "npm", "lodash"),
		Title:    "Prototype pollution", Severity: finding.SeverityHigh,
		Evidence: finding.NewEvidence("snippet", "lodash@4.17.20"), Source: "osv",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertFindings([]finding.Finding{f}); err != nil {
		t.Fatal(err)
	}
	return db, f
}

func reload(t *testing.T, db *store.DB, fp string) finding.Finding {
	t.Helper()
	got, err := db.Findings(store.FindingFilter{Fingerprint: fp, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("finding not found")
	}
	return got[0]
}

func TestSnoozeFromATapAcceptsTheRiskWithAnExpiry(t *testing.T) {
	db, f := actionStore(t)
	now := time.Now().UTC()
	until := now.Add(7 * 24 * time.Hour)

	err := applyAction(db, plugin.Action{
		Kind: plugin.ActionSnooze, Fingerprint: f.Fingerprint,
		Actor: "telegram:@sigit", Until: &until, Reason: "snoozed for 7 days",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	got := reload(t, db, f.Fingerprint)
	if got.State != finding.StateAccepted {
		t.Fatalf("state = %q", got.State)
	}
	// An acceptance without an expiry becomes permanent and nobody remembers
	// why, so the expiry has to survive the round trip.
	if got.AcceptedUntil == nil || !got.AcceptedUntil.Equal(until) {
		t.Fatalf("expiry = %v", got.AcceptedUntil)
	}

	// A shared server token cannot say who decided; a tap can.
	var actor, reason string
	if err := db.SQL().QueryRow(
		`SELECT actor, detail FROM audit ORDER BY id DESC LIMIT 1`).Scan(&actor, &reason); err != nil {
		t.Fatal(err)
	}
	if actor != "telegram:@sigit" {
		t.Fatalf("audit actor = %q", actor)
	}
	if reason == "" {
		t.Fatal("the reason was not recorded")
	}
}

func TestFalsePositiveFromATapDismisses(t *testing.T) {
	db, f := actionStore(t)
	err := applyAction(db, plugin.Action{
		Kind: plugin.ActionFalsePositive, Fingerprint: f.Fingerprint,
		Actor: "telegram:@sigit", Reason: "test fixture",
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if got := reload(t, db, f.Fingerprint); got.State != finding.StateFalsePositive {
		t.Fatalf("state = %q", got.State)
	}
}

// A tap on a message about a finding that has since been fixed is not an
// error worth shouting about, but it is not silence either.
func TestTapOnAnUnknownFindingIsReported(t *testing.T) {
	db, _ := actionStore(t)
	err := applyAction(db, plugin.Action{
		Kind: plugin.ActionAcknowledge, Fingerprint: "1:deadbeef", Actor: "telegram:@sigit",
	}, time.Now().UTC())
	if err == nil {
		t.Fatal("a tap on an unknown finding was silently accepted")
	}
}

func TestUnknownActionIsRefused(t *testing.T) {
	db, f := actionStore(t)
	if err := applyAction(db, plugin.Action{
		Kind: "nonsense", Fingerprint: f.Fingerprint,
	}, time.Now().UTC()); err == nil {
		t.Fatal("an unknown action was applied")
	}
}
