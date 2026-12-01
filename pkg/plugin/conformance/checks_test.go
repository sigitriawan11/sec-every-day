package conformance

import (
	"context"
	"testing"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// These tests check the checker. A conformance suite that has never been shown
// to reject anything is not evidence that adapters are well behaved.

type leakyScanner struct{}

func (leakyScanner) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID: "leaky", APIVersion: plugin.APIVersion,
		Classes: []finding.Class{finding.ClassSecret},
		Kinds:   []plugin.TargetKind{plugin.TargetRepo},
	}
}
func (leakyScanner) Supports(plugin.Target) bool { return true }
func (leakyScanner) Scan(_ context.Context, t plugin.Target, emit plugin.Emit) error {
	return emit(finding.Raw{
		Identity: finding.SecretIdentity(t.ID, "config/app.yaml", "AKIAIOSFODNN7EXAMPLE"),
		Title:    "AWS key committed",
		Severity: finding.SeverityCritical,
		// The mistake: the raw value pasted straight into evidence.
		Evidence: finding.NewEvidence("snippet", "aws_key: AKIAIOSFODNN7EXAMPLE"),
		Source:   "leaky",
	})
}

func TestCheckNoSecretMaterialCatchesALeak(t *testing.T) {
	rs, err := Collect(context.Background(), leakyScanner{},
		plugin.Target{ID: "repo:x", Kind: plugin.TargetRepo})
	if err != nil {
		t.Fatal(err)
	}
	if errs := CheckNoSecretMaterial("leaky", rs); len(errs) == 0 {
		t.Fatal("a scanner pasting a raw AWS key into evidence passed the check")
	}
}

func TestCheckNoSecretMaterialPassesRedactedOutput(t *testing.T) {
	rs := []finding.Raw{{
		Identity: finding.SecretIdentity("repo:x", "config/app.yaml", "AKIAIOSFODNN7EXAMPLE"),
		Title:    "AWS key committed",
		Severity: finding.SeverityCritical,
		Evidence: finding.NewEvidence("snippet", "aws_key: "+finding.RedactSecret("AKIAIOSFODNN7EXAMPLE")),
		Source:   "tidy",
	}}
	if errs := CheckNoSecretMaterial("tidy", rs); len(errs) != 0 {
		t.Fatalf("redacted output was rejected: %v", errs)
	}
}

func TestCheckIdentityStabilityCatchesDrift(t *testing.T) {
	a := []finding.Raw{{Identity: finding.HostIdentity("host:a", "check.one")}}
	b := []finding.Raw{{Identity: finding.HostIdentity("host:a", "check.two")}}
	if err := CheckIdentityStability(a, b); err == nil {
		t.Fatal("drifting fingerprints passed the stability check")
	}
	if err := CheckIdentityStability(a, a); err != nil {
		t.Fatalf("identical runs were rejected: %v", err)
	}
	if err := CheckIdentityStability(a, nil); err == nil {
		t.Fatal("a differing finding count passed the stability check")
	}
}

func TestCheckDeclaredClassesCatchesUndeclaredOutput(t *testing.T) {
	meta := plugin.ScannerMeta{ID: "s", Classes: []finding.Class{finding.ClassSecret}}
	rs := []finding.Raw{{Identity: finding.HostIdentity("host:a", "check.one")}}
	if errs := CheckDeclaredClasses(meta, rs); len(errs) == 0 {
		t.Fatal("a host finding from a secret-only scanner passed the check")
	}
}

// A well-behaved adapter must pass the full suite unchanged.
type tidyScanner struct{}

func (tidyScanner) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID: "tidy", APIVersion: plugin.APIVersion,
		Classes: []finding.Class{finding.ClassHost},
		Kinds:   []plugin.TargetKind{plugin.TargetHost},
		Tier:    plugin.TierPassive,
	}
}
func (tidyScanner) Supports(t plugin.Target) bool { return t.Kind == plugin.TargetHost }
func (tidyScanner) Scan(ctx context.Context, t plugin.Target, emit plugin.Emit) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return emit(finding.Raw{
		Identity: finding.HostIdentity(t.ID, "ssh.permit_root_login"),
		Title:    "Root login permitted over SSH",
		Severity: finding.SeverityHigh,
		Evidence: finding.NewEvidence("output", "PermitRootLogin yes"),
		Fix:      "Set PermitRootLogin no in /etc/ssh/sshd_config",
		Source:   "tidy",
	})
}

func TestWellBehavedScannerPassesTheSuite(t *testing.T) {
	RunScanner(t, tidyScanner{}, []plugin.Target{
		{ID: "host:web01", Kind: plugin.TargetHost, Ref: "web01.example"},
	})
}
