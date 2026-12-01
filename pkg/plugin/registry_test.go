package plugin

import (
	"context"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

type fakeScanner struct {
	id    string
	tier  Tier
	kinds []TargetKind
	api   int
}

func (f fakeScanner) Meta() ScannerMeta {
	api := f.api
	if api == 0 {
		api = APIVersion
	}
	kinds := f.kinds
	if kinds == nil {
		kinds = []TargetKind{TargetHost}
	}
	return ScannerMeta{
		ID: f.id, APIVersion: api, Tier: f.tier, Kinds: kinds,
		Classes: []finding.Class{finding.ClassHost}, Typical: time.Second,
	}
}
func (f fakeScanner) Supports(Target) bool                     { return true }
func (f fakeScanner) Scan(context.Context, Target, Emit) error { return nil }

func TestPostExploitationCeilingIsRefused(t *testing.T) {
	if _, err := NewRegistry(TierPostExploitation); err == nil {
		t.Fatal("a registry was created with a post-exploitation ceiling")
	}
}

func TestAdapterBuiltAgainstAnotherContractIsRejected(t *testing.T) {
	r, err := NewRegistry(TierPassive)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterScanner(fakeScanner{id: "stale", api: APIVersion + 1}); err == nil {
		t.Fatal("a scanner targeting a different API version was accepted")
	}
}

func TestTierCeilingIsEnforced(t *testing.T) {
	r, err := NewRegistry(TierActive)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []fakeScanner{
		{id: "passive", tier: TierPassive},
		{id: "active", tier: TierActive},
		{id: "intrusive", tier: TierIntrusive},
	} {
		if err := r.RegisterScanner(s); err != nil {
			t.Fatal(err)
		}
	}

	got := r.ScannersFor(Target{ID: "host:a", Kind: TargetHost})
	if len(got) != 2 {
		t.Fatalf("got %d scanners, want passive and active only", len(got))
	}
	for _, s := range got {
		if s.Meta().Tier > TierActive {
			t.Fatalf("scanner %q above the ceiling was selected", s.Meta().ID)
		}
	}
}

// Running exploit proofs against production should take more than one misread
// configuration flag.
func TestProductionTargetsAreCappedBelowTheRegistryCeiling(t *testing.T) {
	r, err := NewRegistry(TierIntrusive)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterScanner(fakeScanner{id: "intrusive", tier: TierIntrusive}); err != nil {
		t.Fatal(err)
	}

	staging := Target{ID: "host:stg", Kind: TargetHost, Labels: map[string]string{LabelEnvironment: "staging"}}
	if len(r.ScannersFor(staging)) != 1 {
		t.Fatal("intrusive scanner was not available for a staging target")
	}

	prod := Target{ID: "host:prod", Kind: TargetHost, Labels: map[string]string{LabelEnvironment: "production"}}
	if n := len(r.ScannersFor(prod)); n != 0 {
		t.Fatalf("%d intrusive scanners selected for a production target", n)
	}
}

func TestScannersAreFilteredByTargetKind(t *testing.T) {
	r, _ := NewRegistry(TierPassive)
	if err := r.RegisterScanner(fakeScanner{id: "host-only", kinds: []TargetKind{TargetHost}}); err != nil {
		t.Fatal(err)
	}
	if n := len(r.ScannersFor(Target{ID: "repo:a", Kind: TargetRepo})); n != 0 {
		t.Fatalf("%d host scanners selected for a repo target", n)
	}
}

func TestDuplicateRegistrationIsRejected(t *testing.T) {
	r, _ := NewRegistry(TierPassive)
	if err := r.RegisterScanner(fakeScanner{id: "dup"}); err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterScanner(fakeScanner{id: "dup"}); err == nil {
		t.Fatal("the same scanner id was registered twice")
	}
}

func TestCriticalityDefaultsToMedium(t *testing.T) {
	if got := (Target{}).Criticality(); got != "medium" {
		t.Fatalf("criticality = %q, want medium by default", got)
	}
	if got := (Target{Labels: map[string]string{LabelCriticality: "HIGH"}}).Criticality(); got != "high" {
		t.Fatalf("criticality = %q, want high", got)
	}
}
