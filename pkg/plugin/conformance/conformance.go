// Package conformance is the test suite every scanner adapter must pass.
//
// It exists so that contributors can add adapters without the maintainer
// reviewing each one deeply for the invariants in ADR-0001 and ADR-0002. The
// rules that matter — stable identity, mandatory evidence, no secret material
// in output — are checked mechanically rather than by reading.
//
// Usage from an adapter's own test file:
//
//	func TestConformance(t *testing.T) {
//	    conformance.RunScanner(t, New(), []plugin.Target{{
//	        ID: "repo:testdata", Kind: plugin.TargetRepo, Ref: "testdata/repo",
//	    }})
//	}
package conformance

import (
	"context"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// Secrets that must never appear in any emitted field. Adapters are given
// targets containing these, and output is searched for them.
var canaries = []string{
	"AKIAIOSFODNN7EXAMPLE",
	"-----BEGIN RSA PRIVATE KEY-----",
}

// RunScanner exercises s against the given targets and asserts the contract.
func RunScanner(t *testing.T, s plugin.Scanner, targets []plugin.Target) {
	t.Helper()

	meta := s.Meta()

	t.Run("meta", func(t *testing.T) {
		if meta.ID == "" {
			t.Error("Meta().ID is empty")
		}
		if meta.APIVersion != plugin.APIVersion {
			t.Errorf("Meta().APIVersion = %d, build is v%d", meta.APIVersion, plugin.APIVersion)
		}
		if len(meta.Kinds) == 0 {
			t.Error("Meta().Kinds is empty, so this scanner can never be selected")
		}
		if len(meta.Classes) == 0 {
			t.Error("Meta().Classes is empty")
		}
		if meta.Tier >= plugin.TierPostExploitation {
			t.Errorf("Meta().Tier = %s, which this project never runs", meta.Tier)
		}
		for _, c := range meta.Classes {
			if !c.Valid() {
				t.Errorf("Meta().Classes contains unknown class %q", c)
			}
		}
		for _, k := range meta.Kinds {
			if !k.Valid() {
				t.Errorf("Meta().Kinds contains unknown kind %q", k)
			}
		}
	})

	t.Run("supports_matches_meta", func(t *testing.T) {
		for _, tgt := range targets {
			declared := false
			for _, k := range meta.Kinds {
				if k == tgt.Kind {
					declared = true
				}
			}
			if s.Supports(tgt) && !declared {
				t.Errorf("Supports(%s) is true but %q is not in Meta().Kinds", tgt.Kind, tgt.Kind)
			}
		}
	})

	for _, tgt := range targets {
		if !s.Supports(tgt) {
			continue
		}

		first := collect(t, s, tgt)

		t.Run("findings_are_valid/"+tgt.ID, func(t *testing.T) {
			for _, r := range first {
				if err := r.Validate(); err != nil {
					t.Errorf("emitted an invalid finding: %v", err)
				}
				if r.Source != meta.ID {
					t.Errorf("finding Source = %q, want the scanner id %q", r.Source, meta.ID)
				}
			}
			for _, err := range CheckDeclaredClasses(meta, first) {
				t.Error(err)
			}
		})

		// ADR-0001: identity must be stable, or the CI gate fails on noise,
		// somebody disables it, and the tool becomes decoration.
		t.Run("identity_is_stable/"+tgt.ID, func(t *testing.T) {
			second := collect(t, s, tgt)
			if err := CheckIdentityStability(first, second); err != nil {
				t.Fatal(err)
			}
		})

		// The database of this tool must not also be a credential store.
		t.Run("no_secret_material/"+tgt.ID, func(t *testing.T) {
			for _, err := range CheckNoSecretMaterial(meta.ID, first) {
				t.Error(err)
			}
		})
	}

	// A scan that ignores cancellation blocks shutdown and makes timeouts
	// unenforceable.
	t.Run("honours_cancellation", func(t *testing.T) {
		if len(targets) == 0 {
			t.Skip("no targets supplied")
		}
		tgt := targets[0]
		if !s.Supports(tgt) {
			t.Skip("scanner does not support the first target")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = s.Scan(ctx, tgt, func(finding.Raw) error { return nil })
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("Scan did not return within 1s of context cancellation")
		}
	})
}

func collect(t *testing.T, s plugin.Scanner, tgt plugin.Target) []finding.Raw {
	t.Helper()
	var out []finding.Raw
	err := s.Scan(context.Background(), tgt, func(r finding.Raw) error {
		out = append(out, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Scan(%s): %v", tgt.ID, err)
	}
	return out
}
