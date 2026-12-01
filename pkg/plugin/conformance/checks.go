package conformance

import (
	"context"
	"fmt"
	"strings"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// The checks below are pure functions so that the conformance suite can itself
// be tested. A suite that has never been shown to fail is not evidence of
// anything.

// Collect runs one scan and gathers everything emitted.
func Collect(ctx context.Context, s plugin.Scanner, t plugin.Target) ([]finding.Raw, error) {
	var out []finding.Raw
	err := s.Scan(ctx, t, func(r finding.Raw) error {
		out = append(out, r)
		return nil
	})
	return out, err
}

// CheckNoSecretMaterial reports any emitted field containing a known canary
// secret. The store built by this tool is already a map of its users'
// weaknesses; it must not also be a credential store.
func CheckNoSecretMaterial(scannerID string, rs []finding.Raw) []error {
	var errs []error
	for i, r := range rs {
		fields := map[string]string{
			"title":     r.Title,
			"fix":       r.Fix,
			"evidence":  r.Evidence.Content,
			"locator":   r.Identity.Locator,
			"qualifier": r.Identity.Qualifier,
		}
		for name, v := range fields {
			for _, canary := range canaries {
				if strings.Contains(v, canary) {
					errs = append(errs, fmt.Errorf(
						"scanner %q leaked raw secret material in finding[%d].%s", scannerID, i, name))
				}
			}
		}
	}
	return errs
}

// CheckIdentityStability compares two runs over identical input.
//
// If identity moves between runs, the baseline diff in CI reports phantom new
// findings, somebody disables the gate, and the tool stops mattering.
func CheckIdentityStability(a, b []finding.Raw) error {
	if len(a) != len(b) {
		return fmt.Errorf("two runs over identical input produced %d and %d findings", len(a), len(b))
	}
	for i := range a {
		x, y := a[i].Identity.Fingerprint(), b[i].Identity.Fingerprint()
		if x != y {
			return fmt.Errorf("fingerprint changed between identical runs: %s then %s", x, y)
		}
	}
	return nil
}

// CheckDeclaredClasses reports findings whose class the scanner never declared,
// which the core cannot route or filter correctly.
func CheckDeclaredClasses(meta plugin.ScannerMeta, rs []finding.Raw) []error {
	declared := map[finding.Class]bool{}
	for _, c := range meta.Classes {
		declared[c] = true
	}
	var errs []error
	for i, r := range rs {
		if !declared[r.Identity.Class] {
			errs = append(errs, fmt.Errorf(
				"finding[%d] has class %q, which %q does not declare", i, r.Identity.Class, meta.ID))
		}
	}
	return errs
}
