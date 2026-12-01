package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "secday.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const minimal = `
version: 1
targets:
  - id: repo:api
    kind: repo
    ref: .
scanners:
  - scanners/gitleaks.yaml
`

func TestLoadMinimal(t *testing.T) {
	c, err := Load(writeConfig(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Baseline == "" || c.Waivers == "" {
		t.Fatal("baseline and waiver paths were left unset")
	}
	// Passive unless someone says otherwise.
	if c.MaxTier != plugin.TierPassive {
		t.Fatalf("max_tier = %s, want passive by default", c.MaxTier)
	}
}

// The same config must behave the same wherever it is run from.
func TestRelativePathsResolveAgainstTheConfigFile(t *testing.T) {
	p := writeConfig(t, minimal)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(filepath.Dir(p), "scanners/gitleaks.yaml")
	if got := c.Resolve("scanners/gitleaks.yaml"); got != want {
		t.Fatalf("resolved to %q, want %q", got, want)
	}
	if got := c.Resolve("/etc/secday/x.yaml"); got != "/etc/secday/x.yaml" {
		t.Fatalf("an absolute path was rewritten to %q", got)
	}
	if got := c.PluginTargets()[0].Ref; got != filepath.Dir(p) {
		t.Fatalf("target ref resolved to %q", got)
	}
}

func TestPolicyDefaults(t *testing.T) {
	c, err := Load(writeConfig(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Policy()
	if p.FailOn != finding.SeverityHigh {
		t.Fatalf("fail_on = %q, want high by default", p.FailOn)
	}
	// A build must not go green because a check did not run.
	if !p.RequireScansSucceeded {
		t.Fatal("require_scans_succeeded defaulted to false")
	}
}

// Turning this off lets a build pass because a check did not run, so it has to
// be a deliberate act rather than something a typo can achieve.
func TestRequireScansSucceededCanBeTurnedOffExplicitly(t *testing.T) {
	c, err := Load(writeConfig(t, minimal+`
gate:
  require_scans_succeeded: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy().RequireScansSucceeded {
		t.Fatal("an explicit false was ignored")
	}
}

func TestValidation(t *testing.T) {
	cases := map[string]string{
		"wrong version":       "version: 99\ntargets:\n  - {id: a, kind: repo, ref: .}\nscanners: [x.yaml]\n",
		"no targets":          "version: 1\nscanners: [x.yaml]\n",
		"no scanners":         "version: 1\ntargets:\n  - {id: a, kind: repo, ref: .}\n",
		"no target id":        "version: 1\ntargets:\n  - {kind: repo, ref: .}\nscanners: [x.yaml]\n",
		"no target ref":       "version: 1\ntargets:\n  - {id: a, kind: repo}\nscanners: [x.yaml]\n",
		"unknown kind":        "version: 1\ntargets:\n  - {id: a, kind: toaster, ref: .}\nscanners: [x.yaml]\n",
		"unknown fail_on":     "version: 1\ntargets:\n  - {id: a, kind: repo, ref: .}\nscanners: [x.yaml]\ngate:\n  fail_on: catastrophic\n",
		"tier 3":              "version: 1\ntargets:\n  - {id: a, kind: repo, ref: .}\nscanners: [x.yaml]\nmax_tier: 3\n",
		"duplicate target id": "version: 1\ntargets:\n  - {id: a, kind: repo, ref: .}\n  - {id: a, kind: host, ref: h}\nscanners: [x.yaml]\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, body)); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}
