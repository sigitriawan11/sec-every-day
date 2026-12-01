package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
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

// The rule from ADR-0003, enforced by the real loader rather than by
// documentation: a credential is referred to, never written here.
func TestLiteralCredentialInTheProjectFileIsRefused(t *testing.T) {
	_, err := Load(writeConfig(t, minimal+`
notifiers:
  - id: telegram
    type: telegram
    token: 1234567890:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw
`))
	if err == nil {
		t.Fatal("a literal bot token was accepted into the project file")
	}
	if !strings.Contains(err.Error(), "env:NAME") {
		t.Fatalf("the error does not say what to use instead: %v", err)
	}
	// Repeating it would complete the leak: config errors reach CI logs.
	if strings.Contains(err.Error(), "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw") {
		t.Fatalf("the error echoed the credential: %v", err)
	}
}

func TestCredentialReferencesLoad(t *testing.T) {
	c, err := Load(writeConfig(t, minimal+`
notifiers:
  - id: telegram
    type: telegram
    token: env:TELEGRAM_BOT_TOKEN
  - id: ops-webhook
    type: webhook
    token: file:/run/secrets/webhook
    enabled: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Notifiers) != 2 {
		t.Fatalf("got %d notifiers", len(c.Notifiers))
	}
	if c.Notifiers[0].Token.Scheme != secret.SchemeEnv || c.Notifiers[0].Token.Key != "TELEGRAM_BOT_TOKEN" {
		t.Fatalf("parsed %+v", c.Notifiers[0].Token)
	}
	// Omitting enabled means enabled: a sink that stays silent by default is
	// the kind of surprise this system cannot afford.
	if !c.Notifiers[0].Active() {
		t.Fatal("a notifier without an explicit enabled flag defaulted to off")
	}
	if c.Notifiers[1].Active() {
		t.Fatal("an explicit false was ignored")
	}
}

func TestNotifierValidation(t *testing.T) {
	cases := map[string]string{
		"no id":        "\nnotifiers:\n  - type: telegram\n",
		"no type":      "\nnotifiers:\n  - id: telegram\n",
		"duplicate id": "\nnotifiers:\n  - {id: tg, type: telegram}\n  - {id: tg, type: webhook}\n",
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, minimal+extra)); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}

// A hostname is not a path. Resolving one against the config directory turns
// "example.com" into a directory that does not exist.
func TestNetworkTargetRefsAreNotResolvedAsPaths(t *testing.T) {
	p := writeConfig(t, `
version: 1
targets:
  - {id: "repo:a", kind: repo, ref: "."}
  - {id: "site:a", kind: site, ref: "example.com:443"}
  - {id: "host:a", kind: host, ref: "web01.internal"}
  - {id: "image:a", kind: image, ref: "ghcr.io/org/api:v3"}
scanners: [x.yaml]
`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}

	byID := map[string]string{}
	for _, tg := range c.PluginTargets() {
		byID[tg.ID] = tg.Ref
	}

	if byID["repo:a"] != filepath.Dir(p) {
		t.Fatalf("a repo ref was not resolved: %q", byID["repo:a"])
	}
	for id, want := range map[string]string{
		"site:a":  "example.com:443",
		"host:a":  "web01.internal",
		"image:a": "ghcr.io/org/api:v3",
	} {
		if byID[id] != want {
			t.Errorf("%s ref = %q, want %q untouched", id, byID[id], want)
		}
	}
}
