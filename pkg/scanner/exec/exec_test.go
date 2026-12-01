package exec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin/conformance"
)

// Tests drive the adapter with `cat` and `sh` rather than real scanners, so
// the suite has no external dependencies and runs identically in CI.

func gitleaksConfig() Config {
	return Config{
		ID:      "gitleaks",
		Command: "cat",
		Args:    []string{"testdata/gitleaks.json"},
		Format:  FormatJSON,
		Class:   finding.ClassSecret,
		Kinds:   []plugin.TargetKind{plugin.TargetRepo},
		Tier:    plugin.TierPassive,
		// gitleaks exits 1 when it finds something. That is a successful scan.
		SuccessExitCodes: []int{0, 1},
		DefaultSeverity:  finding.SeverityHigh,
		Mapping: Mapping{
			RuleID: "RuleID",
			Title:  "Description",
			File:   "File",
			Line:   "StartLine",
			Match:  "Match",
			Secret: "Secret",
		},
	}
}

func repoTarget() plugin.Target {
	return plugin.Target{ID: "repo:api", Kind: plugin.TargetRepo, Ref: "."}
}

func scan(t *testing.T, cfg Config, tgt plugin.Target) []finding.Raw {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	out, err := conformance.Collect(context.Background(), s, tgt)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return out
}

func TestJSONMappingProducesFindings(t *testing.T) {
	got := scan(t, gitleaksConfig(), repoTarget())
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	if got[0].Identity.Class != finding.ClassSecret {
		t.Fatalf("class = %q", got[0].Identity.Class)
	}
	if got[0].Title != "AWS Access Key" {
		t.Fatalf("title = %q", got[0].Title)
	}
	if got[0].Source != "gitleaks" {
		t.Fatalf("source = %q", got[0].Source)
	}
	for _, r := range got {
		if err := r.Validate(); err != nil {
			t.Errorf("invalid finding: %v", err)
		}
	}
}

// The adapter receives the raw credential from the tool. It must not pass it
// on: the store this builds is already a map of its users' weaknesses and must
// not also be a credential store.
func TestRawSecretNeverLeavesTheAdapter(t *testing.T) {
	got := scan(t, gitleaksConfig(), repoTarget())
	if errs := conformance.CheckNoSecretMaterial("gitleaks", got); len(errs) != 0 {
		t.Fatalf("the adapter passed a raw secret through: %v", errs)
	}
	// And the evidence must still be useful to a human.
	if !strings.Contains(got[0].Evidence.Content, "config/app.yaml:12") {
		t.Fatalf("evidence lost the location: %q", got[0].Evidence.Content)
	}
	if !strings.Contains(got[0].Evidence.Content, "sha256:") {
		t.Fatalf("evidence has no recognisable fingerprint of the secret: %q", got[0].Evidence.Content)
	}
}

// A line number rendered as "12.0" reads as a bug to anyone looking at output.
func TestJSONNumbersRenderAsIntegers(t *testing.T) {
	got := scan(t, gitleaksConfig(), repoTarget())
	if strings.Contains(got[0].Evidence.Content, "12.0") {
		t.Fatalf("line number rendered as a float: %q", got[0].Evidence.Content)
	}
}

func TestSARIFParsing(t *testing.T) {
	cfg := Config{
		ID: "semgrep", Command: "cat", Args: []string{"testdata/semgrep.sarif"},
		Format: FormatSARIF, Class: finding.ClassCode,
		Kinds: []plugin.TargetKind{plugin.TargetRepo}, Tier: plugin.TierPassive,
	}
	got := scan(t, cfg, repoTarget())

	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	if got[0].Severity != finding.SeverityHigh {
		t.Fatalf("sarif level error mapped to %q, want high", got[0].Severity)
	}
	if got[1].Severity != finding.SeverityLow {
		t.Fatalf("sarif level note mapped to %q, want low", got[1].Severity)
	}
	// Remediation lives on the rule, not the result.
	if !strings.Contains(got[0].Fix, "parameterised") {
		t.Fatalf("rule help was not carried into the fix: %q", got[0].Fix)
	}
	// The SARIF logical location must reach identity, or two findings of the
	// same rule in one file would merge.
	if got[0].Identity.Qualifier != "store.UserByID" {
		t.Fatalf("symbol = %q, want the SARIF logical location", got[0].Identity.Qualifier)
	}
	if got[0].Identity.Fingerprint() == got[1].Identity.Fingerprint() {
		t.Fatal("two different rules in one file produced one fingerprint")
	}
}

// SARIF's most severe level is "error"; a tool that means critical must be
// able to say so without being silently demoted.
func TestSARIFSeverityCanBeOverridden(t *testing.T) {
	cfg := Config{
		ID: "semgrep", Command: "cat", Args: []string{"testdata/semgrep.sarif"},
		Format: FormatSARIF, Class: finding.ClassCode,
		Kinds: []plugin.TargetKind{plugin.TargetRepo}, Tier: plugin.TierPassive,
		Severity: map[string]finding.Severity{"error": finding.SeverityCritical},
	}
	got := scan(t, cfg, repoTarget())
	if got[0].Severity != finding.SeverityCritical {
		t.Fatalf("severity = %q, want the configured override", got[0].Severity)
	}
}

// Reading "I found something" as "I crashed" would turn every successful scan
// of a dirty repository into a reported outage.
func TestNonZeroExitCanMeanSuccess(t *testing.T) {
	cfg := gitleaksConfig()
	cfg.Command = "sh"
	cfg.Args = []string{"-c", "cat testdata/gitleaks.json; exit 1"}

	got := scan(t, cfg, repoTarget())
	if len(got) != 2 {
		t.Fatalf("got %d findings from a tool that exited 1 by design", len(got))
	}
}

func TestUnexpectedExitCodeIsAFailure(t *testing.T) {
	cfg := gitleaksConfig()
	cfg.Command = "sh"
	cfg.Args = []string{"-c", "echo 'config file not found' >&2; exit 3"}

	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = conformance.Collect(context.Background(), s, repoTarget())
	if err == nil {
		t.Fatal("exit code 3 was treated as success")
	}
	if !strings.Contains(err.Error(), "config file not found") {
		t.Fatalf("stderr was not surfaced, so the operator cannot tell why: %v", err)
	}
}

func TestTimeoutIsEnforced(t *testing.T) {
	cfg := gitleaksConfig()
	cfg.Command = "sleep"
	cfg.Args = []string{"10"}
	cfg.Timeout = 150 * time.Millisecond

	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = conformance.Collect(context.Background(), s, repoTarget())
	if err == nil {
		t.Fatal("a hung tool was treated as a successful scan")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took %s to take effect", elapsed)
	}
}

// A tool that found nothing and printed nothing ran successfully.
func TestEmptyOutputIsNotAParseError(t *testing.T) {
	for _, format := range []Format{FormatJSON, FormatSARIF} {
		cfg := gitleaksConfig()
		cfg.Format = format
		cfg.Command = "true"
		cfg.Args = nil

		got := scan(t, cfg, repoTarget())
		if len(got) != 0 {
			t.Fatalf("%s: got %d findings from empty output", format, len(got))
		}
	}
}

func TestArgumentsAreTemplatedFromTheTarget(t *testing.T) {
	cfg := gitleaksConfig()
	cfg.Command = "echo"
	cfg.Args = []string{"{{.Ref}}"}
	cfg.Format = FormatJSON

	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// echo prints the ref, which is not valid JSON — so a parse error here
	// proves the template was expanded and passed through.
	_, err = conformance.Collect(context.Background(),
		s, plugin.Target{ID: "repo:x", Kind: plugin.TargetRepo, Ref: "/srv/app"})
	if err == nil || !strings.Contains(err.Error(), "parsing json") {
		t.Fatalf("expected the templated ref to reach the command: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	cases := map[string]func(*Config){
		"no id":               func(c *Config) { c.ID = "" },
		"no command":          func(c *Config) { c.Command = "" },
		"no format":           func(c *Config) { c.Format = "" },
		"unknown format":      func(c *Config) { c.Format = "xml" },
		"unknown class":       func(c *Config) { c.Class = "nonsense" },
		"no kinds":            func(c *Config) { c.Kinds = nil },
		"post-exploitation":   func(c *Config) { c.Tier = plugin.TierPostExploitation },
		"json without rule":   func(c *Config) { c.Mapping.RuleID = "" },
		"unknown default sev": func(c *Config) { c.DefaultSeverity = "catastrophic" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := gitleaksConfig()
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}

func TestDefaultsAreFilled(t *testing.T) {
	cfg := gitleaksConfig()
	cfg.SuccessExitCodes = nil
	cfg.Timeout = 0
	cfg.MaxOutputBytes = 0
	cfg.DefaultSeverity = ""

	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(cfg.SuccessExitCodes) != 1 || cfg.SuccessExitCodes[0] != 0 {
		t.Fatalf("success exit codes = %v, want [0]", cfg.SuccessExitCodes)
	}
	if cfg.Timeout != defaultTimeout || cfg.MaxOutputBytes != defaultMaxOutput {
		t.Fatal("timeout or output cap left unset")
	}
	// Unknown is not the same as harmless.
	if cfg.DefaultSeverity != finding.SeverityMedium {
		t.Fatalf("default severity = %q, want medium", cfg.DefaultSeverity)
	}
}

// The adapter is itself a plugin.Scanner and must satisfy the same contract we
// ask of every contributed one.
func TestConformance(t *testing.T) {
	s, err := New(gitleaksConfig())
	if err != nil {
		t.Fatal(err)
	}
	conformance.RunScanner(t, s, []plugin.Target{repoTarget()})
}

func TestSecretFindingsGroupByTheToolRule(t *testing.T) {
	got := scan(t, gitleaksConfig(), repoTarget())
	if len(got) != 2 {
		t.Fatalf("got %d findings", len(got))
	}
	if got[0].GroupKey == got[1].GroupKey {
		t.Fatalf("two secret rules share group key %q", got[0].GroupKey)
	}
	if got[0].GroupKey != "aws-access-token" {
		t.Fatalf("group key = %q, want the tool rule", got[0].GroupKey)
	}
	if got[0].Identity.RuleID != "secret" {
		t.Fatalf("secret identity rule = %q, want the constant", got[0].Identity.RuleID)
	}
}

// Not every tool takes its target as a flag; Go's own tooling works from the
// directory it is run in.
func TestWorkingDirectoryIsTemplatedFromTheTarget(t *testing.T) {
	cfg := gitleaksConfig()
	cfg.Command = "cat"
	cfg.Args = []string{"gitleaks.json"} // relative: only resolvable from the right directory
	cfg.Dir = "{{.Ref}}/testdata"

	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := conformance.Collect(context.Background(), s,
		plugin.Target{ID: "repo:api", Kind: plugin.TargetRepo, Ref: "."})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings; the working directory was not applied", len(got))
	}
}

// Tools disagree about what belongs where. Semgrep's result message is the
// finding; govulncheck's explains reachability while the vulnerability's name
// lives on the rule.
func TestTitleFromRuleKeepsBothTexts(t *testing.T) {
	base := Config{
		ID: "semgrep", Command: "cat", Args: []string{"testdata/semgrep.sarif"},
		Format: FormatSARIF, Class: finding.ClassCode,
		Kinds: []plugin.TargetKind{plugin.TargetRepo}, Tier: plugin.TierPassive,
	}

	fromMessage := scan(t, base, repoTarget())
	if fromMessage[0].Title != "User input concatenated into a SQL query" {
		t.Fatalf("default title = %q, want the result message", fromMessage[0].Title)
	}

	base.TitleFrom = "rule"
	fromRule := scan(t, base, repoTarget())
	if fromRule[0].Title != "Possible SQL injection" {
		t.Fatalf("title = %q, want the rule description", fromRule[0].Title)
	}
	// Nothing is discarded: the message moves into the evidence.
	if !strings.Contains(fromRule[0].Evidence.Content, "concatenated into a SQL query") {
		t.Fatalf("the message was lost: %q", fromRule[0].Evidence.Content)
	}
}

// SARIF calls it help text, not remediation. Presenting a description under a
// "Fix:" heading tells an operator to do something the text does not say.
func TestHelpAsDescriptionDoesNotBecomeAFix(t *testing.T) {
	base := Config{
		ID: "semgrep", Command: "cat", Args: []string{"testdata/semgrep.sarif"},
		Format: FormatSARIF, Class: finding.ClassCode,
		Kinds: []plugin.TargetKind{plugin.TargetRepo}, Tier: plugin.TierPassive,
	}

	asFix := scan(t, base, repoTarget())
	if !strings.Contains(asFix[0].Fix, "parameterised") {
		t.Fatalf("default should treat help as a fix: %q", asFix[0].Fix)
	}

	base.HelpAs = "description"
	asDesc := scan(t, base, repoTarget())
	if asDesc[0].Fix != "" {
		t.Fatalf("help was still presented as a fix: %q", asDesc[0].Fix)
	}
	if !strings.Contains(asDesc[0].Evidence.Content, "parameterised") {
		t.Fatalf("the help text was discarded rather than moved: %q", asDesc[0].Evidence.Content)
	}
}

func TestSARIFOptionsAreValidated(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"title_from": func(c *Config) { c.TitleFrom = "nonsense" },
		"help_as":    func(c *Config) { c.HelpAs = "nonsense" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := gitleaksConfig()
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("an unknown %s was accepted", name)
			}
		})
	}
}
