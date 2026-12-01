// Package exec runs an external tool and maps its output into findings.
//
// This is how a scanner is added without writing Go, which matters a great
// deal for a project with one maintainer: the alternative is a binary plugin
// ABI, and Go's plugin package demands identical compiler and dependency
// versions between host and plugin while being effectively Linux-only. See
// docs/adr/0002-plugin-interfaces.md.
//
// # Trust
//
// A config file describes a command to run. That file is trusted input,
// exactly like a Makefile or a CI workflow: anyone who can edit it can run
// code as the user running this tool. It should be reviewed like code and not
// fetched from somewhere untrusted. The command is executed directly, never
// through a shell, so values interpolated into arguments cannot inject extra
// commands.
package exec

import (
	"fmt"
	"os"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"gopkg.in/yaml.v3"
)

// Format is the shape of the tool's output.
type Format string

const (
	// FormatSARIF is the OASIS standard most code scanners can emit. Preferred
	// where the tool supports it: no per-tool field mapping is needed.
	FormatSARIF Format = "sarif"
	// FormatJSON is an arbitrary JSON document described by Mapping.
	FormatJSON Format = "json"
)

// Mapping locates fields in an arbitrary JSON document. Paths are dotted, and
// resolve against each element of the result array.
type Mapping struct {
	// Results is the dotted path to the array of results. Empty means the
	// document is itself an array.
	Results string `yaml:"results"`

	RuleID   string `yaml:"rule_id"`
	Title    string `yaml:"title"`
	Severity string `yaml:"severity"`
	Fix      string `yaml:"fix"`

	// File and Line locate the finding. Line is used in evidence only: it is
	// deliberately excluded from identity, so that reformatting a file does
	// not look like a new finding.
	File string `yaml:"file"`
	Line string `yaml:"line"`

	// Match is the excerpt used as evidence.
	Match string `yaml:"match"`
	// Secret holds the credential itself, for secret scanners. Its value is
	// hashed on arrival and never stored or emitted.
	Secret string `yaml:"secret"`

	// Ecosystem and Package identify a dependency finding.
	Ecosystem string `yaml:"ecosystem"`
	Package   string `yaml:"package"`

	// Resource is the address of a declared resource, for IaC findings.
	Resource string `yaml:"resource"`
	// Symbol is the enclosing function or class, for code findings. It keeps
	// identity stable when lines move.
	Symbol string `yaml:"symbol"`
	// URL and Param locate a web finding.
	URL   string `yaml:"url"`
	Param string `yaml:"param"`
}

// Config describes one external scanner.
type Config struct {
	ID      string   `yaml:"id"`
	Command string   `yaml:"command"`
	Args    []string `yaml:"args"`
	// Dir is the working directory, templated like the arguments.
	//
	// Not every tool takes its target as a flag. Go's own tooling works from
	// the directory it is run in, and without this a scan of a configured
	// repository would quietly analyse whatever happened to be the current
	// directory instead.
	Dir string `yaml:"dir"`

	Format Format `yaml:"format"`

	// TitleFrom picks which SARIF field becomes the title: "message" (the
	// default) or "rule".
	//
	// Tools disagree about what belongs where. Semgrep's result message is
	// the finding; govulncheck's is an explanation of reachability, and the
	// vulnerability's name lives on the rule. Whichever is not the title
	// becomes part of the evidence, so nothing is lost either way.
	TitleFrom string `yaml:"title_from"`

	// HelpAs says what the SARIF help field means for this tool: "fix" (the
	// default) or "description".
	//
	// SARIF calls it help text, not remediation. Semgrep puts the fix there;
	// govulncheck puts a description of the vulnerability. Presenting the
	// second under a "Fix:" heading tells an operator to do something that
	// the text does not say.
	HelpAs  string        `yaml:"help_as"`
	Mapping Mapping       `yaml:"mapping"`
	Class   finding.Class `yaml:"class"`

	Kinds    []plugin.TargetKind `yaml:"kinds"`
	Tier     plugin.Tier         `yaml:"tier"`
	NeedsNet bool                `yaml:"needs_net"`

	// SuccessExitCodes lists exit codes that mean the tool ran correctly.
	//
	// This matters more than it looks. Many scanners exit non-zero to signal
	// "I found something" — gitleaks exits 1 on a leak. Reading that as a
	// crashed scan would, under the lifecycle rules, refuse to mark anything
	// fixed and would fail the gate with exit code 2 for a successful run.
	// Defaults to [0] when unset.
	SuccessExitCodes []int `yaml:"success_exit_codes"`

	// Timeout bounds one invocation. Defaults to 5 minutes.
	Timeout time.Duration `yaml:"timeout"`
	// MaxOutputBytes caps what is read from the tool, so that a runaway or
	// hostile scanner cannot exhaust memory. Defaults to 64 MiB.
	MaxOutputBytes int64 `yaml:"max_output_bytes"`

	// Severity translates the tool's own severity words to ours. Keys are
	// compared case-insensitively.
	Severity map[string]finding.Severity `yaml:"severity"`
	// DefaultSeverity is used when the tool reports none, or an unrecognised
	// one. Defaults to medium: unknown is not the same as harmless.
	DefaultSeverity finding.Severity `yaml:"default_severity"`
}

const (
	defaultTimeout   = 5 * time.Minute
	defaultMaxOutput = 64 << 20
)

// Validate fills defaults and rejects a config that cannot work.
func (c *Config) Validate() error {
	if c.ID == "" {
		return fmt.Errorf("exec: id is required")
	}
	if c.Command == "" {
		return fmt.Errorf("exec: %s: command is required", c.ID)
	}
	switch c.Format {
	case FormatSARIF, FormatJSON:
	case "":
		return fmt.Errorf("exec: %s: format is required (sarif or json)", c.ID)
	default:
		return fmt.Errorf("exec: %s: unknown format %q", c.ID, c.Format)
	}
	if !c.Class.Valid() {
		return fmt.Errorf("exec: %s: unknown class %q", c.ID, c.Class)
	}
	if len(c.Kinds) == 0 {
		return fmt.Errorf("exec: %s: declares no target kinds, so it can never be selected", c.ID)
	}
	for _, k := range c.Kinds {
		if !k.Valid() {
			return fmt.Errorf("exec: %s: unknown target kind %q", c.ID, k)
		}
	}
	if c.Tier >= plugin.TierPostExploitation {
		return fmt.Errorf("exec: %s: tier %s is never permitted", c.ID, c.Tier)
	}
	if c.Format == FormatJSON && c.Mapping.RuleID == "" {
		return fmt.Errorf("exec: %s: json format needs mapping.rule_id", c.ID)
	}

	if len(c.SuccessExitCodes) == 0 {
		c.SuccessExitCodes = []int{0}
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}
	if c.MaxOutputBytes <= 0 {
		c.MaxOutputBytes = defaultMaxOutput
	}
	switch c.TitleFrom {
	case "", "message":
		c.TitleFrom = "message"
	case "rule":
	default:
		return fmt.Errorf("exec: %s: title_from: want \"message\" or \"rule\", got %q", c.ID, c.TitleFrom)
	}
	switch c.HelpAs {
	case "", "fix":
		c.HelpAs = "fix"
	case "description":
	default:
		return fmt.Errorf("exec: %s: help_as: want \"fix\" or \"description\", got %q", c.ID, c.HelpAs)
	}
	if c.DefaultSeverity == "" {
		c.DefaultSeverity = finding.SeverityMedium
	}
	if !c.DefaultSeverity.Valid() {
		return fmt.Errorf("exec: %s: unknown default_severity %q", c.ID, c.DefaultSeverity)
	}
	return nil
}

// LoadConfig reads one scanner definition from a YAML file.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("exec: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("exec: parsing %s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}
