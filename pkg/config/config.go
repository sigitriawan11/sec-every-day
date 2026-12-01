// Package config loads the project file that says what to scan and how
// strictly to judge it.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/baseline"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/halt"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/schedule"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
	"github.com/sigitriawan11/sec-every-day/pkg/server"
	"gopkg.in/yaml.v3"
)

// Version is the project file format.
const Version = 1

// DefaultPath is looked for when none is given.
const DefaultPath = "secday.yaml"

// Target describes one thing to scan.
type Target struct {
	ID       string            `yaml:"id"`
	Kind     plugin.TargetKind `yaml:"kind"`
	Ref      string            `yaml:"ref"`
	Labels   map[string]string `yaml:"labels"`
	Internet bool              `yaml:"internet"`
}

// Gate is the policy applied to the result.
type Gate struct {
	FailOn      finding.Severity `yaml:"fail_on"`
	MinPriority int              `yaml:"min_priority"`
	// FailOnStale treats a target that has stopped reporting as a reason to
	// fail, alongside a scan that did not complete. Off by default on the
	// CLI, where the state file often does not survive between runs.
	FailOnStale bool `yaml:"fail_on_stale"`
	// RequireScansSucceeded defaults to true and is a pointer so that an
	// explicit `false` can be told apart from an omitted field. Turning this
	// off lets a build pass because a check did not run, so it must be a
	// deliberate act rather than a default anyone inherits.
	RequireScansSucceeded *bool `yaml:"require_scans_succeeded"`
}

// Notifier describes one delivery sink.
//
// Token is a secret.Ref, so a literal credential in this file fails to load
// rather than being accepted and later committed. See ADR-0003: this tool
// reports committed credentials as findings, and cannot coherently recommend
// what it reports.
type Notifier struct {
	ID      string     `yaml:"id"`
	Type    string     `yaml:"type"`
	Token   secret.Ref `yaml:"token"`
	Enabled *bool      `yaml:"enabled"`

	// ChatID and ThreadID address the default destination. ThreadID targets a
	// topic inside a forum group.
	ChatID   string `yaml:"chat_id"`
	ThreadID string `yaml:"thread_id"`
	// Routes send events at or above a severity somewhere else.
	Routes []Route `yaml:"routes"`

	// APIBase points at a self-hosted Bot API server instead of the public
	// one. Telegram supports running your own, which some operators prefer
	// for data-residency reasons; it is also what the test suite uses.
	APIBase string `yaml:"api_base"`
}

// Route directs events at or above a severity to a particular destination.
//
// It is declared here rather than imported from a notifier package so that
// configuration does not depend on any one delivery implementation.
type Route struct {
	MinSeverity finding.Severity `yaml:"min_severity"`
	ChatID      string           `yaml:"chat_id"`
	ThreadID    string           `yaml:"thread_id"`
}

// Active reports whether the notifier should be used. Omitting the field means
// enabled: configuring a sink and having it stay silent by default is the kind
// of surprise this system cannot afford.
func (n Notifier) Active() bool { return n.Enabled == nil || *n.Enabled }

// Enrich configures the exploitation-context feeds.
//
// Both are downloaded whole and matched locally. The per-CVE lookup APIs these
// services offer would be smaller and simpler, and would tell a third party
// exactly which vulnerabilities you have.
type Enrich struct {
	// Enabled defaults to true. A pointer so an explicit false is
	// distinguishable from an omitted field.
	Enabled *bool `yaml:"enabled"`
	// Offline uses the cache only and never reaches the network, for
	// air-gapped runners.
	Offline bool `yaml:"offline"`
	// CacheDir holds the downloaded feeds. Relative to the config file.
	CacheDir string `yaml:"cache_dir"`
	// TTL is how long a cached feed stays current. Both feeds publish daily.
	TTL time.Duration `yaml:"ttl"`
	// KEVURL and EPSSURL override the published endpoints, for a mirror or an
	// internal copy.
	KEVURL  string `yaml:"kev_url"`
	EPSSURL string `yaml:"epss_url"`
}

// Active reports whether enrichment should run.
func (e Enrich) Active() bool { return e.Enabled == nil || *e.Enabled }

// Config is the whole project file.
type Config struct {
	Version int `yaml:"version"`

	Targets  []Target `yaml:"targets"`
	Scanners []string `yaml:"scanners"` // paths to scanner configs

	Notifiers []Notifier `yaml:"notifiers"`

	// Server and Schedule are only read by `secday serve`.
	Server   server.Config     `yaml:"server"`
	Schedule schedule.Schedule `yaml:"schedule"`

	Enrich   Enrich `yaml:"enrich"`
	Gate     Gate   `yaml:"gate"`
	Baseline string `yaml:"baseline"`

	// Store holds findings, history, target state, snapshots and the audit
	// trail. The CLI and the server open the same file. See ADR-0004.
	Store string `yaml:"store"`
	// Halt is the kill switch file. It defaults to HALT beside the store, so
	// `touch .secday/HALT` is the gesture whatever else is configured.
	Halt string `yaml:"halt"`
	// State and Snapshots are the JSON files earlier versions used. They are
	// now only an import source: a store with no rows picks them up on first
	// open, and the files are left where they are afterwards.
	State     string `yaml:"state"`
	Snapshots string `yaml:"snapshots"`
	// StaleAfter is how long a target may go without a successful scan before
	// it is reported. Zero disables the check.
	//
	// Silencing the monitor is the cheapest way to silence the monitoring, so
	// absence is itself a signal — but only where the state file survives
	// between runs.
	StaleAfter time.Duration `yaml:"stale_after"`
	Waivers    string        `yaml:"waivers"`

	// MaxTier caps scanner intrusiveness for the whole run. It defaults to 0
	// (passive): anything that probes a live system must be switched on
	// deliberately, never inherited from a default.
	MaxTier plugin.Tier `yaml:"max_tier"`

	// dir is the directory the file was loaded from; relative paths inside it
	// resolve against this rather than the process working directory, so the
	// same config behaves the same wherever it is run from.
	dir string
}

// Dir returns the directory the config was loaded from.
func (c Config) Dir() string { return c.dir }

// Resolve turns a path from the config into one relative to the config file.
func (c Config) Resolve(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.dir, p)
}

// pathRefKinds are the target kinds whose Ref is a filesystem path, and so
// resolves against the config file.
//
// The others address something on a network — a hostname, a URL, an image
// reference — and resolving those as paths turns "example.com" into a
// directory under wherever the config happens to live.
var pathRefKinds = map[plugin.TargetKind]bool{
	plugin.TargetRepo:     true,
	plugin.TargetManifest: true,
}

// PluginTargets converts the configured targets to the plugin form.
func (c Config) PluginTargets() []plugin.Target {
	out := make([]plugin.Target, 0, len(c.Targets))
	for _, t := range c.Targets {
		ref := t.Ref
		if pathRefKinds[t.Kind] {
			ref = c.Resolve(ref)
		}
		out = append(out, plugin.Target{
			ID:       t.ID,
			Kind:     t.Kind,
			Ref:      ref,
			Labels:   t.Labels,
			Internet: t.Internet,
		})
	}
	return out
}

// Policy converts the gate section to a baseline.Policy.
func (c Config) Policy() baseline.Policy {
	p := baseline.DefaultPolicy()
	if c.Gate.FailOn != "" {
		p.FailOn = c.Gate.FailOn
	}
	p.MinPriority = c.Gate.MinPriority
	if c.Gate.RequireScansSucceeded != nil {
		p.RequireScansSucceeded = *c.Gate.RequireScansSucceeded
	}
	return p
}

// Validate fills defaults and rejects a config that cannot run.
func (c *Config) Validate() error {
	if c.Version != Version {
		return fmt.Errorf("config: format v%d, this build reads v%d", c.Version, Version)
	}
	if len(c.Targets) == 0 {
		return fmt.Errorf("config: no targets")
	}
	if len(c.Scanners) == 0 {
		return fmt.Errorf("config: no scanners")
	}

	seen := map[string]bool{}
	for i, t := range c.Targets {
		if strings.TrimSpace(t.ID) == "" {
			return fmt.Errorf("config: targets[%d]: id is required", i)
		}
		if seen[t.ID] {
			// Duplicate ids would merge two different assets into one
			// identity, silently hiding findings on the second.
			return fmt.Errorf("config: duplicate target id %q", t.ID)
		}
		seen[t.ID] = true
		if !t.Kind.Valid() {
			return fmt.Errorf("config: targets[%d] (%s): unknown kind %q", i, t.ID, t.Kind)
		}
		if strings.TrimSpace(t.Ref) == "" {
			return fmt.Errorf("config: targets[%d] (%s): ref is required", i, t.ID)
		}
	}

	seenNotifier := map[string]bool{}
	for i, n := range c.Notifiers {
		if strings.TrimSpace(n.ID) == "" {
			return fmt.Errorf("config: notifiers[%d]: id is required", i)
		}
		if seenNotifier[n.ID] {
			return fmt.Errorf("config: duplicate notifier id %q", n.ID)
		}
		seenNotifier[n.ID] = true
		if strings.TrimSpace(n.Type) == "" {
			return fmt.Errorf("config: notifiers[%d] (%s): type is required", i, n.ID)
		}
		for j, r := range n.Routes {
			if r.MinSeverity != "" && !r.MinSeverity.Valid() {
				return fmt.Errorf("config: notifiers[%d] (%s): routes[%d]: unknown severity %q",
					i, n.ID, j, r.MinSeverity)
			}
			if r.ChatID == "" {
				return fmt.Errorf("config: notifiers[%d] (%s): routes[%d]: chat_id is required",
					i, n.ID, j)
			}
		}
	}

	if c.Gate.FailOn != "" && !c.Gate.FailOn.Valid() {
		return fmt.Errorf("config: gate.fail_on: unknown severity %q", c.Gate.FailOn)
	}
	if c.MaxTier >= plugin.TierPostExploitation {
		return fmt.Errorf("config: max_tier %s is never permitted", c.MaxTier)
	}
	if c.Baseline == "" {
		c.Baseline = ".secday/baseline.json"
	}
	if c.Waivers == "" {
		c.Waivers = ".secday/waivers.yaml"
	}
	if c.Enrich.CacheDir == "" {
		c.Enrich.CacheDir = ".secday/cache"
	}
	if c.State == "" {
		c.State = ".secday/state.json"
	}
	if c.Snapshots == "" {
		c.Snapshots = ".secday/snapshots.json"
	}
	if c.Store == "" {
		c.Store = ".secday/secday.db"
	}
	if c.Halt == "" {
		c.Halt = halt.Path(filepath.Dir(c.Store))
	}
	if c.Server.Listen == "" {
		c.Server.Listen = server.DefaultListen
	}
	if err := c.Schedule.Validate(); err != nil {
		return err
	}
	return nil
}

// Load reads and validates a project file.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("config: parsing %s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	c.dir = filepath.Dir(abs)
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}
