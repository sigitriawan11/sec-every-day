package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/baseline"
	"github.com/sigitriawan11/sec-every-day/pkg/config"
	"github.com/sigitriawan11/sec-every-day/pkg/engine"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/report"
	execscan "github.com/sigitriawan11/sec-every-day/pkg/scanner/exec"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
)

const (
	exitUsage    = 64
	exitInternal = 70
)

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cfgPath     = fs.String("config", config.DefaultPath, "project config file")
		failOn      = fs.String("fail-on", "", "lowest severity that blocks (overrides the config)")
		format      = fs.String("format", "text", "output format: text or json")
		updateBase  = fs.Bool("update-baseline", false, "write the scan result as the new baseline")
		noBaseline  = fs.Bool("no-baseline", false, "ignore the baseline and treat every finding as new")
		verbose     = fs.Bool("verbose", false, "show evidence, remediation, and fingerprints")
		noNotify    = fs.Bool("no-notify", false, "do not send configured notifications")
		noColour    = fs.Bool("no-color", false, "disable ANSI colour")
		concurrency = fs.Int("concurrency", 0, "simultaneous scans (0 picks a conservative default)")
	)
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: secday scan [flags]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}

	policy := cfg.Policy()
	if *failOn != "" {
		sev := finding.Severity(strings.ToLower(strings.TrimSpace(*failOn)))
		if !sev.Valid() {
			fmt.Fprintf(stderr, "secday: -fail-on: unknown severity %q\n", *failOn)
			return exitUsage
		}
		policy.FailOn = sev
	}

	reg, err := buildRegistry(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}

	// Notifiers are built before the scan so that a missing credential stops
	// the run immediately, rather than after several minutes of work that
	// nobody will be told about.
	var notifiers []plugin.Notifier
	if !*noNotify {
		notifiers, err = buildNotifiers(cfg, &secret.Resolver{})
		if err != nil {
			fmt.Fprintf(stderr, "secday: %v\n", err)
			return exitUsage
		}
	}

	// Ctrl-C cancels the run rather than killing it, so partially completed
	// scans are still reported as incomplete rather than vanishing.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	eng := engine.New(reg)
	if *concurrency > 0 {
		eng.Concurrency = *concurrency
	}

	now := time.Now().UTC()
	result := eng.Run(ctx, cfg.PluginTargets(), now)

	base := baseline.Baseline{Version: baseline.Version}
	if !*noBaseline {
		base, err = baseline.Load(cfg.Resolve(cfg.Baseline))
		if err != nil {
			fmt.Fprintf(stderr, "secday: %v\n", err)
			return exitInternal
		}
	}

	waivers, err := baseline.LoadWaivers(cfg.Resolve(cfg.Waivers))
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}

	diff := baseline.Compare(base, result.Findings)
	gate := baseline.Evaluate(diff, waivers, result.Outcomes, policy, now)

	switch *format {
	case "json":
		if err := report.JSON(stdout, gate, now); err != nil {
			fmt.Fprintf(stderr, "secday: %v\n", err)
			return exitInternal
		}
	case "text":
		opts := report.Options{Verbose: *verbose}
		if !*noColour {
			opts.Colour = report.ColourEnabled(stdout)
		}
		if err := report.Text(stdout, gate, opts); err != nil {
			fmt.Fprintf(stderr, "secday: %v\n", err)
			return exitInternal
		}
	default:
		fmt.Fprintf(stderr, "secday: -format: want text or json, got %q\n", *format)
		return exitUsage
	}

	notifyGate(ctx, notifiers, gate, now, stderr)

	if *updateBase {
		// A baseline is only written from a run that completed. Recording the
		// output of a broken scan would bless an empty result as the accepted
		// state, and every real finding would then look resolved.
		if result.Failed() {
			fmt.Fprintln(stderr, "secday: refusing to update the baseline: a scan did not complete")
			return gate.ExitCode()
		}
		path := cfg.Resolve(cfg.Baseline)
		if err := baseline.New(result.Findings, now).Save(path); err != nil {
			fmt.Fprintf(stderr, "secday: %v\n", err)
			return exitInternal
		}
		fmt.Fprintf(stderr, "secday: baseline written to %s (%d entries)\n", path, len(result.Findings))
	}

	return gate.ExitCode()
}

// buildRegistry loads every configured scanner definition.
func buildRegistry(cfg config.Config) (*plugin.Registry, error) {
	reg, err := plugin.NewRegistry(cfg.MaxTier)
	if err != nil {
		return nil, err
	}
	for _, p := range cfg.Scanners {
		sc, err := execscan.LoadConfig(cfg.Resolve(p))
		if err != nil {
			return nil, err
		}
		s, err := execscan.New(sc)
		if err != nil {
			return nil, err
		}
		if err := reg.RegisterScanner(s); err != nil {
			return nil, err
		}
	}
	return reg, nil
}
