package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/baseline"
	"github.com/sigitriawan11/sec-every-day/pkg/config"
	"github.com/sigitriawan11/sec-every-day/pkg/engine"
	"github.com/sigitriawan11/sec-every-day/pkg/enrich"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/halt"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/report"
	"github.com/sigitriawan11/sec-every-day/pkg/scanner/dnsprobe"
	execscan "github.com/sigitriawan11/sec-every-day/pkg/scanner/exec"
	"github.com/sigitriawan11/sec-every-day/pkg/scanner/httpprobe"
	"github.com/sigitriawan11/sec-every-day/pkg/scanner/portprobe"
	"github.com/sigitriawan11/sec-every-day/pkg/scanner/tlsprobe"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
	"github.com/sigitriawan11/sec-every-day/pkg/state"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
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
		offline     = fs.Bool("offline", false, "never reach the network; use cached feeds only")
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

	// The kill switch stops a CI run as readily as it stops the scheduler.
	// Checked before anything else: it is needed when things are going wrong,
	// and a check placed after other work does not run when that work hangs.
	if st := halt.Check(cfg.Resolve(cfg.Halt)); st.Engaged {
		fmt.Fprintf(stderr, "secday: %s\n", st.Describe())
		fmt.Fprintf(stderr, "secday: nothing was scanned, so the result is unknown rather than clean\n")
		// The same code as a scan that did not complete, for the same reason.
		return 2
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

	// Exploitation context, if it is available. A feed being unreachable
	// never stops a scan — the findings are still real — but the gap is
	// reported rather than hidden, because a priority computed without KEV
	// looks exactly like one computed with it.
	var degraded []string
	if cfg.Enrich.Active() {
		en := buildEnricher(cfg, *offline)
		en.Refresh(ctx)
		degraded = en.Degraded()
		eng.Enrich = en
	}

	now := time.Now().UTC()

	db, err := store.Open(cfg.Resolve(cfg.Store))
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	}
	defer db.Close()

	// An installation upgrading from the JSON files picks them up once. The
	// files are left alone; a store that already has rows ignores them.
	if imported, err := db.ImportLegacy(cfg.Resolve(cfg.State), cfg.Resolve(cfg.Snapshots)); err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	} else if imported.Any() {
		fmt.Fprintf(stderr, "secday: imported %d target(s) and %d snapshot(s) into %s\n",
			imported.Targets, imported.Snapshots, cfg.Resolve(cfg.Store))
	}

	// Staleness is judged against the state as it stood before this run.
	// Checking afterwards would clear every target it was meant to catch.
	st, err := db.State()
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	}
	stale := st.Stale(cfg.StaleAfter, now)

	snaps, err := db.Snapshots()
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	}
	eng.Snapshots = &snaps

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
		opts := report.Options{Verbose: *verbose, Degraded: degraded, Stale: describeStale(stale)}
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

	notifyGate(ctx, notifiers, gate, stale, now, stderr)

	// Record what this run managed to scan. Written even when the gate fails:
	// the point is remembering that the attempt happened, not whether the
	// code was clean.
	targetIDs := make([]string, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		targetIDs = append(targetIDs, t.ID)
	}
	st.Record(result.Outcomes, now)
	st.Forget(targetIDs)
	snaps.Forget(targetIDs)

	// Written even when the gate fails: the point is remembering that the
	// attempt happened, not whether the code was clean. A failure to persist
	// is reported but does not change the verdict, which is about the code.
	for _, write := range []struct {
		what string
		run  func() error
	}{
		{"target state", func() error { return db.PutState(st) }},
		{"snapshots", func() error { return db.PutSnapshots(snaps) }},
		{"findings", func() error { return db.UpsertFindings(result.Findings) }},
		{"scan outcomes", func() error { return db.RecordOutcomes(result.Outcomes, now) }},
	} {
		if err := write.run(); err != nil {
			fmt.Fprintf(stderr, "secday: saving %s: %v\n", write.what, err)
		}
	}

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

	if len(stale) > 0 && cfg.Gate.FailOnStale && gate.ExitCode() == 0 {
		// Same code as a scan that did not complete: both answer "we could
		// not look", which is a different problem from "we found something".
		return 2
	}
	return gate.ExitCode()
}

func describeStale(stale []state.Stale) []string {
	out := make([]string, 0, len(stale))
	for _, s := range stale {
		line := s.Describe()
		if s.LastError != "" {
			line += " — " + s.LastError
		}
		out = append(out, line)
	}
	return out
}

// builtinPrefix marks a scanner that ships with this binary rather than
// wrapping an external tool.
const builtinPrefix = "builtin:"

// builtins are the checks implemented natively.
//
// The project's rule is to orchestrate scanners rather than write them,
// because scanner authors maintain vulnerability data a small project cannot.
// These are outside that rule: there is no catalogue to keep current, only
// protocol inspection the standard library already does, and wrapping an
// external tool would add a dependency to learn an expiry date the runtime
// hands us for free.
var builtins = map[string]func() plugin.Scanner{
	"tls":  func() plugin.Scanner { return tlsprobe.New() },
	"http": func() plugin.Scanner { return httpprobe.NewHeaders() },
	"dns":  func() plugin.Scanner { return dnsprobe.New() },
	// Asking for /.env is endpoint discovery rather than reading what an
	// endpoint volunteers, so this one is tier 1 and a registry left at the
	// default passive ceiling will not run it. That is deliberate: probing
	// should be switched on, not inherited.
	"http-paths": func() plugin.Scanner { return httpprobe.NewPaths() },
}

// builtinObservers are the built-ins whose output is a change rather than a
// verdict. See plugin.Observer.
var builtinObservers = map[string]func() plugin.Observer{
	"ports": func() plugin.Observer { return portprobe.New() },
}

// buildRegistry loads every configured scanner and observer.
func buildRegistry(cfg config.Config) (*plugin.Registry, error) {
	reg, err := plugin.NewRegistry(cfg.MaxTier)
	if err != nil {
		return nil, err
	}

	for _, ref := range cfg.Scanners {
		if name, ok := strings.CutPrefix(ref, builtinPrefix); ok {
			if makeScanner, known := builtins[name]; known {
				if err := reg.RegisterScanner(makeScanner()); err != nil {
					return nil, err
				}
				continue
			}
			if makeObserver, known := builtinObservers[name]; known {
				if err := reg.RegisterObserver(makeObserver()); err != nil {
					return nil, err
				}
				continue
			}
			return nil, fmt.Errorf("unknown builtin %q (available: %s)",
				name, strings.Join(builtinNames(), ", "))
		}

		sc, err := execscan.LoadConfig(cfg.Resolve(ref))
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

func builtinNames() []string {
	out := make([]string, 0, len(builtins)+len(builtinObservers))
	for name := range builtins {
		out = append(out, builtinPrefix+name)
	}
	for name := range builtinObservers {
		out = append(out, builtinPrefix+name)
	}
	sort.Strings(out)
	return out
}

// buildEnricher assembles the exploitation-context feeds.
func buildEnricher(cfg config.Config, offline bool) *enrich.Enricher {
	if cfg.Enrich.Offline {
		offline = true
	}
	dir := cfg.Resolve(cfg.Enrich.CacheDir)
	ttl := cfg.Enrich.TTL

	return enrich.New(
		enrich.NewKEV(dir, ttl, offline, nil, cfg.Enrich.KEVURL),
		enrich.NewEPSS(dir, ttl, offline, nil, cfg.Enrich.EPSSURL),
	)
}
