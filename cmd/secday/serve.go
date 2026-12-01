package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/config"
	"github.com/sigitriawan11/sec-every-day/pkg/engine"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/schedule"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
	"github.com/sigitriawan11/sec-every-day/pkg/server"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", config.DefaultPath, "project config file")
	listen := fs.String("listen", "", "address to listen on (overrides the config)")
	noSchedule := fs.Bool("no-schedule", false, "serve the API without running scheduled scans")
	noHTTP := fs.Bool("no-http", false, "run scheduled scans without serving the API")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: secday serve [flags]\n\nFlags:\n")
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
	if *listen != "" {
		cfg.Server.Listen = *listen
	}

	db, err := store.Open(cfg.Resolve(cfg.Store))
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	}
	defer db.Close()
	if _, err := db.ImportLegacy(cfg.Resolve(cfg.State), cfg.Resolve(cfg.Snapshots)); err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	}

	resolver := &secret.Resolver{}

	// Everything that can fail on a misconfiguration fails here, before the
	// process claims to be up. A server that starts and then cannot do its
	// job is worse than one that refuses to start.
	notifiers, err := buildNotifiers(cfg, resolver)
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}
	reg, err := buildRegistry(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}

	var srv *server.Server
	if !*noHTTP {
		var token secret.Value
		if !cfg.Server.Token.IsZero() {
			if token, err = resolver.Resolve(context.Background(), cfg.Server.Token); err != nil {
				fmt.Fprintf(stderr, "secday: server token: %v\n", err)
				return exitUsage
			}
		}
		opts := server.Options{StaleAfter: cfg.StaleAfter}
		if srv, err = server.New(cfg.Server, db, cfg.Resolve(cfg.Halt), token, opts); err != nil {
			fmt.Fprintf(stderr, "secday: %v\n", err)
			return exitUsage
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Triage decisions, where a sink can carry them back.
	consumeActions(ctx, notifiers, db, stdout, stderr)

	var wg sync.WaitGroup
	fail := make(chan error, 2)

	if srv != nil {
		fmt.Fprintf(stdout, "api listening on %s\n", srv.Addr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(ctx); err != nil && ctx.Err() == nil {
				fail <- err
			}
		}()
	}

	if !*noSchedule && len(cfg.Schedule.Rules) > 0 {
		runner := buildRunner(cfg, db, reg, notifiers, stdout, stderr)
		fmt.Fprintf(stdout, "scheduler running %d rule(s)\n", len(cfg.Schedule.Rules))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runner.Run(ctx); err != nil && ctx.Err() == nil {
				fail <- err
			}
		}()
	} else if !*noSchedule {
		fmt.Fprintln(stdout, "no schedule configured; serving the api only")
	}

	select {
	case <-ctx.Done():
	case err := <-fail:
		fmt.Fprintf(stderr, "secday: %v\n", err)
		stop()
		wg.Wait()
		return exitInternal
	}

	wg.Wait()
	fmt.Fprintln(stdout, "stopped")
	return 0
}

// buildRunner wires the scheduler to the engine.
func buildRunner(cfg config.Config, db *store.DB, reg *plugin.Registry,
	notifiers []plugin.Notifier, stdout, stderr io.Writer) *schedule.Runner {

	planner := schedule.NewPlanner(cfg.Schedule)

	// Seed from what the store remembers, so a restart does not rescan
	// everything at once — the moment this should be gentlest.
	if st, err := db.State(); err == nil {
		for id, t := range st.Targets {
			if t.LastSuccess != nil {
				planner.Seed(id, *t.LastSuccess)
			}
		}
	}

	byID := map[string]plugin.Target{}
	var ids []string
	for _, t := range cfg.PluginTargets() {
		byID[t.ID] = t
		ids = append(ids, t.ID)
	}

	return &schedule.Runner{
		Planner:  planner,
		HaltPath: cfg.Resolve(cfg.Halt),
		Targets:  func() []string { return ids },
		Scan: func(ctx context.Context, due []string) error {
			targets := make([]plugin.Target, 0, len(due))
			for _, id := range due {
				targets = append(targets, byID[id])
			}
			return scanOnce(ctx, cfg, db, reg, notifiers, targets, stderr)
		},
		OnEvent: func(e schedule.Event) {
			switch e.Kind {
			case schedule.EventScanned:
				fmt.Fprintf(stdout, "%s scanned %v\n", e.At.Format(time.RFC3339), e.Targets)
			case schedule.EventFailed:
				fmt.Fprintf(stderr, "%s scan of %v failed: %v\n", e.At.Format(time.RFC3339), e.Targets, e.Err)
			case schedule.EventHalted:
				fmt.Fprintf(stdout, "%s %s\n", e.At.Format(time.RFC3339), e.Halt.Describe())
			}
		},
	}
}

// scanOnce runs the engine over some targets and persists what it found.
func scanOnce(ctx context.Context, cfg config.Config, db *store.DB, reg *plugin.Registry,
	notifiers []plugin.Notifier, targets []plugin.Target, stderr io.Writer) error {

	now := time.Now().UTC()

	// Which fingerprints were already known, so only genuinely new ones are
	// announced. Re-announcing everything on every cycle is how a
	// notification channel becomes something people mute.
	known := map[string]bool{}
	if existing, err := db.Findings(store.FindingFilter{Limit: 1000}); err == nil {
		for _, f := range existing {
			known[f.Fingerprint] = true
		}
	}

	eng := engine.New(reg)
	snaps, err := db.Snapshots()
	if err != nil {
		return err
	}
	eng.Snapshots = &snaps

	result := eng.Run(ctx, targets, now)

	st, err := db.State()
	if err != nil {
		return err
	}
	st.Record(result.Outcomes, now)

	if err := db.PutState(st); err != nil {
		return err
	}
	if err := db.PutSnapshots(snaps); err != nil {
		return err
	}
	if err := db.UpsertFindings(result.Findings); err != nil {
		return err
	}
	if err := db.RecordOutcomes(result.Outcomes, now); err != nil {
		return err
	}

	var fresh []finding.Finding
	for _, f := range result.Findings {
		if !known[f.Fingerprint] {
			fresh = append(fresh, f)
		}
	}
	notifyRun(ctx, notifiers, fresh, result.Outcomes, now, stderr)
	return nil
}
