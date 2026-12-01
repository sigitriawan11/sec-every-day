package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/baseline"
	"github.com/sigitriawan11/sec-every-day/pkg/config"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/notifier/telegram"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
	"github.com/sigitriawan11/sec-every-day/pkg/state"
)

// buildNotifiers assembles the configured sinks.
//
// Credentials resolve here, at startup, rather than at the moment something
// first needs to be said. A token that turns out to be missing an hour into a
// scheduled run produces silence, and silence is indistinguishable from an
// estate with no problems.
func buildNotifiers(cfg config.Config, res *secret.Resolver) ([]plugin.Notifier, error) {
	var out []plugin.Notifier

	for _, nc := range cfg.Notifiers {
		if !nc.Active() {
			continue
		}

		if err := res.Available(nc.Token); err != nil {
			return nil, fmt.Errorf("notifier %q: %w", nc.ID, err)
		}
		token, err := res.Resolve(context.Background(), nc.Token)
		if err != nil {
			return nil, fmt.Errorf("notifier %q: %w", nc.ID, err)
		}

		switch nc.Type {
		case "telegram":
			routes := make([]telegram.Route, 0, len(nc.Routes))
			for _, r := range nc.Routes {
				routes = append(routes, telegram.Route{
					MinSeverity: r.MinSeverity,
					ChatID:      r.ChatID,
					ThreadID:    r.ThreadID,
				})
			}
			n, err := telegram.New(telegram.Config{
				ID:       nc.ID,
				ChatID:   nc.ChatID,
				ThreadID: nc.ThreadID,
				Routes:   routes,
				APIBase:  nc.APIBase,
			}, token, nil)
			if err != nil {
				return nil, err
			}
			out = append(out, n)

		default:
			return nil, fmt.Errorf("notifier %q: unknown type %q", nc.ID, nc.Type)
		}
	}
	return out, nil
}

// notifyGate sends what a run found.
//
// Delivery failures are reported loudly but do not change the exit code. The
// exit code answers "is this change safe to ship", and a broken chat
// integration is a different question with a different owner. On the CLI path
// the full report is already on stdout, so a failed send hides nothing — which
// is why the same will not hold inside `secday serve`, where nobody is
// watching a terminal.
func notifyGate(ctx context.Context, notifiers []plugin.Notifier, res baseline.Result, stale []state.Stale, at time.Time, stderr io.Writer) {
	if len(notifiers) == 0 {
		return
	}

	var events []plugin.Event

	// A target that stopped reporting goes first, like a failed scan: both
	// mean the estate was not examined, and neither produces findings to
	// announce themselves with.
	for _, st := range stale {
		target := plugin.Target{ID: st.TargetID}
		events = append(events, plugin.Event{
			Kind:     plugin.EventTargetStale,
			At:       at,
			Severity: finding.SeverityHigh,
			Message:  st.Describe(),
			Err:      st.LastError,
			Target:   &target,
		})
	}

	// Failed scans go first, and separately, so they are never folded into a
	// findings message and read as part of a clean result.
	for _, o := range res.FailedScans {
		target := plugin.Target{ID: o.TargetID}
		events = append(events, plugin.Event{
			Kind:     plugin.EventScanFailed,
			At:       at,
			Severity: finding.SeverityHigh,
			Message:  o.Scanner,
			Err:      o.Err,
			Target:   &target,
		})
	}

	if len(res.Blocking) > 0 {
		events = append(events, plugin.Event{
			Kind:     plugin.EventFinding,
			At:       at,
			Severity: highestSeverity(res.Blocking),
			Findings: res.Blocking,
		})
	}

	if len(res.ExpiredWaivers) > 0 {
		events = append(events, plugin.Event{
			Kind:     plugin.EventAcceptExpired,
			At:       at,
			Severity: finding.SeverityMedium,
			Message:  fmt.Sprintf("%d waiver(s) have lapsed", len(res.ExpiredWaivers)),
		})
	}

	for _, ev := range events {
		for _, n := range notifiers {
			if err := n.Notify(ctx, ev); err != nil {
				fmt.Fprintf(stderr, "secday: notification via %q failed: %v\n", n.Meta().ID, err)
			}
		}
	}
}

func highestSeverity(fs []finding.Finding) finding.Severity {
	out := finding.SeverityInfo
	for _, f := range fs {
		if f.Severity.Rank() > out.Rank() {
			out = f.Severity
		}
	}
	return out
}

// cmdNotifyTest sends a synthetic message to every configured sink.
//
// It exists so that nobody has to read a credential back to check it was
// entered correctly, and so the notification path can be proven working before
// anything depends on it. A pipeline that breaks quietly is indistinguishable
// from an estate with no problems.
func cmdNotifyTest(args []string, stdout, stderr io.Writer) int {
	cfgPath := config.DefaultPath
	if len(args) > 0 {
		cfgPath = args[0]
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}

	notifiers, err := buildNotifiers(cfg, &secret.Resolver{})
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}
	if len(notifiers) == 0 {
		fmt.Fprintln(stderr, "secday: no active notifiers configured")
		return exitUsage
	}

	ev := plugin.Event{Kind: plugin.EventSelfTest, At: time.Now().UTC()}

	failed := 0
	for _, n := range notifiers {
		if err := n.Notify(context.Background(), ev); err != nil {
			fmt.Fprintf(stderr, "secday: %s: %v\n", n.Meta().ID, err)
			failed++
			continue
		}
		fmt.Fprintf(stdout, "sent via %s\n", n.Meta().ID)
	}

	if failed > 0 {
		return 1
	}
	return 0
}

// notifyRun announces what a scheduled scan found.
//
// Unlike the CLI path, nobody is watching a terminal here, so a failure to
// deliver is written loudly rather than left on stderr for somebody who is
// not there. ADR-0004 makes this an event in the store; that part lands with
// the rest of the server.
func notifyRun(ctx context.Context, notifiers []plugin.Notifier, fresh []finding.Finding,
	outcomes []finding.ScanOutcome, at time.Time, stderr io.Writer) {

	if len(notifiers) == 0 {
		return
	}

	var events []plugin.Event
	for _, o := range outcomes {
		if o.OK {
			continue
		}
		target := plugin.Target{ID: o.TargetID}
		events = append(events, plugin.Event{
			Kind: plugin.EventScanFailed, At: at, Severity: finding.SeverityHigh,
			Message: o.Scanner, Err: o.Err, Target: &target,
		})
	}
	if len(fresh) > 0 {
		events = append(events, plugin.Event{
			Kind: plugin.EventFinding, At: at,
			Severity: highestSeverity(fresh), Findings: fresh,
		})
	}

	for _, ev := range events {
		for _, n := range notifiers {
			if err := n.Notify(ctx, ev); err != nil {
				fmt.Fprintf(stderr, "secday: notification via %q failed: %v\n", n.Meta().ID, err)
			}
		}
	}
}
