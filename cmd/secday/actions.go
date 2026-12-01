package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

// consumeActions applies triage decisions taken from a notification sink.
//
// Only sinks that can say who tapped are consumed: plugin.InteractiveNotifier
// is implemented by Telegram once chats are configured, and refused without
// them, because a callback from an unknown chat is an unauthenticated write.
func consumeActions(ctx context.Context, notifiers []plugin.Notifier, db *store.DB, stdout, stderr io.Writer) {
	for _, n := range notifiers {
		inter, ok := n.(plugin.InteractiveNotifier)
		if !ok {
			continue
		}

		actions, err := inter.Actions(ctx)
		if err != nil {
			// Not fatal: the sink still delivers, it just cannot take
			// decisions back. Saying so beats leaving somebody tapping a
			// button that does nothing.
			fmt.Fprintf(stderr, "secday: %s: triage buttons unavailable: %v\n", n.Meta().ID, err)
			continue
		}
		fmt.Fprintf(stdout, "accepting triage from %s\n", n.Meta().ID)

		go func(id string, ch <-chan plugin.Action) {
			for a := range ch {
				if err := applyAction(db, a, time.Now().UTC()); err != nil {
					fmt.Fprintf(stderr, "secday: %s: %v\n", id, err)
					continue
				}
				fmt.Fprintf(stdout, "%s %s %s by %s\n",
					time.Now().UTC().Format(time.RFC3339), a.Kind, a.Fingerprint, a.Actor)
			}
		}(n.Meta().ID, actions)
	}
}

// applyAction records a decision against the finding it names.
func applyAction(db *store.DB, a plugin.Action, now time.Time) error {
	found, err := db.Findings(store.FindingFilter{Fingerprint: a.Fingerprint, Limit: 1})
	if err != nil {
		return err
	}
	if len(found) == 0 {
		// A tap on a message about a finding that has since been fixed. Not
		// an error worth shouting about, but not silence either.
		return fmt.Errorf("no finding %s; it may have been resolved already", a.Fingerprint)
	}
	f := found[0]

	switch a.Kind {
	case plugin.ActionAcknowledge, plugin.ActionSnooze:
		until := now.Add(24 * time.Hour)
		if a.Until != nil {
			until = *a.Until
		}
		if err := f.Accept(until, now); err != nil {
			return err
		}
	case plugin.ActionFalsePositive:
		f.Dismiss()
	default:
		return fmt.Errorf("unknown action %q", a.Kind)
	}

	if err := db.UpsertFindings([]finding.Finding{f}); err != nil {
		return err
	}

	// Who decided what, and why. A shared server token cannot say which
	// person held it; a Telegram tap can, which is the one place this system
	// knows a name.
	return db.Audit(now, a.Actor, string(a.Kind), a.Fingerprint, a.Reason)
}
