package plugin

import (
	"context"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// EventKind is what a notification is about.
//
// Notifiers receive an Event rather than a slice of findings because several
// of the most important things this system says are not findings at all: a
// scanner failed, a host stopped reporting, an accepted risk expired. Typing
// the interface to findings would force those into a shape that does not fit,
// or into a side channel every notifier would reimplement.
type EventKind string

const (
	// EventFinding covers a new or regressed finding.
	EventFinding EventKind = "finding"
	// EventScanFailed reports that a scan did not complete. This is not the
	// same as finding nothing, and it must never be presented as good news.
	EventScanFailed EventKind = "scan_failed"
	// EventTargetStale is the dead man's switch: a target has stopped
	// reporting. Silencing the monitor is the easiest way to silence the
	// monitoring, so silence itself is an alert.
	EventTargetStale EventKind = "target_stale"
	// EventAcceptExpired reports that a risk acceptance has lapsed.
	EventAcceptExpired EventKind = "accept_expired"
	// EventDigest is a batched summary of low-priority findings.
	EventDigest EventKind = "digest"
	// EventSelfTest is the synthetic event that proves the notification path
	// still works. A pipeline that breaks quietly is indistinguishable from an
	// estate with no problems.
	EventSelfTest EventKind = "self_test"
)

// Event is one thing worth telling a human.
type Event struct {
	Kind     EventKind         `json:"kind"`
	At       time.Time         `json:"at"`
	Severity finding.Severity  `json:"severity"`
	Findings []finding.Finding `json:"findings,omitempty"`
	Target   *Target           `json:"target,omitempty"`
	Message  string            `json:"message,omitempty"`
	Err      string            `json:"err,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
}

// NotifierMeta describes a delivery sink.
type NotifierMeta struct {
	ID         string
	APIVersion int
	// Interactive reports whether this sink can carry actions back. The core
	// also type-asserts for InteractiveNotifier; this field is for display and
	// configuration validation.
	Interactive bool
}

// Notifier delivers an event somewhere a human will see it.
//
// Notifiers are dumb transports. Routing, deduplication, rate limiting, digest
// batching and quiet hours live in the core, so that the second notifier does
// not reimplement all of it slightly differently and users do not get
// different behaviour depending on where their alerts go.
type Notifier interface {
	Meta() NotifierMeta
	Notify(ctx context.Context, ev Event) error
}

// ActionKind is a decision a human made from inside the notification.
type ActionKind string

const (
	ActionAcknowledge   ActionKind = "ack"
	ActionSnooze        ActionKind = "snooze"
	ActionFalsePositive ActionKind = "false_positive"
)

// Action is a triage decision arriving from a notification sink, such as a tap
// on a Telegram inline button.
type Action struct {
	Kind        ActionKind `json:"kind"`
	Fingerprint string     `json:"fingerprint"`
	Actor       string     `json:"actor"`
	Until       *time.Time `json:"until,omitempty"` // snooze
	Reason      string     `json:"reason,omitempty"`
}

// InteractiveNotifier is an optional upgrade over Notifier for sinks that can
// carry decisions back, which turns the notification channel into the triage
// interface rather than a one-way feed.
//
// Telegram implements both; a plain webhook implements only Notifier. Keeping
// this separate is what lets a simple sink stay a twenty-line job.
type InteractiveNotifier interface {
	Notifier
	Actions(ctx context.Context) (<-chan Action, error)
}
