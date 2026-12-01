package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/snapshot"
	"github.com/sigitriawan11/sec-every-day/pkg/state"
)

// The repositories below return and accept the same value types the CLI
// already uses, so moving storage from JSON files to a database does not
// change anything above this package.

// --- target state ---------------------------------------------------------

// State reads what is remembered about every target.
func (d *DB) State() (state.State, error) {
	rows, err := d.sql.Query(`SELECT id, last_success, last_attempt, last_error FROM targets`)
	if err != nil {
		return state.State{}, fmt.Errorf("store: reading target state: %w", err)
	}
	defer rows.Close()

	out := state.New()
	for rows.Next() {
		var (
			id               string
			success, attempt sql.NullString
			lastErr          string
		)
		if err := rows.Scan(&id, &success, &attempt, &lastErr); err != nil {
			return state.State{}, fmt.Errorf("store: reading target state: %w", err)
		}

		t := state.Target{ID: id, LastError: lastErr}
		if success.Valid {
			ts, err := parseTime(success.String)
			if err != nil {
				return state.State{}, fmt.Errorf("store: target %s: last_success: %w", id, err)
			}
			t.LastSuccess = &ts
		}
		if attempt.Valid {
			ts, err := parseTime(attempt.String)
			if err != nil {
				return state.State{}, fmt.Errorf("store: target %s: last_attempt: %w", id, err)
			}
			t.LastAttempt = ts
		}
		out.Targets[id] = t
	}
	return out, rows.Err()
}

// PutState replaces what is remembered, in one transaction.
//
// Replacing rather than merging is deliberate: state.Forget has already
// dropped targets that are no longer configured, and a merge would quietly
// resurrect them.
func (d *DB) PutState(s state.State) error {
	return d.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM targets`); err != nil {
			return err
		}
		stmt, err := tx.Prepare(
			`INSERT INTO targets (id, last_success, last_attempt, last_error) VALUES (?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		for id, t := range s.Targets {
			attempt := t.LastAttempt
			if _, err := stmt.Exec(id, nullTime(t.LastSuccess), nullTime(&attempt), t.LastError); err != nil {
				return err
			}
		}
		return nil
	}, "writing target state")
}

// --- snapshots ------------------------------------------------------------

// Snapshots reads every recorded observation.
func (d *DB) Snapshots() (snapshot.Store, error) {
	rows, err := d.sql.Query(`SELECT target_id, kind, taken_at, items FROM snapshots`)
	if err != nil {
		return snapshot.Store{}, fmt.Errorf("store: reading snapshots: %w", err)
	}
	defer rows.Close()

	out := snapshot.New()
	for rows.Next() {
		var targetID, kind, takenAt, items string
		if err := rows.Scan(&targetID, &kind, &takenAt, &items); err != nil {
			return snapshot.Store{}, fmt.Errorf("store: reading snapshots: %w", err)
		}
		ts, err := parseTime(takenAt)
		if err != nil {
			return snapshot.Store{}, fmt.Errorf("store: snapshot %s/%s: %w", targetID, kind, err)
		}
		var list []string
		if err := json.Unmarshal([]byte(items), &list); err != nil {
			return snapshot.Store{}, fmt.Errorf("store: snapshot %s/%s: %w", targetID, kind, err)
		}
		out.Put(targetID, snapshot.Snapshot{Kind: kind, TakenAt: ts, Items: list})
	}
	return out, rows.Err()
}

// PutSnapshots replaces every recorded observation.
func (d *DB) PutSnapshots(s snapshot.Store) error {
	return d.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM snapshots`); err != nil {
			return err
		}
		stmt, err := tx.Prepare(
			`INSERT INTO snapshots (target_id, kind, taken_at, items) VALUES (?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		for key, snap := range s.Snapshots {
			targetID, _, ok := snapshot.SplitKey(key)
			if !ok {
				return fmt.Errorf("malformed snapshot key %q", key)
			}
			items, err := json.Marshal(snap.Items)
			if err != nil {
				return err
			}
			if _, err := stmt.Exec(targetID, snap.Kind, formatTime(snap.TakenAt), string(items)); err != nil {
				return err
			}
		}
		return nil
	}, "writing snapshots")
}

// --- findings -------------------------------------------------------------

// UpsertFindings writes findings, preserving the earliest first_seen.
//
// A finding rediscovered after being fixed keeps the date it was first found,
// because "open since March" is the number that matters to whoever has to
// explain it.
func (d *DB) UpsertFindings(fs []finding.Finding) error {
	return d.tx(func(tx *sql.Tx) error {
		stmt, err := tx.Prepare(`
			INSERT INTO findings (
				fingerprint, group_key, class, rule_id, target_id, title,
				severity, priority, priority_why, state, accepted_until,
				sources, evidence_kind, evidence_content, evidence_hash, fix,
				first_seen, last_seen
			) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(fingerprint) DO UPDATE SET
				group_key        = excluded.group_key,
				title            = excluded.title,
				severity         = excluded.severity,
				priority         = excluded.priority,
				priority_why     = excluded.priority_why,
				state            = excluded.state,
				accepted_until   = excluded.accepted_until,
				sources          = excluded.sources,
				evidence_kind    = excluded.evidence_kind,
				evidence_content = excluded.evidence_content,
				evidence_hash    = excluded.evidence_hash,
				fix              = excluded.fix,
				first_seen       = MIN(findings.first_seen, excluded.first_seen),
				last_seen        = MAX(findings.last_seen, excluded.last_seen)`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		for _, f := range fs {
			why, err := json.Marshal(f.PriorityWhy)
			if err != nil {
				return err
			}
			sources, err := json.Marshal(f.Sources)
			if err != nil {
				return err
			}
			if _, err := stmt.Exec(
				f.Fingerprint, f.GroupKey, string(f.Class), f.RuleID, f.TargetID, f.Title,
				string(f.Severity), f.Priority, string(why), string(f.State), nullTime(f.AcceptedUntil),
				string(sources), f.Evidence.Kind, f.Evidence.Content, f.Evidence.Hash, f.Fix,
				formatTime(f.FirstSeen), formatTime(f.LastSeen),
			); err != nil {
				return err
			}
		}
		return nil
	}, "writing findings")
}

// FindingFilter narrows a query.
type FindingFilter struct {
	Fingerprint string
	TargetID    string
	State       finding.State
	Limit       int
}

// Findings reads stored findings, highest priority first.
func (d *DB) Findings(f FindingFilter) ([]finding.Finding, error) {
	query := `SELECT fingerprint, group_key, class, rule_id, target_id, title,
		severity, priority, priority_why, state, accepted_until, sources,
		evidence_kind, evidence_content, evidence_hash, fix, first_seen, last_seen
		FROM findings WHERE 1=1`
	var args []any

	if f.Fingerprint != "" {
		query += ` AND fingerprint = ?`
		args = append(args, f.Fingerprint)
	}
	if f.TargetID != "" {
		query += ` AND target_id = ?`
		args = append(args, f.TargetID)
	}
	if f.State != "" {
		query += ` AND state = ?`
		args = append(args, string(f.State))
	}
	// A stable tiebreak, so two identical queries return the same order.
	query += ` ORDER BY priority DESC, fingerprint ASC`
	if f.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, f.Limit)
	}

	rows, err := d.sql.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: reading findings: %w", err)
	}
	defer rows.Close()

	var out []finding.Finding
	for rows.Next() {
		var (
			fd                  finding.Finding
			class, severity, st string
			why, sources        string
			acceptedUntil       sql.NullString
			firstSeen, lastSeen string
		)
		if err := rows.Scan(
			&fd.Fingerprint, &fd.GroupKey, &class, &fd.RuleID, &fd.TargetID, &fd.Title,
			&severity, &fd.Priority, &why, &st, &acceptedUntil, &sources,
			&fd.Evidence.Kind, &fd.Evidence.Content, &fd.Evidence.Hash, &fd.Fix,
			&firstSeen, &lastSeen,
		); err != nil {
			return nil, fmt.Errorf("store: reading findings: %w", err)
		}

		fd.Class = finding.Class(class)
		fd.Severity = finding.Severity(severity)
		fd.State = finding.State(st)
		if err := json.Unmarshal([]byte(why), &fd.PriorityWhy); err != nil {
			return nil, fmt.Errorf("store: finding %s: priority_why: %w", fd.Fingerprint, err)
		}
		if err := json.Unmarshal([]byte(sources), &fd.Sources); err != nil {
			return nil, fmt.Errorf("store: finding %s: sources: %w", fd.Fingerprint, err)
		}
		if acceptedUntil.Valid {
			ts, err := parseTime(acceptedUntil.String)
			if err != nil {
				return nil, fmt.Errorf("store: finding %s: accepted_until: %w", fd.Fingerprint, err)
			}
			fd.AcceptedUntil = &ts
		}
		if fd.FirstSeen, err = parseTime(firstSeen); err != nil {
			return nil, fmt.Errorf("store: finding %s: first_seen: %w", fd.Fingerprint, err)
		}
		if fd.LastSeen, err = parseTime(lastSeen); err != nil {
			return nil, fmt.Errorf("store: finding %s: last_seen: %w", fd.Fingerprint, err)
		}
		out = append(out, fd)
	}
	return out, rows.Err()
}

// --- outcomes -------------------------------------------------------------

// RecordOutcomes appends every attempt, including the ones that failed.
//
// A run with no findings and three failed scans is not a clean run, and the
// history has to be able to tell them apart long after the terminal output
// has scrolled away.
func (d *DB) RecordOutcomes(outcomes []finding.ScanOutcome, at time.Time) error {
	return d.tx(func(tx *sql.Tx) error {
		stmt, err := tx.Prepare(
			`INSERT INTO outcomes (target_id, scanner, ok, err, at) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		ts := formatTime(at)
		for _, o := range outcomes {
			ok := 0
			if o.OK {
				ok = 1
			}
			if _, err := stmt.Exec(o.TargetID, o.Scanner, ok, o.Err, ts); err != nil {
				return err
			}
		}
		return nil
	}, "recording outcomes")
}

// RecentOutcomes reads the most recent attempts.
func (d *DB) RecentOutcomes(limit int) ([]finding.ScanOutcome, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.sql.Query(
		`SELECT target_id, scanner, ok, err FROM outcomes ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: reading outcomes: %w", err)
	}
	defer rows.Close()

	var out []finding.ScanOutcome
	for rows.Next() {
		var o finding.ScanOutcome
		var ok int
		if err := rows.Scan(&o.TargetID, &o.Scanner, &ok, &o.Err); err != nil {
			return nil, fmt.Errorf("store: reading outcomes: %w", err)
		}
		o.OK = ok == 1
		out = append(out, o)
	}
	return out, rows.Err()
}

// --- audit ----------------------------------------------------------------

// Audit records an action somebody took.
func (d *DB) Audit(at time.Time, actor, action, subject, detail string) error {
	_, err := d.sql.Exec(
		`INSERT INTO audit (at, actor, action, subject, detail) VALUES (?, ?, ?, ?, ?)`,
		formatTime(at), actor, action, subject, detail)
	if err != nil {
		return fmt.Errorf("store: writing the audit trail: %w", err)
	}
	return nil
}

// tx runs fn in a transaction, rolling back on any error.
func (d *DB) tx(fn func(*sql.Tx) error, what string) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("store: %s: %w", what, err)
	}
	defer tx.Rollback()

	if err := fn(tx); err != nil {
		return fmt.Errorf("store: %s: %w", what, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: %s: %w", what, err)
	}
	return nil
}
