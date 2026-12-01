package store

import (
	"database/sql"
	"fmt"
	"time"
)

// migration is one forward-only schema step.
//
// They are numbered and never edited once released. A migration that changes
// after somebody has run it leaves two installations claiming the same
// version with different schemas, which is worse than any mistake the edit
// was fixing.
type migration struct {
	version int
	name    string
	stmts   []string
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial schema",
		stmts: []string{
			`CREATE TABLE findings (
				fingerprint      TEXT PRIMARY KEY,
				group_key        TEXT NOT NULL,
				class            TEXT NOT NULL,
				rule_id          TEXT NOT NULL,
				target_id        TEXT NOT NULL,
				title            TEXT NOT NULL,
				severity         TEXT NOT NULL,
				priority         INTEGER NOT NULL,
				priority_why     TEXT NOT NULL,
				state            TEXT NOT NULL,
				accepted_until   TEXT,
				sources          TEXT NOT NULL,
				evidence_kind    TEXT NOT NULL,
				evidence_content TEXT NOT NULL,
				evidence_hash    TEXT NOT NULL,
				fix              TEXT NOT NULL,
				first_seen       TEXT NOT NULL,
				last_seen        TEXT NOT NULL
			)`,
			`CREATE INDEX findings_target ON findings(target_id)`,
			`CREATE INDEX findings_state ON findings(state)`,
			`CREATE INDEX findings_group ON findings(group_key)`,
			`CREATE INDEX findings_priority ON findings(priority DESC)`,

			// last_success is nullable on purpose: "never succeeded" is an
			// absence, not the zero instant.
			`CREATE TABLE targets (
				id           TEXT PRIMARY KEY,
				last_success TEXT,
				last_attempt TEXT,
				last_error   TEXT NOT NULL DEFAULT ''
			)`,

			`CREATE TABLE snapshots (
				target_id TEXT NOT NULL,
				kind      TEXT NOT NULL,
				taken_at  TEXT NOT NULL,
				items     TEXT NOT NULL,
				PRIMARY KEY (target_id, kind)
			)`,

			// Every attempt, including the ones that failed. A run with no
			// findings and three failed scans is not a clean run, and the
			// history has to be able to tell them apart afterwards.
			`CREATE TABLE outcomes (
				id        INTEGER PRIMARY KEY AUTOINCREMENT,
				target_id TEXT NOT NULL,
				scanner   TEXT NOT NULL,
				ok        INTEGER NOT NULL,
				err       TEXT NOT NULL DEFAULT '',
				at        TEXT NOT NULL
			)`,
			`CREATE INDEX outcomes_at ON outcomes(at DESC)`,
			`CREATE INDEX outcomes_target ON outcomes(target_id, at DESC)`,

			// delivered and attempts exist so the server can say "I have been
			// unable to tell you anything for six hours", which is otherwise
			// indistinguishable from having nothing to say.
			`CREATE TABLE events (
				id           INTEGER PRIMARY KEY AUTOINCREMENT,
				kind         TEXT NOT NULL,
				at           TEXT NOT NULL,
				severity     TEXT NOT NULL DEFAULT '',
				target_id    TEXT NOT NULL DEFAULT '',
				message      TEXT NOT NULL DEFAULT '',
				err          TEXT NOT NULL DEFAULT '',
				delivered    INTEGER NOT NULL DEFAULT 0,
				attempts     INTEGER NOT NULL DEFAULT 0,
				last_attempt TEXT
			)`,
			`CREATE INDEX events_pending ON events(delivered, at)`,

			`CREATE TABLE audit (
				id      INTEGER PRIMARY KEY AUTOINCREMENT,
				at      TEXT NOT NULL,
				actor   TEXT NOT NULL,
				action  TEXT NOT NULL,
				subject TEXT NOT NULL DEFAULT '',
				detail  TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX audit_at ON audit(at DESC)`,
		},
	},
}

// SchemaVersion is the version this build expects.
func SchemaVersion() int { return migrations[len(migrations)-1].version }

func (d *DB) migrate() error {
	if _, err := d.sql.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("store: preparing the migration table: %w", err)
	}

	applied, err := d.appliedVersions()
	if err != nil {
		return err
	}

	// A database written by a newer build is not something to guess at.
	// Running an older binary against it would silently write rows the newer
	// schema does not expect.
	if len(applied) > 0 {
		highest := applied[len(applied)-1]
		if highest > SchemaVersion() {
			return fmt.Errorf(
				"store: %s is at schema v%d and this build understands v%d; upgrade secday rather than downgrading the data",
				d.path, highest, SchemaVersion())
		}
	}

	done := make(map[int]bool, len(applied))
	for _, v := range applied {
		done[v] = true
	}

	for _, m := range migrations {
		if done[m.version] {
			continue
		}
		if err := d.apply(m); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) appliedVersions() ([]int, error) {
	rows, err := d.sql.Query(`SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("store: reading applied migrations: %w", err)
	}
	defer rows.Close()

	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("store: reading applied migrations: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// apply runs one migration in a transaction, so a failure half way through
// leaves the database at the version it started at rather than somewhere
// between two.
func (d *DB) apply(m migration) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("store: migration %d: %w", m.version, err)
	}
	defer tx.Rollback()

	for i, stmt := range m.stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("store: migration %d (%s), statement %d: %w", m.version, m.name, i+1, err)
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		m.version, m.name, formatTime(time.Now()),
	); err != nil {
		return fmt.Errorf("store: recording migration %d: %w", m.version, err)
	}
	return tx.Commit()
}

// AppliedMigrations lists what has run, for diagnostics.
func (d *DB) AppliedMigrations() ([]int, error) { return d.appliedVersions() }

var _ = sql.ErrNoRows
