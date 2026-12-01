// Package store is the one place anything is remembered.
//
// Findings and their history, scan outcomes, snapshots, target state, events
// and the audit trail all live in a single SQLite file that both the CLI and
// the server open directly. One format, one truth: a project scanned by a
// laptop on Monday and a server on Tuesday does not end up with two.
//
// The baseline is the stated exception. It stays a JSON file in the
// repository, because its whole purpose is to be read by a person in a pull
// request — "these findings are accepted, and this change adds one" — and in
// a database it cannot be. See docs/adr/0004-the-server.md.
package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // pure Go: no CGO, so cross-compilation stays one command
)

// DB is an open store.
type DB struct {
	sql  *sql.DB
	path string
}

// Open opens or creates the store at path and brings its schema up to date.
func Open(path string) (*DB, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	}

	// WAL so a reader is not blocked by the scheduler's writer, and a busy
	// timeout so the one-writer limit shows up as a short wait rather than an
	// immediate failure. foreign_keys because SQLite otherwise ignores them.
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"

	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}

	// SQLite takes one writer at a time. Letting database/sql open several
	// connections turns that limit into lock contention the caller cannot
	// see; one connection makes it an ordinary queue.
	sqlDB.SetMaxOpenConns(1)

	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("store: opening %s: %w", path, err)
	}

	db := &DB{sql: sqlDB, path: path}
	if err := db.migrate(); err != nil {
		sqlDB.Close()
		return nil, err
	}
	return db, nil
}

// Close releases the store.
func (d *DB) Close() error { return d.sql.Close() }

// Path returns the file the store lives in.
func (d *DB) Path() string { return d.path }

// SQL exposes the underlying handle, for the repositories in this package.
func (d *DB) SQL() *sql.DB { return d.sql }

// timeFormat is RFC3339 with nanoseconds: sortable as text, readable by a
// human opening the file with any SQLite client, and unambiguous about zone.
const timeFormat = time.RFC3339Nano

func formatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(timeFormat, s)
}

// nullTime renders an optional instant. A missing time is NULL rather than
// the zero instant, so nothing has to decode a date to learn there isn't one.
func nullTime(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return formatTime(*t)
}
