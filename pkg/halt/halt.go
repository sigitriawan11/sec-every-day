// Package halt is the kill switch.
//
// It is a file, and that is the whole design. A kill switch is needed exactly
// when things are going wrong, which is when an API endpoint is least likely
// to answer: the process may be wedged, the database may be locked, the
// scheduler may be in the middle of the scan somebody wants stopped.
//
// A file works from a shell, from a configuration management tool, and from
// somebody's phone over SSH:
//
//	touch .secday/HALT
//
// Checked before every scan begins, by the scheduler and by the CLI alike, so
// the same gesture stops a CI run.
package halt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileName is the conventional name inside the state directory.
const FileName = "HALT"

// Status is what the kill switch says.
type Status struct {
	// Engaged reports whether scanning is stopped.
	Engaged bool
	// Reason is whatever was written into the file. Empty is fine: an
	// operator stopping an incident at three in the morning should not have
	// to explain themselves to a program first.
	Reason string
	// Since is when the file appeared.
	Since time.Time
}

// Describe renders the status for a report.
func (s Status) Describe() string {
	if !s.Engaged {
		return "scanning is permitted"
	}
	out := "scanning is halted"
	if !s.Since.IsZero() {
		out += " since " + s.Since.Format(time.RFC3339)
	}
	if s.Reason != "" {
		out += ": " + s.Reason
	}
	return out
}

// Check reads the kill switch.
//
// Any error other than the file being absent is treated as engaged. If we
// cannot tell whether somebody asked us to stop, stopping is the answer that
// cannot cause harm.
func Check(path string) Status {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return Status{}
	}
	if err != nil {
		return Status{Engaged: true, Reason: "cannot read the halt file: " + err.Error()}
	}

	s := Status{Engaged: true, Since: info.ModTime()}
	if b, err := os.ReadFile(path); err == nil {
		s.Reason = strings.TrimSpace(string(b))
	}
	return s
}

// Engage stops scanning.
func Engage(path, reason string) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("halt: %w", err)
		}
	}
	body := strings.TrimSpace(reason)
	if body != "" {
		body += "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return fmt.Errorf("halt: %w", err)
	}
	return nil
}

// Release permits scanning again. Releasing a switch that was never engaged
// is not an error: the caller wanted scanning permitted, and it is.
func Release(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("halt: %w", err)
	}
	return nil
}

// Path returns the conventional location beside a state directory.
func Path(dir string) string { return filepath.Join(dir, FileName) }
