package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ok(target, scanner string) finding.ScanOutcome {
	return finding.ScanOutcome{TargetID: target, Scanner: scanner, OK: true}
}

func failed(target, scanner, why string) finding.ScanOutcome {
	return finding.ScanOutcome{TargetID: target, Scanner: scanner, OK: false, Err: why}
}

// The first run of a project has no history, so nothing can be stale yet.
func TestMissingStateIsNotAnError(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("a missing state file was an error: %v", err)
	}
	if len(s.Targets) != 0 {
		t.Fatal("a missing state file produced targets")
	}
	if len(s.Stale(time.Hour, now)) != 0 {
		t.Fatal("an empty state reported something stale")
	}
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "state.json")

	s := New()
	s.Record([]finding.ScanOutcome{ok("host:a", "ssh-audit")}, now)
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}

	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := back.Targets["host:a"].LastSuccess
	if got == nil || !got.Equal(now) {
		t.Fatalf("last success = %v", got)
	}
}

// A partial picture recorded as a success is how a target goes unexamined for
// weeks while looking fine.
func TestOneFailingScannerMeansTheTargetDidNotSucceed(t *testing.T) {
	s := New()
	s.Record([]finding.ScanOutcome{
		ok("host:a", "ssh-audit"),
		failed("host:a", "port-scan", "connection refused"),
	}, now)

	got := s.Targets["host:a"]
	if got.LastSuccess != nil {
		t.Fatal("a target with a failing scanner was recorded as successfully scanned")
	}
	if !got.LastAttempt.Equal(now) {
		t.Fatal("the attempt was not recorded")
	}
	if got.LastError == "" {
		t.Fatal("the failure reason was discarded, so nobody can act on it")
	}
}

func TestSuccessClearsAPreviousError(t *testing.T) {
	s := New()
	s.Record([]finding.ScanOutcome{failed("host:a", "ssh-audit", "handshake failed")}, now)
	s.Record([]finding.ScanOutcome{ok("host:a", "ssh-audit")}, now.Add(time.Hour))

	got := s.Targets["host:a"]
	if got.LastError != "" {
		t.Fatalf("a recovered target still carries %q", got.LastError)
	}
	if got.LastSuccess == nil {
		t.Fatal("recovery was not recorded")
	}
}

func TestStaleAfterSuccessfulScansStop(t *testing.T) {
	s := New()
	s.Record([]finding.ScanOutcome{ok("host:a", "ssh-audit")}, now)

	if got := s.Stale(48*time.Hour, now.Add(24*time.Hour)); len(got) != 0 {
		t.Fatalf("reported stale inside the window: %v", got)
	}

	got := s.Stale(48*time.Hour, now.Add(72*time.Hour))
	if len(got) != 1 {
		t.Fatalf("got %d stale targets, want 1", len(got))
	}
	if got[0].Never {
		t.Fatal("a target with a recorded success was marked never-scanned")
	}
	if got[0].Age < 72*time.Hour {
		t.Fatalf("age = %s", got[0].Age)
	}
}

// The case this check exists for: a scanner that has quietly been failing.
func TestNeverSucceededBecomesStale(t *testing.T) {
	s := New()
	s.Record([]finding.ScanOutcome{failed("host:a", "ssh-audit", "permission denied")}, now)

	if got := s.Stale(48*time.Hour, now.Add(time.Hour)); len(got) != 0 {
		t.Fatal("reported stale before the threshold")
	}

	got := s.Stale(48*time.Hour, now.Add(72*time.Hour))
	if len(got) != 1 || !got[0].Never {
		t.Fatalf("got %+v, want one never-succeeded entry", got)
	}
	if got[0].LastError == "" {
		t.Fatal("the reason was lost, which is usually the answer")
	}
	if !contains(got[0].Describe(), "never been scanned successfully") {
		t.Fatalf("description reads badly: %q", got[0].Describe())
	}
}

func TestZeroThresholdDisablesTheCheck(t *testing.T) {
	s := New()
	s.Record([]finding.ScanOutcome{ok("host:a", "ssh-audit")}, now)
	if got := s.Stale(0, now.Add(10*365*24*time.Hour)); got != nil {
		t.Fatalf("the check ran with no threshold set: %v", got)
	}
}

func TestStaleIsOrdered(t *testing.T) {
	s := New()
	for _, id := range []string{"host:c", "host:a", "host:b"} {
		s.Record([]finding.ScanOutcome{ok(id, "s")}, now)
	}
	got := s.Stale(time.Hour, now.Add(48*time.Hour))
	if len(got) != 3 {
		t.Fatalf("got %d", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].TargetID > got[i].TargetID {
			t.Fatal("stale targets are not ordered, so two runs print differently")
		}
	}
}

// A removed host must not be reported as stale forever. That this also
// silences the alert is the reason the config lives in version control.
func TestForgetDropsTargetsNoLongerConfigured(t *testing.T) {
	s := New()
	s.Record([]finding.ScanOutcome{ok("host:a", "s"), ok("host:b", "s")}, now)

	s.Forget([]string{"host:a"})

	if _, present := s.Targets["host:b"]; present {
		t.Fatal("a removed target was kept")
	}
	if _, present := s.Targets["host:a"]; !present {
		t.Fatal("a configured target was dropped")
	}
}

func contains(h, n string) bool {
	return len(n) > 0 && len(h) >= len(n) && indexOf(h, n) >= 0
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}

// "Never" must read as absence in the file, not as the zero instant, or
// anybody opening state.json has to decode a date to learn there isn't one.
func TestNeverSucceededIsAbsentFromTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := New()
	s.Record([]finding.ScanOutcome{failed("host:a", "ssh-audit", "denied")}, now)
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if contains(string(raw), "0001-01-01") {
		t.Fatalf("the zero instant was written as a date:\n%s", raw)
	}
	if contains(string(raw), "last_success") {
		t.Fatalf("a target that never succeeded carries a last_success field:\n%s", raw)
	}
}
