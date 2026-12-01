package halt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAbsentMeansPermitted(t *testing.T) {
	if s := Check(filepath.Join(t.TempDir(), "HALT")); s.Engaged {
		t.Fatal("scanning was halted with no halt file")
	}
}

func TestEngageAndRelease(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nested", "HALT")

	if err := Engage(p, "incident 42: do not touch prod"); err != nil {
		t.Fatal(err)
	}
	s := Check(p)
	if !s.Engaged {
		t.Fatal("engaging did not halt scanning")
	}
	if s.Reason != "incident 42: do not touch prod" {
		t.Fatalf("reason = %q", s.Reason)
	}
	if s.Since.IsZero() {
		t.Fatal("no time recorded")
	}

	if err := Release(p); err != nil {
		t.Fatal(err)
	}
	if Check(p).Engaged {
		t.Fatal("releasing did not permit scanning")
	}
}

// An operator stopping an incident at three in the morning should not have to
// explain themselves to a program first.
func TestReasonIsOptional(t *testing.T) {
	p := filepath.Join(t.TempDir(), "HALT")
	if err := Engage(p, ""); err != nil {
		t.Fatal(err)
	}
	s := Check(p)
	if !s.Engaged {
		t.Fatal("an empty reason did not halt scanning")
	}
	if s.Reason != "" {
		t.Fatalf("reason = %q", s.Reason)
	}
}

// The gesture the documentation promises.
func TestPlainTouchWorks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "HALT")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	if !Check(p).Engaged {
		t.Fatal("touching the file did not halt scanning")
	}
}

func TestReleasingWhenNotEngagedIsFine(t *testing.T) {
	if err := Release(filepath.Join(t.TempDir(), "HALT")); err != nil {
		t.Fatalf("releasing an unengaged switch was an error: %v", err)
	}
}

// If we cannot tell whether somebody asked us to stop, stopping is the answer
// that cannot cause harm.
func TestUnreadableHaltFileCountsAsEngaged(t *testing.T) {
	dir := t.TempDir()
	// A directory where a file is expected: Stat succeeds, ReadFile fails.
	p := filepath.Join(dir, "HALT")
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if s := Check(p); !s.Engaged {
		t.Fatal("an unreadable halt file was treated as permission to scan")
	}
}
