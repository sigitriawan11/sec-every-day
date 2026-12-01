package snapshot

import (
	"path/filepath"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func snap(kind string, items ...string) Snapshot {
	return Snapshot{Kind: kind, TakenAt: now, Items: items}
}

// Everything looks new the first time. A tool that greets a new installation
// with a hundred "this changed" alerts gets switched off that afternoon.
func TestFirstObservationIsNotAChange(t *testing.T) {
	s := New()
	c := s.Compare("host:a", snap("ports", "22/tcp", "443/tcp"))

	if !c.First {
		t.Fatal("the first observation was not marked as such")
	}
	if c.Reportable() {
		t.Fatal("the first observation would have produced findings")
	}
}

func TestAdditionsAndRemovals(t *testing.T) {
	s := New()
	s.Put("host:a", snap("ports", "22/tcp", "443/tcp"))

	c := s.Compare("host:a", snap("ports", "22/tcp", "6379/tcp"))

	if !c.Reportable() {
		t.Fatal("a real change was not reportable")
	}
	if len(c.Added) != 1 || c.Added[0] != "6379/tcp" {
		t.Fatalf("added = %v", c.Added)
	}
	// A service that vanished is either an outage or a machine that is no
	// longer the one it was.
	if len(c.Removed) != 1 || c.Removed[0] != "443/tcp" {
		t.Fatalf("removed = %v", c.Removed)
	}
	if c.Since.IsZero() {
		t.Fatal("the change does not say what it is being compared against")
	}
}

// Two observations of the same state must compare equal regardless of the
// order things were discovered in.
func TestOrderAndDuplicatesDoNotMatter(t *testing.T) {
	s := New()
	s.Put("host:a", snap("ports", "443/tcp", "22/tcp", "22/tcp", "  "))

	c := s.Compare("host:a", snap("ports", "22/tcp", "443/tcp"))
	if !c.Empty() {
		t.Fatalf("the same state compared as changed: %+v", c)
	}
}

func TestKindsAreIndependent(t *testing.T) {
	s := New()
	s.Put("host:a", snap("ports", "22/tcp"))

	// A first observation of a different kind on the same target.
	c := s.Compare("host:a", snap("dns.records", "A 203.0.113.1"))
	if !c.First {
		t.Fatal("a new kind was compared against another kind's snapshot")
	}
}

func TestTargetsAreIndependent(t *testing.T) {
	s := New()
	s.Put("host:a", snap("ports", "22/tcp"))

	if c := s.Compare("host:b", snap("ports", "22/tcp")); !c.First {
		t.Fatal("one target's snapshot was used for another")
	}
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "snapshots.json")

	s := New()
	s.Put("host:a", snap("ports", "22/tcp", "443/tcp"))
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}

	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := back.Compare("host:a", snap("ports", "22/tcp", "443/tcp")); !c.Empty() || c.First {
		t.Fatalf("round trip lost the snapshot: %+v", c)
	}
}

// The first run has nothing to compare against.
func TestMissingStoreIsNotAnError(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("a missing store was an error: %v", err)
	}
	if c := s.Compare("host:a", snap("ports", "22/tcp")); !c.First {
		t.Fatal("an empty store did not report a first observation")
	}
}

func TestForgetDropsEveryKindForARemovedTarget(t *testing.T) {
	s := New()
	s.Put("host:a", snap("ports", "22/tcp"))
	s.Put("host:a", snap("dns.records", "A 203.0.113.1"))
	s.Put("host:b", snap("ports", "22/tcp"))

	s.Forget([]string{"host:a"})

	if _, ok := s.Get("host:b", "ports"); ok {
		t.Fatal("a removed target was kept")
	}
	if _, ok := s.Get("host:a", "ports"); !ok {
		t.Fatal("a configured target lost a snapshot")
	}
	if _, ok := s.Get("host:a", "dns.records"); !ok {
		t.Fatal("Forget dropped a kind it should have kept")
	}
}

func TestDescribe(t *testing.T) {
	s := New()
	s.Put("host:a", snap("ports", "443/tcp"))

	got := s.Compare("host:a", snap("ports", "6379/tcp")).Describe()
	if got == "no change" {
		t.Fatal("a change described itself as none")
	}
	for _, want := range []string{"appeared", "6379/tcp", "gone", "443/tcp"} {
		if !contains(got, want) {
			t.Errorf("description %q does not mention %q", got, want)
		}
	}
}

func contains(h, n string) bool {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return true
		}
	}
	return false
}
