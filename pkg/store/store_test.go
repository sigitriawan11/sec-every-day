package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/snapshot"
	"github.com/sigitriawan11/sec-every-day/pkg/state"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func open(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "nested", "secday.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestOpenCreatesTheSchema(t *testing.T) {
	db := open(t)

	applied, err := db.AppliedMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != len(migrations) {
		t.Fatalf("applied %v, want %d migrations", applied, len(migrations))
	}
}

// Opening twice must be a no-op the second time, or every start would try to
// recreate tables that already exist.
func TestMigrationsAreIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secday.db")

	for i := 0; i < 3; i++ {
		db, err := Open(path)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		applied, err := db.AppliedMigrations()
		if err != nil {
			t.Fatal(err)
		}
		if len(applied) != len(migrations) {
			t.Fatalf("open %d applied %v", i, applied)
		}
		db.Close()
	}
}

// Running an older binary against a newer database would silently write rows
// the newer schema does not expect.
func TestNewerSchemaIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secday.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().Exec(
		`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		SchemaVersion()+1, "from the future", formatTime(now)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	if _, err := Open(path); err == nil {
		t.Fatal("a database from a newer build was opened")
	} else if !contains(err.Error(), "upgrade secday") {
		t.Fatalf("the error does not say what to do: %v", err)
	}
}

// --- state ----------------------------------------------------------------

func TestStateRoundTrip(t *testing.T) {
	db := open(t)

	s := state.New()
	s.Record([]finding.ScanOutcome{
		{TargetID: "host:a", Scanner: "ssh-audit", OK: true},
		{TargetID: "host:b", Scanner: "ssh-audit", OK: false, Err: "handshake failed"},
	}, now)

	if err := db.PutState(s); err != nil {
		t.Fatal(err)
	}
	back, err := db.State()
	if err != nil {
		t.Fatal(err)
	}

	a := back.Targets["host:a"]
	if a.LastSuccess == nil || !a.LastSuccess.Equal(now) {
		t.Fatalf("host:a last success = %v", a.LastSuccess)
	}
	b := back.Targets["host:b"]
	// "Never succeeded" must survive as an absence, not as the zero instant.
	if b.LastSuccess != nil {
		t.Fatalf("host:b carries a success it never had: %v", b.LastSuccess)
	}
	if b.LastError == "" {
		t.Fatal("the failure reason was lost")
	}
}

// Forget has already dropped targets that are gone; a merge would resurrect
// them.
func TestPutStateReplacesRatherThanMerges(t *testing.T) {
	db := open(t)

	first := state.New()
	first.Record([]finding.ScanOutcome{{TargetID: "host:gone", Scanner: "s", OK: true}}, now)
	if err := db.PutState(first); err != nil {
		t.Fatal(err)
	}

	second := state.New()
	second.Record([]finding.ScanOutcome{{TargetID: "host:a", Scanner: "s", OK: true}}, now)
	if err := db.PutState(second); err != nil {
		t.Fatal(err)
	}

	back, _ := db.State()
	if _, present := back.Targets["host:gone"]; present {
		t.Fatal("a removed target survived")
	}
}

// --- snapshots ------------------------------------------------------------

func TestSnapshotRoundTrip(t *testing.T) {
	db := open(t)

	s := snapshot.New()
	s.Put("host:a", snapshot.Snapshot{Kind: "ports", TakenAt: now, Items: []string{"22/tcp", "443/tcp"}})
	s.Put("host:a", snapshot.Snapshot{Kind: "dns.records", TakenAt: now, Items: []string{"A 203.0.113.1"}})

	if err := db.PutSnapshots(s); err != nil {
		t.Fatal(err)
	}
	back, err := db.Snapshots()
	if err != nil {
		t.Fatal(err)
	}

	// The whole point: a later observation can be compared with this one.
	c := back.Compare("host:a", snapshot.Snapshot{Kind: "ports", TakenAt: now, Items: []string{"22/tcp", "6379/tcp"}})
	if c.First {
		t.Fatal("the stored snapshot was not found")
	}
	if len(c.Added) != 1 || c.Added[0] != "6379/tcp" {
		t.Fatalf("added = %v", c.Added)
	}
	if len(c.Removed) != 1 || c.Removed[0] != "443/tcp" {
		t.Fatalf("removed = %v", c.Removed)
	}
	if _, ok := back.Get("host:a", "dns.records"); !ok {
		t.Fatal("a second kind on the same target was lost")
	}
}

// --- findings -------------------------------------------------------------

func mkFinding(t *testing.T, rule string, sev finding.Severity, at time.Time) finding.Finding {
	t.Helper()
	f, err := finding.New(finding.Raw{
		Identity: finding.DependencyIdentity("repo:api", rule, "npm", "lodash"),
		Title:    rule + " in lodash",
		Severity: sev,
		Evidence: finding.NewEvidence("snippet", "lodash@4.17.20"),
		Fix:      "upgrade",
		Source:   "osv",
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	f.ApplyPriority(finding.PriorityInputs{Severity: sev, KEV: true, Internet: true})
	return f
}

func TestFindingRoundTrip(t *testing.T) {
	db := open(t)
	f := mkFinding(t, "CVE-2024-0001", finding.SeverityHigh, now)

	if err := db.UpsertFindings([]finding.Finding{f}); err != nil {
		t.Fatal(err)
	}
	back, err := db.Findings(FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 1 {
		t.Fatalf("got %d findings", len(back))
	}

	g := back[0]
	if g.Fingerprint != f.Fingerprint || g.GroupKey != f.GroupKey || g.Title != f.Title {
		t.Fatalf("identity lost: %+v", g)
	}
	if g.Severity != f.Severity || g.Priority != f.Priority {
		t.Fatalf("ranking lost: %+v", g)
	}
	// Priority has to stay explainable after a round trip, or the number is
	// just a number.
	if len(g.PriorityWhy) != len(f.PriorityWhy) {
		t.Fatalf("priority_why = %v", g.PriorityWhy)
	}
	if len(g.Sources) != 1 || g.Sources[0] != "osv" {
		t.Fatalf("sources = %v", g.Sources)
	}
	if !g.FirstSeen.Equal(f.FirstSeen) || !g.LastSeen.Equal(f.LastSeen) {
		t.Fatalf("timestamps lost: %v %v", g.FirstSeen, g.LastSeen)
	}
}

// "Open since March" is the number that matters to whoever has to explain it.
func TestUpsertKeepsTheEarliestFirstSeen(t *testing.T) {
	db := open(t)

	first := mkFinding(t, "CVE-2024-0001", finding.SeverityHigh, now)
	if err := db.UpsertFindings([]finding.Finding{first}); err != nil {
		t.Fatal(err)
	}

	later := mkFinding(t, "CVE-2024-0001", finding.SeverityCritical, now.Add(30*24*time.Hour))
	if err := db.UpsertFindings([]finding.Finding{later}); err != nil {
		t.Fatal(err)
	}

	back, _ := db.Findings(FindingFilter{})
	if len(back) != 1 {
		t.Fatalf("the upsert duplicated the finding: %d rows", len(back))
	}
	if !back[0].FirstSeen.Equal(first.FirstSeen) {
		t.Fatalf("first seen = %v, want the earlier date", back[0].FirstSeen)
	}
	if !back[0].LastSeen.Equal(later.LastSeen) {
		t.Fatalf("last seen = %v, want the later date", back[0].LastSeen)
	}
	if back[0].Severity != finding.SeverityCritical {
		t.Fatalf("severity = %q, want the updated one", back[0].Severity)
	}
}

func TestFindingsAreOrderedAndFilterable(t *testing.T) {
	db := open(t)

	low := mkFinding(t, "CVE-2024-0002", finding.SeverityLow, now)
	high := mkFinding(t, "CVE-2024-0001", finding.SeverityCritical, now)
	if err := db.UpsertFindings([]finding.Finding{low, high}); err != nil {
		t.Fatal(err)
	}

	back, _ := db.Findings(FindingFilter{})
	if len(back) != 2 || back[0].Priority < back[1].Priority {
		t.Fatalf("not ordered by priority: %+v", back)
	}

	if got, _ := db.Findings(FindingFilter{State: finding.StateOpen}); len(got) != 2 {
		t.Fatalf("state filter returned %d", len(got))
	}
	if got, _ := db.Findings(FindingFilter{State: finding.StateFixed}); len(got) != 0 {
		t.Fatalf("state filter returned %d for an unused state", len(got))
	}
	if got, _ := db.Findings(FindingFilter{TargetID: "repo:other"}); len(got) != 0 {
		t.Fatalf("target filter returned %d", len(got))
	}
	if got, _ := db.Findings(FindingFilter{Limit: 1}); len(got) != 1 {
		t.Fatalf("limit returned %d", len(got))
	}
}

func TestAcceptedUntilSurvives(t *testing.T) {
	db := open(t)

	f := mkFinding(t, "CVE-2024-0001", finding.SeverityHigh, now)
	until := now.Add(30 * 24 * time.Hour)
	if err := f.Accept(until, now); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertFindings([]finding.Finding{f}); err != nil {
		t.Fatal(err)
	}

	back, _ := db.Findings(FindingFilter{})
	if back[0].State != finding.StateAccepted {
		t.Fatalf("state = %q", back[0].State)
	}
	if back[0].AcceptedUntil == nil || !back[0].AcceptedUntil.Equal(until) {
		t.Fatalf("expiry lost: %v", back[0].AcceptedUntil)
	}
}

// --- outcomes and audit ---------------------------------------------------

// A run with no findings and three failed scans is not a clean run.
func TestOutcomesRecordFailuresToo(t *testing.T) {
	db := open(t)

	if err := db.RecordOutcomes([]finding.ScanOutcome{
		{TargetID: "host:a", Scanner: "ssh-audit", OK: true},
		{TargetID: "host:b", Scanner: "trivy", OK: false, Err: "exit 2"},
	}, now); err != nil {
		t.Fatal(err)
	}

	back, err := db.RecentOutcomes(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 2 {
		t.Fatalf("got %d outcomes", len(back))
	}

	var failures int
	for _, o := range back {
		if !o.OK {
			failures++
			if o.Err == "" {
				t.Error("a failure was recorded without its reason")
			}
		}
	}
	if failures != 1 {
		t.Fatalf("%d failures recorded, want 1", failures)
	}
}

func TestAudit(t *testing.T) {
	db := open(t)
	if err := db.Audit(now, "token-holder", "accept", "1:abc", "until 2027-01-01"); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d audit rows", n)
	}
}

// --- import ---------------------------------------------------------------

func TestImportLegacyFiles(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	snapPath := filepath.Join(dir, "snapshots.json")

	s := state.New()
	s.Record([]finding.ScanOutcome{{TargetID: "host:a", Scanner: "s", OK: true}}, now)
	if err := s.Save(statePath); err != nil {
		t.Fatal(err)
	}

	snaps := snapshot.New()
	snaps.Put("host:a", snapshot.Snapshot{Kind: "ports", TakenAt: now, Items: []string{"22/tcp"}})
	if err := snaps.Save(snapPath); err != nil {
		t.Fatal(err)
	}

	db := open(t)
	got, err := db.ImportLegacy(statePath, snapPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Targets != 1 || got.Snapshots != 1 {
		t.Fatalf("imported %+v", got)
	}

	back, _ := db.State()
	if _, ok := back.Targets["host:a"]; !ok {
		t.Fatal("state was not imported")
	}

	// Deleting somebody's data as a side effect of an upgrade is not a
	// decision this code gets to make.
	for _, p := range []string{statePath, snapPath} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
}

// A stale file must not overwrite live state on a later start.
func TestImportSkipsWhenTheStoreAlreadyHasData(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	stale := state.New()
	stale.Record([]finding.ScanOutcome{{TargetID: "host:removed", Scanner: "s", OK: true}}, now)
	if err := stale.Save(statePath); err != nil {
		t.Fatal(err)
	}

	db := open(t)
	live := state.New()
	live.Record([]finding.ScanOutcome{{TargetID: "host:current", Scanner: "s", OK: true}}, now)
	if err := db.PutState(live); err != nil {
		t.Fatal(err)
	}

	got, err := db.ImportLegacy(statePath, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Any() {
		t.Fatalf("a stale file was imported over live state: %+v", got)
	}

	back, _ := db.State()
	if _, resurrected := back.Targets["host:removed"]; resurrected {
		t.Fatal("a removed target was resurrected from an old file")
	}
}

func TestImportWithNoFilesIsFine(t *testing.T) {
	db := open(t)
	got, err := db.ImportLegacy(filepath.Join(t.TempDir(), "absent.json"), "")
	if err != nil {
		t.Fatalf("a missing file was an error: %v", err)
	}
	if got.Any() {
		t.Fatal("something was imported from nothing")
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
