package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/halt"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

const testToken = "TEST-SERVER-TOKEN-0123456789"

func newDB(t *testing.T) (*store.DB, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "secday.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, halt.Path(dir)
}

func serve(t *testing.T, token secret.Value) (*httptest.Server, *store.DB, string) {
	t.Helper()
	db, haltPath := newDB(t)

	s, err := New(Config{Listen: DefaultListen}, db, haltPath, token, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.mux)
	t.Cleanup(ts.Close)
	return ts, db, haltPath
}

func get(t *testing.T, ts *httptest.Server, path, token string) (*http.Response, map[string]any) {
	t.Helper()
	return do(t, ts, http.MethodGet, path, token)
}

func do(t *testing.T, ts *httptest.Server, method, path, token string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp, body
}

// The decision ADR-0004 exists for. An unauthenticated instance on a public
// address hands over every credential it holds.
func TestRefusesToLeaveLoopbackWithoutAToken(t *testing.T) {
	db, haltPath := newDB(t)

	for _, addr := range []string{"0.0.0.0:7777", ":7777", "203.0.113.10:7777", "[::]:7777"} {
		if _, err := New(Config{Listen: addr}, db, haltPath, secret.Value{}, Options{}); err == nil {
			t.Errorf("%s was accepted with no token", addr)
		} else if !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s: the error does not say it refused: %v", addr, err)
		}
	}

	// With a token, the same addresses are allowed.
	for _, addr := range []string{"0.0.0.0:7777", "203.0.113.10:7777"} {
		if _, err := New(Config{Listen: addr}, db, haltPath, secret.NewValue(testToken), Options{}); err != nil {
			t.Errorf("%s with a token was refused: %v", addr, err)
		}
	}
}

func TestLoopbackNeedsNoToken(t *testing.T) {
	db, haltPath := newDB(t)
	for _, addr := range []string{"127.0.0.1:7777", "localhost:7777", "[::1]:7777"} {
		if _, err := New(Config{Listen: addr}, db, haltPath, secret.Value{}, Options{}); err != nil {
			t.Errorf("%s was refused: %v", addr, err)
		}
	}
}

// A hostname that is not "localhost" could resolve anywhere, and guessing in
// that direction is the expensive mistake.
func TestUnknownHostnameIsTreatedAsExposed(t *testing.T) {
	db, haltPath := newDB(t)
	if _, err := New(Config{Listen: "secday.internal:7777"}, db, haltPath, secret.Value{}, Options{}); err == nil {
		t.Fatal("a hostname that could resolve anywhere was treated as loopback")
	}
}

func TestDefaultListenIsLoopback(t *testing.T) {
	ok, err := isLoopback(DefaultListen)
	if err != nil || !ok {
		t.Fatalf("the default listen address is not loopback: %v %v", ok, err)
	}
}

// --- authentication -------------------------------------------------------

func TestTokenIsRequiredWhenConfigured(t *testing.T) {
	ts, _, _ := serve(t, secret.NewValue(testToken))

	resp, body := get(t, ts, "/api/findings", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d without a token", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Error("no WWW-Authenticate header")
	}
	if body["error"] == nil {
		t.Error("no error message")
	}

	if resp, _ := get(t, ts, "/api/findings", "wrong-token"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d with the wrong token", resp.StatusCode)
	}
	if resp, _ := get(t, ts, "/api/findings", testToken); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d with the right token", resp.StatusCode)
	}
}

// A liveness probe that needs a credential fails for the wrong reason.
func TestHealthNeedsNoToken(t *testing.T) {
	ts, _, _ := serve(t, secret.NewValue(testToken))

	resp, body := get(t, ts, "/healthz", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["ok"] != true {
		t.Fatalf("body = %v", body)
	}
	// And it must say nothing about the estate.
	if _, leaked := body["findings"]; leaked {
		t.Fatal("the health endpoint reports findings")
	}
}

// --- data -----------------------------------------------------------------

func seedFinding(t *testing.T, db *store.DB, rule string, sev finding.Severity) {
	t.Helper()
	f, err := finding.New(finding.Raw{
		Identity: finding.DependencyIdentity("repo:api", rule, "npm", "lodash"),
		Title:    rule, Severity: sev,
		Evidence: finding.NewEvidence("snippet", "lodash@4.17.20"),
		Source:   "osv",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.ApplyPriority(finding.PriorityInputs{Severity: sev})
	if err := db.UpsertFindings([]finding.Finding{f}); err != nil {
		t.Fatal(err)
	}
}

func TestFindingsEndpoint(t *testing.T) {
	ts, db, _ := serve(t, secret.Value{})
	seedFinding(t, db, "CVE-2024-0001", finding.SeverityCritical)
	seedFinding(t, db, "CVE-2024-0002", finding.SeverityLow)

	resp, body := get(t, ts, "/api/findings", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["count"].(float64) != 2 {
		t.Fatalf("count = %v", body["count"])
	}
	// Empty lists must serialise as [] rather than null.
	if body["findings"] == nil {
		t.Fatal("findings was null")
	}

	// Highest priority first, so a client that reads the first item reads the
	// most urgent one.
	list := body["findings"].([]any)
	first := list[0].(map[string]any)
	if first["severity"] != "critical" {
		t.Fatalf("first severity = %v", first["severity"])
	}

	if _, b := get(t, ts, "/api/findings?target=repo:other", ""); b["count"].(float64) != 0 {
		t.Fatal("the target filter was ignored")
	}
	if r, _ := get(t, ts, "/api/findings?state=nonsense", ""); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("an unknown state returned %d", r.StatusCode)
	}
	if r, _ := get(t, ts, "/api/findings?limit=0", ""); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("limit=0 returned %d", r.StatusCode)
	}
}

// A run with no findings and three failed scans is not a clean run.
func TestOutcomesCountFailuresSeparately(t *testing.T) {
	ts, db, _ := serve(t, secret.Value{})
	if err := db.RecordOutcomes([]finding.ScanOutcome{
		{TargetID: "host:a", Scanner: "s", OK: true},
		{TargetID: "host:b", Scanner: "s", OK: false, Err: "refused"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	_, body := get(t, ts, "/api/outcomes", "")
	if body["failed"].(float64) != 1 {
		t.Fatalf("failed = %v", body["failed"])
	}
}

func TestHaltOverTheAPI(t *testing.T) {
	ts, db, haltPath := serve(t, secret.Value{})

	if _, body := get(t, ts, "/api/halt", ""); body["engaged"] != false {
		t.Fatalf("engaged = %v before halting", body["engaged"])
	}

	if resp, body := do(t, ts, http.MethodPost, "/api/halt?reason=incident+42", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	} else if body["engaged"] != true || body["reason"] != "incident 42" {
		t.Fatalf("body = %v", body)
	}
	// The file is the mechanism; the API only writes it.
	if !halt.Check(haltPath).Engaged {
		t.Fatal("the API did not write the halt file")
	}

	// Stopping and starting scanning should be answerable for afterwards.
	var audits int
	if err := db.SQL().QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("%d audit rows after halting", audits)
	}

	if _, body := do(t, ts, http.MethodDelete, "/api/halt", ""); body["engaged"] != false {
		t.Fatalf("still engaged after release: %v", body)
	}
}

// --- hardening ------------------------------------------------------------

func TestRateLimited(t *testing.T) {
	ts, _, _ := serve(t, secret.Value{})

	var limited bool
	for i := 0; i < 80; i++ {
		if resp, _ := get(t, ts, "/api/findings", ""); resp.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("the api accepted eighty requests without limiting")
	}
}

// Anybody can send X-Forwarded-For, and trusting it would let one client
// exhaust everybody else's budget.
func TestForwardedHeaderDoesNotChangeTheRateLimitKey(t *testing.T) {
	ts, _, _ := serve(t, secret.Value{})

	var limited bool
	for i := 0; i < 80; i++ {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/findings", nil)
		req.Header.Set("X-Forwarded-For", "10.0.0."+strings.TrimSpace(string(rune('0'+i%10))))
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("a spoofed forwarding header evaded the rate limit")
	}
}

func TestResponsesAreNotSniffable(t *testing.T) {
	ts, _, _ := serve(t, secret.Value{})
	resp, _ := get(t, ts, "/api/findings", "")
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("responses can be sniffed as something other than data")
	}
}

func TestServeStopsWithTheContext(t *testing.T) {
	db, haltPath := newDB(t)
	s, err := New(Config{Listen: "127.0.0.1:0"}, db, haltPath, secret.Value{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serveOn(ctx, ln) }()

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not stop when the context was cancelled")
	}
}
