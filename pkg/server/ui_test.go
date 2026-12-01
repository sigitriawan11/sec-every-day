package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/halt"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

func page(t *testing.T, ts interface{ URLer() string }, path, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, ts.URLer()+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 64<<10)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, b.String()
}

type urlWrap struct{ u string }

func (w urlWrap) URLer() string { return w.u }

func TestDashboardRenders(t *testing.T) {
	ts, db, _ := serve(t, secret.Value{})
	seedFinding(t, db, "CVE-2024-0001", finding.SeverityCritical)

	code, body := page(t, urlWrap{ts.URL}, "/", "")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	for _, want := range []string{"sec-every-day", "CVE-2024-0001", "critical", "Open findings"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not mention %q", want)
		}
	}
}

// An empty list means nothing was found only when something looked.
func TestEmptyDashboardDoesNotClaimSafety(t *testing.T) {
	ts, _, _ := serve(t, secret.Value{})

	_, body := page(t, urlWrap{ts.URL}, "/", "")
	if !strings.Contains(body, "absence of") {
		t.Fatalf("an unscanned estate was presented as clean:\n%s", body)
	}
	if strings.Contains(body, "No open findings") {
		t.Fatal("an estate that was never scanned reported no findings")
	}
}

// The picture is as old as the halt, and the page has to say so.
func TestHaltIsShownAsABanner(t *testing.T) {
	ts, _, haltPath := serve(t, secret.Value{})
	if err := halt.Engage(haltPath, "incident 42"); err != nil {
		t.Fatal(err)
	}

	_, body := page(t, urlWrap{ts.URL}, "/", "")
	if !strings.Contains(body, "Scanning is halted") || !strings.Contains(body, "incident 42") {
		t.Fatalf("the halt was not surfaced:\n%s", body)
	}
}

// A run with no findings and three failed scans is not a clean run.
func TestFailedScansAreBannered(t *testing.T) {
	ts, db, _ := serve(t, secret.Value{})
	if err := db.RecordOutcomes([]finding.ScanOutcome{
		{TargetID: "host:b", Scanner: "trivy", OK: false, Err: "exit 2"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	_, body := page(t, urlWrap{ts.URL}, "/", "")
	if !strings.Contains(body, "did not complete") || !strings.Contains(body, "unknown, not clean") {
		t.Fatalf("a failed scan was not surfaced:\n%s", body)
	}
}

// Something fixed that came back means a control failed, which is a stronger
// signal than a new finding.
func TestRegressionsAreListedFirst(t *testing.T) {
	ts, db, _ := serve(t, secret.Value{})
	seedFinding(t, db, "CVE-2024-0002", finding.SeverityLow)

	f, err := finding.New(finding.Raw{
		Identity: finding.DependencyIdentity("repo:api", "CVE-2024-0003", "npm", "left-pad"),
		Title:    "regressed-one", Severity: finding.SeverityLow,
		Evidence: finding.NewEvidence("snippet", "x"), Source: "osv",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.State = finding.StateRegressed
	if err := db.UpsertFindings([]finding.Finding{f}); err != nil {
		t.Fatal(err)
	}

	_, body := page(t, urlWrap{ts.URL}, "/", "")
	reg := strings.Index(body, "regressed-one")
	other := strings.Index(body, "CVE-2024-0002")
	if reg < 0 || other < 0 || reg > other {
		t.Fatalf("regressions are not listed first (%d vs %d)", reg, other)
	}
}

// A dashboard listing somebody's weaknesses should not be able to send them
// anywhere else.
func TestPageIsLockedDown(t *testing.T) {
	ts, _, _ := serve(t, secret.Value{})

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %q", want, csp)
		}
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Error("the page can be framed")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("the page can be sniffed")
	}
}

// Vendored, not fetched: a tool that promises never to phone home cannot pull
// its own script from a CDN.
func TestAssetsAreEmbeddedAndServedLocally(t *testing.T) {
	ts, _, _ := serve(t, secret.Value{})

	for _, path := range []string{"/ui/style.css", "/ui/htmx.min.js"} {
		code, body := page(t, urlWrap{ts.URL}, path, "")
		if code != http.StatusOK {
			t.Errorf("%s returned %d", path, code)
		}
		if len(body) == 0 {
			t.Errorf("%s was empty", path)
		}
	}

	_, html := page(t, urlWrap{ts.URL}, "/", "")
	if strings.Contains(html, "//unpkg.com") || strings.Contains(html, "cdn.") {
		t.Fatal("the page loads a script from somewhere else")
	}
}

// The page is data about the estate, so it needs the token.
func TestDashboardNeedsTheToken(t *testing.T) {
	ts, _, _ := serve(t, secret.NewValue(testToken))

	if code, _ := page(t, urlWrap{ts.URL}, "/", ""); code != http.StatusUnauthorized {
		t.Fatalf("the dashboard was readable without a token: %d", code)
	}
	if code, _ := page(t, urlWrap{ts.URL}, "/", testToken); code != http.StatusOK {
		t.Fatalf("the dashboard was unreadable with the token: %d", code)
	}
	// A stylesheet behind a token breaks the page and protects nothing.
	if code, _ := page(t, urlWrap{ts.URL}, "/ui/style.css", ""); code != http.StatusOK {
		t.Fatalf("the stylesheet required a token: %d", code)
	}
}

func TestUnknownPathIsNotFound(t *testing.T) {
	ts, _, _ := serve(t, secret.Value{})
	if code, _ := page(t, urlWrap{ts.URL}, "/nonsense", ""); code != http.StatusNotFound {
		t.Fatalf("status = %d for an unknown path", code)
	}
}

var _ = store.SchemaVersion
