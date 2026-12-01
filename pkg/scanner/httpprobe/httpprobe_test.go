package httpprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin/conformance"
)

func target(ref string) plugin.Target {
	return plugin.Target{ID: "site:test", Kind: plugin.TargetSite, Ref: ref}
}

func collect(t *testing.T, s plugin.Scanner, ref string) map[string]finding.Raw {
	t.Helper()
	got, err := conformance.Collect(context.Background(), s, target(ref))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	out := map[string]finding.Raw{}
	for _, r := range got {
		key := r.Identity.RuleID
		if r.Identity.Qualifier != "" {
			key += "/" + r.Identity.Qualifier
		}
		out[key] = r
	}
	return out
}

func names(m map[string]finding.Raw) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// --- headers --------------------------------------------------------------

func TestMissingHeadersAreReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)

	h := NewHeaders()
	h.client = srv.Client()
	got := collect(t, h, srv.URL)

	for _, want := range []string{
		"http.missing_csp",
		"http.missing_nosniff",
		"http.missing_referrer_policy",
		"http.missing_frame_protection",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("%s not reported; got %v", want, names(got))
		}
	}
	// HSTS means nothing without TLS, so it must not be reported over http.
	if _, ok := got["http.missing_hsts"]; ok {
		t.Error("HSTS was reported as missing on a plaintext endpoint")
	}
}

func TestPresentHeadersAreNotReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	}))
	t.Cleanup(srv.Close)

	h := NewHeaders()
	h.client = srv.Client()
	got := collect(t, h, srv.URL)

	for _, unwanted := range []string{
		"http.missing_csp", "http.missing_nosniff", "http.missing_referrer_policy",
	} {
		if _, ok := got[unwanted]; ok {
			t.Errorf("%s reported although the header was present", unwanted)
		}
	}
}

// Either header satisfies framing protection. Reporting the older one as
// missing when the modern directive is present is noise.
func TestFrameAncestorsSatisfiesFrameProtection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	}))
	t.Cleanup(srv.Close)

	h := NewHeaders()
	h.client = srv.Client()
	if _, ok := collect(t, h, srv.URL)["http.missing_frame_protection"]; ok {
		t.Fatal("frame protection reported as missing despite a frame-ancestors directive")
	}
}

func TestCORSWildcardWithCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}))
	t.Cleanup(srv.Close)

	h := NewHeaders()
	h.client = srv.Client()
	got := collect(t, h, srv.URL)

	f, ok := got["http.cors_wildcard_with_credentials"]
	if !ok {
		t.Fatalf("not reported; got %v", names(got))
	}
	if f.Severity != finding.SeverityHigh {
		t.Fatalf("severity = %q", f.Severity)
	}
}

// Each cookie gets its own finding, so fixing one does not silently resolve
// the others.
func TestCookieFlagsAreReportedPerCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
		http.SetCookie(w, &http.Cookie{Name: "csrf", Value: "y", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}))
	t.Cleanup(srv.Close)

	h := NewHeaders()
	h.client = srv.Client()
	got := collect(t, h, srv.URL)

	if _, ok := got["http.cookie_without_httponly/session"]; !ok {
		t.Errorf("session cookie not reported; got %v", names(got))
	}
	if _, ok := got["http.cookie_without_httponly/csrf"]; ok {
		t.Error("a cookie with HttpOnly was reported as missing it")
	}
	if _, ok := got["http.cookie_without_samesite/csrf"]; ok {
		t.Error("a cookie with SameSite=Lax was reported as missing it")
	}
	// Secure means nothing over plaintext.
	if _, ok := got["http.cookie_without_secure/session"]; ok {
		t.Error("the Secure flag was required on a plaintext endpoint")
	}
}

func TestVersionDisclosure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
	}))
	t.Cleanup(srv.Close)

	h := NewHeaders()
	h.client = srv.Client()
	if _, ok := collect(t, h, srv.URL)["http.version_disclosure"]; !ok {
		t.Fatal("a version banner was not reported")
	}
}

// Following a redirect would attribute somewhere else's configuration to this
// target.
func TestRedirectsAreNotFollowed(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
	}))
	t.Cleanup(elsewhere.Close)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	h := NewHeaders()
	h.client = client(0) // the real client, with redirects suppressed
	got := collect(t, h, srv.URL)

	if _, ok := got["http.missing_csp"]; !ok {
		t.Fatalf("the redirect target's headers were credited to this one: %v", names(got))
	}
}

// --- paths ----------------------------------------------------------------

func TestExposedFilesAreReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.Write([]byte("APP_KEY=base64:abcdef\nDB_PASSWORD=hunter2\n"))
		case "/.git/HEAD":
			w.Write([]byte("ref: refs/heads/main\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	p := NewPaths()
	p.client = srv.Client()
	got := collect(t, p, srv.URL)

	env, ok := got["http.exposed_env"]
	if !ok {
		t.Fatalf("exposed .env not reported: %v", names(got))
	}
	if env.Severity != finding.SeverityCritical {
		t.Fatalf("severity = %q", env.Severity)
	}
	if _, ok := got["http.exposed_git"]; !ok {
		t.Fatalf("exposed git not reported: %v", names(got))
	}
	if _, ok := got["http.exposed_backup"]; ok {
		t.Fatal("a file that was not served was reported as exposed")
	}
}

// The check that keeps this from being a false-positive machine: plenty of
// applications answer 200 with their own error page.
func TestSoft404sDoNotProduceFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Everything is 200, and everything is the single-page app shell.
		w.Write([]byte("<!doctype html><title>App</title><div id=root></div>"))
	}))
	t.Cleanup(srv.Close)

	p := NewPaths()
	p.client = srv.Client()
	got := collect(t, p, srv.URL)

	if len(got) != 0 {
		t.Fatalf("an endpoint answering 200 for everything produced %d findings: %v", len(got), names(got))
	}
}

// And content still decides where the status code cannot.
func TestContentDecidesOnASoft404Endpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte("APP_KEY=base64:abcdef\n"))
			return
		}
		w.Write([]byte("<!doctype html><title>App</title>"))
	}))
	t.Cleanup(srv.Close)

	p := NewPaths()
	p.client = srv.Client()
	got := collect(t, p, srv.URL)

	f, ok := got["http.exposed_env"]
	if !ok {
		t.Fatalf("a genuinely exposed file was missed: %v", names(got))
	}
	if !strings.Contains(f.Evidence.Content, "answers 200 for unknown paths") {
		t.Fatalf("the evidence does not explain why the status was not trusted: %q", f.Evidence.Content)
	}
}

// A 200 whose body is an error page is not an exposed file.
func TestWrongContentIsNotReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>Not found</body></html>"))
	}))
	t.Cleanup(srv.Close)

	p := NewPaths()
	p.client = srv.Client()
	if got := collect(t, p, srv.URL); len(got) != 0 {
		t.Fatalf("error pages were reported as exposed files: %v", names(got))
	}
}

// --- shared ---------------------------------------------------------------

func TestTiersAreDeclaredHonestly(t *testing.T) {
	if NewHeaders().Meta().Tier != plugin.TierPassive {
		t.Error("reading response headers should be passive")
	}
	// Asking for /.env is endpoint discovery, and a registry capped at
	// passive must not run it.
	if NewPaths().Meta().Tier != plugin.TierActive {
		t.Error("probing for files should be active")
	}
}

func TestBaseURLDefaultsToHTTPS(t *testing.T) {
	cases := map[string]string{
		"example.com":              "https://example.com/",
		"example.com:8443":         "https://example.com:8443/",
		"http://example.com":       "http://example.com/",
		"https://example.com/path": "https://example.com/path",
	}
	for in, want := range cases {
		u, err := baseURL(in)
		if err != nil {
			t.Errorf("baseURL(%q): %v", in, err)
			continue
		}
		if u.String() != want {
			t.Errorf("baseURL(%q) = %q, want %q", in, u.String(), want)
		}
	}
	for _, in := range []string{"", "ftp://example.com", "://nope"} {
		if _, err := baseURL(in); err == nil {
			t.Errorf("baseURL(%q) was accepted", in)
		}
	}
}

func TestUnreachableEndpointIsAnError(t *testing.T) {
	for _, s := range []plugin.Scanner{NewHeaders(), NewPaths()} {
		_, err := conformance.Collect(context.Background(), s, target("http://127.0.0.1:1"))
		if err == nil {
			t.Errorf("%s reported an unreachable endpoint as a successful scan", s.Meta().ID)
		}
	}
}

func TestConformance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte("APP_KEY=base64:abcdef\n"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	t.Run("headers", func(t *testing.T) {
		h := NewHeaders()
		h.client = srv.Client()
		conformance.RunScanner(t, h, []plugin.Target{target(srv.URL)})
	})
	t.Run("paths", func(t *testing.T) {
		p := NewPaths()
		p.client = srv.Client()
		conformance.RunScanner(t, p, []plugin.Target{target(srv.URL)})
	})
}
