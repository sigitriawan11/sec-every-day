package httpprobe

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// Headers reads what an endpoint sends back to an ordinary request.
type Headers struct {
	Timeout time.Duration
	client  *http.Client
}

// NewHeaders returns the passive scanner.
func NewHeaders() *Headers { return &Headers{Timeout: 10 * time.Second} }

// Meta implements plugin.Scanner.
func (h *Headers) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID:         HeadersID,
		APIVersion: plugin.APIVersion,
		Classes:    []finding.Class{finding.ClassWeb},
		Kinds:      []plugin.TargetKind{plugin.TargetSite},
		// One request to the root, which is what every browser does.
		Tier:     plugin.TierPassive,
		NeedsNet: true,
		Typical:  3 * time.Second,
	}
}

// Supports implements plugin.Scanner.
func (h *Headers) Supports(t plugin.Target) bool {
	if t.Kind != plugin.TargetSite {
		return false
	}
	_, err := baseURL(t.Ref)
	return err == nil
}

// Scan implements plugin.Scanner.
func (h *Headers) Scan(ctx context.Context, t plugin.Target, emit plugin.Emit) error {
	u, err := baseURL(t.Ref)
	if err != nil {
		return fmt.Errorf("http: %s: %w", t.ID, err)
	}

	c := h.client
	if c == nil {
		c = client(h.Timeout)
	}

	resp, _, err := fetch(ctx, c, http.MethodGet, u.String())
	if err != nil {
		return fmt.Errorf("http: %s: %w", t.ID, err)
	}

	for _, r := range h.inspect(t, u.Scheme == "https", resp) {
		if err := emit(r); err != nil {
			return err
		}
	}
	return nil
}

// header describes one expected response header.
type header struct {
	name     string
	rule     string
	title    string
	severity finding.Severity
	fix      string
	// httpsOnly marks headers that only mean something over TLS.
	httpsOnly bool
}

var expected = []header{
	{
		name: "Strict-Transport-Security", rule: "http.missing_hsts",
		title: "No Strict-Transport-Security header", severity: finding.SeverityMedium,
		httpsOnly: true,
		fix:       "Send Strict-Transport-Security: max-age=31536000; includeSubDomains",
	},
	{
		name: "Content-Security-Policy", rule: "http.missing_csp",
		title: "No Content-Security-Policy header", severity: finding.SeverityLow,
		fix: "Add a policy; start in report-only mode on an existing application",
	},
	{
		name: "X-Content-Type-Options", rule: "http.missing_nosniff",
		title: "No X-Content-Type-Options header", severity: finding.SeverityLow,
		fix: "Send X-Content-Type-Options: nosniff",
	},
	{
		name: "Referrer-Policy", rule: "http.missing_referrer_policy",
		title: "No Referrer-Policy header", severity: finding.SeverityLow,
		fix: "Send Referrer-Policy: strict-origin-when-cross-origin",
	},
}

func (h *Headers) inspect(t plugin.Target, https bool, resp *http.Response) []finding.Raw {
	var out []finding.Raw
	add := func(rule, title string, sev finding.Severity, evidence, fix string) {
		out = append(out, raw(HeadersID, t, rule, title, sev, "/", evidence, fix))
	}

	for _, e := range expected {
		if e.httpsOnly && !https {
			continue
		}
		if resp.Header.Get(e.name) == "" {
			add(e.rule, e.title, e.severity, "no "+e.name+" in the response", e.fix)
		}
	}

	// Framing protection is satisfied by either header, and reporting the
	// older one as missing when the modern one is present is noise.
	csp := resp.Header.Get("Content-Security-Policy")
	if resp.Header.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		add("http.missing_frame_protection",
			"Nothing prevents the page being framed",
			finding.SeverityMedium,
			"neither X-Frame-Options nor a frame-ancestors directive",
			"Send X-Frame-Options: DENY, or a frame-ancestors directive in the policy")
	}

	// A wildcard origin cannot actually be combined with credentials — browsers
	// reject it — but a server configured this way usually reflects the
	// request's Origin instead, which is the real problem.
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	if acao == "*" && strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true") {
		add("http.cors_wildcard_with_credentials",
			"CORS allows any origin together with credentials",
			finding.SeverityHigh,
			"Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
			"Name the origins allowed; a wildcard with credentials is never the intent")
	}

	out = append(out, h.cookies(t, https, resp)...)

	// Version banners tell an attacker which exploit to reach for first. Low,
	// because it changes nothing on its own.
	for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		v := resp.Header.Get(name)
		if v != "" && strings.ContainsAny(v, "0123456789") {
			add("http.version_disclosure",
				"Response advertises software versions",
				finding.SeverityLow,
				name+": "+v,
				"Suppress the version in the banner")
		}
	}

	return out
}

// cookies checks the flags on anything the endpoint sets.
func (h *Headers) cookies(t plugin.Target, https bool, resp *http.Response) []finding.Raw {
	var out []finding.Raw

	for _, c := range resp.Cookies() {
		// Reported per cookie, so fixing one does not resolve the finding for
		// the others. The cookie name is the qualifier rather than part of the
		// path, keeping one finding per cookie per rule.
		add := func(rule, title string, sev finding.Severity, evidence, fix string) {
			out = append(out, finding.Raw{
				Identity: finding.WebIdentity(t.ID, rule, "/", c.Name),
				Title:    title + ": " + c.Name,
				Severity: sev,
				Evidence: finding.NewEvidence("http", evidence),
				Fix:      fix,
				Source:   HeadersID,
				GroupKey: rule,
			})
		}

		if https && !c.Secure {
			add("http.cookie_without_secure",
				"Cookie set without the Secure flag",
				finding.SeverityHigh,
				"Set-Cookie: "+c.Name+" (no Secure)",
				"Add Secure so the cookie is never sent over plaintext")
		}
		if !c.HttpOnly {
			add("http.cookie_without_httponly",
				"Cookie readable by scripts",
				finding.SeverityMedium,
				"Set-Cookie: "+c.Name+" (no HttpOnly)",
				"Add HttpOnly unless the browser genuinely needs to read it")
		}
		if c.SameSite == http.SameSiteNoneMode || c.SameSite == http.SameSiteDefaultMode {
			add("http.cookie_without_samesite",
				"Cookie has no SameSite restriction",
				finding.SeverityLow,
				"Set-Cookie: "+c.Name+" (SameSite unset or None)",
				"Set SameSite=Lax unless a cross-site flow needs otherwise")
		}
	}
	return out
}
