// Package httpprobe inspects what a web endpoint tells the world.
//
// It provides two scanners with different intrusiveness, and the split is the
// point rather than an organising convenience:
//
//   - Headers (tier 0) makes the request any browser makes and reads the
//     response. Nothing is probed.
//   - Paths (tier 1) asks for files that should not be reachable. That is
//     endpoint discovery, and a registry capped at passive will not run it.
package httpprobe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

const (
	// HeadersID is the passive scanner.
	HeadersID = "http"
	// PathsID is the active one.
	PathsID = "http-paths"
)

// maxBody caps what is read from a response. Enough to recognise a file,
// never enough for a hostile endpoint to exhaust memory.
const maxBody = 64 << 10

// client builds an HTTP client with the behaviour these checks need.
//
// Redirects are not followed: the headers that matter are the ones the
// endpoint itself sent, and following a redirect to somewhere else would
// attribute that somewhere else's configuration to this target.
func client(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// fetch performs one request and reads a bounded prefix of the body.
func fetch(ctx context.Context, c *http.Client, method, target string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, nil, err
	}
	// A generic client name. The endpoint's operator has no business learning
	// who is asking, and nor does anyone reading their logs.
	req.Header.Set("User-Agent", "sec-every-day")
	req.Header.Set("Accept", "*/*")

	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return resp, nil, err
	}
	return resp, body, nil
}

// baseURL turns a target reference into a URL, defaulting to https.
//
// The default matters: silently probing http:// would both miss the headers
// that only exist over TLS and send requests in the clear.
func baseURL(ref string) (*url.URL, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, fmt.Errorf("empty reference")
	}
	if !strings.Contains(ref, "://") {
		ref = "https://" + ref
	}

	u, err := url.Parse(ref)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("scheme %q is not http", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("no host in reference")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

// raw builds a finding with the shape these scanners share.
func raw(source string, t plugin.Target, rule, title string, sev finding.Severity, path, evidence, fix string) finding.Raw {
	if path == "" {
		path = "/"
	}
	return finding.Raw{
		Identity: finding.WebIdentity(t.ID, rule, path, ""),
		Title:    title,
		Severity: sev,
		Evidence: finding.NewEvidence("http", evidence),
		Fix:      fix,
		Source:   source,
		GroupKey: rule,
	}
}
