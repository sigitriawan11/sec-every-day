package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
)

// Synthetic, not a credential.
const testToken = "TEST-BOT-TOKEN-0123456789"

var at = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// capture records what the fake Telegram received.
type capture struct {
	mu       sync.Mutex
	requests []sendRequest
}

func (c *capture) add(r sendRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = append(c.requests, r)
}

func (c *capture) all() []sendRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]sendRequest(nil), c.requests...)
}

func (c *capture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

// fakeAPI stands in for Telegram. handler may be nil for the success case.
func fakeAPI(t *testing.T, handler func(w http.ResponseWriter, attempt int)) (*httptest.Server, *capture) {
	t.Helper()
	cap := &capture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req sendRequest
		_ = json.Unmarshal(body, &req)
		attempt := cap.count()
		cap.add(req)

		if handler != nil {
			handler(w, attempt)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func newTestNotifier(t *testing.T, cfg Config, srv *httptest.Server) *Notifier {
	t.Helper()
	cfg.APIBase = srv.URL
	if cfg.ChatID == "" && len(cfg.Routes) == 0 {
		cfg.ChatID = "-1001234567890"
	}
	n, err := New(cfg, secret.NewValue(testToken), srv.Client())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return n
}

func sampleFinding(t *testing.T, title string, sev finding.Severity) finding.Finding {
	t.Helper()
	f, err := finding.New(finding.Raw{
		Identity: finding.HostIdentity("host:web01", "ssh.permit_root_login"),
		Title:    title,
		Severity: sev,
		Evidence: finding.NewEvidence("output", "PermitRootLogin yes"),
		Fix:      "Set PermitRootLogin no and reload sshd",
		Source:   "ssh-audit",
		GroupKey: "ssh.permit_root_login",
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func findingEvent(t *testing.T, sev finding.Severity) plugin.Event {
	t.Helper()
	return plugin.Event{
		Kind:     plugin.EventFinding,
		At:       at,
		Severity: sev,
		Findings: []finding.Finding{sampleFinding(t, "Root login permitted over SSH", sev)},
	}
}

func TestSendsToTheConfiguredChat(t *testing.T) {
	srv, cap := fakeAPI(t, nil)
	n := newTestNotifier(t, Config{ChatID: "-100999"}, srv)

	if err := n.Notify(context.Background(), findingEvent(t, finding.SeverityHigh)); err != nil {
		t.Fatal(err)
	}

	got := cap.all()
	if len(got) != 1 {
		t.Fatalf("sent %d messages, want 1", len(got))
	}
	if got[0].ChatID != "-100999" {
		t.Fatalf("chat = %q", got[0].ChatID)
	}
	if got[0].ParseMode != "HTML" {
		t.Fatalf("parse mode = %q", got[0].ParseMode)
	}
	// A finding mentioning a host must not make Telegram go and fetch it.
	if !got[0].DisableWebPagePreview {
		t.Fatal("link previews were left enabled")
	}
	if !strings.Contains(got[0].Text, "Root login permitted over SSH") {
		t.Fatalf("message body:\n%s", got[0].Text)
	}
}

// Telegram puts the token in the request path, so any unhandled transport
// error writes the credential into a log. This is the test that keeps that
// from happening.
func TestErrorsNeverContainTheToken(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, attempt int){
		"api error": func(w http.ResponseWriter, _ int) {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`)
		},
		"non-json body": func(w http.ResponseWriter, _ int) {
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, "<html>proxy error</html>")
		},
	}

	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := fakeAPI(t, h)
			n := newTestNotifier(t, Config{}, srv)

			err := n.Notify(context.Background(), findingEvent(t, finding.SeverityHigh))
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), testToken) {
				t.Fatalf("the error leaked the token: %v", err)
			}
		})
	}

	// And the transport-failure path, where *url.Error carries the full URL.
	t.Run("transport failure", func(t *testing.T) {
		srv, _ := fakeAPI(t, nil)
		n := newTestNotifier(t, Config{}, srv)
		srv.Close() // nothing is listening any more

		err := n.Notify(context.Background(), findingEvent(t, finding.SeverityHigh))
		if err == nil {
			t.Fatal("expected a transport error")
		}
		if strings.Contains(err.Error(), testToken) {
			t.Fatalf("url.Error leaked the token: %v", err)
		}
		if !strings.Contains(err.Error(), "[redacted]") {
			t.Fatalf("the url was not redacted, so the shape of the leak may have changed: %v", err)
		}
	})
}

func TestRateLimitIsRetriedWithTheRequestedDelay(t *testing.T) {
	srv, cap := fakeAPI(t, func(w http.ResponseWriter, attempt int) {
		w.Header().Set("Content-Type", "application/json")
		if attempt == 0 {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	})
	n := newTestNotifier(t, Config{}, srv)

	start := time.Now()
	if err := n.Notify(context.Background(), findingEvent(t, finding.SeverityHigh)); err != nil {
		t.Fatalf("a rate limit was not recovered from: %v", err)
	}
	if cap.count() != 2 {
		t.Fatalf("made %d attempts, want 2", cap.count())
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Fatalf("retried after %s, ignoring the requested delay", elapsed)
	}
}

func TestPersistentRateLimitGivesUp(t *testing.T) {
	srv, cap := fakeAPI(t, func(w http.ResponseWriter, _ int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":0}}`)
	})
	n := newTestNotifier(t, Config{}, srv)

	if err := n.Notify(context.Background(), findingEvent(t, finding.SeverityHigh)); err == nil {
		t.Fatal("a permanent rate limit was reported as success")
	}
	if cap.count() > maxRetries+1 {
		t.Fatalf("made %d attempts, want at most %d", cap.count(), maxRetries+1)
	}
}

// A 400 is the caller's fault and will not improve on a second try.
func TestClientErrorIsNotRetried(t *testing.T) {
	srv, cap := fakeAPI(t, func(w http.ResponseWriter, _ int) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`)
	})
	n := newTestNotifier(t, Config{}, srv)

	if err := n.Notify(context.Background(), findingEvent(t, finding.SeverityHigh)); err == nil {
		t.Fatal("expected an error")
	}
	if cap.count() != 1 {
		t.Fatalf("retried a client error %d times", cap.count()-1)
	}
}

func TestCancellationStopsRetrying(t *testing.T) {
	srv, _ := fakeAPI(t, func(w http.ResponseWriter, _ int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":20}}`)
	})
	n := newTestNotifier(t, Config{}, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := n.Notify(ctx, findingEvent(t, finding.SeverityHigh))
	if err == nil {
		t.Fatal("expected an error")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("waited %s past cancellation", elapsed)
	}
}

// The most specific matching route wins.
func TestSeverityRouting(t *testing.T) {
	cfg := Config{
		ChatID: "default",
		Routes: []Route{
			{MinSeverity: finding.SeverityMedium, ChatID: "triage"},
			{MinSeverity: finding.SeverityCritical, ChatID: "oncall", ThreadID: "7"},
		},
	}

	cases := []struct {
		sev        finding.Severity
		wantChat   string
		wantThread string
	}{
		{finding.SeverityLow, "default", ""},
		{finding.SeverityMedium, "triage", ""},
		{finding.SeverityHigh, "triage", ""},
		{finding.SeverityCritical, "oncall", "7"},
	}

	for _, tc := range cases {
		t.Run(string(tc.sev), func(t *testing.T) {
			srv, cap := fakeAPI(t, nil)
			n := newTestNotifier(t, cfg, srv)

			if err := n.Notify(context.Background(), findingEvent(t, tc.sev)); err != nil {
				t.Fatal(err)
			}
			got := cap.all()[0]
			if got.ChatID != tc.wantChat {
				t.Fatalf("%s went to %q, want %q", tc.sev, got.ChatID, tc.wantChat)
			}
			if got.MessageThreadID != tc.wantThread {
				t.Fatalf("thread = %q, want %q", got.MessageThreadID, tc.wantThread)
			}
		})
	}
}

// An event with no severity must still arrive somewhere. A notification
// nobody receives is worse than one in the wrong room.
func TestEventWithoutSeverityUsesTheDefaultChat(t *testing.T) {
	srv, cap := fakeAPI(t, nil)
	n := newTestNotifier(t, Config{
		ChatID: "default",
		Routes: []Route{{MinSeverity: finding.SeverityHigh, ChatID: "oncall"}},
	}, srv)

	err := n.Notify(context.Background(), plugin.Event{
		Kind: plugin.EventSelfTest, At: at,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := cap.all()[0].ChatID; got != "default" {
		t.Fatalf("went to %q, want the default chat", got)
	}
}

// Severity is taken from the findings when the event does not carry one.
func TestSeverityIsDerivedFromFindings(t *testing.T) {
	srv, cap := fakeAPI(t, nil)
	n := newTestNotifier(t, Config{
		ChatID: "default",
		Routes: []Route{{MinSeverity: finding.SeverityCritical, ChatID: "oncall"}},
	}, srv)

	err := n.Notify(context.Background(), plugin.Event{
		Kind: plugin.EventFinding, At: at,
		Findings: []finding.Finding{
			sampleFinding(t, "minor", finding.SeverityLow),
			sampleFinding(t, "severe", finding.SeverityCritical),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := cap.all()[0].ChatID; got != "oncall" {
		t.Fatalf("went to %q, want the critical route", got)
	}
}

func TestConfigValidation(t *testing.T) {
	cases := map[string]struct {
		cfg   Config
		token secret.Value
	}{
		"no token":      {Config{ChatID: "x"}, secret.Value{}},
		"no chat":       {Config{}, secret.NewValue(testToken)},
		"route no chat": {Config{Routes: []Route{{MinSeverity: finding.SeverityHigh}}}, secret.NewValue(testToken)},
		"bad severity":  {Config{Routes: []Route{{MinSeverity: "catastrophic", ChatID: "x"}}}, secret.NewValue(testToken)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(tc.cfg, tc.token, nil); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}

// Interactivity describes the sink's capability, not whether the caller uses
// it: the CLI simply never consumes Actions, since buttons need a process
// still running to receive the callback.
func TestMetaReflectsWhetherTapsCanBeTrusted(t *testing.T) {
	srv, _ := fakeAPI(t, nil)

	withChat := newTestNotifier(t, Config{ChatID: "-100777"}, srv)
	if m := withChat.Meta(); m.APIVersion != plugin.APIVersion {
		t.Fatalf("api version = %d", m.APIVersion)
	}
	// A chat we already write to is a chat whose triage decisions we accept.
	if !withChat.Meta().Interactive {
		t.Fatal("a configured chat did not make the notifier interactive")
	}

	var _ plugin.Notifier = withChat
	var _ plugin.InteractiveNotifier = withChat
}

func TestTokenHintDoesNotExposeTheToken(t *testing.T) {
	srv, _ := fakeAPI(t, nil)
	n := newTestNotifier(t, Config{}, srv)

	hint := n.TokenHint()
	if hint == testToken {
		t.Fatal("hint is the token")
	}
	// Counted in runes: the ellipsis is three bytes, and byte length would
	// make this assertion measure the wrong thing.
	if n := utf8.RuneCountInString(hint); n > 5 {
		t.Fatalf("hint exposes %d characters: %q", n, hint)
	}
	if !strings.HasSuffix(testToken, strings.TrimPrefix(hint, "…")) {
		t.Fatalf("hint %q does not identify the token", hint)
	}
}

func TestRetryIsBounded(t *testing.T) {
	if got := backoffFor(rateLimited{after: time.Hour}, 1); got != maxBackoff {
		t.Fatalf("honoured an hour-long delay: %s", got)
	}
	if got := backoffFor(errors.New("other"), 1); got <= 0 {
		t.Fatalf("non-rate-limit backoff = %s", got)
	}
}
