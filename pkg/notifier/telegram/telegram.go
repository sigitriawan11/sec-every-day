// Package telegram delivers notifications to a Telegram chat.
//
// # The token is in the URL
//
// Telegram puts the bot token in the request path: /bot<token>/sendMessage.
// Go's http client wraps failures in *url.Error, which prints the full URL —
// so any unhandled transport error writes the credential into a log or a CI
// transcript. Every error leaving this package therefore passes through
// sanitise, and a test asserts the token never appears in one.
//
// # One-way from the CLI
//
// Acknowledge and Snooze are callbacks: Telegram has to reach back into
// something still running. This type implements plugin.Notifier only;
// InteractiveNotifier arrives with `secday serve`.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
)

// DefaultAPIBase is the public Bot API endpoint.
const DefaultAPIBase = "https://api.telegram.org"

const (
	defaultTimeout = 15 * time.Second
	// Telegram asks callers to back off and says for how long. Two attempts
	// is enough for the brief limits it applies to a single chat; beyond that
	// the delay stops being worth holding a scan open for.
	maxRetries = 2
	// A cap on how long a retry_after will be honoured, so a hostile or
	// confused response cannot stall a run.
	maxBackoff = 30 * time.Second
)

// Route sends events at or above a severity to a particular chat.
type Route struct {
	// MinSeverity is the lowest severity this route accepts.
	MinSeverity finding.Severity `yaml:"min_severity"`
	ChatID      string           `yaml:"chat_id"`
	// ThreadID targets a topic inside a forum group. Optional.
	ThreadID string `yaml:"thread_id"`
}

// Config is the notifier's settings. The credential is a reference, never a
// value; see ADR-0003.
type Config struct {
	ID     string     `yaml:"id"`
	Token  secret.Ref `yaml:"token"`
	ChatID string     `yaml:"chat_id"`
	// ThreadID for the default chat, when it is a forum group.
	ThreadID string `yaml:"thread_id"`
	// Routes override the default chat for events at or above a severity.
	Routes []Route `yaml:"routes"`

	// AllowedChats may send triage decisions. Empty means buttons are not
	// offered at all: anybody who finds the bot can message it, and a
	// callback is just a message.
	//
	// The configured chats are added automatically; this is for any extra.
	AllowedChats []string `yaml:"allowed_chats"`

	// APIBase exists so tests can point at a local server. It is not
	// something an operator normally sets.
	APIBase string `yaml:"api_base"`
	Timeout time.Duration
}

// Notifier sends events to Telegram.
type Notifier struct {
	cfg    Config
	token  secret.Value
	client *http.Client
	// tokenHint is the only form of the credential kept for display.
	tokenHint string
	// allowed holds the chat ids permitted to send triage decisions.
	allowed map[string]bool

	// OnReject reports a tap that was refused or a poll that failed, so a
	// silent poller is not mistaken for a quiet estate.
	OnReject func(string)
}

// New builds a notifier from a config and an already-resolved credential.
//
// Resolution happens outside this package so that a run fails at startup with
// a clear message rather than at the moment it first tries to tell somebody
// something.
func New(cfg Config, token secret.Value, client *http.Client) (*Notifier, error) {
	if cfg.ID == "" {
		cfg.ID = "telegram"
	}
	if token.Empty() {
		return nil, fmt.Errorf("telegram: %s: no bot token", cfg.ID)
	}
	if cfg.ChatID == "" && len(cfg.Routes) == 0 {
		return nil, fmt.Errorf("telegram: %s: needs chat_id or at least one route", cfg.ID)
	}
	for i, r := range cfg.Routes {
		if r.ChatID == "" {
			return nil, fmt.Errorf("telegram: %s: routes[%d] has no chat_id", cfg.ID, i)
		}
		if r.MinSeverity != "" && !r.MinSeverity.Valid() {
			return nil, fmt.Errorf("telegram: %s: routes[%d]: unknown severity %q", cfg.ID, i, r.MinSeverity)
		}
	}
	if cfg.APIBase == "" {
		cfg.APIBase = DefaultAPIBase
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}

	// Every chat the notifier already writes to may also act. Somebody who
	// receives the alerts is somebody whose triage decision we accept;
	// requiring the same ids twice would be a step with no safety in it.
	allowed := map[string]bool{}
	if cfg.ChatID != "" {
		allowed[cfg.ChatID] = true
	}
	for _, r := range cfg.Routes {
		if r.ChatID != "" {
			allowed[r.ChatID] = true
		}
	}
	for _, id := range cfg.AllowedChats {
		if id = strings.TrimSpace(id); id != "" {
			allowed[id] = true
		}
	}

	return &Notifier{
		cfg: cfg, token: token, client: client,
		tokenHint: token.Hint(), allowed: allowed,
	}, nil
}

// Meta implements plugin.Notifier.
func (n *Notifier) Meta() plugin.NotifierMeta {
	return plugin.NotifierMeta{
		ID:          n.cfg.ID,
		APIVersion:  plugin.APIVersion,
		Interactive: n.Interactive(),
	}
}

// TokenHint renders the credential for display without exposing it.
func (n *Notifier) TokenHint() string { return n.tokenHint }

// Notify implements plugin.Notifier.
func (n *Notifier) Notify(ctx context.Context, ev plugin.Event) error {
	text := Render(ev)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	chat, thread := n.route(ev)

	// Buttons act on one finding, so they are only offered when the message
	// is about exactly one. A tap on a summary of five would be ambiguous,
	// and guessing which one it meant is worse than not offering the button.
	var markup any
	if n.Interactive() && ev.Kind == plugin.EventFinding && len(ev.Findings) == 1 {
		markup = keyboard(ev.Findings[0].Fingerprint)
	}
	return n.send(ctx, chat, thread, text, markup)
}

// route picks the chat for an event.
//
// The most specific match wins: among routes the event qualifies for, the one
// demanding the highest severity. An event with no severity falls to the
// default chat rather than being dropped — a notification nobody receives is
// worse than one in the wrong room.
func (n *Notifier) route(ev plugin.Event) (chatID, threadID string) {
	sev := ev.Severity
	if sev == "" {
		for _, f := range ev.Findings {
			if f.Severity.Rank() > sev.Rank() {
				sev = f.Severity
			}
		}
	}

	best := -1
	chatID, threadID = n.cfg.ChatID, n.cfg.ThreadID
	if sev == "" {
		return chatID, threadID
	}
	for _, r := range n.cfg.Routes {
		if sev.Rank() < r.MinSeverity.Rank() {
			continue
		}
		if rank := r.MinSeverity.Rank(); rank > best {
			best, chatID, threadID = rank, r.ChatID, r.ThreadID
		}
	}
	return chatID, threadID
}

type sendRequest struct {
	ChatID          string `json:"chat_id"`
	ReplyMarkup     any    `json:"reply_markup,omitempty"`
	Text            string `json:"text"`
	ParseMode       string `json:"parse_mode"`
	MessageThreadID string `json:"message_thread_id,omitempty"`
	// Previews turn a finding that happens to mention a host into a fetch of
	// that host from Telegram's servers, which is neither wanted nor polite.
	DisableWebPagePreview bool `json:"disable_web_page_preview"`
}

type apiResponse struct {
	OK          bool   `json:"ok"`
	ErrorCode   int    `json:"error_code"`
	Description string `json:"description"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func (n *Notifier) send(ctx context.Context, chatID, threadID, text string, markup any) error {
	if chatID == "" {
		return fmt.Errorf("telegram: %s: no chat to send to", n.cfg.ID)
	}

	body, err := json.Marshal(sendRequest{
		ChatID:                chatID,
		ReplyMarkup:           markup,
		Text:                  text,
		ParseMode:             "HTML",
		MessageThreadID:       threadID,
		DisableWebPagePreview: true,
	})
	if err != nil {
		return fmt.Errorf("telegram: %s: %w", n.cfg.ID, err)
	}

	url := strings.TrimRight(n.cfg.APIBase, "/") + "/bot" + n.token.Reveal() + "/sendMessage"

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			wait := backoffFor(lastErr, attempt)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		err := n.attempt(ctx, url, body)
		if err == nil {
			return nil
		}
		lastErr = err

		var rl rateLimited
		if !asRateLimited(err, &rl) {
			return err
		}
	}
	return lastErr
}

func (n *Notifier) attempt(ctx context.Context, url string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return n.sanitise(err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := n.client.Do(req)
	if err != nil {
		// *url.Error carries the full URL, token included.
		return n.sanitise(err)
	}
	defer resp.Body.Close()

	raw, err := readLimited(resp)
	if err != nil {
		return n.sanitise(err)
	}

	var api apiResponse
	// A non-JSON body means something other than Telegram answered — a proxy
	// or a captive portal. Fall through to the status code.
	_ = json.Unmarshal(raw, &api)

	if resp.StatusCode == http.StatusTooManyRequests || api.ErrorCode == http.StatusTooManyRequests {
		return rateLimited{
			after:  time.Duration(api.Parameters.RetryAfter) * time.Second,
			detail: n.describe(resp.StatusCode, api, raw),
		}
	}
	if resp.StatusCode != http.StatusOK || !api.OK {
		return fmt.Errorf("telegram: %s: %s", n.cfg.ID, n.describe(resp.StatusCode, api, raw))
	}
	return nil
}

func (n *Notifier) describe(status int, api apiResponse, raw []byte) string {
	if api.Description != "" {
		return n.redact(fmt.Sprintf("http %d: %s", status, api.Description))
	}
	snippet := strings.TrimSpace(string(raw))
	if len(snippet) > 200 {
		snippet = snippet[:200] + "…"
	}
	if snippet == "" {
		return fmt.Sprintf("http %d", status)
	}
	return n.redact(fmt.Sprintf("http %d: %s", status, snippet))
}

// sanitise strips the credential from an error before it can be logged.
func (n *Notifier) sanitise(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("telegram: %s: %s", n.cfg.ID, n.redact(err.Error()))
}

// redact removes the token from any string on its way out of this package.
func (n *Notifier) redact(s string) string {
	tok := n.token.Reveal()
	if tok == "" {
		return s
	}
	return strings.ReplaceAll(s, tok, "[redacted]")
}

// rateLimited carries the delay Telegram asked for.
type rateLimited struct {
	after  time.Duration
	detail string
}

func (r rateLimited) Error() string {
	return fmt.Sprintf("telegram: rate limited, retry after %s: %s", r.after, r.detail)
}

func asRateLimited(err error, out *rateLimited) bool {
	rl, ok := err.(rateLimited)
	if ok {
		*out = rl
	}
	return ok
}

// backoffFor honours the delay Telegram asked for, within a ceiling.
func backoffFor(err error, attempt int) time.Duration {
	var rl rateLimited
	if asRateLimited(err, &rl) && rl.after > 0 {
		if rl.after > maxBackoff {
			return maxBackoff
		}
		return rl.after
	}
	wait := time.Duration(attempt) * time.Second
	if wait > maxBackoff {
		return maxBackoff
	}
	return wait
}

// readLimited reads a bounded prefix of a response, so a confused endpoint
// cannot exhaust memory.
func readLimited(resp *http.Response) ([]byte, error) {
	return io.ReadAll(io.LimitReader(resp.Body, 256<<10))
}
