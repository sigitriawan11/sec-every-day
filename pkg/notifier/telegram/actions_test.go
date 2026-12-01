package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
)

// botAPI stands in for Telegram, serving one batch of updates and then
// holding the long poll open.
type botAPI struct {
	mu       sync.Mutex
	answered []map[string]any
	sent     []sendRequest
	updates  []update
	served   bool
	srv      *httptest.Server
}

func newBotAPI(t *testing.T, updates ...update) *botAPI {
	t.Helper()
	b := &botAPI{updates: updates}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")

		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			b.mu.Lock()
			first := !b.served
			b.served = true
			b.mu.Unlock()
			if !first {
				// Subsequent polls return nothing, as a real long poll does
				// when nothing happens.
				fmt.Fprint(w, `{"ok":true,"result":[]}`)
				return
			}
			out, _ := json.Marshal(updatesResponse{OK: true, Result: b.updates})
			w.Write(out)

		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			var m map[string]any
			_ = json.Unmarshal(body, &m)
			b.mu.Lock()
			b.answered = append(b.answered, m)
			b.mu.Unlock()
			fmt.Fprint(w, `{"ok":true}`)

		default:
			var req sendRequest
			_ = json.Unmarshal(body, &req)
			b.mu.Lock()
			b.sent = append(b.sent, req)
			b.mu.Unlock()
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *botAPI) answers() []map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]map[string]any(nil), b.answered...)
}

func (b *botAPI) messages() []sendRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]sendRequest(nil), b.sent...)
}

func tap(id int, chatID int64, data, username string) update {
	u := update{UpdateID: id}
	u.CallbackQuery = &struct {
		ID   string `json:"id"`
		Data string `json:"data"`
		From struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
		} `json:"from"`
		Message *struct {
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		} `json:"message"`
	}{ID: fmt.Sprintf("q%d", id), Data: data}
	u.CallbackQuery.From.ID = 4242
	u.CallbackQuery.From.Username = username
	u.CallbackQuery.Message = &struct {
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	}{}
	u.CallbackQuery.Message.Chat.ID = chatID
	return u
}

func notifierFor(t *testing.T, b *botAPI, cfg Config) *Notifier {
	t.Helper()
	cfg.APIBase = b.srv.URL
	n, err := New(cfg, secret.NewValue(testToken), b.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Anybody who finds the bot can message it, and a callback is just a message.
func TestWithoutAnAllowlistThereAreNoButtonsAndNoActions(t *testing.T) {
	// A notifier with no chat at all cannot be constructed — New refuses it —
	// so this is the shape reached only by an empty allowlist.
	bare := &Notifier{cfg: Config{ID: "t"}, allowed: map[string]bool{}}
	if bare.Interactive() {
		t.Fatal("a notifier with no allowed chats claims to accept taps")
	}
	if _, err := bare.Actions(context.Background()); err == nil {
		t.Fatal("Actions was offered with no allowlist")
	}
}

func TestTapBecomesAnAction(t *testing.T) {
	const fp = "1:ce9b7bd26df9f6a6a791a3dc9b36a406"
	b := newBotAPI(t, tap(1, -100777, verbAck+":"+fp, "sigit"))
	n := notifierFor(t, b, Config{ChatID: "-100777"})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	actions, err := n.Actions(ctx)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case a := <-actions:
		if a.Kind != plugin.ActionAcknowledge {
			t.Fatalf("kind = %q", a.Kind)
		}
		if a.Fingerprint != fp {
			t.Fatalf("fingerprint = %q", a.Fingerprint)
		}
		// The audit trail should name a person, not a token.
		if a.Actor != "telegram:@sigit" {
			t.Fatalf("actor = %q", a.Actor)
		}
	case <-ctx.Done():
		t.Fatal("no action arrived")
	}

	// The button must stop spinning.
	time.Sleep(100 * time.Millisecond)
	if len(b.answers()) == 0 {
		t.Fatal("the callback was never answered, so the button spins forever")
	}
}

// Without the allowlist, triage is an unauthenticated write endpoint for
// anybody who knows the bot's name.
func TestTapFromAnUnknownChatIsRefused(t *testing.T) {
	const fp = "1:ce9b7bd26df9f6a6a791a3dc9b36a406"
	b := newBotAPI(t, tap(1, -100999, verbAck+":"+fp, "stranger"))
	n := notifierFor(t, b, Config{ChatID: "-100777"})

	var rejected string
	n.OnReject = func(msg string) { rejected = msg }

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	actions, err := n.Actions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-actions:
		if a.Fingerprint != "" {
			t.Fatalf("a tap from an unlisted chat was accepted: %+v", a)
		}
	case <-ctx.Done():
	}

	if !strings.Contains(rejected, "allowlist") {
		t.Fatalf("the refusal was not reported: %q", rejected)
	}
	// It is still answered, so the stranger's client does not hang.
	if len(b.answers()) == 0 {
		t.Fatal("the refused callback was not answered")
	}
}

func TestSnoozeAndFalsePositive(t *testing.T) {
	const fp = "1:ce9b7bd26df9f6a6a791a3dc9b36a406"

	a, ok := parseCallback(verbSnooze + ":" + fp)
	if !ok || a.Kind != plugin.ActionSnooze {
		t.Fatalf("snooze parsed as %+v", a)
	}
	if a.Until == nil || a.Until.Before(time.Now().Add(6*24*time.Hour)) {
		t.Fatalf("snooze expiry = %v", a.Until)
	}

	f, ok := parseCallback(verbFalse + ":" + fp)
	if !ok || f.Kind != plugin.ActionFalsePositive {
		t.Fatalf("false positive parsed as %+v", f)
	}
	if f.Reason == "" {
		t.Fatal("a dismissal with no reason is unreviewable")
	}

	for _, bad := range []string{"", "nonsense", "x:" + fp, verbAck + ":"} {
		if _, ok := parseCallback(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// Telegram rejects callback data over 64 bytes.
func TestCallbackDataFitsTelegramsLimit(t *testing.T) {
	const fp = "1:ce9b7bd26df9f6a6a791a3dc9b36a406"
	kb := keyboard(fp)

	rows := kb["inline_keyboard"].([][]map[string]string)
	if len(rows) != 1 || len(rows[0]) != 3 {
		t.Fatalf("keyboard shape = %v", rows)
	}
	for _, b := range rows[0] {
		if len(b["callback_data"]) > 64 {
			t.Errorf("%q is %d bytes, over Telegram's limit", b["callback_data"], len(b["callback_data"]))
		}
		if b["text"] == "" {
			t.Error("a button with no label")
		}
	}
}

// A tap on a summary of five findings would be ambiguous, and guessing which
// one it meant is worse than not offering the button.
func TestButtonsOnlyOnSingleFindingMessages(t *testing.T) {
	b := newBotAPI(t)
	n := notifierFor(t, b, Config{ChatID: "-100777"})

	one := findingEvent(t, finding.SeverityHigh)
	if err := n.Notify(context.Background(), one); err != nil {
		t.Fatal(err)
	}
	if b.messages()[0].ReplyMarkup == nil {
		t.Fatal("a single-finding message carried no buttons")
	}

	many := one
	many.Findings = append(many.Findings, sampleFinding(t, "second", finding.SeverityHigh))
	if err := n.Notify(context.Background(), many); err != nil {
		t.Fatal(err)
	}
	if b.messages()[1].ReplyMarkup != nil {
		t.Fatal("a summary of several findings offered a button that could only act on one")
	}

	// And nothing that is not a finding gets them either.
	if err := n.Notify(context.Background(), plugin.Event{Kind: plugin.EventSelfTest, At: at}); err != nil {
		t.Fatal(err)
	}
	if b.messages()[2].ReplyMarkup != nil {
		t.Fatal("a self-test offered triage buttons")
	}
}

// A silent poller must not be mistaken for a quiet estate.
func TestPollFailureIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	n, err := New(Config{ID: "t", ChatID: "-100777", APIBase: srv.URL},
		secret.NewValue(testToken), srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	reported := make(chan string, 1)
	n.OnReject = func(msg string) {
		select {
		case reported <- msg:
		default:
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := n.Actions(ctx); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-reported:
		if strings.Contains(msg, testToken) {
			t.Fatalf("the failure report leaked the token: %q", msg)
		}
	case <-ctx.Done():
		t.Fatal("a failing poll was never reported")
	}
}
