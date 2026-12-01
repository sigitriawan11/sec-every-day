package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// Buttons arrive by long polling rather than a webhook.
//
// A webhook needs a publicly reachable HTTPS endpoint with a valid
// certificate, which means exposing the server that ADR-0004 keeps on
// loopback, on a host that often has no public name at all. Long polling
// works from behind NAT with no inbound connection and no certificate.

// callback data must fit in 64 bytes. A fingerprint is 34 characters, so a
// short verb and a separator is all the room there is.
const (
	verbAck    = "a"
	verbSnooze = "s"
	verbFalse  = "f"
)

// snoozeDays is how long the Snooze button defers a finding.
const snoozeDays = 7

// keyboard builds the triage buttons for a finding.
func keyboard(fingerprint string) map[string]any {
	return map[string]any{
		"inline_keyboard": [][]map[string]string{{
			{"text": "Acknowledge", "callback_data": verbAck + ":" + fingerprint},
			{"text": "Snooze 7d", "callback_data": verbSnooze + ":" + fingerprint},
			{"text": "False positive", "callback_data": verbFalse + ":" + fingerprint},
		}},
	}
}

// parseCallback reads what a tap means.
func parseCallback(data string) (plugin.Action, bool) {
	verb, fingerprint, ok := strings.Cut(data, ":")
	if !ok || fingerprint == "" {
		return plugin.Action{}, false
	}

	a := plugin.Action{Fingerprint: fingerprint}
	switch verb {
	case verbAck:
		a.Kind = plugin.ActionAcknowledge
	case verbSnooze:
		a.Kind = plugin.ActionSnooze
		until := time.Now().Add(snoozeDays * 24 * time.Hour)
		a.Until = &until
		a.Reason = fmt.Sprintf("snoozed for %d days from Telegram", snoozeDays)
	case verbFalse:
		a.Kind = plugin.ActionFalsePositive
		a.Reason = "marked a false positive from Telegram"
	default:
		return plugin.Action{}, false
	}
	return a, true
}

// Interactive reports whether taps can be accepted.
//
// Only with an allowlist. Anybody who finds the bot can message it and a
// callback is just a message, so without one the triage interface is an
// unauthenticated write endpoint for anybody who knows the bot's name.
func (n *Notifier) Interactive() bool { return len(n.allowed) > 0 }

type update struct {
	UpdateID      int `json:"update_id"`
	CallbackQuery *struct {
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
	} `json:"callback_query"`
}

type updatesResponse struct {
	OK     bool     `json:"ok"`
	Result []update `json:"result"`
}

// Actions implements plugin.InteractiveNotifier.
//
// It returns a channel of triage decisions and polls until the context is
// cancelled.
func (n *Notifier) Actions(ctx context.Context) (<-chan plugin.Action, error) {
	if !n.Interactive() {
		return nil, fmt.Errorf("telegram: %s: no allowed chats configured, so taps cannot be trusted", n.cfg.ID)
	}

	out := make(chan plugin.Action)
	go func() {
		defer close(out)
		n.poll(ctx, out)
	}()
	return out, nil
}

func (n *Notifier) poll(ctx context.Context, out chan<- plugin.Action) {
	var offset int

	for {
		if ctx.Err() != nil {
			return
		}

		updates, err := n.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			n.reject(fmt.Sprintf("poll failed: %v", err))
			// Back off rather than spinning against a failing endpoint.
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
			continue
		}

		for _, u := range updates {
			// Acknowledged whatever happens next, so the update is not
			// delivered again and the caller's button stops spinning.
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			q := u.CallbackQuery
			if q == nil {
				continue
			}

			var chatID int64
			if q.Message != nil {
				chatID = q.Message.Chat.ID
			}
			if !n.allows(chatID) {
				n.answer(ctx, q.ID, "Not permitted")
				n.reject(fmt.Sprintf("tap from chat %d, which is not in the allowlist", chatID))
				continue
			}

			action, ok := parseCallback(q.Data)
			if !ok {
				n.answer(ctx, q.ID, "Unrecognised")
				continue
			}
			action.Actor = actorOf(q.From.Username, q.From.ID)

			n.answer(ctx, q.ID, confirmation(action.Kind))
			select {
			case out <- action:
			case <-ctx.Done():
				return
			}
		}
	}
}

func actorOf(username string, id int64) string {
	if username != "" {
		return "telegram:@" + username
	}
	return "telegram:" + strconv.FormatInt(id, 10)
}

func confirmation(k plugin.ActionKind) string {
	switch k {
	case plugin.ActionAcknowledge:
		return "Acknowledged"
	case plugin.ActionSnooze:
		return fmt.Sprintf("Snoozed for %d days", snoozeDays)
	case plugin.ActionFalsePositive:
		return "Marked a false positive"
	}
	return "Done"
}

// allows reports whether a chat may send triage decisions.
func (n *Notifier) allows(chatID int64) bool {
	if chatID == 0 {
		return false
	}
	return n.allowed[strconv.FormatInt(chatID, 10)]
}

// reject reports a refused or failed tap, so a silent poller is not mistaken
// for a quiet estate.
func (n *Notifier) reject(msg string) {
	if n.OnReject != nil {
		n.OnReject(msg)
	}
}

func (n *Notifier) getUpdates(ctx context.Context, offset int) ([]update, error) {
	// Telegram holds the request open until something happens or the timeout
	// elapses, which is what makes this cheap rather than a busy loop.
	const longPollSeconds = 25

	body, err := json.Marshal(map[string]any{
		"offset":          offset,
		"timeout":         longPollSeconds,
		"allowed_updates": []string{"callback_query"},
	})
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, (longPollSeconds+10)*time.Second)
	defer cancel()

	raw, err := n.call(ctx, "getUpdates", body)
	if err != nil {
		return nil, err
	}

	var resp updatesResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, n.sanitise(err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("telegram: %s: getUpdates refused", n.cfg.ID)
	}
	return resp.Result, nil
}

// answer stops the button spinning in the client.
func (n *Notifier) answer(ctx context.Context, queryID, text string) {
	body, err := json.Marshal(map[string]any{"callback_query_id": queryID, "text": text})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = n.call(ctx, "answerCallbackQuery", body)
}

// call posts to one Bot API method and returns the raw response.
func (n *Notifier) call(ctx context.Context, method string, body []byte) ([]byte, error) {
	url := strings.TrimRight(n.cfg.APIBase, "/") + "/bot" + n.token.Reveal() + "/" + method

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return nil, n.sanitise(err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := n.client.Do(req)
	if err != nil {
		// *url.Error carries the token in the path.
		return nil, n.sanitise(err)
	}
	defer resp.Body.Close()

	raw, err := readLimited(resp)
	if err != nil {
		return nil, n.sanitise(err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("telegram: %s: %s: http %d", n.cfg.ID, method, resp.StatusCode)
	}
	return raw, nil
}
