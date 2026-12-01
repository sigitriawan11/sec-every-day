package telegram

import (
	"fmt"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// Telegram caps a message at 4096 characters and rejects anything longer
// outright, so the limit is enforced here rather than discovered in
// production.
const maxMessage = 4096

// Findings per message. Beyond this the message stops being readable in a
// chat client, and the point of a notification is that somebody reads it.
const maxFindingsPerMessage = 5

// escape covers Telegram's HTML parse mode.
//
// HTML is used rather than MarkdownV2 because MarkdownV2 requires escaping
// eighteen characters that occur constantly in file paths and code excerpts,
// and a single missed escape rejects the entire message — losing the alert.
func escape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func severityMark(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical:
		return "🔴"
	case finding.SeverityHigh:
		return "🟠"
	case finding.SeverityMedium:
		return "🟡"
	case finding.SeverityLow:
		return "🔵"
	default:
		return "⚪"
	}
}

// Render turns an event into message text.
func Render(ev plugin.Event) string {
	var b strings.Builder

	switch ev.Kind {
	case plugin.EventScanFailed:
		renderScanFailed(&b, ev)
	case plugin.EventTargetStale:
		renderStale(&b, ev)
	case plugin.EventAcceptExpired:
		renderAcceptExpired(&b, ev)
	case plugin.EventDigest:
		renderDigest(&b, ev)
	case plugin.EventSelfTest:
		renderSelfTest(&b, ev)
	default:
		renderFindings(&b, ev)
	}

	return truncate(strings.TrimRight(b.String(), "\n"))
}

func renderFindings(b *strings.Builder, ev plugin.Event) {
	if len(ev.Findings) == 0 {
		fmt.Fprintf(b, "<b>%s</b>", escape(firstNonEmpty(ev.Message, "Notification")))
		return
	}

	if len(ev.Findings) > 1 {
		fmt.Fprintf(b, "<b>%d findings</b>\n\n", len(ev.Findings))
	}

	shown := ev.Findings
	if len(shown) > maxFindingsPerMessage {
		shown = shown[:maxFindingsPerMessage]
	}

	for i, f := range shown {
		if i > 0 {
			b.WriteString("\n")
		}
		renderFinding(b, f)
	}

	if hidden := len(ev.Findings) - len(shown); hidden > 0 {
		fmt.Fprintf(b, "\n<i>and %d more</i>", hidden)
	}
}

func renderFinding(b *strings.Builder, f finding.Finding) {
	fmt.Fprintf(b, "%s <b>%s</b>\n", severityMark(f.Severity), escape(f.Title))

	state := ""
	if f.State == finding.StateRegressed {
		// A control failed. That is a stronger signal than a new finding, so
		// it belongs in the header rather than buried in the body.
		state = " · <b>regressed</b>"
	}
	fmt.Fprintf(b, "%s · priority %d · <code>%s</code>%s\n",
		escape(string(f.Severity)), f.Priority, escape(f.TargetID), state)

	fmt.Fprintf(b, "<code>%s</code>", escape(f.GroupKey))
	if len(f.Sources) > 0 {
		fmt.Fprintf(b, " · %s", escape(strings.Join(f.Sources, ", ")))
	}
	b.WriteString("\n")

	if f.Evidence.Content != "" {
		fmt.Fprintf(b, "<code>%s</code>\n", escape(trimTo(oneLine(f.Evidence.Content), 300)))
	}
	if f.Fix != "" {
		fmt.Fprintf(b, "<i>Fix:</i> %s\n", escape(trimTo(oneLine(f.Fix), 300)))
	}
	fmt.Fprintf(b, "<code>%s</code>\n", escape(f.Fingerprint))
}

func renderScanFailed(b *strings.Builder, ev plugin.Event) {
	b.WriteString("⚠️ <b>A scan did not complete</b>\n")
	if ev.Target != nil {
		fmt.Fprintf(b, "<code>%s</code>\n", escape(ev.Target.ID))
	}
	// The sentence that stops this being read as good news.
	b.WriteString("The result for this target is <b>unknown</b>, not clean.\n")
	if ev.Err != "" {
		fmt.Fprintf(b, "<code>%s</code>\n", escape(trimTo(oneLine(ev.Err), 500)))
	}
}

func renderStale(b *strings.Builder, ev plugin.Event) {
	b.WriteString("🔕 <b>A target stopped reporting</b>\n")
	if ev.Target != nil {
		fmt.Fprintf(b, "<code>%s</code>\n", escape(ev.Target.ID))
	}
	if ev.Message != "" {
		fmt.Fprintf(b, "%s\n", escape(ev.Message))
	}
	// Silencing the monitor is the cheapest way to silence the monitoring.
	b.WriteString("Silence is not the same as safety.\n")
}

func renderAcceptExpired(b *strings.Builder, ev plugin.Event) {
	b.WriteString("⏰ <b>A risk acceptance has lapsed</b>\n")
	for _, f := range ev.Findings {
		fmt.Fprintf(b, "%s %s · <code>%s</code>\n",
			severityMark(f.Severity), escape(f.Title), escape(f.TargetID))
	}
	b.WriteString("Renew the decision or fix the finding.\n")
}

func renderDigest(b *strings.Builder, ev plugin.Event) {
	fmt.Fprintf(b, "📋 <b>Digest</b> · %s\n", escape(ev.At.Format("2006-01-02")))
	if ev.Message != "" {
		fmt.Fprintf(b, "%s\n", escape(ev.Message))
	}

	counts := map[finding.Severity]int{}
	for _, f := range ev.Findings {
		counts[f.Severity]++
	}
	for _, s := range []finding.Severity{
		finding.SeverityCritical, finding.SeverityHigh,
		finding.SeverityMedium, finding.SeverityLow, finding.SeverityInfo,
	} {
		if n := counts[s]; n > 0 {
			fmt.Fprintf(b, "%s %s: %d\n", severityMark(s), escape(string(s)), n)
		}
	}
}

func renderSelfTest(b *strings.Builder, ev plugin.Event) {
	b.WriteString("✅ <b>Notification path check</b>\n")
	b.WriteString("This message proves alerts can still reach you.\n")
	fmt.Fprintf(b, "<code>%s</code>\n", escape(ev.At.Format(time.RFC3339)))
}

func truncate(s string) string {
	if len(s) <= maxMessage {
		return s
	}
	const marker = "\n<i>… truncated</i>"
	// Cut on a rune boundary. A message split through a multi-byte character
	// is rejected by the API, which would lose the alert entirely.
	cut := maxMessage - len(marker)
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

func trimTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !isRuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
