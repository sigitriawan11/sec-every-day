// Package report renders a gate result for a human.
//
// The ordering is the argument: what blocks comes first, what was suppressed
// is always shown rather than hidden, and a failed scan is never allowed to
// look like a clean one.
package report

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sigitriawan11/sec-every-day/pkg/baseline"
	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// Options control rendering.
type Options struct {
	Colour  bool
	Verbose bool
	// Stale lists targets that have stopped reporting.
	Stale []string
	// Degraded names enrichment feeds that could not be refreshed. A priority
	// computed without KEV looks exactly like one computed with it, so the
	// gap is stated rather than left to be inferred.
	Degraded []string
}

// ColourEnabled reports whether ANSI codes should be used, honouring the
// NO_COLOR convention and refusing to emit escapes into a pipe or a CI log.
func ColourEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	red    = "\033[31m"
	yellow = "\033[33m"
	blue   = "\033[34m"
	grey   = "\033[90m"
)

type painter struct{ on bool }

func (p painter) wrap(code, s string) string {
	if !p.on {
		return s
	}
	return code + s + reset
}

func (p painter) severity(s finding.Severity, text string) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return p.wrap(red, text)
	case finding.SeverityMedium:
		return p.wrap(yellow, text)
	default:
		return p.wrap(grey, text)
	}
}

// Text writes the human-readable report.
func Text(w io.Writer, res baseline.Result, opts Options) error {
	p := painter{on: opts.Colour}
	var b strings.Builder

	// Failed scans lead, before anything else. An operator who reads only the
	// first screen must not come away believing the estate was examined.
	if len(res.FailedScans) > 0 {
		b.WriteString(p.wrap(bold+red, fmt.Sprintf("SCANS THAT DID NOT COMPLETE (%d)", len(res.FailedScans))))
		b.WriteString("\n")
		b.WriteString(p.wrap(dim, "  The result for these is unknown, not clean.\n"))
		for _, o := range res.FailedScans {
			fmt.Fprintf(&b, "  %s · %s\n", o.TargetID, o.Scanner)
			if o.Err != "" {
				fmt.Fprintf(&b, "      %s\n", p.wrap(dim, trim(o.Err, 300)))
			}
		}
		b.WriteString("\n")
	}

	// Stale targets sit with the failed scans, above everything else: both
	// mean the estate was not fully examined, and both are easy to miss
	// precisely because they produce no findings.
	if len(opts.Stale) > 0 {
		b.WriteString(p.wrap(bold+red, fmt.Sprintf("TARGETS THAT STOPPED REPORTING (%d)", len(opts.Stale))))
		b.WriteString("\n")
		b.WriteString(p.wrap(dim, "  Silence is not the same as safety.\n"))
		for _, line := range opts.Stale {
			fmt.Fprintf(&b, "  %s\n", line)
		}
		b.WriteString("\n")
	}

	if len(opts.Degraded) > 0 {
		b.WriteString(p.wrap(bold+yellow, "PRIORITIES COMPUTED WITH LESS INFORMATION"))
		b.WriteString("\n")
		for _, d := range opts.Degraded {
			fmt.Fprintf(&b, "  %s\n", p.wrap(dim, d))
		}
		b.WriteString("\n")
	}

	if len(res.Blocking) > 0 {
		b.WriteString(p.wrap(bold+red, fmt.Sprintf("BLOCKING (%d)", len(res.Blocking))))
		b.WriteString("\n\n")
		for _, f := range res.Blocking {
			writeFinding(&b, p, f, true)
		}
	}

	if len(res.Advisory) > 0 {
		b.WriteString(p.wrap(bold, fmt.Sprintf("ADVISORY (%d)", len(res.Advisory))))
		b.WriteString("\n\n")
		for _, f := range res.Advisory {
			writeFinding(&b, p, f, opts.Verbose)
		}
	}

	// Suppressed findings are always listed. A waiver that nobody ever sees
	// again is indistinguishable from a finding that was never reported.
	if len(res.Waived) > 0 {
		b.WriteString(p.wrap(bold, fmt.Sprintf("WAIVED (%d)", len(res.Waived))))
		b.WriteString("\n")
		for _, wv := range res.Waived {
			fmt.Fprintf(&b, "  %s %s\n", severityTag(p, wv.Finding.Severity), wv.Finding.Title)
			fmt.Fprintf(&b, "      %s\n", p.wrap(dim, wv.Waiver.Describe()))
		}
		b.WriteString("\n")
	}

	if len(res.ExpiredWaivers) > 0 {
		b.WriteString(p.wrap(bold+yellow, fmt.Sprintf("EXPIRED WAIVERS (%d)", len(res.ExpiredWaivers))))
		b.WriteString("\n")
		b.WriteString(p.wrap(dim, "  These suppressed nothing. Renew the decision or fix the finding.\n"))
		for _, wv := range res.ExpiredWaivers {
			fmt.Fprintf(&b, "  %s\n", wv.Describe())
		}
		b.WriteString("\n")
	}

	if len(res.UnusedWaivers) > 0 && opts.Verbose {
		b.WriteString(p.wrap(bold, fmt.Sprintf("UNUSED WAIVERS (%d)", len(res.UnusedWaivers))))
		b.WriteString("\n")
		b.WriteString(p.wrap(dim, "  Matched nothing in this run and can probably be deleted.\n"))
		for _, wv := range res.UnusedWaivers {
			fmt.Fprintf(&b, "  %s\n", wv.Describe())
		}
		b.WriteString("\n")
	}

	if len(res.Resolved) > 0 {
		b.WriteString(p.wrap(bold+blue, fmt.Sprintf("RESOLVED (%d)", len(res.Resolved))))
		b.WriteString("\n")
		for _, e := range res.Resolved {
			fmt.Fprintf(&b, "  %s %s · %s\n", severityTag(p, e.Severity), e.Title, p.wrap(dim, e.TargetID))
		}
		b.WriteString("\n")
	}

	b.WriteString(summaryLine(p, res))
	b.WriteString("\n")

	_, err := io.WriteString(w, b.String())
	return err
}

func writeFinding(b *strings.Builder, p painter, f finding.Finding, detail bool) {
	fmt.Fprintf(b, "  %s %s %s\n",
		p.wrap(bold, fmt.Sprintf("[%3d]", f.Priority)),
		severityTag(p, f.Severity),
		f.Title,
	)
	fmt.Fprintf(b, "        %s\n", p.wrap(dim, fmt.Sprintf("%s · %s · %s",
		f.TargetID, f.GroupKey, strings.Join(f.Sources, ", "))))

	if detail {
		if f.Evidence.Content != "" {
			fmt.Fprintf(b, "        %s %s\n", p.wrap(dim, "evidence:"), trim(oneLine(f.Evidence.Content), 160))
		}
		if f.Fix != "" {
			fmt.Fprintf(b, "        %s %s\n", p.wrap(dim, "fix:     "), trim(oneLine(f.Fix), 160))
		}
		if len(f.PriorityWhy) > 0 {
			fmt.Fprintf(b, "        %s\n", p.wrap(dim, "why:      "+strings.Join(f.PriorityWhy, " · ")))
		}
		fmt.Fprintf(b, "        %s\n", p.wrap(grey, f.Fingerprint))
	}
	b.WriteString("\n")
}

func severityTag(p painter, s finding.Severity) string {
	return p.severity(s, fmt.Sprintf("%-8s", s))
}

func summaryLine(p painter, res baseline.Result) string {
	switch {
	case len(res.FailedScans) > 0:
		return p.wrap(bold+red, "FAIL: ") + res.Summary()
	case len(res.Blocking) > 0:
		return p.wrap(bold+red, "FAIL: ") + res.Summary()
	default:
		return p.wrap(bold, "PASS: ") + res.Summary()
	}
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
