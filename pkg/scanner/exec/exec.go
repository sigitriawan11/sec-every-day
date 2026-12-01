package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	osexec "os/exec"
	"strings"
	"text/template"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// Scanner adapts an external tool to the plugin.Scanner contract.
type Scanner struct {
	cfg     Config
	tmpl    []*template.Template
	dirTmpl *template.Template
}

// New builds a scanner from a validated config.
func New(cfg Config) (*Scanner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &Scanner{cfg: cfg}
	for i, arg := range cfg.Args {
		t, err := template.New(fmt.Sprintf("%s-arg-%d", cfg.ID, i)).Option("missingkey=error").Parse(arg)
		if err != nil {
			return nil, fmt.Errorf("exec: %s: argument %d: %w", cfg.ID, i, err)
		}
		s.tmpl = append(s.tmpl, t)
	}

	if cfg.Dir != "" {
		t, err := template.New(cfg.ID + "-dir").Option("missingkey=error").Parse(cfg.Dir)
		if err != nil {
			return nil, fmt.Errorf("exec: %s: dir: %w", cfg.ID, err)
		}
		s.dirTmpl = t
	}
	return s, nil
}

// Meta implements plugin.Scanner.
func (s *Scanner) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID:         s.cfg.ID,
		APIVersion: plugin.APIVersion,
		Classes:    []finding.Class{s.cfg.Class},
		Kinds:      s.cfg.Kinds,
		Tier:       s.cfg.Tier,
		NeedsNet:   s.cfg.NeedsNet,
		Typical:    30 * time.Second,
	}
}

// Supports implements plugin.Scanner.
func (s *Scanner) Supports(t plugin.Target) bool {
	for _, k := range s.cfg.Kinds {
		if k == t.Kind {
			return true
		}
	}
	return false
}

// Scan runs the tool and emits what it reports.
func (s *Scanner) Scan(ctx context.Context, t plugin.Target, emit plugin.Emit) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	args, err := s.renderArgs(t)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	// Run the binary directly, never through an interpreter: a target
	// reference containing metacharacters is an argument, not a command.
	cmd := osexec.CommandContext(ctx, s.cfg.Command, args...)

	if s.dirTmpl != nil {
		var b strings.Builder
		if err := s.dirTmpl.Execute(&b, t); err != nil {
			return fmt.Errorf("exec: %s: dir: %w", s.cfg.ID, err)
		}
		cmd.Dir = b.String()
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, remaining: s.cfg.MaxOutputBytes}
	cmd.Stderr = &limitedWriter{w: &stderr, remaining: 64 << 10}

	runErr := cmd.Run()
	if ctxErr := ctx.Err(); errors.Is(ctxErr, context.DeadlineExceeded) {
		return fmt.Errorf("exec: %s: timed out after %s", s.cfg.ID, s.cfg.Timeout)
	} else if ctxErr != nil {
		return ctxErr
	}

	if err := s.checkExit(runErr, stderr.String()); err != nil {
		return err
	}

	results, err := s.parse(stdout.Bytes())
	if err != nil {
		return err
	}
	for _, r := range results {
		raw, err := s.toFinding(t, r)
		if err != nil {
			return err
		}
		if err := emit(raw); err != nil {
			return err
		}
	}
	return nil
}

// checkExit decides whether a non-zero exit means the tool failed or merely
// found something.
//
// This matters more than it looks. Many scanners exit non-zero to signal "I
// found something" — gitleaks exits 1 on a leak. Reading that as a crashed
// scan would, under the lifecycle rules, refuse to mark anything fixed, and
// would fail the gate with exit code 2 for a perfectly successful run.
func (s *Scanner) checkExit(runErr error, stderr string) error {
	if runErr == nil {
		return nil
	}
	var ee *osexec.ExitError
	if !errors.As(runErr, &ee) {
		return fmt.Errorf("exec: %s: %w", s.cfg.ID, runErr)
	}
	code := ee.ExitCode()
	for _, ok := range s.cfg.SuccessExitCodes {
		if code == ok {
			return nil
		}
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = "no stderr output"
	}
	return fmt.Errorf("exec: %s: exit %d (expected one of %v): %s",
		s.cfg.ID, code, s.cfg.SuccessExitCodes, truncate(msg, 500))
}

func (s *Scanner) renderArgs(t plugin.Target) ([]string, error) {
	out := make([]string, 0, len(s.tmpl))
	for i, tm := range s.tmpl {
		var b strings.Builder
		if err := tm.Execute(&b, t); err != nil {
			return nil, fmt.Errorf("exec: %s: argument %d: %w", s.cfg.ID, i, err)
		}
		out = append(out, b.String())
	}
	return out, nil
}

func (s *Scanner) parse(out []byte) ([]result, error) {
	switch s.cfg.Format {
	case FormatSARIF:
		return parseSARIF(out, s.cfg)
	case FormatJSON:
		return parseJSON(out, s.cfg)
	}
	return nil, fmt.Errorf("exec: %s: unknown format %q", s.cfg.ID, s.cfg.Format)
}

// result is the format-agnostic intermediate between a tool's output and a
// finding.
type result struct {
	RuleID    string
	Title     string
	Severity  finding.Severity
	Fix       string
	File      string
	Line      string
	Match     string
	Secret    string
	Ecosystem string
	Package   string
	Resource  string
	Symbol    string
	URL       string
	Param     string
}

// toFinding builds the finding, choosing the identity constructor for the
// declared class so that each class's exclusion rules are applied.
func (s *Scanner) toFinding(t plugin.Target, r result) (finding.Raw, error) {
	var id finding.Identity
	evidence := r.Match

	switch s.cfg.Class {
	case finding.ClassSecret:
		secret := r.Secret
		if secret == "" {
			secret = r.Match
		}
		id = finding.SecretIdentity(t.ID, r.File, secret)
		// The raw credential never reaches storage, a notification, or a
		// report. What a human needs is enough to recognise which one it is.
		evidence = fmt.Sprintf("%s:%s %s", r.File, r.Line, finding.RedactSecret(secret))

	case finding.ClassDependency:
		id = finding.DependencyIdentity(t.ID, r.RuleID, r.Ecosystem, r.Package)

	case finding.ClassContainer:
		id = finding.ContainerIdentity(t.Ref, r.RuleID, r.Package)

	case finding.ClassHost:
		id = finding.HostIdentity(t.ID, r.RuleID)

	case finding.ClassWeb:
		id = finding.WebIdentity(t.ID, r.RuleID, r.URL, r.Param)

	case finding.ClassIaC:
		id = finding.IaCIdentity(t.ID, r.RuleID, r.File, r.Resource)

	case finding.ClassCode:
		id = finding.CodeIdentity(t.ID, r.RuleID, r.File, r.Symbol)

	default:
		return finding.Raw{}, fmt.Errorf("exec: %s: unhandled class %q", s.cfg.ID, s.cfg.Class)
	}

	if evidence == "" {
		// Evidence is mandatory, so fall back to the location rather than
		// emitting something the core will reject.
		evidence = strings.TrimSpace(r.File + ":" + r.Line)
		if evidence == ":" || evidence == "" {
			evidence = r.RuleID + " reported by " + s.cfg.ID
		}
	}

	title := r.Title
	if title == "" {
		title = r.RuleID
	}

	// GroupKey carries the tool's own rule, which is not always the
	// identity's. Secret identities use a constant rule id so that one
	// credential reported by two rules deduplicates into one finding. Left
	// alone, the group key would inherit that constant and every leaked
	// credential would group into a single notification reading "secret".
	group := r.RuleID
	if group == "" {
		group = id.RuleID
	}

	return finding.Raw{
		Identity: id,
		GroupKey: group,
		Title:    truncate(title, 300),
		Severity: r.Severity,
		Evidence: finding.NewEvidence("output", truncate(evidence, 4000)),
		Fix:      truncate(r.Fix, 2000),
		Source:   s.cfg.ID,
	}, nil
}

// severityFor translates a tool's severity word, falling back to the
// configured default. Unknown is not the same as harmless.
func (c Config) severityFor(raw string) finding.Severity {
	if raw == "" {
		return c.DefaultSeverity
	}
	key := strings.ToLower(strings.TrimSpace(raw))
	for k, v := range c.Severity {
		if strings.ToLower(k) == key {
			return v
		}
	}
	if s := finding.Severity(key); s.Valid() {
		return s
	}
	return c.DefaultSeverity
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// limitedWriter stops after n bytes so that a runaway or hostile tool cannot
// exhaust memory.
type limitedWriter struct {
	w         io.Writer
	remaining int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.remaining <= 0 {
		return len(p), nil // discard quietly; the cap is a safety valve
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.w.Write(p)
	l.remaining -= int64(n)
	return len(p), err
}
