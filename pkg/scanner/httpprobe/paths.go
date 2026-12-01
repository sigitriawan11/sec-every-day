package httpprobe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// Paths asks for files that should not be reachable.
//
// This is tier 1: it is endpoint discovery, not reading what an endpoint
// volunteers, and a registry capped at passive will not run it.
type Paths struct {
	Timeout time.Duration
	client  *http.Client
}

// NewPaths returns the active scanner.
func NewPaths() *Paths { return &Paths{Timeout: 10 * time.Second} }

// Meta implements plugin.Scanner.
func (p *Paths) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID:         PathsID,
		APIVersion: plugin.APIVersion,
		Classes:    []finding.Class{finding.ClassWeb},
		Kinds:      []plugin.TargetKind{plugin.TargetSite},
		Tier:       plugin.TierActive,
		NeedsNet:   true,
		Typical:    15 * time.Second,
	}
}

// Supports implements plugin.Scanner.
func (p *Paths) Supports(t plugin.Target) bool {
	if t.Kind != plugin.TargetSite {
		return false
	}
	_, err := baseURL(t.Ref)
	return err == nil
}

// candidate is one path worth asking for.
type candidate struct {
	path     string
	rule     string
	title    string
	severity finding.Severity
	fix      string
	// looksRight confirms the response really is the file. Status alone is
	// not evidence: plenty of applications answer 200 with their own error
	// page, and a check that trusts the code reports every path as exposed.
	looksRight func(body []byte) bool
}

var (
	envLine  = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`)
	gitHead  = regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40})`)
	sqlDump  = regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS)`)
	hasToken = func(tok string) func([]byte) bool {
		return func(b []byte) bool { return strings.Contains(string(b), tok) }
	}
)

var candidates = []candidate{
	{
		path: "/.env", rule: "http.exposed_env",
		title: "Environment file is readable over HTTP", severity: finding.SeverityCritical,
		fix:        "Remove it from the web root and rotate every credential it contained",
		looksRight: func(b []byte) bool { return envLine.Match(b) },
	},
	{
		path: "/.git/HEAD", rule: "http.exposed_git",
		title: "Git repository is readable over HTTP", severity: finding.SeverityHigh,
		fix:        "Block /.git at the web server; the full history may be downloadable",
		looksRight: func(b []byte) bool { return gitHead.Match(b) },
	},
	{
		path: "/.git/config", rule: "http.exposed_git",
		title: "Git configuration is readable over HTTP", severity: finding.SeverityHigh,
		fix:        "Block /.git at the web server; remote URLs may carry credentials",
		looksRight: hasToken("[core]"),
	},
	{
		path: "/backup.sql", rule: "http.exposed_backup",
		title: "Database dump is readable over HTTP", severity: finding.SeverityCritical,
		fix:        "Remove it from the web root and treat the data as disclosed",
		looksRight: func(b []byte) bool { return sqlDump.Match(b) },
	},
	{
		path: "/dump.sql", rule: "http.exposed_backup",
		title: "Database dump is readable over HTTP", severity: finding.SeverityCritical,
		fix:        "Remove it from the web root and treat the data as disclosed",
		looksRight: func(b []byte) bool { return sqlDump.Match(b) },
	},
	{
		path: "/phpinfo.php", rule: "http.exposed_phpinfo",
		title: "phpinfo output is readable over HTTP", severity: finding.SeverityMedium,
		fix:        "Delete the file; it discloses paths, modules, and configuration",
		looksRight: hasToken("phpinfo()"),
	},
	{
		path: "/server-status", rule: "http.exposed_server_status",
		title: "Server status page is readable over HTTP", severity: finding.SeverityMedium,
		fix:        "Restrict mod_status to localhost",
		looksRight: hasToken("Apache Server Status"),
	},
	{
		path: "/.svn/entries", rule: "http.exposed_svn",
		title: "Subversion metadata is readable over HTTP", severity: finding.SeverityMedium,
		fix:        "Block /.svn at the web server",
		looksRight: func(b []byte) bool { return len(b) > 0 && (b[0] >= '0' && b[0] <= '9') },
	},
}

// Scan implements plugin.Scanner.
func (p *Paths) Scan(ctx context.Context, t plugin.Target, emit plugin.Emit) error {
	u, err := baseURL(t.Ref)
	if err != nil {
		return fmt.Errorf("http-paths: %s: %w", t.ID, err)
	}

	c := p.client
	if c == nil {
		c = client(p.Timeout)
	}
	base := strings.TrimSuffix(u.Scheme+"://"+u.Host, "/")

	// Establish what this endpoint does with a path that certainly does not
	// exist. An application that answers 200 for everything makes the status
	// code worthless, and without this the scanner reports every candidate as
	// exposed.
	soft404, err := p.softNotFound(ctx, c, base)
	if err != nil {
		return fmt.Errorf("http-paths: %s: %w", t.ID, err)
	}

	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}

		resp, body, err := fetch(ctx, c, http.MethodGet, base+cand.path)
		if err != nil {
			// One unreachable path is not a failed scan; the endpoint may
			// simply reset connections for these.
			continue
		}
		if resp.StatusCode != http.StatusOK {
			continue
		}
		// Content decides, always. Where the endpoint answers 200 for
		// everything it is the only thing that can.
		if !cand.looksRight(body) {
			continue
		}

		evidence := fmt.Sprintf("GET %s returned %d with matching content", cand.path, resp.StatusCode)
		if soft404 {
			evidence += " (this endpoint answers 200 for unknown paths, so the content was the deciding evidence)"
		}

		if err := emit(raw(PathsID, t, cand.rule, cand.title, cand.severity,
			cand.path, evidence, cand.fix)); err != nil {
			return err
		}
	}
	return nil
}

// softNotFound reports whether the endpoint answers 200 for a path that
// cannot exist.
func (p *Paths) softNotFound(ctx context.Context, c *http.Client, base string) (bool, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return false, err
	}
	probe := "/" + hex.EncodeToString(buf) + "-does-not-exist"

	resp, _, err := fetch(ctx, c, http.MethodGet, base+probe)
	if err != nil {
		return false, err
	}
	return resp.StatusCode == http.StatusOK, nil
}
