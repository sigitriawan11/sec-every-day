// Package dnsprobe checks the DNS records that decide whether a domain can be
// impersonated, and whether a name still points somewhere its owner controls.
//
// # Answers and failures are not the same thing
//
// A lookup for _dmarc.example.com that returns NXDOMAIN means the domain has
// no DMARC policy. A lookup that times out means nothing at all. Treating the
// second as the first makes a broken resolver report every domain in the
// estate as unprotected, which is both alarming and wrong — so NXDOMAIN is
// read as a result and anything else fails the scan.
package dnsprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// ID is the scanner's identifier.
const ID = "dns"

// LabelDKIMSelectors names the target label holding DKIM selectors to check.
//
// Selectors are chosen by whoever set up signing and cannot be discovered from
// the domain. Guessing common ones would report "no DKIM" for every domain
// using a selector we did not guess — precisely the kind of confident
// falsehood that teaches people to ignore a tool.
const LabelDKIMSelectors = "dkim_selectors"

// Resolver is the subset of lookups this scanner needs. *net.Resolver
// satisfies it, and tests supply their own.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Scanner inspects a domain's DNS records.
type Scanner struct {
	Timeout  time.Duration
	Resolver Resolver
}

// New returns a scanner using the system resolver.
func New() *Scanner {
	return &Scanner{Timeout: 10 * time.Second, Resolver: &net.Resolver{}}
}

// Meta implements plugin.Scanner.
func (s *Scanner) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID:         ID,
		APIVersion: plugin.APIVersion,
		Classes:    []finding.Class{finding.ClassWeb},
		Kinds:      []plugin.TargetKind{plugin.TargetSite},
		// Reading public records. Nothing is sent to the domain itself.
		Tier:     plugin.TierPassive,
		NeedsNet: true,
		Typical:  5 * time.Second,
	}
}

// Supports implements plugin.Scanner.
func (s *Scanner) Supports(t plugin.Target) bool {
	if t.Kind != plugin.TargetSite {
		return false
	}
	_, err := domain(t.Ref)
	return err == nil
}

// Scan implements plugin.Scanner.
func (s *Scanner) Scan(ctx context.Context, t plugin.Target, emit plugin.Emit) error {
	name, err := domain(t.Ref)
	if err != nil {
		return fmt.Errorf("dns: %s: %w", t.ID, err)
	}

	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	r := s.Resolver
	if r == nil {
		r = &net.Resolver{}
	}

	var found []finding.Raw
	collect := func(rs []finding.Raw, err error) error {
		if err != nil {
			return err
		}
		found = append(found, rs...)
		return nil
	}

	if err := collect(s.checkMail(ctx, r, t, name)); err != nil {
		return fmt.Errorf("dns: %s: %w", t.ID, err)
	}
	if err := collect(s.checkDKIM(ctx, r, t, name)); err != nil {
		return fmt.Errorf("dns: %s: %w", t.ID, err)
	}
	if err := collect(s.checkDangling(ctx, r, t, name)); err != nil {
		return fmt.Errorf("dns: %s: %w", t.ID, err)
	}

	for _, f := range found {
		if err := emit(f); err != nil {
			return err
		}
	}
	return nil
}

func raw(t plugin.Target, rule, title string, sev finding.Severity, qualifier, evidence, fix string) finding.Raw {
	return finding.Raw{
		Identity: finding.WebIdentity(t.ID, rule, "/", qualifier),
		Title:    title,
		Severity: sev,
		Evidence: finding.NewEvidence("output", evidence),
		Fix:      fix,
		Source:   ID,
		GroupKey: rule,
	}
}

// notFound reports whether an error means the record does not exist, as
// opposed to the lookup having failed.
func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// txt fetches TXT records, treating NXDOMAIN as an empty answer and anything
// else as a reason to stop.
func txt(ctx context.Context, r Resolver, name string) ([]string, error) {
	recs, err := r.LookupTXT(ctx, name)
	if err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("looking up TXT for %s: %w", name, err)
	}
	return recs, nil
}

// domain extracts the hostname from a target reference.
func domain(ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("empty reference")
	}

	if strings.Contains(ref, "://") {
		u, err := url.Parse(ref)
		if err != nil {
			return "", err
		}
		if u.Hostname() == "" {
			return "", errors.New("no host in reference")
		}
		return strings.ToLower(u.Hostname()), nil
	}
	if h, _, err := net.SplitHostPort(ref); err == nil {
		ref = h
	}
	ref = strings.TrimSuffix(strings.ToLower(ref), ".")
	if ref == "" || strings.ContainsAny(ref, "/ ") {
		return "", fmt.Errorf("%q is not a hostname", ref)
	}
	// An address is not a domain; none of these records apply to one.
	if net.ParseIP(ref) != nil {
		return "", fmt.Errorf("%q is an address, not a domain", ref)
	}
	return ref, nil
}
