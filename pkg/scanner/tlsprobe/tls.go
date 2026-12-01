// Package tlsprobe inspects the TLS configuration of an endpoint.
//
// # Why this one is written rather than wrapped
//
// The project's rule is to orchestrate scanners, not write them, because
// scanner authors maintain vulnerability data that a small project cannot.
// That rationale does not apply here: there is no catalogue to keep current,
// only protocol inspection that Go's standard library already does. Wrapping
// testssl.sh would add a bash dependency and a subprocess to learn an expiry
// date the runtime hands us for free. The rule stands; this is outside it.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
const ID = "tls"

// Thresholds for certificate expiry. Thirty days is the point at which an
// unattended renewal has already failed twice without anybody noticing.
const (
	ExpiryCritical = 7 * 24 * time.Hour
	ExpiryWarning  = 30 * 24 * time.Hour
)

// Scanner checks certificates and protocol configuration.
type Scanner struct {
	// Timeout bounds one connection.
	Timeout time.Duration
	// Now is overridable so expiry logic can be tested without waiting.
	Now func() time.Time
	// dialer is overridable in tests.
	dial func(ctx context.Context, network, addr string, cfg *tls.Config) (*tls.Conn, error)
}

// New returns a scanner with sane defaults.
func New() *Scanner {
	return &Scanner{Timeout: 10 * time.Second, Now: time.Now}
}

// Meta implements plugin.Scanner.
func (s *Scanner) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID:         ID,
		APIVersion: plugin.APIVersion,
		Classes:    []finding.Class{finding.ClassWeb},
		Kinds:      []plugin.TargetKind{plugin.TargetSite},
		// Opening a TLS connection and reading what the server presents is
		// what every ordinary client does. Nothing is probed beyond the
		// handshake.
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
	_, err := address(t.Ref)
	return err == nil
}

// Scan implements plugin.Scanner.
func (s *Scanner) Scan(ctx context.Context, t plugin.Target, emit plugin.Emit) error {
	addr, err := address(t.Ref)
	if err != nil {
		return fmt.Errorf("tls: %s: %w", t.ID, err)
	}
	host, _, _ := net.SplitHostPort(addr)

	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// The handshake is deliberately unverified so that an untrusted or expired
	// certificate can be reported rather than aborting the scan. Verification
	// is then done explicitly against the presented chain.
	conn, err := s.connect(ctx, addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	})
	if err != nil {
		return fmt.Errorf("tls: %s: %w", t.ID, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("tls: %s: the server presented no certificate", t.ID)
	}

	for _, r := range s.inspect(t, host, state) {
		if err := emit(r); err != nil {
			return err
		}
	}
	return nil
}

func (s *Scanner) connect(ctx context.Context, addr string, cfg *tls.Config) (*tls.Conn, error) {
	if s.dial != nil {
		return s.dial(ctx, "tcp", addr, cfg)
	}
	d := &tls.Dialer{Config: cfg}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

// inspect turns a completed handshake into findings.
func (s *Scanner) inspect(t plugin.Target, host string, state tls.ConnectionState) []finding.Raw {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	at := now()

	leaf := state.PeerCertificates[0]
	var out []finding.Raw

	add := func(rule, title string, sev finding.Severity, evidence, fix string) {
		out = append(out, finding.Raw{
			Identity: finding.WebIdentity(t.ID, rule, "/", ""),
			Title:    title,
			Severity: sev,
			Evidence: finding.NewEvidence("output", evidence),
			Fix:      fix,
			Source:   ID,
			GroupKey: rule,
		})
	}

	// Expiry. The most common outage in this category, and the easiest to
	// prevent given any warning at all.
	switch remaining := leaf.NotAfter.Sub(at); {
	case remaining <= 0:
		add("tls.certificate_expired",
			"TLS certificate has expired",
			finding.SeverityCritical,
			fmt.Sprintf("expired %s ago, on %s", (-remaining).Round(time.Hour), leaf.NotAfter.Format(time.RFC3339)),
			"Renew the certificate and check why automated renewal did not run")
	case remaining <= ExpiryCritical:
		add("tls.certificate_expiring",
			"TLS certificate expires within a week",
			finding.SeverityHigh,
			fmt.Sprintf("expires in %s, on %s", remaining.Round(time.Hour), leaf.NotAfter.Format(time.RFC3339)),
			"Renew now; automated renewal has had its usual window and has not run")
	case remaining <= ExpiryWarning:
		add("tls.certificate_expiring",
			"TLS certificate expires within a month",
			finding.SeverityMedium,
			fmt.Sprintf("expires in %s, on %s", remaining.Round(24*time.Hour), leaf.NotAfter.Format(time.RFC3339)),
			"Confirm automated renewal is working")
	}

	if at.Before(leaf.NotBefore) {
		add("tls.certificate_not_yet_valid",
			"TLS certificate is not valid yet",
			finding.SeverityHigh,
			fmt.Sprintf("valid from %s", leaf.NotBefore.Format(time.RFC3339)),
			"Check the clock on the server and the certificate's validity window")
	}

	// Hostname and chain trust are checked separately, because they are
	// independent properties with different causes and different fixes.
	//
	// Verifying them together would hide one behind the other: Go checks the
	// issuer chain first, so a self-signed certificate bearing the wrong name
	// reports only that it is self-signed, and the name problem survives the
	// day somebody installs a trusted certificate.
	if err := leaf.VerifyHostname(host); err != nil {
		add("tls.hostname_mismatch",
			"Certificate does not cover this hostname",
			finding.SeverityHigh,
			fmt.Sprintf("presented for %s, connected to %s", strings.Join(certNames(leaf), ", "), host),
			"Reissue the certificate with this hostname, or connect to a name it covers")
	}

	// Trust is reported rather than fatal: an untrusted chain is a finding
	// about the endpoint, not a reason to stop looking at it.
	if err := verifyChain(leaf, state.PeerCertificates, at); err != nil {
		if rule, title, sev, ok := classifyVerifyError(err); ok {
			add(rule, title, sev,
				"chain verification failed: "+err.Error(),
				"Install the full chain, or replace a self-signed certificate with one from a trusted issuer")
		}
	}

	// Protocol version. TLS 1.0 and 1.1 are deprecated and fail most
	// compliance baselines.
	if state.Version < tls.VersionTLS12 {
		add("tls.obsolete_protocol",
			"Connection negotiated an obsolete TLS version",
			finding.SeverityHigh,
			"negotiated "+versionName(state.Version),
			"Require TLS 1.2 or later")
	}

	// A SHA-1 signature on a leaf certificate is forgeable in practice.
	if weakSignature(leaf.SignatureAlgorithm) {
		add("tls.weak_signature",
			"Certificate uses a weak signature algorithm",
			finding.SeverityHigh,
			"signed with "+leaf.SignatureAlgorithm.String(),
			"Reissue the certificate with a SHA-256 or stronger signature")
	}

	// A chain served without its intermediates works in browsers that cache
	// them and fails everywhere else, which makes it maddening to diagnose.
	if len(state.PeerCertificates) == 1 && !isSelfSigned(leaf) {
		add("tls.incomplete_chain",
			"Server did not send intermediate certificates",
			finding.SeverityMedium,
			"only the leaf certificate was presented",
			"Serve the full chain; clients without a cached intermediate will fail")
	}

	return out
}

// verifyChain checks issuance only. DNSName is deliberately left empty so
// that the hostname is not folded into this result.
func verifyChain(leaf *x509.Certificate, chain []*x509.Certificate, at time.Time) error {
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		CurrentTime:   at,
	})
	return err
}

// certNames renders what a certificate actually covers, which is the first
// thing anybody wants to know about a mismatch.
func certNames(c *x509.Certificate) []string {
	names := append([]string(nil), c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && c.Subject.CommonName != "" {
		names = append(names, c.Subject.CommonName)
	}
	if len(names) == 0 {
		names = append(names, "no names")
	}
	return names
}

// classifyVerifyError separates the chain failures that mean different things.
// It reports ok=false for failures already covered by a more specific check,
// so that one problem does not arrive twice with the better evidence losing.
func classifyVerifyError(err error) (rule, title string, sev finding.Severity, ok bool) {
	// Expiry is reported above with the actual dates. Reporting it again from
	// here would duplicate the finding and overwrite that detail with a
	// verifier's error string.
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return "", "", "", false
	}

	var authErr x509.UnknownAuthorityError
	if errors.As(err, &authErr) {
		if isSelfSigned(authErr.Cert) {
			return "tls.self_signed", "Certificate is self-signed", finding.SeverityHigh, true
		}
		return "tls.untrusted_issuer", "Certificate issuer is not trusted", finding.SeverityHigh, true
	}

	return "tls.verification_failed", "Certificate chain did not verify", finding.SeverityHigh, true
}

func isSelfSigned(c *x509.Certificate) bool {
	return c != nil && c.Issuer.String() == c.Subject.String()
}

func weakSignature(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA,
		x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("unknown (0x%04x)", v)
}

// address turns a target reference into host:port, defaulting to 443.
func address(ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("empty reference")
	}

	if strings.Contains(ref, "://") {
		u, err := url.Parse(ref)
		if err != nil {
			return "", err
		}
		if u.Scheme != "https" && u.Scheme != "tls" {
			return "", fmt.Errorf("scheme %q is not a tls endpoint", u.Scheme)
		}
		host := u.Hostname()
		if host == "" {
			return "", errors.New("no host in reference")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		return net.JoinHostPort(host, port), nil
	}

	if h, p, err := net.SplitHostPort(ref); err == nil {
		if h == "" {
			return "", errors.New("no host in reference")
		}
		return net.JoinHostPort(h, p), nil
	}
	if strings.Contains(ref, "/") {
		return "", fmt.Errorf("%q looks like a path, not a host", ref)
	}
	return net.JoinHostPort(ref, "443"), nil
}
