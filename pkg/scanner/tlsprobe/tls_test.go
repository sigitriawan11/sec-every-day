package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin/conformance"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// serveTLS starts a listener presenting a certificate with the given validity
// and names, and returns its host:port.
func serveTLS(t *testing.T, notBefore, notAfter time.Time, names ...string) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Only cover the loopback address when the caller asked for it. Adding it
	// unconditionally would mean no fixture could ever produce a hostname
	// mismatch, since every test connects to 127.0.0.1.
	var ips []net.IP
	var dns []string
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     dns,
		IPAddresses:  ips,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				// Force the handshake, then hang up.
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func scanAddr(t *testing.T, addr string, at time.Time) []finding.Raw {
	t.Helper()
	s := New()
	s.Now = func() time.Time { return at }

	out, err := conformance.Collect(context.Background(), s,
		plugin.Target{ID: "site:test", Kind: plugin.TargetSite, Ref: addr})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return out
}

func rules(rs []finding.Raw) map[string]finding.Raw {
	out := map[string]finding.Raw{}
	for _, r := range rs {
		out[r.Identity.RuleID] = r
	}
	return out
}

// An untrusted certificate is a finding about the endpoint, not a reason to
// stop looking at it.
func TestSelfSignedIsReportedRatherThanFatal(t *testing.T) {
	addr := serveTLS(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), "127.0.0.1")
	got := rules(scanAddr(t, addr, now))

	if _, ok := got["tls.self_signed"]; !ok {
		t.Fatalf("self-signed certificate not reported: %v", keys(got))
	}
	if _, ok := got["tls.certificate_expired"]; ok {
		t.Fatal("a valid certificate was reported as expired")
	}
}

func TestExpiredCertificateIsCritical(t *testing.T) {
	addr := serveTLS(t, now.Add(-90*24*time.Hour), now.Add(-24*time.Hour), "127.0.0.1")
	got := rules(scanAddr(t, addr, now))

	f, ok := got["tls.certificate_expired"]
	if !ok {
		t.Fatalf("expiry not reported: %v", keys(got))
	}
	if f.Severity != finding.SeverityCritical {
		t.Fatalf("severity = %q, want critical", f.Severity)
	}
	if !strings.Contains(f.Evidence.Content, "ago") {
		t.Fatalf("evidence does not say how long ago: %q", f.Evidence.Content)
	}
}

// Thirty days is the point at which an unattended renewal has already failed
// twice without anybody noticing.
func TestExpiryWarningEscalatesAsTheDateApproaches(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want finding.Severity
	}{
		{90 * 24 * time.Hour, ""},
		{20 * 24 * time.Hour, finding.SeverityMedium},
		{3 * 24 * time.Hour, finding.SeverityHigh},
	}

	for _, tc := range cases {
		addr := serveTLS(t, now.Add(-time.Hour), now.Add(tc.in), "127.0.0.1")
		got := rules(scanAddr(t, addr, now))

		f, ok := got["tls.certificate_expiring"]
		if tc.want == "" {
			if ok {
				t.Errorf("%s out: reported as expiring", tc.in)
			}
			continue
		}
		if !ok {
			t.Errorf("%s out: not reported", tc.in)
			continue
		}
		if f.Severity != tc.want {
			t.Errorf("%s out: severity = %q, want %q", tc.in, f.Severity, tc.want)
		}
	}
}

// A hostname mismatch and an untrusted issuer are independent problems with
// different causes and different fixes. A certificate can have both, and both
// must be reported: folding them together means the name problem survives the
// day somebody installs a trusted certificate.
//
// Go verifies the issuer chain before the name, so checking them together
// would report only the chain failure here.
func TestHostnameAndTrustAreReportedIndependently(t *testing.T) {
	addr := serveTLS(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), "not-the-host.example")
	got := rules(scanAddr(t, addr, now))

	mismatch, ok := got["tls.hostname_mismatch"]
	if !ok {
		t.Fatalf("the name problem was hidden behind the chain failure: %v", keys(got))
	}
	if _, ok := got["tls.self_signed"]; !ok {
		t.Fatalf("the chain problem was not reported: %v", keys(got))
	}
	// The evidence has to say what the certificate actually covers.
	if !strings.Contains(mismatch.Evidence.Content, "not-the-host.example") {
		t.Fatalf("evidence does not name what the certificate covers: %q", mismatch.Evidence.Content)
	}
	if !strings.Contains(mismatch.Evidence.Content, "127.0.0.1") {
		t.Fatalf("evidence does not say what was connected to: %q", mismatch.Evidence.Content)
	}
}

// Expiry is reported once, with the dates, rather than twice with a verifier
// error string overwriting the useful version.
func TestExpiryIsNotReportedTwice(t *testing.T) {
	addr := serveTLS(t, now.Add(-90*24*time.Hour), now.Add(-24*time.Hour), "127.0.0.1")

	var expiryFindings int
	for _, r := range scanAddr(t, addr, now) {
		if r.Identity.RuleID == "tls.certificate_expired" {
			expiryFindings++
		}
	}
	if expiryFindings != 1 {
		t.Fatalf("expiry reported %d times, want 1", expiryFindings)
	}
}

func TestFindingsAreValidAndStable(t *testing.T) {
	addr := serveTLS(t, now.Add(-time.Hour), now.Add(10*24*time.Hour), "127.0.0.1")

	first := scanAddr(t, addr, now)
	if len(first) == 0 {
		t.Fatal("nothing reported")
	}
	for _, r := range first {
		if err := r.Validate(); err != nil {
			t.Errorf("invalid finding: %v", err)
		}
		if r.Identity.Class != finding.ClassWeb {
			t.Errorf("class = %q", r.Identity.Class)
		}
	}

	second := scanAddr(t, addr, now)
	if err := conformance.CheckIdentityStability(first, second); err != nil {
		t.Fatal(err)
	}
}

func TestUnreachableEndpointIsAnError(t *testing.T) {
	s := New()
	s.Timeout = time.Second
	_, err := conformance.Collect(context.Background(), s,
		plugin.Target{ID: "site:dead", Kind: plugin.TargetSite, Ref: "127.0.0.1:1"})
	if err == nil {
		t.Fatal("an unreachable endpoint was reported as a successful scan")
	}
}

func TestAddressParsing(t *testing.T) {
	good := map[string]string{
		"example.com":              "example.com:443",
		"example.com:8443":         "example.com:8443",
		"https://example.com":      "example.com:443",
		"https://example.com:8443": "example.com:8443",
		"https://example.com/path": "example.com:443",
		"  example.com  ":          "example.com:443",
	}
	for in, want := range good {
		got, err := address(in)
		if err != nil {
			t.Errorf("address(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("address(%q) = %q, want %q", in, got, want)
		}
	}

	for _, in := range []string{"", "http://example.com", "ftp://example.com", "example.com/path"} {
		if _, err := address(in); err == nil {
			t.Errorf("address(%q) was accepted", in)
		}
	}
}

func TestSupports(t *testing.T) {
	s := New()
	if !s.Supports(plugin.Target{Kind: plugin.TargetSite, Ref: "example.com"}) {
		t.Fatal("a site target was rejected")
	}
	if s.Supports(plugin.Target{Kind: plugin.TargetRepo, Ref: "example.com"}) {
		t.Fatal("a repo target was accepted")
	}
	if s.Supports(plugin.Target{Kind: plugin.TargetSite, Ref: "http://example.com"}) {
		t.Fatal("a plaintext url was accepted")
	}
}

func TestConformance(t *testing.T) {
	addr := serveTLS(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), "127.0.0.1")
	conformance.RunScanner(t, New(), []plugin.Target{
		{ID: "site:test", Kind: plugin.TargetSite, Ref: addr},
	})
}

func keys(m map[string]finding.Raw) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
