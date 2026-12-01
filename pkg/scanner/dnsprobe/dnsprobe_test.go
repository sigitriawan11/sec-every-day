package dnsprobe

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin/conformance"
)

// stub answers from a fixed zone, so the suite never touches a resolver.
type stub struct {
	txt   map[string][]string
	cname map[string]string
	mx    map[string][]*net.MX
	hosts map[string][]string
	// fail makes every lookup return a transport error rather than NXDOMAIN.
	fail bool
}

var errNotFound = &net.DNSError{Err: "no such host", IsNotFound: true}
var errBroken = &net.DNSError{Err: "server misbehaving", IsTimeout: true}

func (s stub) LookupTXT(_ context.Context, name string) ([]string, error) {
	if s.fail {
		return nil, errBroken
	}
	if v, ok := s.txt[name]; ok {
		return v, nil
	}
	return nil, errNotFound
}

func (s stub) LookupCNAME(_ context.Context, host string) (string, error) {
	if s.fail {
		return "", errBroken
	}
	if v, ok := s.cname[host]; ok {
		return v, nil
	}
	return host + ".", nil // resolvers echo the name when there is no CNAME
}

func (s stub) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if s.fail {
		return nil, errBroken
	}
	if v, ok := s.mx[name]; ok {
		return v, nil
	}
	return nil, errNotFound
}

func (s stub) LookupHost(_ context.Context, host string) ([]string, error) {
	if s.fail {
		return nil, errBroken
	}
	if v, ok := s.hosts[host]; ok {
		return v, nil
	}
	return nil, errNotFound
}

func scan(t *testing.T, z stub, tgt plugin.Target) map[string]finding.Raw {
	t.Helper()
	s := New()
	s.Resolver = z

	got, err := conformance.Collect(context.Background(), s, tgt)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	out := map[string]finding.Raw{}
	for _, r := range got {
		key := r.Identity.RuleID
		if r.Identity.Qualifier != "" {
			key += "/" + r.Identity.Qualifier
		}
		out[key] = r
	}
	return out
}

func site(ref string) plugin.Target {
	return plugin.Target{ID: "site:test", Kind: plugin.TargetSite, Ref: ref}
}

func names(m map[string]finding.Raw) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The property the package documentation leads with: a broken resolver must
// not report every domain in the estate as unprotected.
func TestResolverFailureFailsTheScanRatherThanReportingNothingFound(t *testing.T) {
	s := New()
	s.Resolver = stub{fail: true}

	_, err := conformance.Collect(context.Background(), s, site("example.com"))
	if err == nil {
		t.Fatal("a failing resolver was reported as a successful scan with no findings")
	}
	var de *net.DNSError
	if !errors.As(err, &de) {
		t.Fatalf("the underlying failure was lost: %v", err)
	}
}

func TestMissingSPFAndDMARC(t *testing.T) {
	got := scan(t, stub{}, site("example.com"))

	spf, ok := got["dns.spf_missing"]
	if !ok {
		t.Fatalf("missing SPF not reported: %v", names(got))
	}
	// No MX, so this is the lower of the two severities.
	if spf.Severity != finding.SeverityMedium {
		t.Fatalf("severity = %q, want medium without MX", spf.Severity)
	}
	if _, ok := got["dns.dmarc_missing"]; !ok {
		t.Fatalf("missing DMARC not reported: %v", names(got))
	}
}

// A domain that receives mail is a live impersonation target.
func TestMissingSPFIsWorseWhenTheDomainReceivesMail(t *testing.T) {
	got := scan(t, stub{
		mx: map[string][]*net.MX{"example.com": {{Host: "mx1.example.com.", Pref: 10}}},
	}, site("example.com"))

	spf := got["dns.spf_missing"]
	if spf.Severity != finding.SeverityHigh {
		t.Fatalf("severity = %q, want high when MX records exist", spf.Severity)
	}
	if !strings.Contains(spf.Evidence.Content, "MX") {
		t.Fatalf("the evidence does not explain the escalation: %q", spf.Evidence.Content)
	}
}

// Worse than having none, because it looks configured.
func TestMultipleSPFRecords(t *testing.T) {
	got := scan(t, stub{
		txt: map[string][]string{"example.com": {
			"v=spf1 include:a.example -all",
			"v=spf1 include:b.example -all",
		}},
	}, site("example.com"))

	f, ok := got["dns.spf_multiple"]
	if !ok {
		t.Fatalf("not reported: %v", names(got))
	}
	if f.Severity != finding.SeverityHigh {
		t.Fatalf("severity = %q", f.Severity)
	}
	if _, ok := got["dns.spf_missing"]; ok {
		t.Fatal("also reported as missing")
	}
}

func TestPermissiveSPF(t *testing.T) {
	for _, record := range []string{
		"v=spf1 include:_spf.example.com +all",
		"v=spf1 all", // a bare all means +all
	} {
		got := scan(t, stub{txt: map[string][]string{"example.com": {record}}}, site("example.com"))
		if _, ok := got["dns.spf_permissive"]; !ok {
			t.Errorf("%q was not reported as permissive: %v", record, names(got))
		}
	}

	for _, record := range []string{
		"v=spf1 include:_spf.example.com -all",
		"v=spf1 include:_spf.example.com ~all",
	} {
		got := scan(t, stub{txt: map[string][]string{"example.com": {record}}}, site("example.com"))
		if _, ok := got["dns.spf_permissive"]; ok {
			t.Errorf("%q was reported as permissive", record)
		}
	}
}

// p=none is a deliberate first step, not a mistake.
func TestDMARCMonitoringOnlyIsLow(t *testing.T) {
	got := scan(t, stub{
		txt: map[string][]string{
			"example.com":        {"v=spf1 -all"},
			"_dmarc.example.com": {"v=DMARC1; p=none; rua=mailto:x@example.com"},
		},
	}, site("example.com"))

	f, ok := got["dns.dmarc_monitoring_only"]
	if !ok {
		t.Fatalf("not reported: %v", names(got))
	}
	if f.Severity != finding.SeverityLow {
		t.Fatalf("severity = %q, want low", f.Severity)
	}
}

func TestEnforcingDMARCIsQuiet(t *testing.T) {
	got := scan(t, stub{
		txt: map[string][]string{
			"example.com":        {"v=spf1 -all"},
			"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:x@example.com"},
		},
	}, site("example.com"))

	if len(got) != 0 {
		t.Fatalf("a correctly configured domain produced findings: %v", names(got))
	}
}

// Guessing selectors would report "no DKIM" for every domain using one we did
// not guess.
func TestDKIMIsOnlyCheckedWhenSelectorsAreConfigured(t *testing.T) {
	z := stub{txt: map[string][]string{
		"example.com":        {"v=spf1 -all"},
		"_dmarc.example.com": {"v=DMARC1; p=reject"},
	}}

	if got := scan(t, z, site("example.com")); len(got) != 0 {
		t.Fatalf("DKIM was guessed at: %v", names(got))
	}

	tgt := site("example.com")
	tgt.Labels = map[string]string{LabelDKIMSelectors: "default, google"}
	got := scan(t, z, tgt)

	for _, want := range []string{
		"dns.dkim_selector_missing/default",
		"dns.dkim_selector_missing/google",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("%s not reported: %v", want, names(got))
		}
	}
}

func TestConfiguredDKIMSelectorThatExistsIsQuiet(t *testing.T) {
	tgt := site("example.com")
	tgt.Labels = map[string]string{LabelDKIMSelectors: "default"}

	got := scan(t, stub{txt: map[string][]string{
		"example.com":                    {"v=spf1 -all"},
		"_dmarc.example.com":             {"v=DMARC1; p=reject"},
		"default._domainkey.example.com": {"v=DKIM1; k=rsa; p=MIGfMA0GCSq"},
	}}, tgt)

	if _, ok := got["dns.dkim_selector_missing/default"]; ok {
		t.Fatalf("a published key was reported as missing: %v", names(got))
	}
}

// The service was deleted, the record was not, and anyone who can claim that
// name on the same provider inherits the subdomain.
func TestDanglingCNAME(t *testing.T) {
	got := scan(t, stub{
		cname: map[string]string{"old.example.com": "abandoned.herokuapp.com."},
	}, site("old.example.com"))

	f, ok := got["dns.dangling_cname"]
	if !ok {
		t.Fatalf("not reported: %v", names(got))
	}
	if f.Severity != finding.SeverityHigh {
		t.Fatalf("severity = %q", f.Severity)
	}
	if !strings.Contains(f.Evidence.Content, "abandoned.herokuapp.com") {
		t.Fatalf("the evidence does not name the target: %q", f.Evidence.Content)
	}
}

func TestLiveCNAMEIsQuiet(t *testing.T) {
	got := scan(t, stub{
		cname: map[string]string{"www.example.com": "cdn.example.net."},
		hosts: map[string][]string{"cdn.example.net": {"203.0.113.10"}},
		txt: map[string][]string{
			"www.example.com":        {"v=spf1 -all"},
			"_dmarc.www.example.com": {"v=DMARC1; p=reject"},
		},
	}, site("www.example.com"))

	if _, ok := got["dns.dangling_cname"]; ok {
		t.Fatalf("a live CNAME was reported as dangling: %v", names(got))
	}
}

func TestDomainParsing(t *testing.T) {
	good := map[string]string{
		"example.com":              "example.com",
		"EXAMPLE.com.":             "example.com",
		"https://example.com/path": "example.com",
		"example.com:8443":         "example.com",
	}
	for in, want := range good {
		got, err := domain(in)
		if err != nil {
			t.Errorf("domain(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("domain(%q) = %q, want %q", in, got, want)
		}
	}

	// None of these records apply to a bare address.
	for _, in := range []string{"", "127.0.0.1", "192.168.1.1:443", "has space"} {
		if _, err := domain(in); err == nil {
			t.Errorf("domain(%q) was accepted", in)
		}
	}
}

func TestSupports(t *testing.T) {
	s := New()
	if !s.Supports(site("example.com")) {
		t.Fatal("a domain was rejected")
	}
	if s.Supports(site("127.0.0.1")) {
		t.Fatal("an address was accepted")
	}
	if s.Supports(plugin.Target{Kind: plugin.TargetRepo, Ref: "example.com"}) {
		t.Fatal("a repo target was accepted")
	}
}

func TestConformance(t *testing.T) {
	s := New()
	s.Resolver = stub{
		mx: map[string][]*net.MX{"example.com": {{Host: "mx.example.com.", Pref: 10}}},
	}
	conformance.RunScanner(t, s, []plugin.Target{site("example.com")})
}
