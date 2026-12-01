package dnsprobe

import (
	"context"
	"fmt"
	"strings"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// checkMail covers the records that decide whether anybody can send mail
// claiming to be this domain.
func (s *Scanner) checkMail(ctx context.Context, r Resolver, t plugin.Target, name string) ([]finding.Raw, error) {
	var out []finding.Raw

	// Whether the domain receives mail changes what missing SPF costs. A
	// domain that sends and receives is a live impersonation target; one that
	// does neither is a smaller prize, though still worth fixing.
	sendsMail := false
	if mx, err := r.LookupMX(ctx, name); err == nil {
		sendsMail = len(mx) > 0
	} else if !notFound(err) {
		return nil, fmt.Errorf("looking up MX for %s: %w", name, err)
	}

	records, err := txt(ctx, r, name)
	if err != nil {
		return nil, err
	}

	var spf []string
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=spf1") {
			spf = append(spf, strings.TrimSpace(rec))
		}
	}

	switch {
	case len(spf) == 0:
		sev := finding.SeverityMedium
		detail := "no TXT record beginning v=spf1"
		if sendsMail {
			sev = finding.SeverityHigh
			detail += "; this domain has MX records, so it is a live impersonation target"
		}
		out = append(out, raw(t, "dns.spf_missing",
			"No SPF record",
			sev, "", detail,
			"Publish a TXT record such as \"v=spf1 include:... -all\""))

	case len(spf) > 1:
		// More than one SPF record is a permanent error, and most receivers
		// respond by ignoring SPF entirely — so this is worse than having
		// none, because it looks configured.
		out = append(out, raw(t, "dns.spf_multiple",
			"More than one SPF record",
			finding.SeverityHigh, "",
			fmt.Sprintf("%d records beginning v=spf1; receivers treat this as a permanent error", len(spf)),
			"Merge them into a single record"))

	default:
		if mech, permissive := allMechanism(spf[0]); permissive {
			out = append(out, raw(t, "dns.spf_permissive",
				"SPF allows any sender",
				finding.SeverityHigh, "",
				fmt.Sprintf("the record ends %q, which authorises every host", mech),
				"End the record with -all, or ~all while you are still collecting reports"))
		}
	}

	dmarc, err := txt(ctx, r, "_dmarc."+name)
	if err != nil {
		return nil, err
	}
	var policies []string
	for _, rec := range dmarc {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=dmarc1") {
			policies = append(policies, strings.TrimSpace(rec))
		}
	}

	switch {
	case len(policies) == 0:
		out = append(out, raw(t, "dns.dmarc_missing",
			"No DMARC policy",
			finding.SeverityMedium, "",
			"no TXT record at _dmarc."+name,
			"Publish \"v=DMARC1; p=none; rua=mailto:...\" first, then tighten once reports look clean"))

	default:
		if p := policyOf(policies[0]); p == "none" {
			// Monitoring only. Worth saying, but it is a deliberate first
			// step rather than a mistake, so it stays low.
			out = append(out, raw(t, "dns.dmarc_monitoring_only",
				"DMARC policy is monitoring only",
				finding.SeverityLow, "",
				"p=none, so failing mail is still delivered",
				"Move to p=quarantine and then p=reject once reports are clean"))
		}
	}

	return out, nil
}

// allMechanism returns the record's final all-mechanism and whether it
// authorises everybody. A bare "all" means "+all".
func allMechanism(record string) (string, bool) {
	fields := strings.Fields(record)
	for i := len(fields) - 1; i >= 0; i-- {
		f := strings.ToLower(fields[i])
		switch f {
		case "all", "+all":
			return f, true
		case "-all", "~all", "?all":
			return f, false
		}
	}
	return "", false
}

// policyOf extracts the p= tag.
func policyOf(record string) string {
	for _, part := range strings.Split(record, ";") {
		part = strings.TrimSpace(part)
		if v, ok := strings.CutPrefix(strings.ToLower(part), "p="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// checkDKIM verifies the selectors the operator told us to expect.
//
// Selectors cannot be discovered from the domain, so nothing is checked
// unless they are configured. Guessing the common ones would report "no DKIM"
// for every domain using a selector we did not guess, and a confident
// falsehood is how a tool teaches people to ignore it.
func (s *Scanner) checkDKIM(ctx context.Context, r Resolver, t plugin.Target, name string) ([]finding.Raw, error) {
	raw1 := strings.TrimSpace(t.Labels[LabelDKIMSelectors])
	if raw1 == "" {
		return nil, nil
	}

	var out []finding.Raw
	for _, sel := range strings.Split(raw1, ",") {
		sel = strings.TrimSpace(sel)
		if sel == "" {
			continue
		}

		host := sel + "._domainkey." + name
		recs, err := txt(ctx, r, host)
		if err != nil {
			return nil, err
		}

		found := false
		for _, rec := range recs {
			if strings.Contains(strings.ToLower(rec), "p=") {
				found = true
			}
		}
		if !found {
			out = append(out, raw(t, "dns.dkim_selector_missing",
				"Configured DKIM selector has no key",
				finding.SeverityMedium, sel,
				"no key at "+host,
				"Publish the key, or remove the selector from this target's configuration"))
		}
	}
	return out, nil
}

// checkDangling looks for a CNAME pointing at a name that no longer resolves.
//
// This is how a subdomain is taken over: the service it pointed at was
// deleted, the DNS record was not, and anyone who can claim that name on the
// same provider inherits the subdomain — along with its cookies and, often,
// the ability to obtain a certificate for it.
func (s *Scanner) checkDangling(ctx context.Context, r Resolver, t plugin.Target, name string) ([]finding.Raw, error) {
	cname, err := r.LookupCNAME(ctx, name)
	if err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("looking up CNAME for %s: %w", name, err)
	}

	target := strings.TrimSuffix(strings.ToLower(cname), ".")
	if target == "" || target == name {
		return nil, nil // no CNAME; the resolver echoed the name back
	}

	if _, err := r.LookupHost(ctx, target); err != nil {
		if !notFound(err) {
			return nil, fmt.Errorf("resolving %s: %w", target, err)
		}
		return []finding.Raw{raw(t, "dns.dangling_cname",
			"CNAME points at a name that does not resolve",
			finding.SeverityHigh, "",
			fmt.Sprintf("%s is a CNAME for %s, which returns NXDOMAIN", name, target),
			"Remove the record, or reclaim the name before somebody else does")}, nil
	}
	return nil, nil
}
