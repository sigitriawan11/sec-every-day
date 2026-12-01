// Package portprobe records which TCP ports answer, so that a port opening is
// noticed.
//
// # What this is and is not
//
// It is an observer, not a scanner: an open port is not a finding. An open
// port that was not there last week, and that nobody deployed, is. The
// comparison lives in the core; this package only reports what answered.
//
// The consequence worth stating plainly: a host with Redis open to the world
// on the day it is first observed will not be reported here, because nothing
// changed. Absolute checks on exposed data services are a separate job, and
// they are v0.3.
//
// # Why a connect scan rather than nmap
//
// The question is "did a port open", and net.Dial answers it. Wrapping nmap
// would add a dependency most small installations do not have, to gain SYN
// scanning and service fingerprinting that this question does not need.
// Anybody who wants nmap's depth can wire it through the exec adapter.
package portprobe

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// ID is the observer's identifier.
const ID = "ports"

// Kind names what is being observed.
const Kind = "ports"

// LabelPorts lets a target add ports to the default set.
const LabelPorts = "ports"

// defaultPorts is a curated list: the services that commonly appear by
// accident, and the ones whose appearance matters most.
//
// It is deliberately not the full range. Sixty-five thousand connections per
// host, per run, against systems this tool is meant to look after politely,
// to answer a question a hundred ports already answer.
var defaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
	465, 587, 631, 636, 873, 993, 995,
	1080, 1433, 1521, 1723, 2049, 2082, 2083, 2375, 2376, 2379, 2380,
	3000, 3306, 3389, 4444, 4567, 5000, 5432, 5601, 5672, 5900, 5984,
	6379, 6443, 7001, 8000, 8008, 8080, 8086, 8088, 8443, 8500, 8888,
	9000, 9042, 9092, 9200, 9300, 9418, 9999, 11211, 15672, 27017, 27018,
	50070,
}

// Observer records which ports answer.
type Observer struct {
	// Timeout bounds one connection attempt.
	Timeout time.Duration
	// Concurrency bounds simultaneous connections to one host. Kept low: the
	// systems being looked after should not notice.
	Concurrency int
	// dial is overridable in tests.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New returns an observer with conservative defaults.
func New() *Observer {
	return &Observer{Timeout: 2 * time.Second, Concurrency: 16}
}

// Meta implements plugin.Observer.
func (o *Observer) Meta() plugin.ScannerMeta {
	return plugin.ScannerMeta{
		ID:         ID,
		APIVersion: plugin.APIVersion,
		Classes:    []finding.Class{finding.ClassHost},
		Kinds:      []plugin.TargetKind{plugin.TargetHost, plugin.TargetSite},
		// Opening connections to ports nobody advertised is probing, however
		// politely it is done.
		Tier:     plugin.TierActive,
		NeedsNet: true,
		Typical:  20 * time.Second,
	}
}

// Supports implements plugin.Observer.
func (o *Observer) Supports(t plugin.Target) bool {
	switch t.Kind {
	case plugin.TargetHost, plugin.TargetSite:
	default:
		return false
	}
	_, err := hostOf(t.Ref)
	return err == nil
}

// Observe implements plugin.Observer.
func (o *Observer) Observe(ctx context.Context, t plugin.Target) ([]plugin.Observation, error) {
	host, err := hostOf(t.Ref)
	if err != nil {
		return nil, fmt.Errorf("ports: %s: %w", t.ID, err)
	}

	ports, err := portsFor(t)
	if err != nil {
		return nil, fmt.Errorf("ports: %s: %w", t.ID, err)
	}

	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	conc := o.Concurrency
	if conc < 1 {
		conc = 1
	}

	var (
		mu   sync.Mutex
		open []string
		wg   sync.WaitGroup
		sem  = make(chan struct{}, conc)
	)

	for _, p := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}
			if o.answers(ctx, host, p, timeout) {
				mu.Lock()
				open = append(open, fmt.Sprintf("%d/tcp", p))
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()

	// A cancelled run has an incomplete picture, and recording it would make
	// the next comparison report everything unreached as closed.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sort.Strings(open)
	return []plugin.Observation{{Kind: Kind, Items: open}}, nil
}

func (o *Observer) answers(ctx context.Context, host string, port int, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))

	dial := o.dial
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// Changed implements plugin.Observer.
func (o *Observer) Changed(t plugin.Target, c plugin.Change) []finding.Raw {
	var out []finding.Raw

	if len(c.Added) > 0 {
		sev := finding.SeverityHigh
		detail := "now answering: " + strings.Join(c.Added, ", ")
		if t.Internet {
			detail += "; this target is internet-facing"
		}
		out = append(out, finding.Raw{
			Identity: finding.HostIdentity(t.ID, "ports.opened"),
			Title:    fmt.Sprintf("%d port(s) opened since the last scan", len(c.Added)),
			Severity: sev,
			Evidence: finding.NewEvidence("output", detail+sinceSuffix(c)),
			Fix:      "Confirm this was deployed deliberately; close it or document it",
			Source:   ID,
			GroupKey: "ports.opened",
		})
	}

	if len(c.Removed) > 0 {
		// Lower, but not silent. A service that vanished is either an outage
		// somebody should hear about or a machine that is no longer the one
		// it was.
		out = append(out, finding.Raw{
			Identity: finding.HostIdentity(t.ID, "ports.closed"),
			Title:    fmt.Sprintf("%d port(s) stopped answering", len(c.Removed)),
			Severity: finding.SeverityMedium,
			Evidence: finding.NewEvidence("output",
				"no longer answering: "+strings.Join(c.Removed, ", ")+sinceSuffix(c)),
			Fix:      "Confirm the service was retired deliberately rather than having failed",
			Source:   ID,
			GroupKey: "ports.closed",
		})
	}

	return out
}

func sinceSuffix(c plugin.Change) string {
	if c.Since.IsZero() {
		return ""
	}
	return " (last seen " + c.Since.Format(time.RFC3339) + ")"
}

// portsFor returns the ports to try, including anything the target adds.
func portsFor(t plugin.Target) ([]int, error) {
	seen := make(map[int]bool, len(defaultPorts))
	out := make([]int, 0, len(defaultPorts))
	add := func(p int) {
		if p > 0 && p < 65536 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range defaultPorts {
		add(p)
	}

	for _, field := range strings.Split(t.Labels[LabelPorts], ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		p, err := strconv.Atoi(field)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("label %s: %q is not a port", LabelPorts, field)
		}
		add(p)
	}

	sort.Ints(out)
	return out, nil
}

// hostOf extracts a hostname or address from a target reference.
func hostOf(ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", fmt.Errorf("empty reference")
	}
	if strings.Contains(ref, "://") {
		u, err := url.Parse(ref)
		if err != nil {
			return "", err
		}
		if u.Hostname() == "" {
			return "", fmt.Errorf("no host in reference")
		}
		return u.Hostname(), nil
	}
	if h, _, err := net.SplitHostPort(ref); err == nil {
		ref = h
	}
	if ref == "" || strings.ContainsAny(ref, "/ ") {
		return "", fmt.Errorf("%q is not a host", ref)
	}
	return ref, nil
}
