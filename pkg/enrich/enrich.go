// Package enrich adds exploitation context to findings.
//
// Severity alone is a poor queue. A CVSS 9.8 in a library that is never called,
// on a service with no route from the internet, is not the most urgent thing
// anybody has to do today. Two public feeds change that materially:
//
//   - CISA KEV lists vulnerabilities known to be exploited in the wild. It is
//     evidence, not a prediction, and it is the single strongest re-ranking
//     signal available for free.
//   - EPSS estimates the probability a vulnerability will be exploited in the
//     next thirty days.
//
// # Privacy
//
// Both feeds are downloaded whole and matched locally. The per-CVE lookup APIs
// these services offer would be smaller and simpler — and would tell a third
// party exactly which vulnerabilities you have. For a tool whose database is
// already a map of its users' weaknesses, that is not a trade worth making,
// and "never phones home" has to mean this as well.
package enrich

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Data is what the feeds know about one vulnerability.
type Data struct {
	// KEV reports membership of the CISA Known Exploited Vulnerabilities
	// catalogue.
	KEV bool
	// EPSS is the exploit prediction score, 0 to 1.
	EPSS float64
}

// Source is one feed.
type Source interface {
	Name() string
	// Refresh fetches the feed, or loads a cached copy when it is recent
	// enough. It must leave the source usable even when it returns an error,
	// falling back to whatever cache exists.
	Refresh(ctx context.Context) error
	Lookup(vulnID string) (Data, bool)
}

// cveLike matches the identifiers these feeds are keyed by. Advisory ids from
// other ecosystems (GHSA, RUSTSEC) will not match, and that is correct rather
// than a gap: neither feed carries them.
var cveLike = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)

// IsCVE reports whether an identifier can be looked up at all.
func IsCVE(id string) bool { return cveLike.MatchString(strings.TrimSpace(id)) }

// Enricher combines the feeds.
type Enricher struct {
	mu      sync.RWMutex
	sources []Source
	// degraded names the feeds that could not be refreshed, and why.
	degraded map[string]string
}

// New builds an enricher over the given sources.
func New(sources ...Source) *Enricher {
	return &Enricher{sources: sources, degraded: map[string]string{}}
}

// Refresh updates every source.
//
// It never returns an error. A feed being unreachable must not stop a scan:
// the findings are still real and still worth reporting, they are simply
// ranked with less information. What it must not do is hide the fact — the
// degradation is recorded and surfaced, because a priority silently computed
// without KEV looks exactly like one computed with it.
func (e *Enricher) Refresh(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range e.sources {
		wg.Add(1)
		go func(s Source) {
			defer wg.Done()
			if err := s.Refresh(ctx); err != nil {
				e.mu.Lock()
				e.degraded[s.Name()] = err.Error()
				e.mu.Unlock()
			}
		}(s)
	}
	wg.Wait()
}

// Degraded lists the feeds that could not be refreshed, sorted for a stable
// report.
func (e *Enricher) Degraded() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]string, 0, len(e.degraded))
	for name, reason := range e.degraded {
		out = append(out, name+": "+reason)
	}
	sort.Strings(out)
	return out
}

// Lookup merges what every source knows about an identifier.
func (e *Enricher) Lookup(vulnID string) (Data, bool) {
	if !IsCVE(vulnID) {
		return Data{}, false
	}
	id := strings.ToUpper(strings.TrimSpace(vulnID))

	var out Data
	found := false
	for _, s := range e.sources {
		d, ok := s.Lookup(id)
		if !ok {
			continue
		}
		found = true
		if d.KEV {
			out.KEV = true
		}
		if d.EPSS > out.EPSS {
			out.EPSS = d.EPSS
		}
	}
	return out, found
}
