package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// KEVURL is the CISA Known Exploited Vulnerabilities catalogue.
const KEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEV is the strongest free re-ranking signal there is: not a prediction that
// something might be exploited, but a record that it has been.
type KEV struct {
	fetcher fetcher

	mu  sync.RWMutex
	ids map[string]struct{}
}

// NewKEV builds the source. An empty url uses the published catalogue.
func NewKEV(cacheDir string, ttl time.Duration, offline bool, client *http.Client, url string) *KEV {
	if url == "" {
		url = KEVURL
	}
	return &KEV{
		fetcher: fetcher{
			URL: url, CacheDir: cacheDir, FileName: "cisa-kev.json",
			TTL: ttl, Offline: offline, Client: client,
		},
		ids: map[string]struct{}{},
	}
}

// Name implements Source.
func (k *KEV) Name() string { return "cisa-kev" }

type kevDoc struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CVEID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

// Refresh implements Source.
func (k *KEV) Refresh(ctx context.Context) error {
	raw, loadErr := k.fetcher.load(ctx)
	if raw == nil {
		return loadErr
	}

	var doc kevDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parsing the kev catalogue: %w", err)
	}
	// An empty catalogue almost certainly means the response was a login page
	// or an error document that happened to be valid JSON. Accepting it would
	// quietly drop every KEV boost, which looks identical to an estate with no
	// exploited vulnerabilities.
	if len(doc.Vulnerabilities) == 0 {
		return fmt.Errorf("the kev catalogue parsed but contained no entries")
	}

	ids := make(map[string]struct{}, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		if id := strings.ToUpper(strings.TrimSpace(v.CVEID)); id != "" {
			ids[id] = struct{}{}
		}
	}

	k.mu.Lock()
	k.ids = ids
	k.mu.Unlock()
	return loadErr
}

// Lookup implements Source.
func (k *KEV) Lookup(vulnID string) (Data, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.ids) == 0 {
		return Data{}, false
	}
	_, ok := k.ids[strings.ToUpper(strings.TrimSpace(vulnID))]
	if !ok {
		// Known catalogue, identifier absent: that is a real answer, not a
		// missing one.
		return Data{KEV: false}, true
	}
	return Data{KEV: true}, true
}

// Size reports how many identifiers are loaded, for diagnostics.
func (k *KEV) Size() int {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.ids)
}
