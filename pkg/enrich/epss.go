package enrich

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EPSSURL is the current daily score set, published as gzipped CSV.
const EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// EPSS holds the exploit prediction scores.
type EPSS struct {
	fetcher fetcher

	mu     sync.RWMutex
	scores map[string]float64
}

// NewEPSS builds the source. An empty url uses the published score set.
func NewEPSS(cacheDir string, ttl time.Duration, offline bool, client *http.Client, url string) *EPSS {
	if url == "" {
		url = EPSSURL
	}
	return &EPSS{
		fetcher: fetcher{
			URL: url, CacheDir: cacheDir, FileName: "epss-current.csv.gz",
			TTL: ttl, Offline: offline, Client: client,
		},
		scores: map[string]float64{},
	}
}

// Name implements Source.
func (e *EPSS) Name() string { return "epss" }

// Refresh implements Source.
func (e *EPSS) Refresh(ctx context.Context) error {
	raw, loadErr := e.fetcher.load(ctx)
	if raw == nil {
		return loadErr
	}

	scores, err := parseEPSS(raw)
	if err != nil {
		return err
	}
	if len(scores) == 0 {
		return fmt.Errorf("the epss set parsed but contained no scores")
	}

	e.mu.Lock()
	e.scores = scores
	e.mu.Unlock()
	return loadErr
}

// parseEPSS reads the score set, accepting it gzipped or plain so that a
// cached file and a hand-placed one both work.
func parseEPSS(raw []byte) (map[string]float64, error) {
	var r io.Reader = bytes.NewReader(raw)
	if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("decompressing the epss set: %w", err)
		}
		defer zr.Close()
		r = zr
	}

	cr := csv.NewReader(r)
	// The file opens with a "#model_version" comment line, and the header
	// column count differs from the data rows in some published revisions.
	cr.Comment = '#'
	cr.FieldsPerRecord = -1

	scores := map[string]float64{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the epss set: %w", err)
		}
		if len(rec) < 2 {
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(rec[0]))
		if !IsCVE(id) {
			continue // the header row, and anything unexpected
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		if err != nil {
			continue
		}
		scores[id] = v
	}
	return scores, nil
}

// Lookup implements Source.
func (e *EPSS) Lookup(vulnID string) (Data, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	v, ok := e.scores[strings.ToUpper(strings.TrimSpace(vulnID))]
	if !ok {
		return Data{}, false
	}
	return Data{EPSS: v}, true
}

// Size reports how many scores are loaded, for diagnostics.
func (e *EPSS) Size() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.scores)
}
