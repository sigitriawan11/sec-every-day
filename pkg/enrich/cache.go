package enrich

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// DefaultTTL is how long a cached feed is considered current. Both feeds
// publish daily.
const DefaultTTL = 24 * time.Hour

// maxFeedBytes caps a download. The KEV catalogue is a few megabytes and the
// EPSS set tens; the ceiling exists so a redirected or hostile response cannot
// exhaust memory on a 1 GB host.
const maxFeedBytes = 256 << 20

// fetcher downloads a feed and caches it on disk.
//
// The cache is what makes air-gapped and offline use possible, and what keeps
// a CI run from depending on a third party being up.
type fetcher struct {
	URL      string
	CacheDir string
	FileName string
	TTL      time.Duration
	Offline  bool
	Client   *http.Client
}

func (f fetcher) path() string { return filepath.Join(f.CacheDir, f.FileName) }

// load returns the feed bytes, downloading only when the cache is stale.
//
// A stale cache is preferred over no data at all: ranking with yesterday's
// catalogue is far better than ranking with none, and the caller reports the
// degradation either way.
func (f fetcher) load(ctx context.Context) ([]byte, error) {
	cached, age, cacheErr := f.readCache()

	if f.Offline {
		if cacheErr != nil {
			return nil, fmt.Errorf("offline and no cached copy at %s", f.path())
		}
		return cached, nil
	}

	ttl := f.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if cacheErr == nil && age < ttl {
		return cached, nil
	}

	fresh, err := f.download(ctx)
	if err != nil {
		if cacheErr == nil {
			// Serve what we have and let the caller say the feed is stale.
			return cached, fmt.Errorf("using a cached copy %s old: %w", age.Round(time.Minute), err)
		}
		return nil, err
	}

	if err := f.writeCache(fresh); err != nil {
		// A cache that cannot be written is a problem for the next run, not
		// this one.
		return fresh, fmt.Errorf("feed downloaded but not cached: %w", err)
	}
	return fresh, nil
}

func (f fetcher) readCache() ([]byte, time.Duration, error) {
	info, err := os.Stat(f.path())
	if err != nil {
		return nil, 0, err
	}
	b, err := os.ReadFile(f.path())
	if err != nil {
		return nil, 0, err
	}
	return b, time.Since(info.ModTime()), nil
}

func (f fetcher) writeCache(b []byte) error {
	if err := os.MkdirAll(f.CacheDir, 0o755); err != nil {
		return err
	}
	// Write then rename, so a run interrupted mid-download does not leave a
	// truncated catalogue that every later run would trust.
	tmp := f.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, f.path())
}

func (f fetcher) download(ctx context.Context) ([]byte, error) {
	client := f.Client
	if client == nil {
		// Generous enough for the EPSS set on a slow link, short enough that
		// an air-gapped runner degrades in under a minute instead of holding
		// a scan open while nothing is listening.
		client = &http.Client{Timeout: 45 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return nil, err
	}
	// A generic client name: the feed operator has no business learning who
	// is asking.
	req.Header.Set("User-Agent", "sec-every-day")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d from %s", resp.StatusCode, f.URL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
}
