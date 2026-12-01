package enrich

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const kevBody = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "catalogVersion": "2026.12.01",
  "vulnerabilities": [
    {"cveID": "CVE-2021-44228"},
    {"cveID": "CVE-2024-3400"}
  ]
}`

const epssBody = `#model_version:v2026.03.14,score_date:2026-12-01T00:00:00+0000
cve,epss,percentile
CVE-2021-44228,0.97540,0.99960
CVE-2019-0001,0.00123,0.45000
`

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func serve(t *testing.T, body []byte, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestKEVLoadsAndAnswers(t *testing.T) {
	srv := serve(t, []byte(kevBody), nil)
	k := NewKEV(t.TempDir(), DefaultTTL, false, srv.Client(), srv.URL)

	if err := k.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k.Size() != 2 {
		t.Fatalf("loaded %d entries", k.Size())
	}

	d, ok := k.Lookup("CVE-2021-44228")
	if !ok || !d.KEV {
		t.Fatalf("a listed cve was not found: %+v ok=%v", d, ok)
	}
	// Absent from a loaded catalogue is a real answer, not a missing one.
	d, ok = k.Lookup("CVE-2000-1234")
	if !ok || d.KEV {
		t.Fatalf("an unlisted cve gave %+v ok=%v", d, ok)
	}
	// Case and padding must not matter.
	if d, _ := k.Lookup("  cve-2024-3400 "); !d.KEV {
		t.Fatal("lookup is case or whitespace sensitive")
	}
}

// A response that parses but carries nothing is almost always a login page or
// an error document. Accepting it would silently drop every KEV boost, which
// looks identical to an estate with no exploited vulnerabilities.
func TestEmptyCatalogueIsRejected(t *testing.T) {
	srv := serve(t, []byte(`{"vulnerabilities": []}`), nil)
	k := NewKEV(t.TempDir(), DefaultTTL, false, srv.Client(), srv.URL)

	if err := k.Refresh(context.Background()); err == nil {
		t.Fatal("an empty catalogue was accepted")
	}
	if _, ok := k.Lookup("CVE-2021-44228"); ok {
		t.Fatal("an empty catalogue still answers lookups")
	}
}

func TestEPSSReadsGzippedAndPlain(t *testing.T) {
	for name, body := range map[string][]byte{
		"gzipped": gzipped(t, epssBody),
		"plain":   []byte(epssBody),
	} {
		t.Run(name, func(t *testing.T) {
			srv := serve(t, body, nil)
			e := NewEPSS(t.TempDir(), DefaultTTL, false, srv.Client(), srv.URL)

			if err := e.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			if e.Size() != 2 {
				t.Fatalf("loaded %d scores", e.Size())
			}
			d, ok := e.Lookup("CVE-2021-44228")
			if !ok || d.EPSS < 0.97 {
				t.Fatalf("score = %+v ok=%v", d, ok)
			}
			if _, ok := e.Lookup("CVE-2000-9999"); ok {
				t.Fatal("an unknown cve returned a score")
			}
		})
	}
}

// The cache is what makes a CI run independent of a third party being up.
func TestCacheAvoidsRefetchingWithinTheTTL(t *testing.T) {
	var hits atomic.Int64
	srv := serve(t, []byte(kevBody), &hits)
	dir := t.TempDir()

	for i := 0; i < 3; i++ {
		k := NewKEV(dir, time.Hour, false, srv.Client(), srv.URL)
		if err := k.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("hit the feed %d times, want 1", n)
	}
}

func TestStaleCacheIsRefetched(t *testing.T) {
	var hits atomic.Int64
	srv := serve(t, []byte(kevBody), &hits)
	dir := t.TempDir()

	k := NewKEV(dir, time.Hour, false, srv.Client(), srv.URL)
	if err := k.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Age the cache past its ttl.
	path := filepath.Join(dir, "cisa-kev.json")
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	k2 := NewKEV(dir, time.Hour, false, srv.Client(), srv.URL)
	if err := k2.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != 2 {
		t.Fatalf("hit the feed %d times, want 2", n)
	}
}

// Ranking with yesterday's catalogue is far better than ranking with none.
func TestUnreachableFeedFallsBackToCache(t *testing.T) {
	srv := serve(t, []byte(kevBody), nil)
	dir := t.TempDir()

	k := NewKEV(dir, time.Hour, false, srv.Client(), srv.URL)
	if err := k.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cisa-kev.json")
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	k2 := NewKEV(dir, time.Hour, false, srv.Client(), srv.URL)
	err := k2.Refresh(context.Background())
	if err == nil {
		t.Fatal("falling back to a stale cache was reported as a clean refresh")
	}
	// Degraded, but still usable.
	if d, ok := k2.Lookup("CVE-2021-44228"); !ok || !d.KEV {
		t.Fatal("the cached catalogue was not used")
	}
}

func TestOfflineUsesCacheOnlyAndSaysSoWhenThereIsNone(t *testing.T) {
	var hits atomic.Int64
	srv := serve(t, []byte(kevBody), &hits)
	dir := t.TempDir()

	// No cache yet.
	k := NewKEV(dir, DefaultTTL, true, srv.Client(), srv.URL)
	if err := k.Refresh(context.Background()); err == nil {
		t.Fatal("offline with no cache was reported as success")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("offline mode made %d requests", n)
	}

	// Populate, then go offline.
	online := NewKEV(dir, DefaultTTL, false, srv.Client(), srv.URL)
	if err := online.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	hits.Store(0)

	offline := NewKEV(dir, DefaultTTL, true, srv.Client(), srv.URL)
	if err := offline.Refresh(context.Background()); err != nil {
		t.Fatalf("offline with a cache failed: %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("offline mode made %d requests", n)
	}
	if d, _ := offline.Lookup("CVE-2021-44228"); !d.KEV {
		t.Fatal("the cached catalogue was not used offline")
	}
}

// A feed being down must not stop a scan, and must not be hidden either.
func TestEnricherDegradesVisibly(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	down.Close()

	kevSrv := serve(t, []byte(kevBody), nil)
	e := New(
		NewKEV(t.TempDir(), DefaultTTL, false, kevSrv.Client(), kevSrv.URL),
		NewEPSS(t.TempDir(), DefaultTTL, false, down.Client(), down.URL),
	)
	e.Refresh(context.Background())

	deg := e.Degraded()
	if len(deg) != 1 || !strings.Contains(deg[0], "epss") {
		t.Fatalf("degradation not reported: %v", deg)
	}
	// The working feed still answers.
	if d, ok := e.Lookup("CVE-2021-44228"); !ok || !d.KEV {
		t.Fatal("one failing feed disabled the other")
	}
}

func TestEnricherMergesSources(t *testing.T) {
	kevSrv := serve(t, []byte(kevBody), nil)
	epssSrv := serve(t, gzipped(t, epssBody), nil)

	e := New(
		NewKEV(t.TempDir(), DefaultTTL, false, kevSrv.Client(), kevSrv.URL),
		NewEPSS(t.TempDir(), DefaultTTL, false, epssSrv.Client(), epssSrv.URL),
	)
	e.Refresh(context.Background())

	d, ok := e.Lookup("CVE-2021-44228")
	if !ok {
		t.Fatal("not found")
	}
	if !d.KEV {
		t.Fatal("kev flag lost in the merge")
	}
	if d.EPSS < 0.97 {
		t.Fatalf("epss score lost in the merge: %+v", d)
	}
}

// Advisory identifiers from other ecosystems are not in these feeds, and
// asking is pointless rather than a gap.
func TestNonCVEIdentifiersAreNotLookedUp(t *testing.T) {
	for _, id := range []string{"GHSA-abcd-1234-efgh", "RUSTSEC-2024-0001", "", "secret", "CVE-bad"} {
		if IsCVE(id) {
			t.Errorf("IsCVE(%q) = true", id)
		}
	}
	for _, id := range []string{"CVE-2021-44228", "cve-2021-44228", "CVE-2024-123456"} {
		if !IsCVE(id) {
			t.Errorf("IsCVE(%q) = false", id)
		}
	}

	e := New()
	if _, ok := e.Lookup("GHSA-abcd-1234-efgh"); ok {
		t.Fatal("a non-cve identifier was looked up")
	}
}

// A run interrupted mid-download must not leave a truncated catalogue that
// every later run would trust.
func TestPartialDownloadIsNotLeftInTheCache(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "999999")
		fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2021-4`)
	}))
	t.Cleanup(srv.Close)

	k := NewKEV(dir, DefaultTTL, false, srv.Client(), srv.URL)
	if err := k.Refresh(context.Background()); err == nil {
		t.Fatal("a truncated response was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "cisa-kev.json")); err == nil {
		t.Fatal("a truncated catalogue was left in the cache")
	}
}
