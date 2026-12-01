// Package snapshot records what was observed, so that the next observation can
// be compared with it.
//
// This is deliberately one mechanism rather than a check per thing. Open
// ports, DNS records, certificate fingerprints, package sets, authorized_keys,
// cron entries — all of them are lists that should only change when somebody
// changed them. Writing a bespoke comparison for each means writing the same
// off-by-one, the same ordering bug, and the same "first run reports
// everything" mistake six times.
//
// The rule the whole thing exists to express: a change nobody deployed is
// worth a look.
package snapshot

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/plugin"
)

// Version is the store file format.
const Version = 1

// sep joins the target and kind into a key. A null byte cannot appear in
// either, so the composite key is unambiguous.
const sep = "\x00"

// Snapshot is one observation of one kind of thing on one target.
type Snapshot struct {
	Kind    string    `json:"kind"`
	TakenAt time.Time `json:"taken_at"`
	// Items are sorted and deduplicated, so two observations of the same
	// state compare equal regardless of the order they were discovered in.
	Items []string `json:"items"`
}

// Store holds every snapshot.
type Store struct {
	Version   int                 `json:"version"`
	Snapshots map[string]Snapshot `json:"snapshots"`
}

// New returns an empty store.
func New() Store { return Store{Version: Version, Snapshots: map[string]Snapshot{}} }

// Load reads the store. A missing file is not an error: the first run has
// nothing to compare against.
func Load(path string) (Store, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return New(), nil
	}
	if err != nil {
		return Store{}, fmt.Errorf("snapshot: %w", err)
	}

	var s Store
	if err := json.Unmarshal(data, &s); err != nil {
		return Store{}, fmt.Errorf("snapshot: parsing %s: %w", path, err)
	}
	if s.Version != Version {
		return Store{}, fmt.Errorf("snapshot: %s is format v%d, this build reads v%d", path, s.Version, Version)
	}
	if s.Snapshots == nil {
		s.Snapshots = map[string]Snapshot{}
	}
	return s, nil
}

// Save writes the store.
func (s Store) Save(path string) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
	}
	s.Version = Version

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	// Write then rename. A run interrupted here must not leave a truncated
	// snapshot that the next run would read as "everything disappeared".
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	return os.Rename(tmp, path)
}

func key(targetID, kind string) string { return targetID + sep + kind }

// SplitKey takes a map key apart. Persistence layers need the target and kind
// separately; nothing else should care how the two are joined.
func SplitKey(k string) (targetID, kind string, ok bool) {
	targetID, kind, ok = strings.Cut(k, sep)
	return targetID, kind, ok
}

// Get returns the stored snapshot, if there is one.
func (s Store) Get(targetID, kind string) (Snapshot, bool) {
	snap, ok := s.Snapshots[key(targetID, kind)]
	return snap, ok
}

// Put records an observation, normalising the items so that comparisons are
// about content rather than discovery order.
func (s *Store) Put(targetID string, snap Snapshot) {
	if s.Snapshots == nil {
		s.Snapshots = map[string]Snapshot{}
	}
	snap.Items = normalise(snap.Items)
	s.Snapshots[key(targetID, snap.Kind)] = snap
}

// Forget drops everything recorded for targets that are no longer configured.
func (s *Store) Forget(configured []string) {
	keep := make(map[string]bool, len(configured))
	for _, id := range configured {
		keep[id] = true
	}
	for k := range s.Snapshots {
		id, _, _ := strings.Cut(k, sep)
		if !keep[id] {
			delete(s.Snapshots, k)
		}
	}
}

func normalise(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" || seen[it] {
			continue
		}
		seen[it] = true
		out = append(out, it)
	}
	sort.Strings(out)
	return out
}

// Compare diffs a fresh observation against what the store holds.
func (s Store) Compare(targetID string, fresh Snapshot) plugin.Change {
	fresh.Items = normalise(fresh.Items)

	prev, ok := s.Get(targetID, fresh.Kind)
	if !ok {
		return plugin.Change{Kind: fresh.Kind, Added: fresh.Items, First: true}
	}

	before := make(map[string]bool, len(prev.Items))
	for _, it := range prev.Items {
		before[it] = true
	}
	now := make(map[string]bool, len(fresh.Items))
	for _, it := range fresh.Items {
		now[it] = true
	}

	c := plugin.Change{Kind: fresh.Kind, Since: prev.TakenAt}
	for _, it := range fresh.Items {
		if !before[it] {
			c.Added = append(c.Added, it)
		}
	}
	for _, it := range prev.Items {
		if !now[it] {
			c.Removed = append(c.Removed, it)
		}
	}
	return c
}
