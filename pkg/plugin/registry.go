package plugin

import (
	"fmt"
	"sort"
	"sync"
)

// Registry holds the registered adapters and enforces the rules that must not
// depend on an adapter remembering them.
type Registry struct {
	mu        sync.RWMutex
	scanners  map[string]Scanner
	observers map[string]Observer
	notifiers map[string]Notifier

	// MaxTier caps intrusiveness across the whole process. The default is
	// TierPassive: anything that probes must be turned on deliberately.
	maxTier Tier
}

// NewRegistry returns a registry capped at the given tier. TierPostExploitation
// is rejected: this project does not automate it, and the ceiling is the place
// to make that structural rather than a matter of discipline.
func NewRegistry(maxTier Tier) (*Registry, error) {
	if maxTier >= TierPostExploitation {
		return nil, fmt.Errorf("plugin: tier %s is never permitted", maxTier)
	}
	if maxTier < TierPassive {
		maxTier = TierPassive
	}
	return &Registry{
		scanners:  map[string]Scanner{},
		observers: map[string]Observer{},
		notifiers: map[string]Notifier{},
		maxTier:   maxTier,
	}, nil
}

// RegisterScanner adds a scanner, rejecting one built against a different
// contract version.
func (r *Registry) RegisterScanner(s Scanner) error {
	m := s.Meta()
	if m.ID == "" {
		return fmt.Errorf("plugin: scanner has no id")
	}
	if m.APIVersion != APIVersion {
		return fmt.Errorf("plugin: scanner %q targets API v%d, this build is v%d", m.ID, m.APIVersion, APIVersion)
	}
	if len(m.Kinds) == 0 {
		return fmt.Errorf("plugin: scanner %q declares no target kinds", m.ID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.scanners[m.ID]; dup {
		return fmt.Errorf("plugin: scanner %q already registered", m.ID)
	}
	r.scanners[m.ID] = s
	return nil
}

// RegisterObserver adds an observer. The same contract checks apply as for a
// scanner: an observer runs against live systems in exactly the same way.
func (r *Registry) RegisterObserver(o Observer) error {
	m := o.Meta()
	if m.ID == "" {
		return fmt.Errorf("plugin: observer has no id")
	}
	if m.APIVersion != APIVersion {
		return fmt.Errorf("plugin: observer %q targets API v%d, this build is v%d", m.ID, m.APIVersion, APIVersion)
	}
	if len(m.Kinds) == 0 {
		return fmt.Errorf("plugin: observer %q declares no target kinds", m.ID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.observers[m.ID]; dup {
		return fmt.Errorf("plugin: observer %q already registered", m.ID)
	}
	r.observers[m.ID] = o
	return nil
}

// ObserversFor returns the observers that apply to t, with the same tier
// ceiling and production cap as scanners.
func (r *Registry) ObserversFor(t Target) []Observer {
	ceiling := r.ceilingFor(t)

	r.mu.RLock()
	defer r.mu.RUnlock()

	var out []Observer
	for _, o := range r.observers {
		m := o.Meta()
		if m.Tier > ceiling || !kindSupported(m.Kinds, t.Kind) || !o.Supports(t) {
			continue
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta().ID < out[j].Meta().ID })
	return out
}

// RegisterNotifier adds a delivery sink.
func (r *Registry) RegisterNotifier(n Notifier) error {
	m := n.Meta()
	if m.ID == "" {
		return fmt.Errorf("plugin: notifier has no id")
	}
	if m.APIVersion != APIVersion {
		return fmt.Errorf("plugin: notifier %q targets API v%d, this build is v%d", m.ID, m.APIVersion, APIVersion)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.notifiers[m.ID]; dup {
		return fmt.Errorf("plugin: notifier %q already registered", m.ID)
	}
	r.notifiers[m.ID] = n
	return nil
}

// ScannersFor returns the scanners that apply to t, in a stable order, with
// anything above the permitted tier removed.
//
// A production-labelled target is additionally capped at TierActive whatever
// the registry ceiling says. Running exploit proofs against production should
// take more than one misread configuration flag.
func (r *Registry) ScannersFor(t Target) []Scanner {
	ceiling := r.ceilingFor(t)

	r.mu.RLock()
	defer r.mu.RUnlock()

	var out []Scanner
	for _, s := range r.scanners {
		m := s.Meta()
		if m.Tier > ceiling {
			continue
		}
		if !kindSupported(m.Kinds, t.Kind) {
			continue
		}
		if !s.Supports(t) {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta().ID < out[j].Meta().ID })
	return out
}

// Notifiers returns every registered sink in a stable order.
func (r *Registry) Notifiers() []Notifier {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Notifier, 0, len(r.notifiers))
	for _, n := range r.notifiers {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta().ID < out[j].Meta().ID })
	return out
}

// MaxTier returns the configured ceiling.
func (r *Registry) MaxTier() Tier { return r.maxTier }

// ceilingFor returns the intrusiveness ceiling that applies to one target.
//
// A production-labelled target is capped below the registry ceiling whatever
// the configuration says: running exploit proofs against production should
// take more than one misread flag.
func (r *Registry) ceilingFor(t Target) Tier {
	ceiling := r.maxTier
	if t.IsProduction() && ceiling > TierActive {
		ceiling = TierActive
	}
	return ceiling
}

func kindSupported(kinds []TargetKind, k TargetKind) bool {
	for _, v := range kinds {
		if v == k {
			return true
		}
	}
	return false
}
