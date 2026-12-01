package exec

import (
	"path/filepath"
	"testing"
)

// The shipped example configs are loaded and validated here so that a broken
// one cannot reach a release. They are the first thing a new user copies, and
// an example that does not parse is worse than no example.
func TestShippedConfigsAreValid(t *testing.T) {
	paths, err := filepath.Glob("../../../configs/scanners/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no scanner configs found — the glob or the directory moved")
	}

	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			cfg, err := LoadConfig(p)
			if err != nil {
				t.Fatalf("%s does not load: %v", p, err)
			}
			if _, err := New(cfg); err != nil {
				t.Fatalf("%s loads but cannot be built: %v", p, err)
			}
		})
	}
}
