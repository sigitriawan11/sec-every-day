package store

import (
	"fmt"
	"os"

	"github.com/sigitriawan11/sec-every-day/pkg/snapshot"
	"github.com/sigitriawan11/sec-every-day/pkg/state"
)

// Imported reports what a legacy import moved.
type Imported struct {
	Targets   int
	Snapshots int
}

// Any reports whether anything was imported.
func (i Imported) Any() bool { return i.Targets > 0 || i.Snapshots > 0 }

// ImportLegacy moves an existing state.json and snapshots.json into the store.
//
// Two rules make this safe to run on every open:
//
//   - Nothing is imported into a table that already has rows. The files are
//     from an older version and the database is the current truth; letting a
//     stale file overwrite live state would resurrect targets that were
//     removed and snapshots that have since changed.
//   - The files are left where they are. Deleting somebody's data as a side
//     effect of an upgrade is not a decision this code gets to make, and a
//     file that stays put is a file they can fall back to.
func (d *DB) ImportLegacy(statePath, snapshotsPath string) (Imported, error) {
	var out Imported

	existing, err := d.State()
	if err != nil {
		return out, err
	}
	if len(existing.Targets) == 0 && statePath != "" {
		if _, err := os.Stat(statePath); err == nil {
			s, err := state.Load(statePath)
			if err != nil {
				return out, fmt.Errorf("store: importing %s: %w", statePath, err)
			}
			if len(s.Targets) > 0 {
				if err := d.PutState(s); err != nil {
					return out, err
				}
				out.Targets = len(s.Targets)
			}
		}
	}

	snaps, err := d.Snapshots()
	if err != nil {
		return out, err
	}
	if len(snaps.Snapshots) == 0 && snapshotsPath != "" {
		if _, err := os.Stat(snapshotsPath); err == nil {
			s, err := snapshot.Load(snapshotsPath)
			if err != nil {
				return out, fmt.Errorf("store: importing %s: %w", snapshotsPath, err)
			}
			if len(s.Snapshots) > 0 {
				if err := d.PutSnapshots(s); err != nil {
					return out, err
				}
				out.Snapshots = len(s.Snapshots)
			}
		}
	}

	return out, nil
}
