// SPDX-License-Identifier: MIT
package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPreM4MissingWorldStateMarksDegradedAndSkipsPruning(t *testing.T) {
	dir := seedDataDir(t)
	m, err := New(Config{DataDir: dir, KeepRecent: 1, KeepWeekly: 0})
	if err != nil {
		t.Fatal(err)
	}
	// Take one valid complete snapshot first.
	goodRes, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !goodRes.World {
		t.Fatal("expected initial snapshot to include world/state.json")
	}
	// Ensure distinct timestamp for second archive.
	time.Sleep(1100 * time.Millisecond)

	// Remove world/state.json (simulating missing/unmounted World state while other files exist).
	if err := os.Remove(filepath.Join(dir, "world", "state.json")); err != nil {
		t.Fatal(err)
	}
	res2, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("unexpected hard error when scores/bans still exist: %v", err)
	}
	if res2.World {
		t.Fatal("expected res2.World=false when world/state.json is missing")
	}
	if len(res2.Warnings) == 0 {
		t.Fatal("expected warning when world/state.json is missing")
	}
	if len(res2.Pruned) != 0 {
		t.Fatalf("incomplete snapshot without world/state.json pruned %d complete archive(s)", len(res2.Pruned))
	}
	if _, err := os.Stat(goodRes.Path); err != nil {
		t.Fatalf("prior complete archive %s was deleted by incomplete snapshot: %v", goodRes.Path, err)
	}
}
