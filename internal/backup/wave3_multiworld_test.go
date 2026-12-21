// SPDX-License-Identifier: MIT
package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExtraWorldsSiblingStorageAndVerification(t *testing.T) {
	dataDir := t.TempDir()
	acvDir := filepath.Join(dataDir, "world")
	acvdDir := filepath.Join(dataDir, "world-acvd")
	if err := os.MkdirAll(filepath.Join(acvDir, "emblems"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(acvdDir, "emblems"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acvDir, "state.json"), []byte(`{"world":"acv","season":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acvDir, "emblems", "1.bin"), []byte("ACV_EMBLEM"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acvdDir, "state.json"), []byte(`{"world":"acvd","season":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acvdDir, "emblems", "7.bin"), []byte("ACVD_EMBLEM"), 0600); err != nil {
		t.Fatal(err)
	}

	// Nesting world-acvd inside world/ MUST be rejected at config validation time.
	if _, err := New(Config{
		DataDir:  dataDir,
		WorldDir: acvDir,
		ExtraWorlds: []WorldSource{{
			Title: "acvd",
			Dir:   filepath.Join(acvDir, "acvd"),
		}},
	}); err == nil {
		t.Fatal("expected nested ExtraWorld dir inside WorldDir to be rejected")
	}

	quiesced := false
	now := time.Date(2026, 12, 21, 18, 0, 0, 0, time.UTC)
	m, err := New(Config{
		DataDir:  dataDir,
		WorldDir: acvDir,
		Now:      func() time.Time { return now },
		ExtraWorlds: []WorldSource{{
			Title: "acvd",
			Dir:   acvdDir,
			Quiesce: func(read func(flushErr error) error) error {
				quiesced = true
				return read(nil)
			},
		}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !quiesced {
		t.Fatal("expected ACVD ExtraWorld Quiesce hook to be called")
	}
	if !res.World || !res.ExtraWorlds["acvd"] {
		t.Fatalf("expected both ACV and ACVD worlds in snapshot result: %+v", res)
	}
	man, err := Verify(res.Path)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !man.World || !man.ExtraWorlds["acvd"] {
		t.Fatalf("manifest missing multi-world flags: %+v", man)
	}
	found := map[string]bool{}
	for _, f := range man.Files {
		found[f.Path] = true
	}
	for _, want := range []string{"world/state.json", "world/emblems/1.bin", "world-acvd/state.json", "world-acvd/emblems/7.bin"} {
		if !found[want] {
			t.Fatalf("expected %q in snapshot manifest, got %v", want, found)
		}
	}

	// Degraded ACVD flush must prevent pruning of the previous complete snapshot.
	now = now.Add(time.Hour)
	m2, err := New(Config{
		DataDir:    dataDir,
		WorldDir:   acvDir,
		KeepRecent: 1,
		Now:        func() time.Time { return now },
		ExtraWorlds: []WorldSource{{
			Title: "acvd",
			Dir:   acvdDir,
			Quiesce: func(read func(flushErr error) error) error {
				return read(errors.New("disk busy"))
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := m2.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("degraded Snapshot: %v", err)
	}
	if len(res2.Pruned) != 0 {
		t.Fatalf("degraded ACVD flush should suppress retention pruning, pruned=%v", res2.Pruned)
	}
	if len(m2.List()) != 2 {
		t.Fatalf("expected 2 snapshots kept after degraded ACVD run, got %d", len(m2.List()))
	}
}
