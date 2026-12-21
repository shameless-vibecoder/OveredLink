// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreM4FailedTeamLeavePreservesBlobs(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srv.mu.Lock()
	p := srv.getOrCreatePlayer("SoloLeader")
	tid := uint32(77)
	p.info.F3 = tid
	srv.teams[tid] = TeamInfo{F1: tid, F3: []byte("SoloTeam"), F8: p.info.F1, F7: []TeamMemberInfo{{F1: p.info.F1}}}
	blk := srv.territories[11]
	blk.OwnerTeamID = tid
	blk.HasCustomDefense = true
	srv.landMemBlobs[11] = []byte("CUSTOM_DEFENSE_DATA")
	srv.mu.Unlock()

	// Seed emblem & defense blobs on disk.
	if err := srv.store.saveBlob("team_emblems", tid, []byte("EMBLEM_BYTES")); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.saveBlob("land", 11, []byte("CUSTOM_DEFENSE_DATA")); err != nil {
		t.Fatal(err)
	}

	// Simulate degraded persistence so RPC 1021 fails and rolls back.
	srv.mu.Lock()
	srv.lastPersistErr = "simulated disk full"
	srv.mu.Unlock()
	st, _ := callRPCTest(t, srv, "SoloLeader", 1021, RequestLeaveTeam{F2: tid})
	if st == 0 {
		t.Fatal("expected RPC 1021 to fail under degraded persistence")
	}
	srv.mu.Lock()
	// Team, ownership, and pendingBlobs must NOT have queued destructive deletes.
	if p.info.F3 != tid {
		srv.mu.Unlock()
		t.Fatalf("player team not restored on rollback: got %d want %d", p.info.F3, tid)
	}
	if _, ok := srv.teams[tid]; !ok {
		srv.mu.Unlock()
		t.Fatal("team not restored on rollback")
	}
	if _, delEmb := srv.pendingBlobs[blobKey{subdir: "team_emblems", id: uint64(tid)}]; delEmb {
		srv.mu.Unlock()
		t.Fatal("team emblem deletion was queued despite failed team departure")
	}
	if _, delLand := srv.pendingBlobs[blobKey{subdir: "land", id: 11}]; delLand {
		srv.mu.Unlock()
		t.Fatal("land defense deletion was queued despite failed team departure")
	}
	srv.lastPersistErr = ""
	srv.mu.Unlock()

	if err := srv.QuiesceStore(func(error) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := srv.store.loadBlob("team_emblems", tid, 1024); !bytes.Equal(got, []byte("EMBLEM_BYTES")) {
		t.Fatalf("team emblem lost after failed leave rollback: got %q", got)
	}
	if got := srv.store.loadBlob("land", 11, 1024); !bytes.Equal(got, []byte("CUSTOM_DEFENSE_DATA")) {
		t.Fatalf("land defense lost after failed leave rollback: got %q", got)
	}
}

func TestPreM4OrphanLandBlobNotLoadedOrServed(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv1, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	// Block 11 has HasCustomDefense=false, yet an orphan land/11.bin exists on disk.
	if err := srv1.store.saveBlob("land", 11, []byte("STALE_ORPHAN_DEFENSE")); err != nil {
		t.Fatal(err)
	}
	srv1.Close()

	srv2, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()

	srv2.mu.Lock()
	if raw := srv2.landMemBlobs[11]; len(raw) != 0 {
		srv2.mu.Unlock()
		t.Fatalf("orphan land blob was loaded despite HasCustomDefense=false: %q", raw)
	}
	// Verify orphan file on disk was cleaned up.
	if _, err := os.Stat(filepath.Join(dir, "land", "11.bin")); !os.IsNotExist(err) {
		srv2.mu.Unlock()
		t.Fatalf("expected orphan land/11.bin to be cleaned on startup, stat err=%v", err)
	}
	// Also test RPC 1058 never serves cached bytes if HasCustomDefense is false.
	srv2.landMemBlobs[11] = []byte("LEAKED_CACHE")
	srv2.mu.Unlock()
	_, body := callRPCTest(t, srv2, "Scout", 1058, RequestGetBlockLandData{F3: 1, F4: 1, F6: 11})
	var out BlockLandData
	if err := UnmarshalProto(body, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.F1) != 0 {
		t.Fatalf("RPC 1058 returned defense bytes when HasCustomDefense=false: %q", out.F1)
	}
}

func TestPreM4FailedVerifiedBackupNeverPrunesValidBackups(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Seed one valid backup in backups/.
	validPath, err := srv.AdminBackupVerified("")
	if err != nil {
		t.Fatalf("initial verified backup failed: %v", err)
	}

	// Corrupt in-memory invariant: mark block 11 HasCustomDefense=true with no land blob anywhere.
	srv.mu.Lock()
	srv.territories[11].HasCustomDefense = true
	delete(srv.landMemBlobs, 11)
	srv.mu.Unlock()

	// Repeated failed AdminBackupVerified calls must NEVER publish corrupt snapshots or evict validPath.
	for i := 0; i < 20; i++ {
		if _, err := srv.AdminBackupVerified(""); err == nil {
			t.Fatalf("attempt %d: expected AdminBackupVerified to fail on missing defense blob", i)
		}
	}
	if _, err := os.Stat(validPath); err != nil {
		t.Fatalf("valid backup %s was evicted by failed verification retries: %v", validPath, err)
	}
	ents, err := os.ReadDir(filepath.Join(dir, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		t.Fatalf("expected exactly 1 valid backup file (no temp or corrupt leftovers), found %d", len(ents))
	}
}

func TestPreM4LegacyMigrationPreflightRejectsOverflow(t *testing.T) {
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()

	// Claim all 24 canonical blocks plus 1 claimed legacy block (14).
	for _, b := range srv.territories {
		b.OwnerTeamID = 10
	}
	srv.territories[14] = &TerritoryBlock{
		ID:          14,
		AreaID:      1,
		DistrictID:  4,
		SectionID:   1,
		OwnerTeamID: 99,
	}
	srv.landMemBlobs[14] = []byte("LEGACY_DEFENSE")

	changed, err := srv.ensureTerritoriesInitializedLocked(time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), "legacy territory migration aborted") {
		t.Fatalf("expected preflight migration error, got changed=%v err=%v", changed, err)
	}
	if srv.territories[14] == nil || srv.territories[14].OwnerTeamID != 99 || !bytes.Equal(srv.landMemBlobs[14], []byte("LEGACY_DEFENSE")) {
		t.Fatal("failed migration preflight mutated or deleted legacy territory 14")
	}
}

func TestPreM4ArbitrationRejectsDegradedPersistence(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srv.mu.Lock()
	srv.lastPersistErr = "disk full"
	srv.mu.Unlock()
	st86, _ := callRPCTest(t, srv, "PilotA", 1086, RequestRegisterArbitrationBattleResult{F2: 12345})
	st90, _ := callRPCTest(t, srv, "PilotA", 1090, RequestCalcArbitrateBattleResult{F1: RequestRegisterArbitrationBattleResult{F2: 12345}})
	srv.mu.Lock()
	srv.lastPersistErr = ""
	srv.mu.Unlock()

	if st86 == 0 || st90 == 0 {
		t.Fatalf("expected RPC 1086/1090 to reject under degraded persistence, got status %d / %d", st86, st90)
	}
}
