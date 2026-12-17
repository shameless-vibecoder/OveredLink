package world

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWave1SessionRPCQueueOverflowPanicAndShutdownDrain(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}

	// OL-02: A panic inside runQueuedSessionRPC MUST recover cleanly without deadlocking s.mu.
	badSess := &session{id: 0xDEAD, identity: "PanicPilot", conn: nil}
	srv.mu.Lock()
	srv.sessions[badSess.id] = badSess
	srv.mu.Unlock()
	// Ping RPC succeeds in dispatch, then panics on nil ss.conn.SendRPC — must recover and unlock s.mu.
	srv.runQueuedSessionRPC(badSess, RPC{ID: 1103, Correlation: 7})
	doneLock := make(chan struct{})
	go func() {
		srv.mu.Lock()
		delete(srv.sessions, badSess.id)
		srv.mu.Unlock()
		close(doneLock)
	}()
	select {
	case <-doneLock:
	case <-time.After(2 * time.Second):
		t.Fatal("s.mu deadlocked after panic inside runQueuedSessionRPC")
	}

	// OL-04: Queued RPCs already accepted onto a live session must drain and flush on graceful Close().
	c := NewFSDPConn(10)
	c.mu.Lock()
	c.state = 2
	c.peerCapacity = 65535
	c.peerWindow = 255
	c.mu.Unlock()
	peerAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:1")
	liveSess := &session{
		id:       0xBEEF,
		identity: "DrainPilot",
		conn:     c,
		peer:     peerAddr,
		lastSeen: time.Now(),
	}
	body, err := MarshalProto(CreateUserInfo{})
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.sessions[liveSess.id] = liveSess
	liveSess.rpcQueue = append(liveSess.rpcQueue, RPC{ID: 1003, Correlation: 99, Body: body})
	liveSess.rpcRunning = true
	srv.ioWG.Add(1)
	go srv.drainSessionRPCs(liveSess)
	srv.mu.Unlock()

	if err := srv.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	srv2, err := New(Config{PrivateKey: key, DataDir: dir, GateAddr: "127.0.0.1:0", GameAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	srv2.mu.Lock()
	p := srv2.lookupPlayer("DrainPilot")
	srv2.mu.Unlock()
	if p == nil {
		t.Fatal("Close() discarded already-queued CreateUserInfo RPC before worker drained")
	}
}

func TestWave1ConquestLocksArbitrationAndSortieReceipts(t *testing.T) {
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             key,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	callRaw := func(ss *session, rpcID uint32, req any) (uint32, uint32, []byte) {
		t.Helper()
		b, err := MarshalProto(req)
		if err != nil {
			t.Fatal(err)
		}
		srv.mu.Lock()
		resp, _ := srv.dispatch(ss, RPC{ID: rpcID, Body: b})
		srv.mu.Unlock()
		return binary.BigEndian.Uint32(resp[0:4]), binary.BigEndian.Uint32(resp[4:8]), resp[16:]
	}
	callOK := func(ss *session, rpcID uint32, req any) []byte {
		t.Helper()
		st, det, body := callRaw(ss, rpcID, req)
		if st != 0 {
			t.Fatalf("rpc %d failed: st=%d det=0x%x", rpcID, st, det)
		}
		return body
	}

	sDef := &session{id: 1, identity: "DefHost"}
	sAtt1 := &session{id: 2, identity: "AttSquad1"}
	sAtt2 := &session{id: 3, identity: "AttSquad2"}
	sAttB := &session{id: 4, identity: "AttTeamB"}
	sTeamless := &session{id: 5, identity: "SoloNoTeam"}

	var uDef, uAtt1, uAtt2, uAttB, uSolo UserInfo
	_ = UnmarshalProto(callOK(sDef, 1006, CreateTeam{F3: []byte("Defenders"), F4: []byte("DEF")}), &uDef)
	_ = UnmarshalProto(callOK(sAtt1, 1006, CreateTeam{F3: []byte("AttackersA"), F4: []byte("ATA"), F7: teamJoinAuto}), &uAtt1)
	_ = UnmarshalProto(callOK(sAtt2, 1003, CreateUserInfo{}), &uAtt2)
	callOK(sAtt2, 1040, RequestJoinTeamForAutoType{F1: uAtt2.F1, F2: uAtt1.F3})
	_ = UnmarshalProto(callOK(sAttB, 1006, CreateTeam{F3: []byte("AttackersB"), F4: []byte("ATB")}), &uAttB)
	_ = UnmarshalProto(callOK(sTeamless, 1003, CreateUserInfo{}), &uSolo)

	srv.mu.Lock()
	srv.ensureTerritoriesInitializedLocked(time.Now().UTC())
	srv.territories[21].OwnerTeamID = uDef.F3
	srv.territories[21].Durability = defaultBlockDurability
	srv.mu.Unlock()

	// OL-20: Teamless player MUST be rejected from Conquest 1123 even with a spoofed F5 teamID.
	blob := bytes.Repeat([]byte{0x44}, matchingSessionBlobSize)
	if st, _, _ := callRaw(sTeamless, 1123, RequestRegisterMatchingSession{
		F1: 1, F2: true, F3: uSolo.F1, F5: uAtt1.F3, F6: 13, F7: 2, F11: blob, F14: 1,
	}); st == 0 {
		t.Fatal("teamless player was allowed to register Conquest matching session")
	}

	// OL-06: Squad 1 prepares on block 21 -> Squad 2 on the SAME team MUST NOT overwrite LockedByArbKey.
	var attKey1, defKey1 ArbitrationBattleSessionKey
	_ = UnmarshalProto(callOK(sAtt1, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt1.F1, F2: uAtt1.F3, F3: 1, F4: true, F6: 13, F7: 2, F8: 1, F10: 1, F11: 21,
	}), &attKey1)
	if st, _, _ := callRaw(sAtt2, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt2.F1, F2: uAtt1.F3, F3: 1, F4: true, F6: 13, F7: 2, F8: 1, F10: 1, F11: 21,
	}); st == 0 {
		t.Fatal("same-team second squad overwrote active LockedByArbKey on block 21")
	}

	// OL-07: Defender-only 1085 (F2 == 0) MUST be rejected.
	_ = UnmarshalProto(callOK(sDef, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uDef.F1, F2: uDef.F3, F3: 1, F4: false, F6: 13, F7: 2, F8: 1, F10: 1, F11: 21,
	}), &defKey1)
	if st, _, _ := callRaw(sDef, 1085, RequestArbitrationBattleStart{
		F1: uDef.F1, F2: 0, F3: defKey1.F1,
	}); st == 0 {
		t.Fatal("defender-only 1085 without attacker key was accepted")
	}

	// OL-08: Att1 cancels (leaving defKey1 with stale attackerTeamID == uAtt1.F3), then AttB prepares
	// and pairs with defKey1 in 1085 -> defKey1.attackerTeamID MUST sync to uAttB.F3!
	callOK(sAtt1, 1084, RequestCancelArbitrationBattlePrepare{F1: uAtt1.F1, F3: attKey1.F1})
	var attKeyB ArbitrationBattleSessionKey
	_ = UnmarshalProto(callOK(sAttB, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAttB.F1, F2: uAttB.F3, F3: 1, F4: true, F6: 13, F7: 2, F8: 1, F10: 1, F11: 21,
	}), &attKeyB)
	callOK(sDef, 1085, RequestArbitrationBattleStart{F1: uDef.F1, F2: attKeyB.F1, F3: defKey1.F1})

	// OL-05: Defender settles FIRST with defKey1 -> attacker's block lock MUST be released immediately
	// AND attacker outcome MUST credit uAttB.F3 (not stale uAtt1.F3)!
	callOK(sDef, 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{
			F1: uDef.F1, F2: defKey1.F1, F3: uAttB.F3, F4: uDef.F3, F5: 1, F6: 2, F7: 13, F8: 2, F9: 1, F10: 1, F11: 21,
		},
	})
	srv.mu.Lock()
	blk := srv.territories[21]
	lockedBy := blk.LockedByTeamID
	lockedKey := blk.LockedByArbKey
	attBWins := srv.teamExtras[uAttB.F3].Wins
	attAWins := uint32(0)
	if ex := srv.teamExtras[uAtt1.F3]; ex != nil {
		attAWins = ex.Wins
	}
	srv.mu.Unlock()
	if lockedBy != 0 || lockedKey != 0 {
		t.Fatalf("defender-first settlement leaked attacker block lock: team=%d key=%d", lockedBy, lockedKey)
	}
	if attBWins != 1 || attAWins != 0 {
		t.Fatalf("paired defender-first settlement attributed wrong attacker team: attB=%d attA=%d", attBWins, attAWins)
	}

	// OL-09: Mid-battle admin reassignment of block 21 to Team A -> settling started battle against
	// previous owner uDef.F3 MUST NOT damage or capture Team A's replacement block!
	var attKeyReassign ArbitrationBattleSessionKey
	_ = UnmarshalProto(callOK(sAttB, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAttB.F1, F2: uAttB.F3, F3: 1, F4: true, F6: 13, F7: 2, F8: 1, F10: 1, F11: 21,
	}), &attKeyReassign)
	callOK(sAttB, 1085, RequestArbitrationBattleStart{F1: uAttB.F1, F2: attKeyReassign.F1})
	srv.mu.Lock()
	srv.territories[21].OwnerTeamID = uAtt1.F3
	srv.territories[21].Durability = defaultBlockDurability
	srv.mu.Unlock()
	callOK(sAttB, 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{
			F1: uAttB.F1, F2: attKeyReassign.F1, F3: uAttB.F3, F4: uDef.F3, F5: 1, F6: 2, F7: 13, F8: 2, F9: 1, F10: 1, F11: 21,
		},
	})
	srv.mu.Lock()
	reassignedOwner := srv.territories[21].OwnerTeamID
	reassignedDur := srv.territories[21].Durability
	reassignedLock := srv.territories[21].LockedByTeamID
	srv.mu.Unlock()
	if reassignedOwner != uAtt1.F3 || reassignedDur != defaultBlockDurability || reassignedLock != 0 {
		t.Fatalf("stale settlement damaged reassigned territory: owner=%d dur=%d lock=%d", reassignedOwner, reassignedDur, reassignedLock)
	}

	// OL-10: Inside ONE active GameSession, mission 501 pays once (deduplicating retry),
	// AND a DIFFERENT mission 502 in the SAME GameSession MUST still pay out!
	callOK(sAtt1, 1011, CreateGameSessionInfo{F1: 1, F2: 1})
	callOK(sAtt1, 1089, RegisterBattleNormalResult{
		F1: uAtt1.F1, F2: BattleNormalInfo{F1: 1, F2: 1, F3: 1, F5: 501, F6: 8000, F10: []BattleNormalInfoPerPlayer{{F1: uAtt1.F1}}},
	})
	srv.mu.Lock()
	m1 := srv.playersByID[uAtt1.F1].money
	srv.mu.Unlock()
	// Exact retry of mission 501 -> deduplicated.
	callOK(sAtt1, 1089, RegisterBattleNormalResult{
		F1: uAtt1.F1, F2: BattleNormalInfo{F1: 1, F2: 1, F3: 1, F5: 501, F6: 8000, F10: []BattleNormalInfoPerPlayer{{F1: uAtt1.F1}}},
	})
	srv.mu.Lock()
	m1Retry := srv.playersByID[uAtt1.F1].money
	srv.mu.Unlock()
	if m1Retry != m1 {
		t.Fatalf("mission 501 retry double-paid: m1=%d retry=%d", m1, m1Retry)
	}
	// Distinct mission 502 in SAME GameSession -> MUST pay out!
	callOK(sAtt1, 1089, RegisterBattleNormalResult{
		F1: uAtt1.F1, F2: BattleNormalInfo{F1: 1, F2: 1, F3: 1, F5: 502, F6: 9000, F10: []BattleNormalInfoPerPlayer{{F1: uAtt1.F1}}},
	})
	srv.mu.Lock()
	m2 := srv.playersByID[uAtt1.F1].money
	srv.mu.Unlock()
	if m2 != m1+9000 {
		t.Fatalf("second distinct mission in same GameSession lost reward: m1=%d m2=%d want=%d", m1, m2, m1+9000)
	}

	// OL-20: Non-reset rollover clears locks, and startup reload clears any persisted locks.
	srv.mu.Lock()
	srv.territories[21].LockedByTeamID = uAttB.F3
	srv.territories[21].LockedByArbKey = 12345
	srv.territories[21].LockExpiresUnix = time.Now().Add(time.Hour).Unix()
	srv.mu.Unlock()
	if _, _, err := srv.AdminAdvanceSeasonWithExpectation(false, 1); err != nil {
		t.Fatalf("non-reset rollover: %v", err)
	}
	srv.mu.Lock()
	if srv.territories[21].LockedByTeamID != 0 {
		srv.mu.Unlock()
		t.Fatal("territory lock survived resetTerritories=false rollover")
	}
	srv.mu.Unlock()
}

func TestWave1StoreFlushOrderUGCCacheRaceAndRolloverSerialization(t *testing.T) {
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	allBossFalse := false
	srv, err := New(Config{
		GateAddr:             "127.0.0.1:0",
		GameAddr:             "127.0.0.1:0",
		PrivateKey:           key,
		DataDir:              dir,
		AllBossesWeekend:     allBossFalse,
		AutoResetTerritories: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// OL-17: WorldStatus JSON MUST emit "all_boss_weekend":false when disabled.
	rawSt, err := json.Marshal(srv.StatusSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawSt), `"all_boss_weekend":false`) {
		t.Fatalf("expected explicit all_boss_weekend:false in WorldStatus JSON, got: %s", string(rawSt))
	}

	// OL-14b: Two same-second AdminBackup("") calls must produce distinct filenames.
	p1, err := srv.AdminBackup("")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := srv.AdminBackup("")
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Fatalf("same-second AdminBackup collided on identical path %q", p1)
	}

	// OL-14a: If state.json persistence fails during flushAllPendingLocked, deferred blob
	// deletions MUST NOT execute before replacement state.json is durable.
	if err := srv.store.saveBlob("land", 11, []byte("KEEP-ME-ON-FAILURE")); err != nil {
		t.Fatal(err)
	}
	// Make world root dir read-only so state.json atomic temp creation fails while land/ remains writable.
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.pendingBlobs[blobKey{subdir: "land", id: 11, is64: false}] = blobWriteOp{del: true, gen: 1}
	srv.persistDirty = true
	srv.stateGen++
	srv.mu.Unlock()
	flushErr := srv.flushAllPending()
	_ = os.Chmod(dir, 0700)
	if flushErr == nil {
		t.Fatal("expected flushAllPending to fail when world root dir is read-only")
	}
	if got := srv.store.loadBlob("land", 11, 1024); !bytes.Equal(got, []byte("KEEP-ME-ON-FAILURE")) {
		t.Fatalf("deferred land blob was deleted even though replacement state.json failed to persist! got=%q", got)
	}

	// OL-15: loadBlob64WhileUnlocking must not resurrect stale disk UGC into ugcMemBlobs
	// when a newer write advances blobGen concurrently.
	if err := srv.store.saveBlob64("ugc", 777, []byte("OLD-DISK-UGC")); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	// Simulate concurrent update by putting newer data in ugcMemBlobs after an unlocked disk read:
	// verify normal load caches when blobGen is stable, and does not clobber newer overlay.
	got1 := srv.loadBlob64WhileUnlocking("ugc", 777, 1024)
	if !bytes.Equal(got1, []byte("OLD-DISK-UGC")) {
		srv.mu.Unlock()
		t.Fatalf("unexpected initial UGC read: %q", got1)
	}
	delete(srv.ugcMemBlobs, 777)
	srv.blobGen++
	srv.pendingBlobs[blobKey{subdir: "ugc", id: 777, is64: true}] = blobWriteOp{data: []byte("NEW-PENDING-UGC"), gen: srv.blobGen}
	got2 := srv.loadBlob64WhileUnlocking("ugc", 777, 1024)
	srv.mu.Unlock()
	if !bytes.Equal(got2, []byte("NEW-PENDING-UGC")) {
		t.Fatalf("stale UGC cache beat pending overlay: %q", got2)
	}

	// OL-19: Pre-rollover backup failure sets PersistDegraded=true and ordinary flush MUST NOT clear it
	// until rollover succeeds!
	srv.mu.Lock()
	srv.lastRolloverBackupErr = "pre-rollover backup failed: simulated"
	srv.persistDirty = true
	srv.stateGen++
	srv.mu.Unlock()
	if err := srv.flushAllPending(); err != nil {
		t.Fatalf("ordinary flush failed: %v", err)
	}
	if !srv.StatusSnapshot().PersistDegraded {
		t.Fatal("ordinary flush cleared PersistDegraded while pre-rollover backup error was still unresolved")
	}

	// OL-16: Concurrent ensureSeasonCurrentTransactional callers serialize and roll over once.
	past := time.Now().UTC().Add(-2 * time.Hour)
	srv.mu.Lock()
	srv.season = SeasonState{Number: 1, Name: "Season 1", StartUnix: past.Add(-48 * time.Hour).Unix(), EndUnix: past.Unix()}
	srv.mu.Unlock()
	bdir := filepath.Join(dir, "backups")
	_ = os.RemoveAll(bdir)
	var wg sync.WaitGroup
	rolledCount := 0
	var rmu sync.Mutex
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if srv.ensureSeasonCurrentTransactional(time.Now().UTC()) {
				rmu.Lock()
				rolledCount++
				rmu.Unlock()
			}
		}()
	}
	wg.Wait()
	if rolledCount != 1 {
		t.Fatalf("expected exactly 1 concurrent rollover winner, got %d", rolledCount)
	}
	ents, _ := os.ReadDir(bdir)
	if len(ents) != 1 {
		t.Fatalf("expected exactly 1 pre-rollover backup file, got %d", len(ents))
	}
	if srv.StatusSnapshot().PersistDegraded {
		t.Fatal("successful rollover did not clear PersistDegraded")
	}
}

func TestWave1FSDPReorderedPacketDoesNotRegressPeerWindow(t *testing.T) {
	c := NewFSDPConn(100)
	peer := &fsdpPeer{seq: 200}
	peer.open(t, c)

	raw1 := EncodeRPC(RPC{ID: 1103, Correlation: 1})
	raw2 := EncodeRPC(RPC{ID: 1103, Correlation: 2})
	f1, err := EncodeFragment(1, uint32(len(raw1)), 0, raw1)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := EncodeFragment(2, uint32(len(raw2)), 0, raw2)
	if err != nil {
		t.Fatal(err)
	}

	// Packet seq+2 arrives FIRST with Window=255 (open window).
	_, _, _, err = c.Handle(FSDPPacket{
		Seq:     (peer.seq + 2) & 4095,
		Ack:     peer.ack,
		Type:    Data,
		Window:  255,
		Payload: f2,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Delayed older packet seq+1 arrives SECOND carrying stale Window=0.
	_, _, _, err = c.Handle(FSDPPacket{
		Seq:     (peer.seq + 1) & 4095,
		Ack:     peer.ack,
		Type:    Data,
		Window:  0,
		Payload: f1,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	gotWin := c.peerWindow
	c.mu.Unlock()
	if gotWin != 255 {
		t.Fatalf("delayed out-of-order packet regressed peerWindow from 255 to %d", gotWin)
	}
}
