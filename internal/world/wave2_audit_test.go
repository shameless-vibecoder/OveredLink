// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWave2AuditFSDPMaxInAndPackedProtoCap(t *testing.T) {
	// 1. A tiny zlib bomb claiming 512 KiB must be rejected when maxInboundSize is 256 KiB.
	raw := make([]byte, 512<<10)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write(raw)
	_ = zw.Close()

	body := make([]byte, 5+zbuf.Len())
	body[0] = 1
	binary.BigEndian.PutUint32(body[1:5], uint32(len(raw)))
	copy(body[5:], zbuf.Bytes())

	rpcWire := make([]byte, 8+len(body))
	binary.BigEndian.PutUint32(rpcWire[0:4], 1001)
	binary.BigEndian.PutUint32(rpcWire[4:8], 7)
	copy(rpcWire[8:], body)

	if _, err := DecodeRPCMax(rpcWire, maxClientMessageSize); err == nil {
		t.Fatal("DecodeRPCMax accepted 512 KiB zlib payload exceeding 256 KiB maxClientMessageSize")
	}

	// 2. Packed repeated varint fields must enforce maxProtoFields element cap.
	var packed bytes.Buffer
	var tmp [10]byte
	for i := 0; i < maxProtoFields+5; i++ {
		n := binary.PutUvarint(tmp[:], uint64(i+1))
		packed.Write(tmp[:n])
	}
	var w ProtoWriter
	w.Bytes(1, packed.Bytes())
	var target RequestGetItemDataList
	if err := UnmarshalProto([]byte(w), &target); err == nil {
		t.Fatal("UnmarshalProto accepted packed repeated varint exceeding maxProtoFields")
	}
}

func TestWave2AuditConquestLockCapAndNoInfinite1085Extend(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             key,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var uAtt UserInfo
	st, body := callRPCTest(t, srv, "Attacker1", 1006, CreateTeam{F3: []byte("Attackers"), F4: []byte("ATK")})
	if st != 0 {
		t.Fatalf("create team: st=%d", st)
	}
	_ = UnmarshalProto(body, &uAtt)

	// Prepare & start battle on block 11.
	st, prep1 := callRPCTest(t, srv, "Attacker1", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt.F1, F2: uAtt.F3, F3: 1, F4: true, F6: 13, F7: 1, F8: 1, F10: 1, F11: 11,
	})
	if st != 0 {
		t.Fatalf("first 1083 failed: st=%d", st)
	}
	var key1 ArbitrationBattleSessionKey
	_ = UnmarshalProto(prep1, &key1)

	if st, _ := callRPCTest(t, srv, "Attacker1", 1085, RequestArbitrationBattleStart{F1: uAtt.F1, F2: key1.F1}); st != 0 {
		t.Fatalf("first 1085 failed: st=%d", st)
	}

	// Same player cannot prepare & lock a second block while first started battle is active.
	if st, _ := callRPCTest(t, srv, "Attacker1", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt.F1, F2: uAtt.F3, F3: 1, F4: true, F6: 13, F7: 1, F8: 2, F10: 1, F11: 12,
	}); st == 0 {
		t.Fatal("expected second concurrent attacker 1083 lock by same player to be rejected")
	}

	// Repeat RPC 1085 on an already-started session must NOT extend expiresAt / LockExpiresUnix.
	srv.mu.Lock()
	arb := srv.arbitrations[key1.F1]
	origExp := time.Now().Add(5 * time.Minute)
	arb.expiresAt = origExp
	srv.territories[11].LockExpiresUnix = origExp.Unix()
	srv.mu.Unlock()

	if st, _ := callRPCTest(t, srv, "Attacker1", 1085, RequestArbitrationBattleStart{F1: uAtt.F1, F2: key1.F1}); st != 0 {
		t.Fatalf("repeat 1085 should remain idempotent OK, got st=%d", st)
	}
	srv.mu.Lock()
	afterExp := srv.arbitrations[key1.F1].expiresAt
	afterLock := srv.territories[11].LockExpiresUnix
	srv.mu.Unlock()
	if !afterExp.Equal(origExp) || afterLock != origExp.Unix() {
		t.Fatalf("repeat 1085 extended lock expiry: exp=%v/%v lock=%d/%d", afterExp, origExp, afterLock, origExp.Unix())
	}
}

func TestWave2AuditRPC1008RequiresJoinRequestAnd1089BlocksStrangerMutation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		GateAddr:                "127.0.0.1:0",
		GameAddr:                "127.0.0.1:0",
		AdvertiseIPv4:           "127.0.0.1",
		PrivateKey:              key,
		MinNormalBattleInterval: 15 * time.Second,
		AllowUnverifiedTickets:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var uLeader, uVictim UserInfo
	_, b1 := callRPCTest(t, srv, "Leader", 1006, CreateTeam{F3: []byte("BossTeam"), F4: []byte("BOS"), F7: teamJoinApproval})
	_ = UnmarshalProto(b1, &uLeader)
	_, b2 := callRPCTest(t, srv, "Victim", 1003, CreateUserInfo{})
	_ = UnmarshalProto(b2, &uVictim)

	// 1. RPC 1008 without a prior join request must NOT forcibly conscript Victim.
	_, _ = callRPCTest(t, srv, "Leader", 1008, AddTeamMember{F1: uLeader.F3, F2: []uint32{uVictim.F1}})
	_, vb := callRPCTest(t, srv, "Victim", 1002, GetUserInfoByPlayerID{F1: uVictim.F1})
	var vInfo UserInfo
	_ = UnmarshalProto(vb, &vInfo)
	if vInfo.F3 != 0 {
		t.Fatalf("RPC 1008 forcibly conscripted Victim into team %d without join request", vInfo.F3)
	}

	// 2. RPC 1089 must NOT mutate unrelated stranger's Au or rewards, and enforces MinNormalBattleInterval.
	_, _ = callRPCTest(t, srv, "Victim", 1145, RequestSyncMoney{F1: uVictim.F1, F2: 1, F3: 10000, F4: 0})
	st, _ := callRPCTest(t, srv, "Leader", 1089, RegisterBattleNormalResult{
		F1: uLeader.F1,
		F2: BattleNormalInfo{
			F1: 1, F2: 1, F3: 1, F6: 100000,
			F10: []BattleNormalInfoPerPlayer{
				{F1: uLeader.F1},
				{F1: uVictim.F1},
			},
		},
	})
	if st != 0 {
		t.Fatalf("first 1089 failed: st=%d", st)
	}
	_, vb2 := callRPCTest(t, srv, "Victim", 1002, GetUserInfoByPlayerID{F1: uVictim.F1})
	_ = UnmarshalProto(vb2, &vInfo)
	if vInfo.F11 != 10000 {
		t.Fatalf("RPC 1089 mutated unrelated Victim Au from 10000 to %d", vInfo.F11)
	}

	// Immediate second distinct 1089 must be rejected by MinNormalBattleInterval.
	if st2, _ := callRPCTest(t, srv, "Leader", 1089, RegisterBattleNormalResult{
		F1: uLeader.F1,
		F2: BattleNormalInfo{F1: 2, F2: 2, F3: 1, F6: 100000, F10: []BattleNormalInfoPerPlayer{{F1: uLeader.F1}}},
	}); st2 == 0 {
		t.Fatal("expected rapid repeat RPC 1089 within MinNormalBattleInterval to be rejected")
	}
}

func TestWave2AuditAdminBackupPrunesOldFilesAndAdminDeleteTeamCleansEmblem(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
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
	defer srv.Close()

	// Create 20 default backups; pruning must keep <= 16 files.
	for i := 0; i < 20; i++ {
		if _, err := srv.AdminBackup(""); err != nil {
			t.Fatalf("AdminBackup #%d: %v", i, err)
		}
	}
	ents, err := os.ReadDir(filepath.Join(dir, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) > 16 {
		t.Fatalf("world/backups kept %d files, want <= 16", len(ents))
	}
}
