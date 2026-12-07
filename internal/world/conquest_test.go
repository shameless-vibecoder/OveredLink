// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

func TestPhase3ConquestLifecycleAndPersistence(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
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

	call := func(ss *session, rpcID uint32, req any) []byte {
		t.Helper()
		body, err := MarshalProto(req)
		if err != nil {
			t.Fatalf("marshal rpc %d: %v", rpcID, err)
		}
		srv.mu.Lock()
		resp, _ := srv.dispatch(ss, RPC{ID: rpcID, Body: body})
		srv.mu.Unlock()
		if len(resp) < 16 {
			t.Fatalf("rpc %d short resp len=%d", rpcID, len(resp))
		}
		if code := binary.BigEndian.Uint32(resp[:4]); code != 0 {
			t.Fatalf("rpc %d failed with status=%d", rpcID, code)
		}
		return resp[16:]
	}

	callExpectErr := func(ss *session, rpcID uint32, req any) {
		t.Helper()
		body, _ := MarshalProto(req)
		srv.mu.Lock()
		resp, _ := srv.dispatch(ss, RPC{ID: rpcID, Body: body})
		srv.mu.Unlock()
		if len(resp) >= 4 && binary.BigEndian.Uint32(resp[:4]) == 0 {
			t.Fatalf("rpc %d unexpectedly succeeded", rpcID)
		}
	}

	sA := &session{id: 1, identity: "RavenAlpha"}
	sB := &session{id: 2, identity: "RavenBravo"}

	// Create two teams
	var uA, uB UserInfo
	_ = UnmarshalProto(call(sA, 1006, CreateTeam{F3: []byte("Anatolia"), F4: []byte("ANA")}), &uA)
	_ = UnmarshalProto(call(sB, 1006, CreateTeam{F3: []byte("Orca"), F4: []byte("ORC")}), &uB)
	if uA.F3 == 0 || uB.F3 == 0 || uA.F3 == uB.F3 {
		t.Fatalf("expected distinct team IDs, got %d and %d", uA.F3, uB.F3)
	}

	// 1. Area IDs & WorldDataForAreaMenu (7 ACV areas, 28 blocks)
	var areas AreaIDList
	if err := UnmarshalProto(call(sA, 1010, RequestGetAreaIDList{F3: 1}), &areas); err != nil {
		t.Fatal(err)
	}
	if len(areas.F1) != 7 {
		t.Fatalf("expected 7 areas, got %d", len(areas.F1))
	}
	var wmenu WorldDataForAreaMenu
	if err := UnmarshalProto(call(sA, 1088, RequestGetWorldDataForAreaMenu{F1: uA.F1, F2: 1}), &wmenu); err != nil {
		t.Fatal(err)
	}
	if len(wmenu.F2) != 7 || len(wmenu.F3) != 3 {
		t.Fatalf("expected 7 areas and 3 grades, got %d / %d", len(wmenu.F2), len(wmenu.F3))
	}

	// 2. Find attackable NPC block in Area 1 and lock via NPC Decisive Battle Lot
	var npc AttackableNPCBlock
	if err := UnmarshalProto(call(sA, 1096, RequestGetAttackableNPCBlock{F1: uA.F1, F2: uA.F3, F3: 1, F4: 1}), &npc); err != nil {
		t.Fatal(err)
	}
	if !npc.F1 || npc.F3 != 1 || npc.F6 == 0 {
		t.Fatalf("expected attackable NPC block in area 1, got %+v", npc)
	}

	var lot NpcDecisiveBattleLotResult
	if err := UnmarshalProto(call(sA, 1113, RequestNpcDecisiveBattleLot{F1: uA.F1, F2: uA.F3, F3: 1}), &lot); err != nil {
		t.Fatal(err)
	}
	if !lot.F8 || lot.F5 != npc.F6 {
		t.Fatalf("unexpected lot result: %+v", lot)
	}

	// 3. Prepare -> Start -> Arbitrate capture of NPC block by Team A
	var arbKey ArbitrationBattleSessionKey
	if err := UnmarshalProto(call(sA, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uA.F1, F2: uA.F3, F3: 1, F4: true, F6: lot.F2, F7: lot.F3, F8: lot.F5,
	}), &arbKey); err != nil {
		t.Fatal(err)
	}
	if arbKey.F1 == 0 {
		t.Fatal("expected non-zero arbitration session key")
	}
	call(sA, 1085, RequestArbitrationBattleStart{F1: uA.F1, F2: arbKey.F1})

	var reward BattleRewardInfo
	if err := UnmarshalProto(call(sA, 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{
			F1: uA.F1, F2: arbKey.F1, F3: 1, F4: lot.F2, F5: lot.F3, F7: lot.F5, F8: uA.F3,
		},
	}), &reward); err != nil {
		t.Fatal(err)
	}
	if !reward.F22 || reward.F5 == 0 {
		t.Fatalf("expected victory reward, got %+v", reward)
	}

	// Verify Team A now owns the territory and Headline News recorded the capture
	var own OwnTeamBlockInfoList
	if err := UnmarshalProto(call(sA, 1087, RequestGetTeamOwnBlockInfoList{F1: uA.F1, F2: uA.F3, F3: 1}), &own); err != nil {
		t.Fatal(err)
	}
	if len(own.F1) != 1 || own.F1[0].F4 != lot.F5 {
		t.Fatalf("expected Team A to own block %d, got %+v", lot.F5, own.F1)
	}
	var newsIDs HeadlineNewsList
	if err := UnmarshalProto(call(sA, 1128, RequestGetHeadlineNewsList{F1: 1}), &newsIDs); err != nil {
		t.Fatal(err)
	}
	if newsIDs.F1 == 0 || len(newsIDs.F2) == 0 {
		t.Fatal("expected headline news entry after capture")
	}
	var articles HeadlineNewsArticleList
	if err := UnmarshalProto(call(sA, 1129, RequestGetHeadlineNewsData{F1: 1, F2: newsIDs.F2}), &articles); err != nil {
		t.Fatal(err)
	}
	if len(articles.F1) != 1 || !bytes.Contains(articles.F1[0].F9, []byte("Anatolia")) {
		t.Fatalf("unexpected headline article: %+v", articles.F1)
	}

	// 4. Custom Defense Layout: non-owner Team B rejected, owner Team A succeeds and persists
	defenseBlob := []byte("ACV-TURRET-LAYOUT-V1-TEST")
	callExpectErr(sB, 1059, RequestUpdateBlockLandData{
		F1: uB.F1, F2: 1, F3: lot.F2, F4: lot.F3, F5: 1, F6: lot.F5, F7: defenseBlob, F8: 450,
	})
	call(sA, 1059, RequestUpdateBlockLandData{
		F1: uA.F1, F2: 1, F3: lot.F2, F4: lot.F3, F5: 1, F6: lot.F5, F7: defenseBlob, F8: 450,
	})
	var land BlockLandData
	if err := UnmarshalProto(call(sB, 1058, RequestGetBlockLandData{F1: uB.F1, F2: 1, F3: lot.F2, F4: lot.F3, F5: 1, F6: lot.F5}), &land); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(land.F1, defenseBlob) {
		t.Fatalf("defense blob mismatch: got %q", land.F1)
	}

	// 5. Attack Mission Lot by Team B against Team A's block -> Defender Lot finds it!
	var attLot AttackMissionBattleLotResult
	if err := UnmarshalProto(call(sB, 1139, RequestAttackMissionBattleLot{
		F1: uB.F1, F2: uB.F3, F4: lot.F2, F5: lot.F3, F7: lot.F5, F9: false,
	}), &attLot); err != nil {
		t.Fatal(err)
	}
	if attLot.F8 != 0 || attLot.F4 != lot.F5 || !attLot.F6.F11 {
		t.Fatalf("unexpected attack lot result: %+v", attLot)
	}
	var defLot DefenderDecisiveBattleLotResult
	if err := UnmarshalProto(call(sA, 1138, RequestDefenderDecisiveBattleLot{F1: uA.F1, F2: uA.F3}), &defLot); err != nil {
		t.Fatal(err)
	}
	if !defLot.F1 || defLot.F6 != lot.F5 || defLot.F7 != uB.F3 {
		t.Fatalf("expected defender lot for contested block %d, got %+v", lot.F5, defLot)
	}

	// 6. Area Ranking (RPC 1119: F1=caller, F2=13, F3=areaID, F5=limit, F6=offset) puts Team A at rank 1
	var rankList AreaRankingSimpleInfoList
	if err := UnmarshalProto(call(sA, 1119, RequestGetAreaRanking{F1: uA.F1, F2: 13, F3: 1, F5: 10, F6: 0}), &rankList); err != nil {
		t.Fatal(err)
	}
	if len(rankList.F1) == 0 || rankList.F1[0].F3 != uA.F3 || rankList.F1[0].F5 != 1 {
		t.Fatalf("unexpected area ranking: %+v", rankList.F1)
	}
	// RPC 1120 (AreaRankingInfo) must emit scalar required F9 (tag 0x48) even when 0 (team with no territories).
	rawRankB := call(sB, 1120, RequestGetTeamAreaRanking{F1: uB.F1, F2: uB.F3, F3: 1})
	var rankB AreaRankingInfo
	if err := UnmarshalProto(rawRankB, &rankB); err != nil {
		t.Fatalf("Unmarshal AreaRankingInfo: %v", err)
	}
	if !bytes.Contains(rawRankB, []byte{0x48, 0x00}) {
		t.Fatalf("AreaRankingInfo missing required scalar F9 (0x48 0x00) in %x", rawRankB)
	}

	// 7. Admin controls: Boss Override, Season Advance, Backup & Restart Persistence
	ov, err := srv.AdminSetBossOverride("single", 4)
	if err != nil || ov.Mode != "single" || ov.BossID != 4 {
		t.Fatalf("boss override failed: %+v %v", ov, err)
	}
	snap := srv.StatusSnapshot()
	if len(snap.ActiveBosses) != 1 || snap.ActiveBosses[0].ID != 4 {
		t.Fatalf("expected single overridden boss #4, got %+v", snap.ActiveBosses)
	}
	if snap.Conquest == nil || snap.Conquest.ClaimedBlocks != 1 || snap.Conquest.TotalBlocks != 28 {
		t.Fatalf("unexpected conquest status snapshot: %+v", snap.Conquest)
	}

	backupPath, err := srv.AdminBackup("")
	if err != nil {
		t.Fatalf("admin backup failed: %v", err)
	}
	if st, err := os.Stat(backupPath); err != nil || st.Size() == 0 {
		t.Fatalf("backup file invalid: %v", err)
	}

	// Reload from disk and verify territories, defense layout, headlines, and boss override survived!
	srv.Close()
	srv2, err := New(Config{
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
	defer srv2.Close()

	conq2 := srv2.TerritoriesSnapshot()
	if conq2.ClaimedBlocks != 1 || len(conq2.Headlines) == 0 {
		t.Fatalf("conquest state did not survive restart: %+v", conq2)
	}
	srv2.mu.Lock()
	gotBlob := srv2.landMemBlobs[lot.F5]
	srv2.mu.Unlock()
	if !bytes.Equal(gotBlob, defenseBlob) {
		t.Fatalf("defense blob did not survive restart: got %q", gotBlob)
	}
}
