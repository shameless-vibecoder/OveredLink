// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"time"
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

	// 1. Area IDs & WorldDataForAreaMenu (8 retail ACV areas, 3 districts each = 24 blocks, WorldID=13)
	var areas AreaIDList
	if err := UnmarshalProto(call(sA, 1010, RequestGetAreaIDList{F3: 13}), &areas); err != nil {
		t.Fatal(err)
	}
	if len(areas.F1) != 8 {
		t.Fatalf("expected 8 areas, got %d", len(areas.F1))
	}
	var wmenu WorldDataForAreaMenu
	if err := UnmarshalProto(call(sA, 1088, RequestGetWorldDataForAreaMenu{F1: uA.F1, F2: 13}), &wmenu); err != nil {
		t.Fatal(err)
	}
	if wmenu.F1 != 13 || len(wmenu.F2) != 8 || len(wmenu.F3) != 3 {
		t.Fatalf("expected world 13, 8 areas and 3 grades, got world=%d areas=%d grades=%d", wmenu.F1, len(wmenu.F2), len(wmenu.F3))
	}
	for i, ad := range wmenu.F2 {
		wantAreaID := uint32(i + 1)
		if ad.F1.F1 != 13 || ad.F1.F2 != wantAreaID || ad.F1.F9 != 3 {
			t.Fatalf("area[%d] wire fields wrong: F1(world)=%d F2(area)=%d F9(scalar)=%d", i, ad.F1.F1, ad.F1.F2, ad.F1.F9)
		}
		if len(ad.F2) != 3 {
			t.Fatalf("area %d expected 3 districts, got %d", wantAreaID, len(ad.F2))
		}
		for j, dd := range ad.F2 {
			wantDistID := uint32(j + 1)
			if dd.F1.F1 != 13 || dd.F1.F2 != wantAreaID || dd.F1.F3 != wantDistID {
				t.Fatalf("area %d district[%d] wire fields wrong: %+v", wantAreaID, j, dd.F1)
			}
		}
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

	// Verify Team A now owns the territory (1087 F7=UpdateDateInfo, F14=DateTime) and 1088 DistrictRankingInfo F1=teamID
	var own OwnTeamBlockInfoList
	if err := UnmarshalProto(call(sA, 1087, RequestGetTeamOwnBlockInfoList{F1: uA.F1, F2: uA.F3, F3: 13}), &own); err != nil {
		t.Fatal(err)
	}
	if len(own.F1) != 1 || own.F1[0].F4 != lot.F5 {
		t.Fatalf("expected Team A to own block %d, got %+v", lot.F5, own.F1)
	}
	if own.F1[0].F7.F4.F1 < 2020 || own.F1[0].F14.F1 < 2020 {
		t.Fatalf("OwnTeamBlockInfo F7(UpdateDateInfo)/F14(DateTime) not populated: F7=%+v F14=%+v", own.F1[0].F7, own.F1[0].F14)
	}
	var wmenuAfter WorldDataForAreaMenu
	if err := UnmarshalProto(call(sA, 1088, RequestGetWorldDataForAreaMenu{F1: uA.F1, F2: 13}), &wmenuAfter); err != nil {
		t.Fatal(err)
	}
	dist3Ranks := wmenuAfter.F2[0].F2[2].F2
	if len(dist3Ranks) != 1 || dist3Ranks[0].F1 != uA.F3 || string(dist3Ranks[0].F2) != "Anatolia" || dist3Ranks[0].F4 != 1 {
		t.Fatalf("expected Area 1 District 3 leader ranking F1=teamID(%d) F2=Anatolia F4=1, got %+v", uA.F3, dist3Ranks)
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

	// 7. Admin controls: Boss Override (slot 4 -> retail mission 3003 L.L.L., and direct 3000), Season Advance, Backup & Restart Persistence
	ov, err := srv.AdminSetBossOverride("single", 4)
	if err != nil || ov.Mode != "single" || ov.BossID != 3003 {
		t.Fatalf("boss override slot 4 failed: %+v %v", ov, err)
	}
	snap := srv.StatusSnapshot()
	if len(snap.ActiveBosses) != 1 || snap.ActiveBosses[0].ID != 3003 {
		t.Fatalf("expected single overridden boss #3003, got %+v", snap.ActiveBosses)
	}
	ov, err = srv.AdminSetBossOverride("single", 3000)
	if err != nil || ov.Mode != "single" || ov.BossID != 3000 {
		t.Fatalf("boss override direct 3000 failed: %+v %v", ov, err)
	}
	if snap.Conquest == nil || snap.Conquest.ClaimedBlocks != 1 || snap.Conquest.TotalBlocks != 24 {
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
	// Resetting territories must delete land/<id>.bin on disk so RPC 1058 cannot resurrect old layouts.
	if err := srv2.AdminResetTerritories(); err != nil {
		t.Fatalf("AdminResetTerritories: %v", err)
	}
	bodyReset, _ := MarshalProto(RequestGetBlockLandData{F1: uB.F1, F2: 13, F3: lot.F2, F4: lot.F3, F5: 1, F6: lot.F5})
	srv2.mu.Lock()
	respReset, _ := srv2.dispatch(sB, RPC{ID: 1058, Body: bodyReset})
	srv2.mu.Unlock()
	var landAfterReset BlockLandData
	if err := UnmarshalProto(respReset[16:], &landAfterReset); err != nil {
		t.Fatal(err)
	}
	if len(landAfterReset.F1) != 0 {
		t.Fatalf("stale defense blob resurrected from disk after reset: %q", landAfterReset.F1)
	}
}

func TestLegacyConquestTerritoryMigration(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := openWorldStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Build a legacy state.json with 7 areas x 4 districts (28 blocks), including a
	// claimed legacy District 4 block (ID 14) with a custom defense layout blob and
	// a claimed District 1 block (ID 21).
	legacy := persistedState{
		Version:    stateFileVersion,
		WorldEpoch: "legacy-epoch",
		NextPlayer: 1,
		NextTeam:   1,
		Players: map[string]persistedPlayer{
			"raven": {Info: UserInfo{F1: 1, F2: []byte("Raven"), F3: 1}, Money: 50000},
		},
		Teams: map[uint32]TeamInfo{
			1: {F1: 1, F3: []byte("Vanguard"), F4: []byte("VGD")},
		},
		Territories: make(map[uint32]TerritoryBlock, 28),
	}
	for a := uint32(1); a <= 7; a++ {
		for d := uint32(1); d <= 4; d++ {
			bid := a*10 + d
			legacy.Territories[bid] = TerritoryBlock{
				ID:            bid,
				AreaID:        a,
				DistrictID:    d,
				SectionID:     1,
				Name:          "Legacy Block",
				Durability:    1000,
				DefensePoints: 200,
			}
		}
	}
	b14 := legacy.Territories[14]
	b14.OwnerTeamID = 1
	b14.DefensePoints = 450
	b14.HasCustomDefense = true
	legacy.Territories[14] = b14
	b21 := legacy.Territories[21]
	b21.OwnerTeamID = 1
	b21.BattlesWon = 3
	legacy.Territories[21] = b21

	blob14 := []byte("LEGACY-DEFENSE-BLOB-14")
	if err := st.saveBlob("land", 14, blob14); err != nil {
		t.Fatal(err)
	}
	if err := st.saveState(legacy); err != nil {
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

	snap := srv.TerritoriesSnapshot()
	if len(snap.Areas) != 8 || snap.TotalBlocks != 24 || snap.ClaimedBlocks != 2 {
		t.Fatalf("migrated snapshot mismatch: areas=%d total=%d claimed=%d", len(snap.Areas), snap.TotalBlocks, snap.ClaimedBlocks)
	}
	if snap.Areas[0].Name != "Mining Sector" || snap.Areas[7].Name != "Urban Area" {
		t.Fatalf("unexpected retail area names: first=%q last=%q", snap.Areas[0].Name, snap.Areas[7].Name)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if _, exists := srv.territories[14]; exists {
		t.Fatal("legacy District 4 block 14 should have been removed")
	}
	if srv.territories[11] == nil || srv.territories[11].OwnerTeamID != 1 || !bytes.Equal(srv.landMemBlobs[11], blob14) {
		t.Fatalf("claimed legacy block 14 did not migrate cleanly onto block 11: blk=%+v blob=%q", srv.territories[11], srv.landMemBlobs[11])
	}
	if srv.territories[21] == nil || srv.territories[21].OwnerTeamID != 1 || srv.territories[21].BattlesWon != 3 || srv.territories[21].Name != "Huge Canyon Alpha" {
		t.Fatalf("claimed block 21 did not preserve ownership or rename: %+v", srv.territories[21])
	}
	if srv.ensureTerritoriesInitializedLocked(time.Now().UTC()) {
		t.Fatal("second migration pass should be a no-op")
	}
}

func TestRegisterBattleNormalResultMultiMember(t *testing.T) {
	key, err := LoadOrGenerateKey(t.TempDir())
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

	call := func(ss *session, id uint32, msg any) []byte {
		t.Helper()
		raw, err := MarshalProto(msg)
		if err != nil {
			t.Fatalf("marshal rpc %d: %v", id, err)
		}
		srv.mu.Lock()
		reply, _ := srv.dispatch(ss, RPC{ID: id, Body: raw})
		srv.mu.Unlock()
		body, err := ResponseBody(reply)
		if err != nil {
			t.Fatalf("rpc %d failed: %v", id, err)
		}
		return body
	}

	sHost := &session{identity: "Gilgamesh"}
	sGuest := &session{identity: "Enkidu"}
	sMerc := &session{identity: "Kryptonaut"}

	var uHost, uGuest, uMerc UserInfo
	// Host creates Team 1; Guest joins Team 1; Merc creates Team 2.
	if err := UnmarshalProto(call(sHost, 1006, CreateTeam{F3: []byte("TestTeamPlsIgnore"), F4: []byte("TST")}), &uHost); err != nil {
		t.Fatal(err)
	}
	if err := UnmarshalProto(call(sGuest, 1003, CreateUserInfo{}), &uGuest); err != nil {
		t.Fatal(err)
	}
	call(sGuest, 1040, RequestJoinTeamForAutoType{F1: uGuest.F1, F2: uHost.F3})
	if err := UnmarshalProto(call(sMerc, 1006, CreateTeam{F3: []byte("MercSquad"), F4: []byte("MRC")}), &uMerc); err != nil {
		t.Fatal(err)
	}
	if uHost.F3 == 0 || uMerc.F3 == 0 || uHost.F3 == uMerc.F3 {
		t.Fatalf("expected distinct teams: host=%d merc=%d", uHost.F3, uMerc.F3)
	}

	// Sync distinct money balances (including 0 for Guest).
	call(sHost, 1145, RequestSyncMoney{F1: uHost.F1, F4: 100000})
	call(sMerc, 1145, RequestSyncMoney{F1: uMerc.F1, F4: 25000})

	// Host submits RPC 1089 with all 3 participants (plus a duplicate and zero ID to test hygiene).
	// Gross mission reward F6=30000 splits 10000 each across the 3 unique participants:
	//   Host:  10000 - (1200 + 4200) = +4600  -> 104600
	//   Guest: 10000 - ( 800 + 3100) = +6100  ->   6100
	//   Merc:  10000 - (1500 + 5500) = +3000  ->  28000
	req := RegisterBattleNormalResult{
		F1: uHost.F1,
		F2: BattleNormalInfo{
			F1: 101,
			F2: 7,
			F3: 1,
			F6: 30000,
			F10: []BattleNormalInfoPerPlayer{
				{F1: uHost.F1, F2: 1200, F3: 4200, F4: 0},
				{F1: uGuest.F1, F2: 800, F3: 3100, F4: 0},
				{F1: uGuest.F1, F2: 800, F3: 3100, F4: 0}, // duplicate
				{F1: 0, F2: 1}, // invalid zero ID
				{F1: uMerc.F1, F2: 1500, F3: 5500, F4: 2}, // cross-team mercenary
			},
		},
	}
	rawResp := call(sHost, 1089, req)

	var res BattleNormalResult
	if err := UnmarshalProto(rawResp, &res); err != nil {
		t.Fatalf("unmarshal BattleNormalResult: %v", err)
	}
	if len(res.F1) != 3 {
		t.Fatalf("expected 3 BattleRewardInfo entries, got %d: %+v", len(res.F1), res.F1)
	}
	want := []struct {
		pid, tid uint32
		net      int32
		money    uint64
	}{
		{uHost.F1, uHost.F3, 4600, 104600},
		{uGuest.F1, uHost.F3, 6100, 6100},
		{uMerc.F1, uMerc.F3, 3000, 28000},
	}
	for i, w := range want {
		got := res.F1[i]
		if got.F1 != w.pid || got.F2 != w.tid || got.F3 != 101 || got.F4 != 7 || got.F5 != 30000 || got.F6 != w.net || got.F11 != w.money {
			t.Fatalf("reward[%d] mismatch: got %+v, want pid=%d tid=%d net=%d money=%d", i, got, w.pid, w.tid, w.net, w.money)
		}
		var ui UserInfo
		if err := UnmarshalProto(call(sHost, 1002, GetUserInfoByPlayerID{F1: w.pid}), &ui); err != nil {
			t.Fatalf("RPC 1002 for pid %d: %v", w.pid, err)
		}
		if ui.F11 != w.money {
			t.Fatalf("RPC 1002 UserInfo.F11 for pid %d = %d, want %d", w.pid, ui.F11, w.money)
		}
	}

	// Verify wire-level presence of all 21 required BLUS30516 BattleRewardInfo fields
	// (IsInitialized mask 0x007D_BFFF: F1..F14, F16, F17, F19..F23) on every element.
	outerFields, err := ParseProto(rawResp)
	if err != nil {
		t.Fatalf("ParseProto(BattleNormalResult): %v", err)
	}
	requiredTags := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 20, 21, 22, 23}
	elemCount := 0
	for _, f := range outerFields {
		if f.Number != 1 {
			continue
		}
		elemCount++
		inner, err := ParseProto(f.Bytes)
		if err != nil {
			t.Fatalf("ParseProto(BattleRewardInfo[%d]): %v", elemCount-1, err)
		}
		present := make(map[int]bool, len(inner))
		for _, inf := range inner {
			present[inf.Number] = true
		}
		for _, tag := range requiredTags {
			if !present[tag] {
				t.Fatalf("BattleRewardInfo[%d] missing required wire field %d", elemCount-1, tag)
			}
		}
	}
	if elemCount != 3 {
		t.Fatalf("expected 3 wire BattleRewardInfo messages, got %d", elemCount)
	}

	// Empty F10 falls back cleanly to a single entry for the caller.
	var fallback BattleNormalResult
	if err := UnmarshalProto(call(sHost, 1089, RegisterBattleNormalResult{
		F1: uHost.F1,
		F2: BattleNormalInfo{F1: 55, F2: 2},
	}), &fallback); err != nil {
		t.Fatal(err)
	}
	if len(fallback.F1) != 1 || fallback.F1[0].F1 != uHost.F1 || fallback.F1[0].F2 != uHost.F3 {
		t.Fatalf("unexpected empty-F10 fallback: %+v", fallback.F1)
	}
}
