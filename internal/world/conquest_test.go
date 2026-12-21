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

	// 3. Prepare -> Start -> Arbitrate capture of NPC block by Team A (binary-verified 1083/1090 fields)
	var arbKey ArbitrationBattleSessionKey
	if err := UnmarshalProto(call(sA, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uA.F1, F2: uA.F3, F3: 1, F4: true,
		F6: defaultConquestWorldID, F7: lot.F2, F8: lot.F3, F10: lot.F4, F11: lot.F5,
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
			F1: uA.F1, F2: arbKey.F1, F3: uA.F3, F4: 0, F5: 1, F6: 2,
			F7: defaultConquestWorldID, F8: lot.F2, F9: lot.F3, F10: lot.F4, F11: lot.F5,
		},
	}), &reward); err != nil {
		t.Fatal(err)
	}
	if !reward.F22 || reward.F5 == 0 {
		t.Fatalf("expected victory reward, got %+v", reward)
	}

	// Verify Team A now owns the territory (1087 F1=WorldID 13, F2=Area, F3=Dist, F4=Sec, F5=BlockID; F3/F4 req=offset/limit)
	var own OwnTeamBlockInfoList
	if err := UnmarshalProto(call(sA, 1087, RequestGetTeamOwnBlockInfoList{F1: uA.F1, F2: uA.F3, F3: 0, F4: 100}), &own); err != nil {
		t.Fatal(err)
	}
	if len(own.F1) != 1 || own.F1[0].F1 != defaultConquestWorldID || own.F1[0].F5 != lot.F5 {
		t.Fatalf("expected Team A to own block %d in world 13, got %+v", lot.F5, own.F1)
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

	// 4. Custom Defense Layout (1059: F2=teamID, F3=worldID, F4=areaID, F5=sectionID, F6=blockID, F7=blob, F8=districtID)
	defenseBlob := []byte("ACV-TURRET-LAYOUT-V1-TEST")
	callExpectErr(sB, 1059, RequestUpdateBlockLandData{
		F1: uB.F1, F2: uB.F3, F3: defaultConquestWorldID, F4: lot.F2, F5: lot.F4, F6: lot.F5, F7: defenseBlob, F8: lot.F3,
	})
	call(sA, 1059, RequestUpdateBlockLandData{
		F1: uA.F1, F2: uA.F3, F3: defaultConquestWorldID, F4: lot.F2, F5: lot.F4, F6: lot.F5, F7: defenseBlob, F8: lot.F3,
	})
	var land BlockLandData
	if err := UnmarshalProto(call(sB, 1058, RequestGetBlockLandData{F1: uB.F1, F2: defaultConquestWorldID, F3: lot.F2, F4: lot.F3, F5: lot.F4, F6: lot.F5}), &land); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(land.F1, defenseBlob) {
		t.Fatalf("defense blob mismatch: got %q", land.F1)
	}
	// Verify 1059 did NOT clobber DefensePoints with DistrictID (F8).
	srv.mu.Lock()
	if dp := srv.territories[lot.F5].DefensePoints; dp != 200 {
		srv.mu.Unlock()
		t.Fatalf("1059 clobbered DefensePoints=%d with districtID %d", dp, lot.F3)
	}
	srv.mu.Unlock()

	// 5. Attack Mission Lot (1139) -> Attacker waits (1123 F2=true, 512B blob) -> Defender Lot (1138) matches!
	var attLot AttackMissionBattleLotResult
	if err := UnmarshalProto(call(sB, 1139, RequestAttackMissionBattleLot{
		F1: uB.F1, F2: uB.F3, F3: []uint32{uB.F1}, F4: defaultConquestWorldID, F5: lot.F2, F6: 1, F7: 4, F8: 1,
	}), &attLot); err != nil {
		t.Fatal(err)
	}
	// Area 1 District 1 is owned by Team A (custom defense set); Area 1 Districts 2/3 are NPC.
	// Attacking Team A's area with waiting Attacker registration pairs cleanly with Team A's 1138!
	if attLot.F2 != defaultConquestWorldID || attLot.F3 != lot.F2 || attLot.F6.F1 == 0 {
		t.Fatalf("unexpected attack lot result: %+v", attLot)
	}
	roomBlob := bytes.Repeat([]byte{0xA5}, matchingSessionBlobSize)
	call(sB, 1123, RequestRegisterMatchingSession{
		F1: 1, F2: true, F3: uB.F1, F4: 70001, F5: uB.F3,
		F6: defaultConquestWorldID, F7: lot.F2, F11: roomBlob, F12: 4, F14: 1,
	})
	var defLot DefenderDecisiveBattleLotResult
	if err := UnmarshalProto(call(sA, 1138, RequestDefenderDecisiveBattleLot{
		F1: uA.F1, F2: uA.F3, F3: defaultConquestWorldID, F4: lot.F2, F5: lot.F3, F6: lot.F4, F7: lot.F5, F8: 4,
	}), &defLot); err != nil {
		t.Fatal(err)
	}
	if !defLot.F1 || !bytes.Equal(defLot.F2, roomBlob) || defLot.F3 != defaultConquestWorldID || defLot.F4 != lot.F2 || defLot.F7 != lot.F5 {
		t.Fatalf("expected defender lot match with 512B attacker blob for block %d, got F1=%v len=%d coords=(%d,%d,%d,%d,%d)",
			lot.F5, defLot.F1, len(defLot.F2), defLot.F3, defLot.F4, defLot.F5, defLot.F6, defLot.F7)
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
	if chg, err := srv.ensureTerritoriesInitializedLocked(time.Now().UTC()); err != nil || chg {
		t.Fatalf("second migration pass should be a no-op, got changed=%v err=%v", chg, err)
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
	if err := UnmarshalProto(call(sHost, 1006, CreateTeam{F3: []byte("TestTeamPlsIgnore"), F4: []byte("TST"), F7: teamJoinAuto}), &uHost); err != nil {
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
	// Register uMerc as an active mercenary so cross-team co-op hire in RPC 1089 is authorized.
	call(sMerc, 1133, RequestRegisterMercenary{F1: uMerc.F1, F2: 13, F5: []byte{1, 2, 3, 4}})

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
		if got.F1 != w.pid || got.F2 != w.tid || got.F3 != 101 || got.F4 != 7 || got.F5 != 30000 || got.F6 != w.net {
			t.Fatalf("reward[%d] mismatch: got %+v, want pid=%d tid=%d net=%d", i, got, w.pid, w.tid, w.net)
		}
		if w.tid != 0 && (got.F10 != 500 || got.F11 != 500 || got.F13 != 500 || got.F14 != 2 || len(got.F18) < 2) {
			t.Fatalf("reward[%d] team points/level mismatch: got %+v", i, got)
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

func TestPvPConquestMatchmakingAndArbitrationFullFlow(t *testing.T) {
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             key,
		DataDir:                t.TempDir(),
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
		b, err := ResponseBody(resp)
		if err != nil {
			t.Fatalf("rpc %d failed: %v", rpcID, err)
		}
		return b
	}

	sDef := &session{id: 10, identity: "DefHostPSN"}
	sAtt := &session{id: 11, identity: "AttGuestPSN"}

	var uDef, uAtt UserInfo
	_ = UnmarshalProto(call(sDef, 1006, CreateTeam{F3: []byte("Defenders"), F4: []byte("DEF")}), &uDef)
	_ = UnmarshalProto(call(sAtt, 1006, CreateTeam{F3: []byte("Attackers"), F4: []byte("ATT")}), &uAtt)

	// Give Defenders ownership of Area 2 District 1 (block 21).
	srv.mu.Lock()
	srv.ensureTerritoriesInitializedLocked(time.Now().UTC())
	blk := srv.territories[21]
	blk.OwnerTeamID = uDef.F3
	blk.Durability = defaultBlockDurability
	srv.mu.Unlock()

	// 1. Both hosts create BattleSessions via 1100 (F1=ownPID, F2=ownPSNOnlineID).
	call(sDef, 1100, RequestCreateBattleSession{F1: uDef.F1, F2: []byte("DefHostPSN")})
	call(sAtt, 1100, RequestCreateBattleSession{F1: uAtt.F1, F2: []byte("AttGuestPSN")})

	// 2. Defender queues via 1138 (no attacker yet -> F1=false), then registers 1123 (F2=false, 512B blob).
	var defPre DefenderDecisiveBattleLotResult
	_ = UnmarshalProto(call(sDef, 1138, RequestDefenderDecisiveBattleLot{
		F1: uDef.F1, F2: uDef.F3, F3: defaultConquestWorldID, F4: 2, F5: 1, F6: 1, F7: 21, F8: 4,
	}), &defPre)
	if defPre.F1 {
		t.Fatalf("expected no match before attacker queues, got %+v", defPre)
	}
	defBlob := bytes.Repeat([]byte{0x5C}, matchingSessionBlobSize)
	call(sDef, 1123, RequestRegisterMatchingSession{
		F1: 1, F2: false, F3: uDef.F1, F4: 90001, F5: uDef.F3,
		F6: defaultConquestWorldID, F7: 2, F8: 1, F9: 1, F10: 21, F11: defBlob, F12: 4, F14: 0,
	})

	// 3. Attacker calls 1139 (F5=Area 2, F8=1) -> instant PvP match (F1=4) with Defender's 512B blob!
	var attMatch AttackMissionBattleLotResult
	_ = UnmarshalProto(call(sAtt, 1139, RequestAttackMissionBattleLot{
		F1: uAtt.F1, F2: uAtt.F3, F3: []uint32{uAtt.F1}, F4: defaultConquestWorldID, F5: 2, F6: 1, F7: 4, F8: 1,
	}), &attMatch)
	if attMatch.F1 != 4 || attMatch.F2 != 13 || attMatch.F3 != 2 || attMatch.F4 != 1 || attMatch.F5 != 1 ||
		attMatch.F6.F1 != 21 || attMatch.F6.F2 != uDef.F3 || !bytes.Equal(attMatch.F7, defBlob) || attMatch.F8 != 0 {
		t.Fatalf("1139 PvP match mismatch: F1=%d coords=(%d,%d,%d,%d) dyn=(%d,%d) blobLen=%d F8=%d",
			attMatch.F1, attMatch.F2, attMatch.F3, attMatch.F4, attMatch.F5,
			attMatch.F6.F1, attMatch.F6.F2, len(attMatch.F7), attMatch.F8)
	}

	// 4. Attacker locks Defender's BattleSession via 1101 (F1=Attacker's own PID, F2=Defender's PSN!).
	// Must lock Defender's session, NOT Attacker's own session!
	var lockRes LockBattleSessionResult
	_ = UnmarshalProto(call(sAtt, 1101, RequestLockBattleSession{
		F1: uAtt.F1, F2: []byte("DefHostPSN"),
	}), &lockRes)
	if !lockRes.F1 || lockRes.F2 == 0 {
		t.Fatalf("1101 failed to lock DefHostPSN: %+v", lockRes)
	}
	srv.mu.Lock()
	lockedSess := srv.battleSessions[lockRes.F2]
	srv.mu.Unlock()
	if lockedSess == nil || lockedSess.ownerPID != uDef.F1 {
		t.Fatalf("1101 locked wrong session (owner=%v, want DefHost %d)", lockedSess, uDef.F1)
	}

	// 5. BOTH Attacker (F4=true) and Defender (F4=false) call 1083 with binary-accurate coordinates!
	var attKey, defKey ArbitrationBattleSessionKey
	_ = UnmarshalProto(call(sAtt, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt.F1, F2: uAtt.F3, F3: 1, F4: true,
		F6: 13, F7: 2, F8: 1, F9: 1, F10: 1, F11: 21,
	}), &attKey)
	_ = UnmarshalProto(call(sDef, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uDef.F1, F2: uDef.F3, F3: 1, F4: false,
		F6: 13, F7: 2, F8: 1, F9: 1, F10: 1, F11: 21,
	}), &defKey)
	if attKey.F1 == 0 || defKey.F1 == 0 || attKey.F1 == defKey.F1 {
		t.Fatalf("expected distinct arbitration keys, got att=%d def=%d", attKey.F1, defKey.F1)
	}

	// 6. Defender (room host!) calls 1085 with BOTH keys (F2=attKey, F3=defKey)!
	call(sDef, 1085, RequestArbitrationBattleStart{
		F1: uDef.F1, F2: attKey.F1, F3: defKey.F1,
		F4: []PlayerInfoForArbitrationBattleStart{{F1: uAtt.F1, F2: 0}},
		F5: []PlayerInfoForArbitrationBattleStart{{F1: uDef.F1, F2: 0}},
	})

	// 7. BOTH Attacker and Defender submit 1090 + 1086 (Attacker wins: F5=1, Defender loses: F6=2).
	// Territory durability MUST drop ONCE (-500 -> 500), Attacker gets 25k/win, Defender gets 10k/loss!
	attResReq := RequestRegisterArbitrationBattleResult{
		F1: uAtt.F1, F2: attKey.F1, F3: uAtt.F3, F4: uDef.F3, F5: 1, F6: 2,
		F7: 13, F8: 2, F9: 1, F10: 1, F11: 21, F12: 1,
	}
	defResReq := RequestRegisterArbitrationBattleResult{
		F1: uDef.F1, F2: defKey.F1, F3: uAtt.F3, F4: uDef.F3, F5: 1, F6: 2,
		F7: 13, F8: 2, F9: 1, F10: 1, F11: 21, F12: 1,
	}
	var attRew, defRew BattleRewardInfo
	_ = UnmarshalProto(call(sAtt, 1090, RequestCalcArbitrateBattleResult{F1: attResReq}), &attRew)
	call(sAtt, 1086, attResReq)
	_ = UnmarshalProto(call(sDef, 1090, RequestCalcArbitrateBattleResult{F1: defResReq}), &defRew)
	call(sDef, 1086, defResReq)
	if !attRew.F22 || attRew.F5 != 25000 {
		t.Fatalf("attacker reward mismatch: %+v", attRew)
	}
	if defRew.F22 || defRew.F5 != 10000 {
		t.Fatalf("defender reward mismatch: %+v", defRew)
	}
	srv.mu.Lock()
	gotDur := srv.territories[21].Durability
	gotOwner := srv.territories[21].OwnerTeamID
	gotLock := srv.territories[21].LockedByTeamID
	srv.mu.Unlock()
	if gotOwner != uDef.F3 || gotDur != defaultBlockDurability-attackerWinDamage || gotLock != 0 {
		t.Fatalf("paired PvP arbitration mutated block wrong: owner=%d dur=%d lock=%d (want owner=%d dur=%d lock=0)",
			gotOwner, gotDur, gotLock, uDef.F3, defaultBlockDurability-attackerWinDamage)
	}

	// 8. Invasion lot (1139 F8=2) with no defender waiting MUST return F1 in 1..4 (never 0 or >=5).
	var invLot AttackMissionBattleLotResult
	_ = UnmarshalProto(call(sAtt, 1139, RequestAttackMissionBattleLot{
		F1: uAtt.F1, F2: uAtt.F3, F4: 13, F5: 3, F8: 2,
	}), &invLot)
	if invLot.F1 < 1 || invLot.F1 > 4 || invLot.F2 != 13 {
		t.Fatalf("invasion lot returned invalid F1=%d (client asserts 1..4): %+v", invLot.F1, invLot)
	}

	// 9. Normal lot (1139 F8=1) against NPC-only Area 3 returns F1=5 (NPC battle) with F8>0.
	var npcLot AttackMissionBattleLotResult
	_ = UnmarshalProto(call(sAtt, 1139, RequestAttackMissionBattleLot{
		F1: uAtt.F1, F2: uAtt.F3, F4: 13, F5: 3, F8: 1,
	}), &npcLot)
	if npcLot.F1 != 5 || npcLot.F2 != 13 || npcLot.F3 != 3 || npcLot.F8 == 0 {
		t.Fatalf("NPC normal lot mismatch: %+v", npcLot)
	}
}

func TestConquestMatchmakingEightBugRegressions(t *testing.T) {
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
		AutoResetTerritories:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	callRaw := func(ss *session, rpcID uint32, req any) (uint32, uint32, []byte) {
		t.Helper()
		body, err := MarshalProto(req)
		if err != nil {
			t.Fatalf("marshal rpc %d: %v", rpcID, err)
		}
		srv.mu.Lock()
		resp, _ := srv.dispatch(ss, RPC{ID: rpcID, Body: body})
		srv.mu.Unlock()
		if len(resp) < 16 {
			t.Fatalf("rpc %d short resp %d", rpcID, len(resp))
		}
		return binary.BigEndian.Uint32(resp[0:4]), binary.BigEndian.Uint32(resp[4:8]), resp[16:]
	}
	callOK := func(ss *session, rpcID uint32, req any) []byte {
		t.Helper()
		st, det, body := callRaw(ss, rpcID, req)
		if st != 0 {
			t.Fatalf("rpc %d failed: status=%d detail=%d", rpcID, st, det)
		}
		return body
	}

	sDef := &session{id: 101, identity: "DefLeader"}
	sAtt1 := &session{id: 102, identity: "AttHost1"}
	sAtt2 := &session{id: 103, identity: "AttMate2"}
	sAttOther := &session{id: 104, identity: "AttOtherTeam"}

	var uDef, uAtt1, uAtt2, uOther UserInfo
	_ = UnmarshalProto(callOK(sDef, 1006, CreateTeam{F3: []byte("Shield"), F4: []byte("SHD")}), &uDef)
	_ = UnmarshalProto(callOK(sAtt1, 1006, CreateTeam{F3: []byte("Spear"), F4: []byte("SPR"), F7: teamJoinAuto}), &uAtt1)
	_ = UnmarshalProto(callOK(sAtt2, 1003, CreateUserInfo{}), &uAtt2)
	callOK(sAtt2, 1040, RequestJoinTeamForAutoType{F1: uAtt2.F1, F2: uAtt1.F3})
	_ = UnmarshalProto(callOK(sAttOther, 1006, CreateTeam{F3: []byte("Vultures"), F4: []byte("VLT")}), &uOther)

	// Give Defenders block 32 (Area 3 District 2) with custom defense blob (Area 3 District 1 stays NPC).
	defBlob := []byte("DEF-CUSTOM-TURRETS-32")
	srv.mu.Lock()
	srv.ensureTerritoriesInitializedLocked(time.Now().UTC())
	srv.territories[32].OwnerTeamID = uDef.F3
	srv.territories[32].Durability = defaultBlockDurability
	srv.mu.Unlock()
	callOK(sDef, 1059, RequestUpdateBlockLandData{
		F1: uDef.F1, F2: uDef.F3, F3: 13, F4: 3, F5: 1, F6: 32, F7: defBlob, F8: 2,
	})

	// Bug 1: Conquest 1123 rejects non-512B blobs.
	if st, _, _ := callRaw(sAtt1, 1123, RequestRegisterMatchingSession{
		F1: 1, F2: true, F3: uAtt1.F1, F4: 0, F5: uAtt1.F3, F6: 13, F7: 3, F11: []byte("SHORT"), F14: 1,
	}); st == 0 {
		t.Fatal("Conquest 1123 accepted non-512B metadata blob")
	}

	// Bug 2: Deterministic F4==0 ID, FIFO strictly by createdAt (not lastSeen), and 1132 signals expired (0x23).
	blob1 := bytes.Repeat([]byte{0x11}, matchingSessionBlobSize)
	blob2 := bytes.Repeat([]byte{0x22}, matchingSessionBlobSize)
	callOK(sAtt1, 1123, RequestRegisterMatchingSession{
		F1: 1, F2: true, F3: uAtt1.F1, F4: 0, F5: uAtt1.F3, F6: 13, F7: 3, F11: blob1, F14: 1,
	})
	// Backdate Att1's createdAt so Att1 is strictly older, then refresh Att1's lastSeen via 1132.
	srv.mu.Lock()
	ms1 := srv.matchingSessions[deterministicMatchingSessionID(uAtt1.F1)]
	if ms1 == nil {
		srv.mu.Unlock()
		t.Fatal("expected deterministic F4==0 matching session slot")
	}
	ms1.createdAt = time.Now().UTC().Add(-30 * time.Second)
	srv.mu.Unlock()

	callOK(sAttOther, 1123, RequestRegisterMatchingSession{
		F1: 1, F2: true, F3: uOther.F1, F4: 55002, F5: uOther.F3, F6: 13, F7: 3, F11: blob2, F14: 1,
	})
	// Heartbeat Att1 (updates lastSeen to newer than AttOther, MUST NOT push Att1 behind AttOther in FIFO!).
	callOK(sAtt1, 1132, RequestContinueMatchingSessionRegistration{F1: 0})
	// Non-existent registration on 1132 MUST return explicit rpcErrNotFound (0x23).
	if st, det, _ := callRaw(sDef, 1132, RequestContinueMatchingSessionRegistration{F1: 999999}); st == 0 || det != rpcErrNotFound {
		t.Fatalf("expired/missing 1132 got st=%d det=0x%x, want err detail 0x%x", st, det, rpcErrNotFound)
	}

	// Bug 3: Defender 1138 matches older Att1 (blob1) and RESERVES (not deletes) it;
	// during reservation, 1160 does not double-count it, and after TTL expiry it requeues!
	var defLot DefenderDecisiveBattleLotResult
	_ = UnmarshalProto(callOK(sDef, 1138, RequestDefenderDecisiveBattleLot{
		F1: uDef.F1, F2: uDef.F3, F3: 13, F4: 3, F5: 2, F6: 1, F7: 32,
	}), &defLot)
	if !defLot.F1 || !bytes.Equal(defLot.F2, blob1) {
		t.Fatalf("1138 violated FIFO createdAt order or blob: F1=%v firstByte=0x%x", defLot.F1, defLot.F2[:1])
	}
	// Bug 5a: 1138 refuses already-locked block 32 (never overwrites active attacker's lock!).
	var defBlocked DefenderDecisiveBattleLotResult
	_ = UnmarshalProto(callOK(sDef, 1138, RequestDefenderDecisiveBattleLot{
		F1: uDef.F1, F2: uDef.F3, F3: 13, F4: 3, F5: 2, F6: 1, F7: 32,
	}), &defBlocked)
	if defBlocked.F1 {
		t.Fatal("1138 matched onto an already-locked block")
	}
	// Expire reservation -> Att1 automatically returns to matchmaking queue!
	srv.mu.Lock()
	ms1 = srv.matchingSessions[deterministicMatchingSessionID(uAtt1.F1)]
	if ms1 == nil || !ms1.isReserved(time.Now().UTC()) {
		srv.mu.Unlock()
		t.Fatalf("expected Att1 matching session to stay reserved, got %+v", ms1)
	}
	ms1.reservedUntil = time.Now().UTC().Add(-time.Second)
	srv.territories[32].LockExpiresUnix = time.Now().UTC().Add(-time.Second).Unix()
	srv.sweepExpiredSessionsLocked(time.Now().UTC())
	srv.sweepConquestLocked(time.Now().UTC())
	requeued := srv.matchingSessions[deterministicMatchingSessionID(uAtt1.F1)] != nil && !srv.matchingSessions[deterministicMatchingSessionID(uAtt1.F1)].isReserved(time.Now().UTC())
	srv.mu.Unlock()
	if !requeued {
		t.Fatal("timed-out match reservation did not requeue waiting host")
	}
	// Clean up waiting attacker sessions before Invasion test.
	callOK(sAtt1, 1124, RequestUnregisterMatchingSession{F1: uAtt1.F1})
	callOK(sAttOther, 1124, RequestUnregisterMatchingSession{F1: uOther.F1})

	// Bug 4: Invasion (1139 F8==2) in Area 3 (where block 31 is NPC and block 32 is player-owned)
	// MUST pick player-owned block 32 (never strand attacker on NPC block 31!).
	var invLot AttackMissionBattleLotResult
	_ = UnmarshalProto(callOK(sAtt1, 1139, RequestAttackMissionBattleLot{
		F1: uAtt1.F1, F2: uAtt1.F3, F4: 13, F5: 3, F8: 2,
	}), &invLot)
	if invLot.F1 != 2 || invLot.F6.F1 != 32 || invLot.F6.F2 != uDef.F3 {
		t.Fatalf("Invasion 1139 should prefer player-owned block 32, got F1=%d block=%d owner=%d", invLot.F1, invLot.F6.F1, invLot.F6.F2)
	}

	// Bug 5b: findBlockLocked rejects mismatched area/district when blockID != 0.
	if st, _, _ := callRaw(sAtt1, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt1.F1, F2: uAtt1.F3, F3: 1, F4: true, F6: 13, F7: 1, F8: 1, F11: 32, // Area 1 != block 32's Area 3
	}); st == 0 {
		t.Fatal("1083 accepted mismatched areaID for explicit blockID 32")
	}

	// Bug 6: Match-scoped locks + disconnect safety.
	var attKey, defKey ArbitrationBattleSessionKey
	_ = UnmarshalProto(callOK(sAtt1, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt1.F1, F2: uAtt1.F3, F3: 1, F4: true, F6: 13, F7: 3, F8: 2, F10: 1, F11: 32,
	}), &attKey)
	_ = UnmarshalProto(callOK(sDef, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uDef.F1, F2: uDef.F3, F3: 1, F4: false, F6: 13, F7: 3, F8: 2, F10: 1, F11: 32,
	}), &defKey)
	// Teammate Att2 searching 1139 MUST NOT clear Att1's prepared lock on block 32!
	callOK(sAtt2, 1139, RequestAttackMissionBattleLot{F1: uAtt2.F1, F2: uAtt1.F3, F4: 13, F5: 1, F8: 1})
	srv.mu.Lock()
	if srv.territories[32].LockedByTeamID != uAtt1.F3 || srv.territories[32].LockedByArbKey != attKey.F1 {
		srv.mu.Unlock()
		t.Fatalf("teammate search stripped prepared lock: %+v", srv.territories[32])
	}
	// Defender transient disconnect before start MUST NOT clear Attacker's lock!
	srv.cleanupPlayerConquestLocked(uDef.F1)
	if srv.territories[32].LockedByTeamID != uAtt1.F3 {
		srv.mu.Unlock()
		t.Fatal("defender disconnect cleared attacker's lock")
	}
	srv.mu.Unlock()

	// Re-prepare Defender and test Bug 7: 1085 rejects bad pairings, then pairs cleanly;
	// transient disconnect preserves started==true arbitration; teammates get paid; opposing host cannot flip win!
	_ = UnmarshalProto(callOK(sDef, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uDef.F1, F2: uDef.F3, F3: 1, F4: false, F6: 13, F7: 3, F8: 2, F10: 1, F11: 32,
	}), &defKey)
	if st, _, _ := callRaw(sAtt1, 1085, RequestArbitrationBattleStart{F1: uAtt1.F1, F2: attKey.F1, F3: attKey.F1}); st == 0 {
		t.Fatal("1085 accepted identical attacker and defender keys")
	}
	if st, _, _ := callRaw(sDef, 1085, RequestArbitrationBattleStart{F1: uDef.F1, F2: defKey.F1, F3: attKey.F1}); st == 0 {
		t.Fatal("1085 accepted inverted attacker/defender role keys")
	}
	callOK(sDef, 1085, RequestArbitrationBattleStart{F1: uDef.F1, F2: attKey.F1, F3: defKey.F1})

	// Transient disconnect after start MUST preserve started arbitration.
	srv.mu.Lock()
	srv.cleanupPlayerConquestLocked(uAtt1.F1)
	stillLive := srv.arbitrations[attKey.F1] != nil && srv.arbitrations[attKey.F1].started
	srv.mu.Unlock()
	if !stillLive {
		t.Fatal("disconnect destroyed already-started arbitration")
	}

	// Attacker host settles victory -> teammate Att2 gets paid on same key -> Defender host tries spoofing victory (F5=2,F6=1) -> rejected/forced to canonical loss!
	var rewAtt1, rewAtt2, rewDef BattleRewardInfo
	_ = UnmarshalProto(callOK(sAtt1, 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{F1: uAtt1.F1, F2: attKey.F1, F3: uAtt1.F3, F4: uDef.F3, F5: 1, F6: 2, F7: 13, F8: 3, F9: 2, F10: 1, F11: 32},
	}), &rewAtt1)
	_ = UnmarshalProto(callOK(sAtt2, 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{F1: uAtt2.F1, F2: attKey.F1, F3: uAtt1.F3, F4: uDef.F3, F5: 1, F6: 2, F7: 13, F8: 3, F9: 2, F10: 1, F11: 32},
	}), &rewAtt2)
	_ = UnmarshalProto(callOK(sDef, 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{F1: uDef.F1, F2: defKey.F1, F3: uAtt1.F3, F4: uDef.F3, F5: 2, F6: 1, F7: 13, F8: 3, F9: 2, F10: 1, F11: 32},
	}), &rewDef)
	if !rewAtt1.F22 || !rewAtt2.F22 || rewAtt2.F5 != 25000 {
		t.Fatalf("teammate settlement failed: att1=%+v att2=%+v", rewAtt1, rewAtt2)
	}
	if rewDef.F22 || rewDef.F5 != 10000 {
		t.Fatalf("opposing host flipped canonical battle outcome: def=%+v", rewDef)
	}
	srv.mu.Lock()
	if srv.territories[32].Durability != defaultBlockDurability-attackerWinDamage {
		srv.mu.Unlock()
		t.Fatalf("territory durability damaged multiple times: got %d", srv.territories[32].Durability)
	}
	if srv.teams[uAtt1.F3].F21 != 300 {
		srv.mu.Unlock()
		t.Fatalf("attacking team points double-awarded across teammates: got %d want 300", srv.teams[uAtt1.F3].F21)
	}
	srv.mu.Unlock()

	// Bug 7b: 1089 with active GameSession deduplicates retry cleanly.
	callOK(sAtt1, 1011, CreateGameSessionInfo{F1: 1, F2: 1})
	var norm1, norm2 BattleNormalResult
	_ = UnmarshalProto(callOK(sAtt1, 1089, RegisterBattleNormalResult{
		F1: uAtt1.F1, F2: BattleNormalInfo{F1: 1, F2: 1, F3: 1, F5: 501, F6: 8000, F10: []BattleNormalInfoPerPlayer{{F1: uAtt1.F1}}},
	}), &norm1)
	srv.mu.Lock()
	moneyAfterFirst := srv.playersByID[uAtt1.F1].money
	srv.mu.Unlock()
	_ = UnmarshalProto(callOK(sAtt1, 1089, RegisterBattleNormalResult{
		F1: uAtt1.F1, F2: BattleNormalInfo{F1: 1, F2: 1, F3: 1, F5: 501, F6: 8000, F10: []BattleNormalInfoPerPlayer{{F1: uAtt1.F1}}},
	}), &norm2)
	srv.mu.Lock()
	moneyAfterRetry := srv.playersByID[uAtt1.F1].money
	srv.mu.Unlock()
	if moneyAfterRetry != moneyAfterFirst {
		t.Fatalf("1089 retry within same GameSession double-credited Au: first=%d retry=%d", moneyAfterFirst, moneyAfterRetry)
	}

	// Bug 8: Season generation binding + AdminAdvanceSeasonWithExpectation + verified backup with LandBlobs + persisted flags!
	var preRollKey ArbitrationBattleSessionKey
	_ = UnmarshalProto(callOK(sAtt1, 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uAtt1.F1, F2: uAtt1.F3, F3: 1, F4: true, F6: 13, F7: 3, F8: 2, F10: 1, F11: 32,
	}), &preRollKey)
	callOK(sAtt1, 1085, RequestArbitrationBattleStart{F1: uAtt1.F1, F2: preRollKey.F1})

	// Wrong expectedSeason must fail without advancing.
	if _, _, err := srv.AdminAdvanceSeasonWithExpectation(true, 99); err == nil {
		t.Fatal("AdminAdvanceSeasonWithExpectation accepted mismatched expectedSeason")
	}
	seas2, bakPath, err := srv.AdminAdvanceSeasonWithExpectation(true, 1)
	if err != nil || seas2.Number != 2 || bakPath == "" {
		t.Fatalf("AdminAdvanceSeasonWithExpectation failed: seas=%+v bak=%q err=%v", seas2, bakPath, err)
	}
	// Verify backup captured the deleted custom defense blob for block 32!
	bakRaw, err := os.ReadFile(bakPath)
	if err != nil || !bytes.Contains(bakRaw, []byte("land_blobs")) {
		t.Fatalf("pre-rollover backup missing land_blobs: path=%s err=%v", bakPath, err)
	}
	// Pre-rollover started battle settling in Season 2 MUST pay player WITHOUT capturing Season 2 block 32!
	var staleRew BattleRewardInfo
	_ = UnmarshalProto(callOK(sAtt1, 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{F1: uAtt1.F1, F2: preRollKey.F1, F3: uAtt1.F3, F4: uDef.F3, F5: 1, F6: 2, F7: 13, F8: 3, F9: 2, F10: 1, F11: 32},
	}), &staleRew)
	if !staleRew.F22 || staleRew.F5 != 25000 {
		t.Fatalf("stale-season pilot reward failed: %+v", staleRew)
	}
	srv.mu.Lock()
	if srv.territories[32].OwnerTeamID != 0 {
		srv.mu.Unlock()
		t.Fatalf("pre-rollover battle mutated Season 2 block 32 owner=%d", srv.territories[32].OwnerTeamID)
	}
	srv.mu.Unlock()

	// Persisted runtime flags survive restart!
	fFalse, fTrue := false, true
	if err := srv.AdminSetBossFlags(&fTrue, &fFalse); err != nil {
		t.Fatal(err)
	}
	if err := srv.AdminSetAutoResetTerritories(false); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.AdminSetSeasonDays(45); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	srvReload, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             key,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
		SeasonDays:             60,
		AllBossesWeekend:       false,
		PublishBossMissions:    true,
		AutoResetTerritories:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvReload.Close()
	det := srvReload.AdminDetail()
	if !det.AllBossWeekend || det.PublishBosses || det.AutoResetTerritories || det.SeasonDays != 45 {
		t.Fatalf("runtime schedule flags did not survive restart: weekend=%v publish=%v autoReset=%v days=%d",
			det.AllBossWeekend, det.PublishBosses, det.AutoResetTerritories, det.SeasonDays)
	}
}
