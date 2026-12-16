// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeSyntheticBackOWRecord(partsID uint32) []byte {
	b := make([]byte, 428)
	binary.BigEndian.PutUint16(b[0x00:], uint16(partsID))
	binary.BigEndian.PutUint16(b[0x02:], uint16(partsID))
	binary.BigEndian.PutUint32(b[0x04:], 0)    // Overed Weapons have price == 0
	binary.BigEndian.PutUint16(b[0x08:], 1146) // weight
	binary.BigEndian.PutUint16(b[0x0A:], 1298) // enDrain
	w := b[0x134:]
	binary.BigEndian.PutUint32(w[0x58:], math.Float32bits(99999.0))
	return b
}

func testFullWicketsCatalog() *ShopCatalog {
	cat := testSyntheticCatalog()
	// Add a non-growable Cat 10 shield/jammer (bGrowEnable == 0 at 0x0D).
	shieldRaw := makeSyntheticArmUnitRecord(950, 15000)
	shieldRaw[0x0D] = 0
	cat.Parts = append(cat.Parts, ShopPartEntry{
		ShopID:      1,
		LineupID:    12,
		Category:    10,
		PartsID:     950,
		Price:       15000,
		RawParamB64: base64.StdEncoding.EncodeToString(shieldRaw),
	})
	// Add a price==0 Overed Weapon reward part (cat=11, pid=110 Grind Blade; must NOT appear in shop 1076).
	owRaw := makeSyntheticBackOWRecord(110)
	cat.RewardParts = []ShopPartEntry{
		{
			Category:    11,
			PartsID:     110,
			ModelID:     110,
			Price:       0,
			Weight:      1146,
			ENDrain:     1298,
			RawParamB64: base64.StdEncoding.EncodeToString(owRaw),
		},
	}
	cat.MetaAchievements = []MetaAchievementEntry{
		{
			MetaID: 903,
			Rewards: []RewardGrantEntry{
				{Type: "part", Category: 11, PartsID: 110},
				{Type: "key_item", CategoryID: 0x00020032, ParamRowID: 1005},
			},
		},
	}
	cat.MissionClearRewards = []MissionClearRewardEntry{
		{
			MissionID: 1,
			Rewards: []RewardGrantEntry{
				{Type: "key_item", CategoryID: 0x00020032, ParamRowID: 1019},
			},
		},
	}
	cat.SubQuestRewards = []SubQuestRewardEntry{
		{
			MissionID:  1,
			SubQuestID: 917,
			Rank:       1,
			Money:      15000,
			TeamPoints: 120,
			Rewards: []RewardGrantEntry{
				{Type: "part", Category: 10, PartsID: 420},
			},
		},
	}
	cat.UsableNPCMercenaries = []uint32{1, 2, 3, 73}
	cat.AvailableCannons = []uint32{3110, 3111, 3572}
	return cat
}

func TestWelcomeCarouselMOTDBridgeAndBanners(t *testing.T) {
	dir := t.TempDir()
	srv := newShopTestServer(t, dir, testFullWicketsCatalog())
	defer srv.Close()

	// 1. Live MOTD bridged as Page 1 of RPC 1093!
	activeMOTD := &AnnouncementBanner{
		ID:      "motd1",
		Level:   "event",
		Title:   "Weekend Boss Surge",
		Message: "All 6 World Bosses unlocked through Sunday UTC.",
		URL:     "https://overed.link",
	}
	srv.SetAnnouncementProvider(func() *AnnouncementBanner { return activeMOTD })

	st, body := callRPCTest(t, srv, "PilotW", 1093, RequestGetWelcomeMessageInfoList{F1: 1})
	if st != 0 {
		t.Fatalf("1093 failed: %d", st)
	}
	var wl WelcomeMessageInfoList
	if err := UnmarshalProto(body, &wl); err != nil {
		t.Fatalf("unmarshal 1093: %v", err)
	}
	if len(wl.F1) < 3 {
		t.Fatalf("expected >=3 welcome pages (MOTD+Status+Guide), got %d", len(wl.F1))
	}
	if wl.F1[0].F1 != 0 || !strings.Contains(string(wl.F1[0].F3), "[EVENT] Weekend Boss Surge") || !strings.Contains(string(wl.F1[0].F2), "https://overed.link") {
		t.Fatalf("page 0 MOTD mismatch (F2=body, F3=title): %+v", wl.F1[0])
	}
	if !strings.Contains(string(wl.F1[1].F3), "SEASON 1") {
		t.Fatalf("page 1 status title mismatch: %q", string(wl.F1[1].F3))
	}
	// Verify every rendered @Welcome body line wraps cleanly inside ACV's text box.
	for pi, pg := range wl.F1 {
		for _, line := range strings.Split(string(pg.F2), "\n") {
			if len([]rune(line)) > 76 && strings.Contains(line, " ") {
				t.Fatalf("page %d body line exceeds 76-col wrap width (%d): %q", pi, len([]rune(line)), line)
			}
		}
		if strings.Contains(string(pg.F3), "\n") {
			t.Fatalf("page %d title contains newline: %q", pi, string(pg.F3))
		}
	}

	// 2. Expired MOTD must NOT appear on Page 1.
	activeMOTD.ExpiresUnix = time.Now().UTC().Add(-time.Hour).Unix()
	_, body2 := callRPCTest(t, srv, "PilotW", 1093, RequestGetWelcomeMessageInfoList{F1: 1})
	var wl2 WelcomeMessageInfoList
	_ = UnmarshalProto(body2, &wl2)
	if len(wl2.F1) != 2 || strings.Contains(string(wl2.F1[0].F3), "Weekend Boss Surge") {
		t.Fatalf("expired MOTD leaked into 1093: %+v", wl2.F1)
	}

	// 3. Optional PNG banner support (RPC 1094) + symlink / bad-magic security guards.
	bannerDir := filepath.Join(dir, "welcome_banners")
	if err := os.MkdirAll(bannerDir, 0700); err != nil {
		t.Fatal(err)
	}
	validPNG := append(append([]byte(nil), pngSignature...), []byte("IHDRdummy")...)
	if err := os.WriteFile(filepath.Join(bannerDir, "1.png"), validPNG, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bannerDir, "1.txt"), []byte("TOURNAMENT\nJoin this Saturday!"), 0600); err != nil {
		t.Fatal(err)
	}
	// Bad magic PNG and symlink PNG must be rejected silently.
	if err := os.WriteFile(filepath.Join(bannerDir, "2.png"), []byte("not-a-png"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(filepath.Join(bannerDir, "1.png"), filepath.Join(bannerDir, "3.png"))

	_, body3 := callRPCTest(t, srv, "PilotW", 1093, RequestGetWelcomeMessageInfoList{F1: 1})
	var wl3 WelcomeMessageInfoList
	_ = UnmarshalProto(body3, &wl3)
	foundBanner := false
	for _, p := range wl3.F1 {
		if p.F1 == 2 || p.F1 == 3 {
			t.Fatalf("invalid/symlink banner %d leaked into 1093", p.F1)
		}
		if p.F1 == 1 && string(p.F3) == "TOURNAMENT" && string(p.F2) == "Join this Saturday!" {
			foundBanner = true
		}
	}
	if !foundBanner {
		t.Fatalf("valid PNG banner 1 missing from 1093: %+v", wl3.F1)
	}

	st, imgBody := callRPCTest(t, srv, "PilotW", 1094, RequestGetWelcomeMessageImageList{F1: []uint32{1, 2, 3, 99}})
	if st != 0 {
		t.Fatalf("1094 failed: %d", st)
	}
	var imgs WelcomeMessageImageList
	if err := UnmarshalProto(imgBody, &imgs); err != nil {
		t.Fatalf("unmarshal 1094: %v", err)
	}
	if len(imgs.F1) != 1 || imgs.F1[0].F1 != 1 || !bytes.Equal(imgs.F1[0].F2, validPNG) {
		t.Fatalf("1094 returned %+v, want only valid PNG #1", imgs.F1)
	}
}

func TestArmUnitWeaponGrowthAllSixTiersAndArbitrationIdempotency(t *testing.T) {
	dir := t.TempDir()
	cat := testFullWicketsCatalog()
	srv := newShopTestServer(t, dir, cat)

	pid := registerPilotWithAu(t, srv, "Tuner", 500000)

	// 1. Non-growable Cat 10 shield (bGrowEnable=0) must clamp growType=0, maxGrow=0.
	st, bShield := callRPCTest(t, srv, "Tuner", 1078, RequestBuyPlayerShopForParts{
		F1: pid, F2: 1, F3: 12, F4: 10, F5: 15000, F6: []byte("Aegis"), F7: 2,
	})
	if st != 0 {
		t.Fatalf("buy shield failed: %d", st)
	}
	var shield ACVItemData
	_ = UnmarshalProto(bShield, &shield)
	if shield.F12 != 0 || shield.F19 != 0 {
		t.Fatalf("non-growable shield got growType=%d maxGrow=%d, want 0/0", shield.F12, shield.F19)
	}

	// 2. Buy 3 growable Arm Units with GrowTypes 2 (Spec. Power), 4 (Spec. Rapid), 6 (Spec. Accuracy) — tests 1..6 fix!
	buyTuned := func(target *Server, name string, gt uint32) ACVItemData {
		st, b := callRPCTest(t, target, "Tuner", 1078, RequestBuyPlayerShopForParts{
			F1: pid, F2: 1, F3: 8, F4: 10, F5: 20000, F6: []byte(name), F7: gt,
		})
		if st != 0 {
			t.Fatalf("buy tuned gt=%d failed: %d", gt, st)
		}
		var it ACVItemData
		_ = UnmarshalProto(b, &it)
		if it.F12 != int32(gt) || it.F18 != 0 || it.F19 != 9 {
			t.Fatalf("bought gt=%d got F12=%d F18=%d F19=%d", gt, it.F12, it.F18, it.F19)
		}
		return it
	}
	wPow := buyTuned(srv, "PowerGun", 2)
	wRap := buyTuned(srv, "RapidGun", 4)
	wAcc := buyTuned(srv, "AccGun", 6)

	// 3. Complete 9 normal missions (RPC 1089) carrying all 3 weapons in BattleNormalInfo.F12!
	//    Run 10 times to confirm CurGrow caps strictly at 9/9!
	for run := 0; run < 10; run++ {
		st, _ := callRPCTest(t, srv, "Tuner", 1089, RegisterBattleNormalResult{
			F1: pid,
			F2: BattleNormalInfo{
				F3:  1,
				F5:  2, // no mission clear reward in catalog
				F6:  5000,
				F10: []BattleNormalInfoPerPlayer{{F1: pid}},
				F12: []uint64{wPow.F1, wRap.F1, wAcc.F1, shield.F1},
			},
		})
		if st != 0 {
			t.Fatalf("1089 run %d failed: %d", run, st)
		}
	}

	// Refetch via RPC 1029 (exact client post-mission reload) and verify grown stats!
	st, b1029 := callRPCTest(t, srv, "Tuner", 1029, RequestGetItemDataList{
		F1: []uint64{wPow.F1, wRap.F1, wAcc.F1, shield.F1},
	})
	if st != 0 {
		t.Fatalf("1029 failed: %d", st)
	}
	var data ItemDataList
	_ = UnmarshalProto(b1029, &data)
	byID := make(map[uint64]ACVItemData)
	for _, it := range data.F1 {
		byID[it.F1] = it
	}

	gotPow := byID[wPow.F1]
	gotRap := byID[wRap.F1]
	gotAcc := byID[wAcc.F1]
	gotSh := byID[shield.F1]

	if gotPow.F18 != 9 || gotRap.F18 != 9 || gotAcc.F18 != 9 || gotSh.F18 != 0 {
		t.Fatalf("curGrow mismatch: pow=%d rap=%d acc=%d shield=%d", gotPow.F18, gotRap.F18, gotAcc.F18, gotSh.F18)
	}
	// Spec. Power (2): Attack Power (910.0) must strictly increase.
	if gotPow.F5.F14.F2.F11.F5 <= 910.0 {
		t.Fatalf("Spec. Power Attack Power = %v, want > 910", gotPow.F5.F14.F2.F11.F5)
	}
	// Spec. Rapid-Fire (4): Reload Time (45) must strictly decrease (faster).
	if gotRap.F5.F14.F2.F7.F13 >= 45 {
		t.Fatalf("Spec. Rapid Reload Time = %d, want < 45", gotRap.F5.F14.F2.F7.F13)
	}
	// Spec. Accuracy (6): Optimal Range (55) & Shot Speed (625.5) must increase, Firing Stability (120) decrease.
	if gotAcc.F5.F14.F2.F9.F1 <= 55 || gotAcc.F5.F14.F2.F7.F4 <= 625.5 || gotAcc.F5.F14.F2.F6 >= 120 {
		t.Fatalf("Spec. Accuracy stats = range:%d speed:%v stab:%d", gotAcc.F5.F14.F2.F9.F1, gotAcc.F5.F14.F2.F7.F4, gotAcc.F5.F14.F2.F6)
	}

	// 4. Restart persistence + Junk Shop resale preserves 9/9 grown stats!
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	srv2 := newShopTestServer(t, dir, cat)
	defer srv2.Close()

	if st, _ := callRPCTest(t, srv2, "Tuner", 1079, RequestSellPartsAtPlayerShop{F1: pid, F2: wPow.F1}); st != 0 {
		t.Fatalf("sell grown weapon failed: %d", st)
	}
	_, bJunk := callRPCTest(t, srv2, "Tuner", 1126, RequestGetPlayerShopLineupForJunkParts{F1: pid, F2: 1})
	var jl PlayerShopLineupForPartsList
	_ = UnmarshalProto(bJunk, &jl)
	if len(jl.F1) != 1 {
		t.Fatalf("expected 1 junk listing, got %d", len(jl.F1))
	}
	_, b1127 := callRPCTest(t, srv2, "Tuner", 1127, RequestGetPlayerShopForPartsData{F1: pid, F2: jl.F1[0].F1, F3: jl.F1[0].F2})
	var jItem ACVItemData
	_ = UnmarshalProto(b1127, &jItem)
	if jItem.F18 != 9 || jItem.F5.F14.F2.F11.F5 != gotPow.F5.F14.F2.F11.F5 {
		t.Fatalf("junk shop did not preserve 9/9 grown stats: cur=%d dmg=%v want %v", jItem.F18, jItem.F5.F14.F2.F11.F5, gotPow.F5.F14.F2.F11.F5)
	}

	// 5. Arbitration battle (1090 + 1086 same sessionKey) grows a fresh weapon exactly ONCE!
	wArb := buyTuned(srv2, "ArbGun", 1)
	// Put Tuner in a team and start an arbitration on an unowned block.
	st, bTeam := callRPCTest(t, srv2, "Tuner", 1006, CreateTeam{F1: pid, F3: []byte("TunerSquad"), F4: []byte("TSQ"), F7: 0})
	if st != 0 {
		t.Fatalf("create team failed: %d", st)
	}
	var tm TeamInfo
	_ = UnmarshalProto(bTeam, &tm)
	srv2.mu.Lock()
	var blockID uint32
	for id, blk := range srv2.territories {
		if blk.OwnerTeamID == 0 {
			blockID = id
			break
		}
	}
	srv2.arbitrations[7777] = &arbitrationSession{
		key:            7777,
		ownerPlayerID:  pid,
		isAttacker:     true,
		attackerTeamID: tm.F1,
		areaID:         srv2.territories[blockID].AreaID,
		districtID:     srv2.territories[blockID].DistrictID,
		sectionID:      srv2.territories[blockID].SectionID,
		blockID:        blockID,
		started:        true,
		expiresAt:      time.Now().UTC().Add(10 * time.Minute),
	}
	srv2.mu.Unlock()

	arbReq := RequestRegisterArbitrationBattleResult{
		F1:  pid,
		F2:  7777,
		F3:  tm.F1, // attackerTeamID
		F4:  0,     // NPC defender
		F5:  1,     // attacker WIN -> captures NPC block!
		F6:  2,     // defender LOSE
		F16: []uint64{wArb.F1},
	}
	if st, _ := callRPCTest(t, srv2, "Tuner", 1090, RequestCalcArbitrateBattleResult{F1: arbReq}); st != 0 {
		t.Fatalf("1090 failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv2, "Tuner", 1086, arbReq); st != 0 {
		t.Fatalf("1086 failed: %d", st)
	}
	_, bArbItem := callRPCTest(t, srv2, "Tuner", 1029, RequestGetItemDataList{F1: []uint64{wArb.F1}})
	var arbList ItemDataList
	_ = UnmarshalProto(bArbItem, &arbList)
	if len(arbList.F1) != 1 || arbList.F1[0].F18 != 1 {
		t.Fatalf("arbitration 1090+1086 grew weapon to %d, want exactly 1", arbList.F1[0].F18)
	}
	// Territory capture must have emitted retail Notice 1004 (Territory Obtained)!
	_, bNotice := callRPCTest(t, srv2, "Tuner", 1064, RequestGetNoticeList{F1: pid, F2: 50, F3: 0})
	var nl NoticeList
	_ = UnmarshalProto(bNotice, &nl)
	foundCapNotice := false
	for _, n := range nl.F1 {
		if n.F2 == noticeTypeTerritoryObtained {
			foundCapNotice = true
		}
	}
	if !foundCapNotice {
		t.Fatalf("expected Notice 1004 after territory capture, got %+v", nl.F1)
	}
}

func TestSubQuestMissionRewardsMetaOveredWeaponsAndUnlocks(t *testing.T) {
	dir := t.TempDir()
	cat := testFullWicketsCatalog()
	srv := newShopTestServer(t, dir, cat)

	pid := registerPilotWithAu(t, srv, "Raven", 10000)
	st, bTeam := callRPCTest(t, srv, "Raven", 1006, CreateTeam{F1: pid, F3: []byte("Ravens"), F4: []byte("RVN"), F7: 0})
	if st != 0 {
		t.Fatalf("create team failed: %d", st)
	}
	var tm TeamInfo
	_ = UnmarshalProto(bTeam, &tm)

	// 1. Verify reward-only Overed Weapon (cat=11, pid=110) did NOT leak into buyable Parts Shop (1076).
	_, b1076 := callRPCTest(t, srv, "Raven", 1076, RequestGetPlayerShopLineupForParts{F1: pid, F2: []uint32{11}, F3: 0, F4: 64})
	var shop11 PlayerShopLineupForPartsList
	_ = UnmarshalProto(b1076, &shop11)
	// testSyntheticCatalog has 1 synthetic cat=11 item (price 10000); RewardParts must not add a second!
	if len(shop11.F1) != 1 {
		t.Fatalf("cat 11 shop count = %d, want 1 (reward_parts must stay out of shop)", len(shop11.F1))
	}

	// 2. Mission 1 failed (F3=2) must NOT grant clear/subquest rewards.
	_, bFail := callRPCTest(t, srv, "Raven", 1089, RegisterBattleNormalResult{
		F1: pid,
		F2: BattleNormalInfo{
			F3:  2,
			F5:  1,
			F10: []BattleNormalInfoPerPlayer{{F1: pid}},
			F11: []BattleNormalRewardCheckInfo{{F1: 1000, F2: 1, F3: 917, F4: 0}},
		},
	})
	var failRes BattleNormalResult
	_ = UnmarshalProto(bFail, &failRes)
	if len(failRes.F1) != 1 || len(failRes.F1[0].F15) != 0 {
		t.Fatalf("failed mission granted rewards: %+v", failRes.F1)
	}

	// 3. Mission 1 cleared (F3=1) with subquest (1, 917) + spoofed cross-mission check (99, 917) ignored!
	st, bClear := callRPCTest(t, srv, "Raven", 1089, RegisterBattleNormalResult{
		F1: pid,
		F2: BattleNormalInfo{
			F3:  1,
			F5:  1,
			F6:  5000,
			F10: []BattleNormalInfoPerPlayer{{F1: pid}},
			F11: []BattleNormalRewardCheckInfo{
				{F1: 1000, F2: 1, F3: 917, F4: 0},
				{F1: 1000, F2: 99, F3: 917, F4: 0}, // spoofed missionID -> ignored
			},
		},
	})
	if st != 0 {
		t.Fatalf("1089 clear failed: %d", st)
	}
	var clearRes BattleNormalResult
	if err := UnmarshalProto(bClear, &clearRes); err != nil {
		t.Fatalf("unmarshal 1089: %v", err)
	}
	if len(clearRes.F1) != 1 || len(clearRes.F1[0].F15) != 2 {
		t.Fatalf("expected 2 IntegratedRewardInfo (mission clear + subquest), got %+v", clearRes.F1)
	}
	// Verify fixed IntegratedRewardInfo layout: F1=BattleNormalRewardCheckInfo, F2=[]RewardInfo!
	// Player balance (UserInfo.F11): 10,000 + 5,000 (mission) + 15,000 (subquest) = 30,000 Au.
	// BattleRewardInfo.F11/F13 carry Team Cumulative Points: 500 (Story M01 base) + 120 (subquest) = 620 -> Lv 3!
	if clearRes.F1[0].F9 != 120 || clearRes.F1[0].F10 != 620 || clearRes.F1[0].F11 != 620 || clearRes.F1[0].F14 != 3 {
		t.Fatalf("post-clear team pts/level mismatch: %+v", clearRes.F1[0])
	}
	_, bUI := callRPCTest(t, srv, "Raven", 1002, GetUserInfoByPlayerID{F1: pid})
	var ravenUI UserInfo
	_ = UnmarshalProto(bUI, &ravenUI)
	if ravenUI.F11 != 30000 {
		t.Fatalf("post-clear UserInfo.F11 = %d, want 30000", ravenUI.F11)
	}
	// Replay of identical clear must be deduplicated (empty F15)!
	_, bReplay := callRPCTest(t, srv, "Raven", 1089, RegisterBattleNormalResult{
		F1: pid,
		F2: BattleNormalInfo{
			F3:  1,
			F5:  1,
			F6:  5000,
			F10: []BattleNormalInfoPerPlayer{{F1: pid}},
			F11: []BattleNormalRewardCheckInfo{{F1: 1000, F2: 1, F3: 917, F4: 0}},
		},
	})
	var repRes BattleNormalResult
	_ = UnmarshalProto(bReplay, &repRes)
	if len(repRes.F1[0].F15) != 0 {
		t.Fatalf("replay duplicated rewards: %+v", repRes.F1[0].F15)
	}

	// 4. RPC 1137 meta-achievement 903 -> mints Overed Weapon (cat=11, pid=110) with 428B v01.03 params + Emblem 1005!
	st, b1137 := callRPCTest(t, srv, "Raven", 1137, RequestRegisterAchievementSubQuest{
		F1: pid,
		F2: []BattleNormalRewardCheckInfo{{F1: 1000, F2: 9999, F3: 903, F4: 0}},
	})
	if st != 0 {
		t.Fatalf("1137 failed: %d", st)
	}
	var sqRew AchievementSubQuestReward
	if err := UnmarshalProto(b1137, &sqRew); err != nil {
		t.Fatalf("unmarshal 1137: %v", err)
	}
	if len(sqRew.F1) != 1 || sqRew.F1[0].F1.F2 != 9999 || sqRew.F1[0].F1.F3 != 903 || len(sqRew.F1[0].F2) != 2 {
		t.Fatalf("1137 response = %+v", sqRew.F1)
	}
	owItemID := sqRew.F1[0].F2[0].F12
	if owItemID < minServerItemID || sqRew.F1[0].F2[0].F3 != 2 || sqRew.F1[0].F2[0].F8 != 11 {
		t.Fatalf("bad OW reward info: %+v", sqRew.F1[0].F2[0])
	}
	// Replay 1137 must NOT duplicate Overed Weapon or Emblem!
	_, b1137Dup := callRPCTest(t, srv, "Raven", 1137, RequestRegisterAchievementSubQuest{
		F1: pid,
		F2: []BattleNormalRewardCheckInfo{{F1: 1000, F2: 9999, F3: 903, F4: 0}},
	})
	var sqDup AchievementSubQuestReward
	_ = UnmarshalProto(b1137Dup, &sqDup)
	if len(sqDup.F1) != 0 {
		t.Fatalf("1137 replay duplicated meta rewards: %+v", sqDup.F1)
	}

	// Verify Overed Weapon decodes full 428B PTSPRM_BACK_ST via RPC 1029 across restart!
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	srv2 := newShopTestServer(t, dir, cat)
	defer srv2.Close()

	_, bOW := callRPCTest(t, srv2, "Raven", 1029, RequestGetItemDataList{F1: []uint64{owItemID}})
	var owList ItemDataList
	_ = UnmarshalProto(bOW, &owList)
	if len(owList.F1) != 1 || owList.F1[0].F5.F15 == nil || owList.F1[0].F5.F15.F2.F11.F5 != 99999.0 {
		t.Fatalf("OW 1029 after restart failed: %+v", owList.F1)
	}

	// 5. Support AI NPC Mercenaries (1161) & Defense Cannons (1130).
	_, b1161 := callRPCTest(t, srv2, "Raven", 1161, RequestGetUsableNpcMercenaryList{F1: pid, F2: 1})
	var mercs UsableNpcMercenaryList
	_ = UnmarshalProto(b1161, &mercs)
	if len(mercs.F1) != 4 || mercs.F1[3] != 73 {
		t.Fatalf("1161 usable NPC mercs = %v, want [1 2 3 73]", mercs.F1)
	}
	_, b1130 := callRPCTest(t, srv2, "Raven", 1130, RequestGetAvailableCannonList{F1: pid})
	var cannons AvailableCannonList
	_ = UnmarshalProto(b1130, &cannons)
	if len(cannons.F1) != 3 || cannons.F1[2] != 3572 {
		t.Fatalf("1130 available cannons = %v, want [3110 3111 3572]", cannons.F1)
	}
}

func TestTeamVoteStatusNoticesAndTeamKeyItems(t *testing.T) {
	dir := t.TempDir()
	srv := newShopTestServer(t, dir, testFullWicketsCatalog())
	defer srv.Close()

	pidLeader := registerPilotWithAu(t, srv, "Leader", 100000)
	pidApp := registerPilotWithAu(t, srv, "Applicant", 10000)

	// Create approval-only team (F7 = 1).
	st, bTeam := callRPCTest(t, srv, "Leader", 1006, CreateTeam{F1: pidLeader, F3: []byte("IronGuard"), F4: []byte("IRN"), F7: 1})
	if st != 0 {
		t.Fatalf("create approval team failed: %d", st)
	}
	var tm TeamInfo
	_ = UnmarshalProto(bTeam, &tm)

	// Applicant sends RPC 1014 (RequestJoinTeam).
	if st, _ := callRPCTest(t, srv, "Applicant", 1014, RequestJoinTeam{F1: pidApp, F2: tm.F1}); st != 0 {
		t.Fatalf("1014 failed: %d", st)
	}

	// Leader sees Applicant in RPC 1017 (OwnTeamVoteStatus.F1) AND receives Notice 1000 on RPC 1064!
	_, b1017 := callRPCTest(t, srv, "Leader", 1017, GetOwnTeamVoteStatus{F1: pidLeader, F4: 0})
	var vs OwnTeamVoteStatus
	_ = UnmarshalProto(b1017, &vs)
	if vs.F2 != 0 || len(vs.F1) != 1 || vs.F1[0].F1 != pidApp || vs.F1[0].F2 != 0 || vs.F1[0].F3 != 0 {
		t.Fatalf("1017 vote status = %+v", vs)
	}

	_, bLeadNotice := callRPCTest(t, srv, "Leader", 1064, RequestGetNoticeList{F1: pidLeader, F2: 50, F3: 0})
	var leadNL NoticeList
	_ = UnmarshalProto(bLeadNotice, &leadNL)
	if len(leadNL.F1) != 1 || leadNL.F1[0].F2 != noticeTypeEnlistmentRequest {
		t.Fatalf("leader notices = %+v, want Notice 1000", leadNL.F1)
	}
	// Cursor filtering: passing F3 = lastNoticeID returns empty list!
	_, bLeadNotice2 := callRPCTest(t, srv, "Leader", 1064, RequestGetNoticeList{F1: pidLeader, F2: 50, F3: leadNL.F1[0].F1})
	var leadNL2 NoticeList
	_ = UnmarshalProto(bLeadNotice2, &leadNL2)
	if len(leadNL2.F1) != 0 {
		t.Fatalf("1064 cursor filter failed: %+v", leadNL2.F1)
	}

	// Applicant sees pending team on RPC 1018 (JoiningTeamStatus.F1)!
	_, b1018 := callRPCTest(t, srv, "Applicant", 1018, GetJoiningTeamStatus{F1: pidApp})
	var js JoiningTeamStatus
	_ = UnmarshalProto(b1018, &js)
	if len(js.F1) != 1 || js.F1[0].F1 != tm.F1 || js.F1[0].F2 != 0 {
		t.Fatalf("1018 joining status = %+v", js)
	}

	// Leader approves via 1016 -> Applicant joins, receives Notice 2001 + 1001, 1017 & 1018 clear!
	if st, _ := callRPCTest(t, srv, "Leader", 1016, VoteJoinTeamRequest{F1: pidLeader, F2: tm.F1, F3: pidApp, F4: 1}); st != 0 {
		t.Fatalf("1016 approve failed: %d", st)
	}
	_, b1018After := callRPCTest(t, srv, "Applicant", 1018, GetJoiningTeamStatus{F1: pidApp})
	var jsAfter JoiningTeamStatus
	_ = UnmarshalProto(b1018After, &jsAfter)
	if len(jsAfter.F1) != 0 {
		t.Fatalf("1018 should be empty after approval, got %+v", jsAfter.F1)
	}

	// Team Money Trade (1117) emits Notice 2003 (Money Arrived) to recipient!
	if st, _ := callRPCTest(t, srv, "Leader", 1117, RequestTeamMemberTradeMoney{F1: pidLeader, F2: pidApp, F3: 5000}); st != 0 {
		t.Fatalf("1117 failed: %d", st)
	}
	_, bAppNotice := callRPCTest(t, srv, "Applicant", 1064, RequestGetNoticeList{F1: pidApp, F2: 50, F3: 0})
	var appNL NoticeList
	_ = UnmarshalProto(bAppNotice, &appNL)
	seenTypes := map[uint32]bool{}
	for _, n := range appNL.F1 {
		seenTypes[n.F2] = true
	}
	if !seenTypes[noticeTypeEnlistmentAccepted] || !seenTypes[noticeTypeMoneyReceived] {
		t.Fatalf("expected Notices 2001 & 2003 for Applicant, got %+v", appNL.F1)
	}

	// Team KeyItems (RPC 1070) returns team's stored 0x50000 key items.
	srv.mu.Lock()
	srv.ensureTeamExtraLocked(tm.F1).KeyItems = []OwnedKeyItem{
		{Serial: 1, KeyID: keyItemPrefixTeam, Value: 12},
	}
	srv.mu.Unlock()
	_, b1070 := callRPCTest(t, srv, "Leader", 1070, RequestGetTeamKeyItemList{
		F1: pidLeader, F2: tm.F1, F3: []uint32{keyItemPrefixTeam}, F5: 0, F6: 50,
	})
	var tki KeyItemList
	_ = UnmarshalProto(b1070, &tki)
	if len(tki.F1) != 1 || tki.F1[0].F2 != keyItemPrefixTeam || tki.F1[0].F3 != 12 {
		t.Fatalf("1070 team key items = %+v", tki.F1)
	}
}
