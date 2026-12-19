// SPDX-License-Identifier: MIT
package world

import (
	"encoding/base64"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// makeSyntheticArmUnitRecord builds a 416-byte big-endian acvparts.bin ArmUnit
// record with distinctive stats at all 10 offsets read by ACV func_004483BC.
func makeSyntheticArmUnitRecord(partsID, price uint32) []byte {
	b := make([]byte, 416)
	binary.BigEndian.PutUint16(b[0x00:], uint16(partsID))
	binary.BigEndian.PutUint16(b[0x02:], uint16(partsID))
	binary.BigEndian.PutUint32(b[0x04:], price)
	binary.BigEndian.PutUint16(b[0x08:], 245) // weight
	binary.BigEndian.PutUint16(b[0x0A:], 190) // enDrain
	b[0x0D] = 1                               // BASIC.F7 (bGrowEnable = 1)
	b[0x13] = 7                               // BASIC.F13[0]
	// Weapon block starts at 0x134
	w := b[0x134:]
	binary.BigEndian.PutUint16(w[0x06:], 120)                      // F6 (ammo)
	binary.BigEndian.PutUint32(w[0x14:], math.Float32bits(625.5))  // SHOOT.F4 (muzzle vel)
	binary.BigEndian.PutUint32(w[0x18:], math.Float32bits(12.25))  // SHOOT.F5
	binary.BigEndian.PutUint16(w[0x24:], 45)                       // SHOOT.F13 (reload)
	w[0x2A] = 18                                                   // SHOOT.F16
	w[0x2B] = 22                                                   // SHOOT.F17
	binary.BigEndian.PutUint16(w[0x3E:], 9)                        // SHOOT.F24
	binary.BigEndian.PutUint16(w[0x40:], 1)                        // MAG.F1
	binary.BigEndian.PutUint16(w[0x42:], 30)                       // MAG.F2
	binary.BigEndian.PutUint16(w[0x48:], 55)                       // DECAY.F1
	binary.BigEndian.PutUint32(w[0x58:], math.Float32bits(910.0))  // DMG.F5 (attack power)
	binary.BigEndian.PutUint32(w[0x5C:], math.Float32bits(1120.0)) // DMG.F6 (impact force)
	w[0x68] = 1                                                    // ARMUNIT.F3
	w[0x69] = 2                                                    // ARMUNIT.F4
	w[0x6A] = 3                                                    // ARMUNIT.F5[0]
	w[0x6B] = 4                                                    // ARMUNIT.F5[1]
	return b
}

func testSyntheticCatalog() *ShopCatalog {
	armRaw := makeSyntheticArmUnitRecord(420, 20000)
	parts := []ShopPartEntry{
		{ShopID: 1, LineupID: 1, Category: 0, PartsID: 110, Price: 30000, Weight: 180, ENDrain: 900},
		{ShopID: 1, LineupID: 2, Category: 1, PartsID: 120, Price: 40000},
		{ShopID: 1, LineupID: 3, Category: 2, PartsID: 5110, ModelID: 115, Price: 50000},
		{ShopID: 1, LineupID: 4, Category: 3, PartsID: 130, Price: 60000},
		{ShopID: 1, LineupID: 5, Category: 4, PartsID: 110, Price: 25000},
		{ShopID: 1, LineupID: 6, Category: 5, PartsID: 110, Price: 70000},
		{ShopID: 1, LineupID: 7, Category: 6, PartsID: 110, Price: 45000},
		{ShopID: 1, LineupID: 8, Category: 10, PartsID: 420, Price: 20000, RawParamB64: base64.StdEncoding.EncodeToString(armRaw)},
		{ShopID: 1, LineupID: 9, Category: 11, PartsID: 110, Price: 10000},
		{ShopID: 1, LineupID: 10, Category: 12, PartsID: 110, Price: 15000},
		{ShopID: 1, LineupID: 11, Category: 13, PartsID: 110, Price: 10000},
	}
	keys := []ShopKeyItemEntry{
		{ShopKey1: 20000, CategoryID: 0x00020000, ShopKey2: 1, ParamRowID: 15, Price: 5000},
		{ShopKey1: 20001, CategoryID: 0x00020001, ShopKey2: 2, ParamRowID: 153, Price: 5000},
		{ShopKey1: 30000, CategoryID: 0x00030000, ShopKey2: 3, ParamRowID: 2, Price: 100000},
		{ShopKey1: 30001, CategoryID: 0x00030001, ShopKey2: 4, ParamRowID: 13, Price: 5000},
	}
	return &ShopCatalog{
		Version:  1,
		Parts:    parts,
		KeyItems: keys,
	}
}

func newShopTestServer(t *testing.T, dir string, cat *ShopCatalog) *Server {
	t.Helper()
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
		ShopCatalog:            cat,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func callRPCTestDetail(t *testing.T, s *Server, identity string, id uint32, req any) (uint32, uint32, []byte) {
	t.Helper()
	var body []byte
	if req != nil {
		var err error
		body, err = MarshalProto(req)
		if err != nil {
			t.Fatalf("marshal RPC %d: %v", id, err)
		}
	}
	s.mu.Lock()
	resp, _ := s.dispatch(&session{identity: identity}, RPC{ID: id, Body: body})
	s.mu.Unlock()
	if len(resp) < 16 {
		t.Fatalf("short RPC %d response (%d bytes)", id, len(resp))
	}
	res := binary.BigEndian.Uint32(resp[0:4])
	detail := binary.BigEndian.Uint32(resp[4:8])
	return res, detail, resp[16:]
}

func registerPilotWithAu(t *testing.T, s *Server, identity string, au uint64) uint32 {
	t.Helper()
	st, body := callRPCTest(t, s, identity, 1073, RequestRegisterPlayer{
		F1: []byte(identity),
		F2: []byte(identity),
		F3: []byte("AC-" + identity),
	})
	if st != 0 {
		t.Fatalf("register %s failed: %d", identity, st)
	}
	var u UserInfo
	if err := UnmarshalProto(body, &u); err != nil {
		t.Fatal(err)
	}
	st, _ = callRPCTest(t, s, identity, 1145, RequestSyncMoney{F1: u.F1, F2: 1001, F3: au, F4: 0})
	if st != 0 {
		t.Fatalf("sync money %s failed: %d", identity, st)
	}
	return u.F1
}

func TestShopPartsBuySellAndJunkLifecycle(t *testing.T) {
	dir := t.TempDir()
	srv := newShopTestServer(t, dir, testSyntheticCatalog())
	defer srv.Close()

	pidA := registerPilotWithAu(t, srv, "PilotA", 200000)
	pidB := registerPilotWithAu(t, srv, "PilotB", 200000)

	// 1. Verify RPC 1076 + 1077 + 1154 across all 11 part categories (exact unpacker array lengths).
	for _, cat := range []uint32{0, 1, 2, 3, 4, 5, 6, 10, 11, 12, 13} {
		st, body := callRPCTest(t, srv, "PilotA", 1076, RequestGetPlayerShopLineupForParts{
			F1: pidA, F2: []uint32{cat}, F3: 0, F4: 64,
		})
		if st != 0 {
			t.Fatalf("1076 cat %d failed: %d", cat, st)
		}
		var list PlayerShopLineupForPartsList
		if err := UnmarshalProto(body, &list); err != nil || len(list.F1) != 1 {
			t.Fatalf("1076 cat %d list=%+v err=%v", cat, list.F1, err)
		}
		entry := list.F1[0]

		st, dbody := callRPCTest(t, srv, "PilotA", 1077, RequestGetPlayerShopForPartsData{
			F1: pidA, F2: entry.F1, F3: entry.F2,
		})
		if st != 0 {
			t.Fatalf("1077 cat %d failed: %d", cat, st)
		}
		var detail PlayerShopForPartsLineupData
		if err := UnmarshalProto(dbody, &detail); err != nil {
			t.Fatalf("1077 cat %d decode: %v", cat, err)
		}
		if detail.F2 != cat || detail.F3 != entry.F4 || detail.F5 == nil {
			t.Fatalf("1077 cat %d bad detail: %+v", cat, detail)
		}
		// Spot-check ArmUnit dynamic stats & exact repeated lengths.
		if cat == 10 {
			au := detail.F5.F14
			if au == nil {
				t.Fatalf("cat 10 missing PTSPRMArmUnitST")
			}
			if len(au.F1.F13) != 1 || len(au.F1.F14.F1) != 48 || len(au.F1.F14.F2) != 8 ||
				len(au.F1.F14.F3) != 16 || len(au.F1.F14.F4) != 32 ||
				len(au.F2.F9.F4) != 4 || len(au.F5) != 2 {
				t.Fatalf("cat 10 repeated array lengths mismatch")
			}
			if au.F2.F6 != 120 || au.F2.F7.F4 != 625.5 || au.F2.F7.F13 != 45 ||
				au.F2.F11.F5 != 910.0 || au.F2.F11.F6 != 1120.0 {
				t.Fatalf("cat 10 dynamic weapon stats mismatch: %+v", au.F2)
			}
		}
		if cat == 3 {
			if detail.F5.F5 == nil || len(detail.F5.F5.F4) != 2 || len(detail.F5.F5.F9.F6) != 8 {
				t.Fatalf("cat 3 legs repeated array lengths mismatch")
			}
		}
		if cat == 6 {
			if detail.F5.F6 == nil || len(detail.F5.F6.F4.F5) != 1 {
				t.Fatalf("cat 6 booster repeated array length mismatch")
			}
		}
		if cat == 11 {
			if detail.F5.F15 == nil || len(detail.F5.F15.F4) != 3 {
				t.Fatalf("cat 11 back repeated array length mismatch")
			}
		}
		if cat == 12 {
			if detail.F5.F12 == nil || len(detail.F5.F12.F5) != 1 || len(detail.F5.F12.F8.F6) != 2 || len(detail.F5.F12.F8.F1) != 16 {
				t.Fatalf("cat 12 shoulder repeated/device lengths mismatch")
			}
		}
	}

	// Batch 1154 check.
	st, b1154 := callRPCTest(t, srv, "PilotA", 1154, RequestGetPlayerShopForPartsDataList{
		F1: pidA,
		F2: []PlayerShopLineupData{{F1: 1, F2: 1}, {F1: 1, F2: 8}, {F1: 1, F2: 9999}},
	})
	if st != 0 {
		t.Fatalf("1154 failed: %d", st)
	}
	var batch1154 PlayerShopItemDataList
	if err := UnmarshalProto(b1154, &batch1154); err != nil || len(batch1154.F1) != 2 {
		t.Fatalf("1154 got %d items, want 2 (err=%v)", len(batch1154.F1), err)
	}

	// 2. Reject invalid UTF-8 custom name on RPC 1078 without charging Au.
	st, _ = callRPCTest(t, srv, "PilotA", 1078, RequestBuyPlayerShopForParts{
		F1: pidA, F2: 1, F3: 8, F4: 10, F5: 20000, F6: []byte{0xff, 0xfe}, F7: 1,
	})
	if st == 0 {
		t.Fatalf("expected invalid UTF-8 buy to fail")
	}

	// 3. Buy Head (lineup 1, 30,000 Au — non-arm ignores unused F6 bytes) and verify
	// duplicate non-arm purchase is rejected without charging Au.
	st, buyHead := callRPCTest(t, srv, "PilotA", 1078, RequestBuyPlayerShopForParts{
		F1: pidA, F2: 1, F3: 1, F4: 0, F5: 30000, F6: []byte{0xff, 0xfe}, F7: 0,
	})
	if st != 0 {
		t.Fatalf("buy head failed: %d", st)
	}
	var headItem ACVItemData
	if err := UnmarshalProto(buyHead, &headItem); err != nil {
		t.Fatal(err)
	}
	if headItem.F1 < minServerItemID || headItem.F2 != 0 || headItem.F3 != 110 || headItem.F5 == nil || headItem.F5.F2 == nil {
		t.Fatalf("bad head ACVItemData: %+v", headItem)
	}
	st, _ = callRPCTest(t, srv, "PilotA", 1078, RequestBuyPlayerShopForParts{
		F1: pidA, F2: 1, F3: 1, F4: 0, F5: 30000, F6: []byte{}, F7: 0,
	})
	if st == 0 {
		t.Fatalf("expected duplicate non-arm head purchase to fail")
	}

	st, buyArm := callRPCTest(t, srv, "PilotA", 1078, RequestBuyPlayerShopForParts{
		F1: pidA, F2: 1, F3: 8, F4: 10, F5: 20000, F6: []byte("Karasawa-MK2"), F7: 2,
	})
	if st != 0 {
		t.Fatalf("buy arm unit failed: %d", st)
	}
	var armItem ACVItemData
	if err := UnmarshalProto(buyArm, &armItem); err != nil {
		t.Fatal(err)
	}
	if armItem.F1 <= headItem.F1 || armItem.F1 < minServerItemID || armItem.F2 != 10 || armItem.F3 != 420 ||
		!armItem.F4 || string(armItem.F9) != "Karasawa-MK2" || armItem.F12 != 2 || armItem.F19 != defaultArmUnitMaxGrow ||
		string(armItem.F15) != "PilotA" || string(armItem.F16) != "PilotA" || armItem.F5 == nil || armItem.F5.F14 == nil {
		t.Fatalf("bad arm ACVItemData: %+v", armItem)
	}

	// Verify Au deducted: 200000 - 30000 - 20000 = 150000.
	_, uBody := callRPCTest(t, srv, "PilotA", 1002, GetUserInfoByPlayerID{F1: pidA})
	var uA UserInfo
	_ = UnmarshalProto(uBody, &uA)
	if uA.F11 != 150000 {
		t.Fatalf("PilotA Au = %d, want 150000", uA.F11)
	}

	// 4. Verify RPC 1027, 1033, 1029, 1030 + IDOR isolation for PilotB.
	st, b1027 := callRPCTest(t, srv, "PilotA", 1027, RequestGetMyItemIDList{F1: pidA, F2: 100, F3: 0})
	if st != 0 {
		t.Fatalf("1027 failed: %d", st)
	}
	var idList ItemIDList
	_ = UnmarshalProto(b1027, &idList)
	if len(idList.F1) != 2 || idList.F1[0] != headItem.F1 || idList.F1[1] != armItem.F1 {
		t.Fatalf("1027 ids = %v", idList.F1)
	}

	st, b1033 := callRPCTest(t, srv, "PilotA", 1033, RequestGetMyItemIDList{F1: pidA, F2: 100, F3: 0})
	if st != 0 {
		t.Fatalf("1033 failed: %d", st)
	}
	var smallList SmallItemInfoList
	_ = UnmarshalProto(b1033, &smallList)
	// Live OveredV verification showed ACVSmallItemInfo.F5=true sets bit 0x40
	// in GPROG.DAT and causes the client to skip RPC 1029 (hiding custom/grown
	// parts). Active garage parts must always send F5=false.
	if len(smallList.F1) != 2 || smallList.F1[0].F5 || smallList.F1[1].F3 != 420 || smallList.F1[1].F4 != 10 || smallList.F1[1].F5 {
		t.Fatalf("1033 small = %+v", smallList.F1)
	}

	// IDOR check: PilotB requesting PilotA's itemIDs via 1029 gets empty list.
	st, b1029B := callRPCTest(t, srv, "PilotB", 1029, RequestGetItemDataList{F1: []uint64{headItem.F1, armItem.F1}})
	if st != 0 {
		t.Fatalf("1029 PilotB failed: %d", st)
	}
	var dataB ItemDataList
	_ = UnmarshalProto(b1029B, &dataB)
	if len(dataB.F1) != 0 {
		t.Fatalf("IDOR leak: PilotB saw %d items from PilotA", len(dataB.F1))
	}

	// PilotA requesting own items via 1029 gets both.
	st, b1029A := callRPCTest(t, srv, "PilotA", 1029, RequestGetItemDataList{F1: []uint64{armItem.F1}})
	if st != 0 {
		t.Fatalf("1029 PilotA failed: %d", st)
	}
	var dataA ItemDataList
	_ = UnmarshalProto(b1029A, &dataA)
	if len(dataA.F1) != 1 || string(dataA.F1[0].F9) != "Karasawa-MK2" {
		t.Fatalf("1029 PilotA = %+v", dataA.F1)
	}
	if st, _ := callRPCTest(t, srv, "PilotA", 1030, RequestGrowItemList{F1: []uint64{armItem.F1}}); st != 0 {
		t.Fatalf("1030 failed: %d", st)
	}

	// 5. Sell ArmUnit (RPC 1079): PilotB cannot sell PilotA's item; PilotA sells it -> 50% Au refund + JunkPool!
	if st, _ := callRPCTest(t, srv, "PilotB", 1079, RequestSellPartsAtPlayerShop{F1: pidB, F2: armItem.F1}); st == 0 {
		t.Fatalf("PilotB should not sell PilotA's item")
	}
	if st, _ := callRPCTest(t, srv, "PilotA", 1079, RequestSellPartsAtPlayerShop{F1: pidA, F2: armItem.F1}); st != 0 {
		t.Fatalf("1079 sell failed: %d", st)
	}
	_, uBody = callRPCTest(t, srv, "PilotA", 1002, GetUserInfoByPlayerID{F1: pidA})
	_ = UnmarshalProto(uBody, &uA)
	if uA.F11 != 160000 {
		t.Fatalf("PilotA Au after 50%% sell = %d, want 160000", uA.F11)
	}

	// 6. Junk Shop (1126 mode 1/2, reject mode 3; 1127; 1155) + PilotB buys the used ArmUnit!
	if st, _ := callRPCTest(t, srv, "PilotB", 1126, RequestGetPlayerShopLineupForJunkParts{F1: pidB, F2: 3}); st == 0 {
		t.Fatalf("1126 mode 3 should fail")
	}
	st, b1126 := callRPCTest(t, srv, "PilotB", 1126, RequestGetPlayerShopLineupForJunkParts{F1: pidB, F2: 1})
	if st != 0 {
		t.Fatalf("1126 mode 1 failed: %d", st)
	}
	var junkList PlayerShopLineupForPartsList
	_ = UnmarshalProto(b1126, &junkList)
	if len(junkList.F1) != 1 || junkList.F1[0].F1 != shopIDJunk || junkList.F1[0].F4 != 420 || junkList.F1[0].F5 != 20000 {
		t.Fatalf("1126 junkList = %+v", junkList.F1)
	}
	jl := junkList.F1[0]

	st, b1127 := callRPCTest(t, srv, "PilotB", 1127, RequestGetPlayerShopForPartsData{F1: pidB, F2: jl.F1, F3: jl.F2})
	if st != 0 {
		t.Fatalf("1127 failed: %d", st)
	}
	var jItem ACVItemData
	_ = UnmarshalProto(b1127, &jItem)
	if string(jItem.F9) != "Karasawa-MK2" || string(jItem.F16) != "PilotA" || jItem.F12 != 2 {
		t.Fatalf("1127 jItem = %+v", jItem)
	}

	st, b1155 := callRPCTest(t, srv, "PilotB", 1155, RequestGetPlayerShopForPartsDataList{
		F1: pidB, F2: []PlayerShopLineupData{{F1: jl.F1, F2: jl.F2}},
	})
	if st != 0 {
		t.Fatalf("1155 failed: %d", st)
	}
	var jBatch PlayerShopForJunkPartsDataList
	_ = UnmarshalProto(b1155, &jBatch)
	if len(jBatch.F1) != 1 || string(jBatch.F1[0].F3.F9) != "Karasawa-MK2" {
		t.Fatalf("1155 jBatch = %+v", jBatch.F1)
	}

	// PilotB buys used ArmUnit via 1078 (shopID=2) -> removed from junkPool, fresh itemID >= 10000!
	st, buyJunk := callRPCTest(t, srv, "PilotB", 1078, RequestBuyPlayerShopForParts{
		F1: pidB, F2: jl.F1, F3: jl.F2, F4: 10, F5: 20000, F6: []byte{}, F7: 0,
	})
	if st != 0 {
		t.Fatalf("1078 buy junk failed: %d", st)
	}
	var boughtJunk ACVItemData
	_ = UnmarshalProto(buyJunk, &boughtJunk)
	if boughtJunk.F1 <= armItem.F1 || string(boughtJunk.F9) != "Karasawa-MK2" || string(boughtJunk.F16) != "PilotA" {
		t.Fatalf("boughtJunk = %+v", boughtJunk)
	}
	// Junk pool is now empty.
	_, b1126After := callRPCTest(t, srv, "PilotB", 1126, RequestGetPlayerShopLineupForJunkParts{F1: pidB, F2: 2})
	var junkAfter PlayerShopLineupForPartsList
	_ = UnmarshalProto(b1126After, &junkAfter)
	if len(junkAfter.F1) != 0 {
		t.Fatalf("junk pool not drained: %+v", junkAfter.F1)
	}
}

func TestShopKeyItemsGarageAndExpansionPersistence(t *testing.T) {
	dir := t.TempDir()
	cat := testSyntheticCatalog()
	srv := newShopTestServer(t, dir, cat)

	pid := registerPilotWithAu(t, srv, "Architect", 300000)

	// 1. RPC 1082 usable decal categories preserves 0x20000 prefix.
	st, b1082 := callRPCTest(t, srv, "Architect", 1082, RequestGetPlayerShopUsableCategoryListForKeyItem{
		F1: pid, F3: []uint32{0x20000, 0x20001, 0x20009, 0x30000},
	})
	if st != 0 {
		t.Fatalf("1082 failed: %d", st)
	}
	var usable PlayerShopUsableCategoryListForKeyItem
	_ = UnmarshalProto(b1082, &usable)
	if len(usable.F1) != 2 || usable.F1[0] != 0x20000 || usable.F1[1] != 0x20001 {
		t.Fatalf("1082 usable = %#x", usable.F1)
	}

	// 2. RPC 1080 decals + buy decal (1081) + duplicate buy rejected + 1097 lists owned.
	st, b1080 := callRPCTest(t, srv, "Architect", 1080, RequestGetPlayerShopLineupForKeyItem{
		F1: pid, F2: []uint32{0x20000, 0x20001}, F3: 0, F4: 64,
	})
	if st != 0 {
		t.Fatalf("1080 decals failed: %d", st)
	}
	var kList PlayerShopLineupForKeyItemList
	_ = UnmarshalProto(b1080, &kList)
	if len(kList.F1) != 2 {
		t.Fatalf("1080 decals len = %d, want 2", len(kList.F1))
	}

	st, b1081 := callRPCTest(t, srv, "Architect", 1081, RequestBuyPlayerShopKeyItem{
		F1: pid, F2: kList.F1[0].F1, F3: kList.F1[0].F3, F4: kList.F1[0].F5,
	})
	if st != 0 {
		t.Fatalf("1081 buy decal failed: %d", st)
	}
	var boughtKI KeyItem
	_ = UnmarshalProto(b1081, &boughtKI)
	if boughtKI.F1 == 0 || boughtKI.F2 != 0x20000 || boughtKI.F3 != 15 {
		t.Fatalf("1081 boughtKI = %+v", boughtKI)
	}
	if st, _ := callRPCTest(t, srv, "Architect", 1081, RequestBuyPlayerShopKeyItem{
		F1: pid, F2: kList.F1[0].F1, F3: kList.F1[0].F3, F4: kList.F1[0].F5,
	}); st == 0 {
		t.Fatalf("duplicate keyitem purchase should fail")
	}

	// 3. Buy Workshop Theme (0x30000) & register Garage customization (1109 / 1110).
	st, bWS := callRPCTest(t, srv, "Architect", 1081, RequestBuyPlayerShopKeyItem{
		F1: pid, F2: 30000, F3: 3, F4: 100000,
	})
	if st != 0 {
		t.Fatalf("1081 buy workshop theme failed: %d", st)
	}
	var wsKI KeyItem
	_ = UnmarshalProto(bWS, &wsKI)
	if wsKI.F2 != 0x30000 || wsKI.F3 != 2 {
		t.Fatalf("wsKI = %+v", wsKI)
	}
	if st, _ := callRPCTest(t, srv, "Architect", 1109, RequestRegisterGarageCustomInfo{
		F1: pid, F2: 2, F3: 0x0000000000000015,
	}); st != 0 {
		t.Fatalf("1109 failed: %d", st)
	}

	// 4. Exp. Workshop flow: 1111 (800) -> 1080 [0x60000] -> 1112 -> 1081 -> 1111 (850)!
	_, b1111 := callRPCTest(t, srv, "Architect", 1111, RequestGetPartsInventorySize{F1: pid})
	var invSz PartsInventorySize
	_ = UnmarshalProto(b1111, &invSz)
	if invSz.F1 != defaultBonusInventorySlots {
		t.Fatalf("initial 1111 = %d, want %d", invSz.F1, defaultBonusInventorySlots)
	}
	_, bExp := callRPCTest(t, srv, "Architect", 1080, RequestGetPlayerShopLineupForKeyItem{
		F1: pid, F2: []uint32{0x60000}, F3: 0, F4: 100,
	})
	var expList PlayerShopLineupForKeyItemList
	_ = UnmarshalProto(bExp, &expList)
	if len(expList.F1) != 6 || expList.F1[0].F4 != 1 {
		t.Fatalf("1080 [0x60000] = %+v", expList.F1)
	}
	st, b1112 := callRPCTest(t, srv, "Architect", 1112, RequestGetGarageLineupInfo{
		F1: pid, F2: expList.F1[0].F1, F3: expList.F1[0].F3,
	})
	if st != 0 {
		t.Fatalf("1112 failed: %d", st)
	}
	var glInfo GarageLineupInfo
	_ = UnmarshalProto(b1112, &glInfo)
	if glInfo.F1 != 50000 || glInfo.F2 != 850 {
		t.Fatalf("1112 = %+v, want price=50000 bonus=850", glInfo)
	}
	if st, _ := callRPCTest(t, srv, "Architect", 1081, RequestBuyPlayerShopKeyItem{
		F1: pid, F2: expList.F1[0].F1, F3: expList.F1[0].F3, F4: glInfo.F1,
	}); st != 0 {
		t.Fatalf("1081 exp workshop failed: %d", st)
	}
	// RPC 1070 & 1106 smoke checks.
	if st, _ := callRPCTest(t, srv, "Architect", 1070, RequestGetTeamKeyItemList{F1: pid, F2: 0, F3: []uint32{0x50000}, F5: 0, F6: 100}); st != 0 {
		t.Fatalf("1070 failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Architect", 1106, RequestReportBadUGCForEmblem{F1: pid, F2: 42}); st != 0 {
		t.Fatalf("1106 failed: %d", st)
	}

	// 5. Restart persistence check!
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	srv2 := newShopTestServer(t, dir, cat)
	defer srv2.Close()

	_, b1111After := callRPCTest(t, srv2, "Architect", 1111, RequestGetPartsInventorySize{F1: pid})
	_ = UnmarshalProto(b1111After, &invSz)
	if invSz.F1 != 850 {
		t.Fatalf("post-restart 1111 = %d, want 850", invSz.F1)
	}
	_, b1110 := callRPCTest(t, srv2, "Architect", 1110, RequestGetGarageCustomInfo{F1: pid, F2: pid})
	var gc GarageCustomInfo
	_ = UnmarshalProto(b1110, &gc)
	if gc.F1 != 2 || gc.F2 != 0x15 {
		t.Fatalf("post-restart 1110 = %+v, want theme=2 mask=0x15", gc)
	}
	_, b1097 := callRPCTest(t, srv2, "Architect", 1097, RequestGetPlayerKeyItemList{
		F1: pid, F2: []uint32{0x20000, 0x30000}, F5: 0, F6: 100,
	})
	var ownedKI KeyItemList
	_ = UnmarshalProto(b1097, &ownedKI)
	if len(ownedKI.F1) != 2 {
		t.Fatalf("post-restart 1097 = %+v, want 2 owned key items", ownedKI.F1)
	}
	// Remaining 0x60000 tiers must start at tier 2 now!
	_, bExp2 := callRPCTest(t, srv2, "Architect", 1080, RequestGetPlayerShopLineupForKeyItem{
		F1: pid, F2: []uint32{0x60000}, F3: 0, F4: 100,
	})
	_ = UnmarshalProto(bExp2, &expList)
	if len(expList.F1) != 5 || expList.F1[0].F4 != 2 {
		t.Fatalf("post-restart 1080 [0x60000] = %+v, want 5 tiers starting at tier 2", expList.F1)
	}
	// Balance: 300000 - 5000 - 100000 - 50000 = 145000.
	_, uBody := callRPCTest(t, srv2, "Architect", 1002, GetUserInfoByPlayerID{F1: pid})
	var u UserInfo
	_ = UnmarshalProto(uBody, &u)
	if u.F11 != 145000 {
		t.Fatalf("post-restart Au = %d, want 145000", u.F11)
	}
}

func TestOfflineSyncAndTeamTrading(t *testing.T) {
	srv := newShopTestServer(t, t.TempDir(), testSyntheticCatalog())
	defer srv.Close()

	pid1 := registerPilotWithAu(t, srv, "Alpha", 150000)
	pid2 := registerPilotWithAu(t, srv, "Beta", 50000)
	pid3 := registerPilotWithAu(t, srv, "Outsider", 50000)

	// 1. Offline sync (RPC 1144): add 2 offline parts + 2 key items; re-sync same non-ArmUnit is idempotent.
	st, _ := callRPCTest(t, srv, "Alpha", 1144, RequestSyncOfflineData{
		F1: pid1,
		F2: []FixedPartsInfo{
			{F1: 0, F2: 110, F3: 0},
			{F1: 10, F2: 420, F3: 10},
		},
		F4: []SyncKeyItemInfo{
			{F1: 0x20001, F2: 153},
			{F1: 0x30000, F2: 2},
		},
	})
	if st != 0 {
		t.Fatalf("1144 failed: %d", st)
	}
	// Re-sync head part (cat 0) must not duplicate!
	_, _ = callRPCTest(t, srv, "Alpha", 1144, RequestSyncOfflineData{
		F1: pid1,
		F2: []FixedPartsInfo{{F1: 0, F2: 110, F3: 0}},
		F4: []SyncKeyItemInfo{{F1: 0x20001, F2: 153}},
	})
	_, b1033 := callRPCTest(t, srv, "Alpha", 1033, RequestGetMyItemIDList{F1: pid1, F2: 100, F3: 0})
	var sml SmallItemInfoList
	_ = UnmarshalProto(b1033, &sml)
	if len(sml.F1) != 2 {
		t.Fatalf("1144 expected 2 synced items, got %d", len(sml.F1))
	}
	headID := sml.F1[0].F1
	armID := sml.F1[1].F1

	// Delete headID via 1144.F3.
	st, _ = callRPCTest(t, srv, "Alpha", 1144, RequestSyncOfflineData{
		F1: pid1, F3: []uint64{headID},
	})
	if st != 0 {
		t.Fatalf("1144 delete failed: %d", st)
	}
	_, b1033 = callRPCTest(t, srv, "Alpha", 1033, RequestGetMyItemIDList{F1: pid1, F2: 100, F3: 0})
	_ = UnmarshalProto(b1033, &sml)
	if len(sml.F1) != 1 || sml.F1[0].F1 != armID {
		t.Fatalf("1144 delete left %+v", sml.F1)
	}

	// 2. Team trade must fail before Alpha and Beta share a team.
	if st, _ := callRPCTest(t, srv, "Alpha", 1117, RequestTeamMemberTradeMoney{F1: pid1, F2: pid2, F3: 10000}); st == 0 {
		t.Fatalf("1117 should fail when not on a team")
	}

	// Create team & add Beta.
	st, ctBody := callRPCTest(t, srv, "Alpha", 1006, CreateTeam{F1: pid1, F3: []byte("Squad"), F7: teamJoinAuto})
	if st != 0 {
		t.Fatalf("create team failed: %d", st)
	}
	var u1 UserInfo
	_ = UnmarshalProto(ctBody, &u1)
	// Beta joins Alpha's team via Free/Auto join (RPC 1040).
	if st, _ := callRPCTest(t, srv, "Beta", 1040, RequestJoinTeamForAutoType{F1: pid2, F2: u1.F3}); st != 0 {
		t.Fatalf("Beta join team failed: %d", st)
	}

	// Trade to Outsider (different team) fails.
	if st, _ := callRPCTest(t, srv, "Alpha", 1117, RequestTeamMemberTradeMoney{F1: pid1, F2: pid3, F3: 10000}); st == 0 {
		t.Fatalf("1117 to outsider should fail")
	}
	// Trade money Alpha -> Beta succeeds.
	if st, _ := callRPCTest(t, srv, "Alpha", 1117, RequestTeamMemberTradeMoney{F1: pid1, F2: pid2, F3: 25000}); st != 0 {
		t.Fatalf("1117 failed: %d", st)
	}
	_, u1b := callRPCTest(t, srv, "Alpha", 1002, GetUserInfoByPlayerID{F1: pid1})
	_, u2b := callRPCTest(t, srv, "Beta", 1002, GetUserInfoByPlayerID{F1: pid2})
	var u2 UserInfo
	_ = UnmarshalProto(u1b, &u1)
	_ = UnmarshalProto(u2b, &u2)
	if u1.F11 != 125000 || u2.F11 != 75000 {
		t.Fatalf("post-trade Au: Alpha=%d Beta=%d", u1.F11, u2.F11)
	}

	// Trade ArmUnit Alpha -> Beta succeeds.
	if st, _ := callRPCTest(t, srv, "Alpha", 1118, RequestTeamMemberTradeParts{F1: pid1, F2: pid2, F3: armID}); st != 0 {
		t.Fatalf("1118 ArmUnit trade failed: %d", st)
	}
	_, bBetaInv := callRPCTest(t, srv, "Beta", 1027, RequestGetMyItemIDList{F1: pid2, F2: 100, F3: 0})
	var betaIDs ItemIDList
	_ = UnmarshalProto(bBetaInv, &betaIDs)
	if len(betaIDs.F1) != 1 || betaIDs.F1[0] != armID {
		t.Fatalf("Beta inventory = %v, want [%d]", betaIDs.F1, armID)
	}

	// Duplicate non-ArmUnit trade returns exact detail code 38 (rpcErrTradeCannotReceive).
	_, buyA := callRPCTest(t, srv, "Alpha", 1078, RequestBuyPlayerShopForParts{F1: pid1, F2: 1, F3: 1, F4: 0, F5: 30000})
	_, _ = callRPCTest(t, srv, "Beta", 1078, RequestBuyPlayerShopForParts{F1: pid2, F2: 1, F3: 1, F4: 0, F5: 30000})
	var aHead ACVItemData
	_ = UnmarshalProto(buyA, &aHead)
	res, detail, _ := callRPCTestDetail(t, srv, "Alpha", 1118, RequestTeamMemberTradeParts{F1: pid1, F2: pid2, F3: aHead.F1})
	if res == 0 || detail != rpcErrTradeCannotReceive {
		t.Fatalf("duplicate non-ArmUnit trade got res=%d detail=%d, want detail=%d", res, detail, rpcErrTradeCannotReceive)
	}

	// Full recipient inventory returns exact detail code 37 (rpcErrTradeInventoryFull).
	srv.mu.Lock()
	betaP := srv.playersByID[pid2]
	for len(betaP.items) < betaP.maxInventorySlots() {
		betaP.items = append(betaP.items, OwnedPart{ItemID: srv.allocItemIDLocked(), Category: 10, PartsID: 420, Price: 20000})
	}
	srv.mu.Unlock()
	res, detail, _ = callRPCTestDetail(t, srv, "Alpha", 1118, RequestTeamMemberTradeParts{F1: pid1, F2: pid2, F3: aHead.F1})
	if res == 0 || detail != rpcErrTradeInventoryFull {
		t.Fatalf("full inventory trade got res=%d detail=%d, want detail=%d", res, detail, rpcErrTradeInventoryFull)
	}
}

func TestShopCatalogSecurityAndLoader(t *testing.T) {
	dir := t.TempDir()
	// 1. Missing shop_catalog.json starts cleanly with empty shop.
	srv := newShopTestServer(t, dir, nil)
	if srv.shopCatalog == nil || srv.shopCatalog.totalParts != 0 || len(srv.shopCatalog.expTiers) != 6 {
		t.Fatalf("unexpected empty catalog state: %+v", srv.shopCatalog)
	}
	srv.Close()

	// 2. Symlink catalog file rejected.
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`{"version":1,"parts":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadShopCatalogFile(linkFile); err == nil {
		t.Fatalf("expected symlink catalog to be rejected")
	}

	// 3. Invalid raw_param_b64 length rejected.
	if _, err := compileShopCatalog(&ShopCatalog{
		Version: 1,
		Parts: []ShopPartEntry{
			{ShopID: 1, LineupID: 1, Category: 10, PartsID: 420, Price: 1000, RawParamB64: base64.StdEncoding.EncodeToString([]byte{1, 2, 3})},
		},
	}); err == nil {
		t.Fatalf("expected wrong raw_param_b64 length to fail")
	}

	// 4. Reserved junk shop_id rejected.
	if _, err := compileShopCatalog(&ShopCatalog{
		Version: 1,
		Parts:   []ShopPartEntry{{ShopID: shopIDJunk, LineupID: 1, Category: 0, PartsID: 110, Price: 1000}},
	}); err == nil {
		t.Fatalf("expected reserved junk shop_id to fail")
	}
}

func TestRPC1078ClientSlotCategoriesAndRPC1144LargeKeyItemSync(t *testing.T) {
	dir := t.TempDir()
	cat := &ShopCatalog{
		Version: 1,
		Parts: []ShopPartEntry{
			{ShopID: 1, LineupID: 10, Category: 10, PartsID: 420, Price: 10000}, // ArmUnit (R=10, L=11, Hanger=15/16)
			{ShopID: 1, LineupID: 11, Category: 11, PartsID: 500, Price: 10000}, // Overed/Bay (client 12)
			{ShopID: 1, LineupID: 14, Category: 11, PartsID: 501, Price: 10000}, // Overed/Bay 2 (client 13 -> 12)
			{ShopID: 1, LineupID: 12, Category: 12, PartsID: 600, Price: 10000}, // Shoulder (client 14)
			{ShopID: 1, LineupID: 13, Category: 13, PartsID: 700, Price: 10000}, // Recon (client 9)
		},
	}
	srv := newShopTestServer(t, dir, cat)
	defer srv.Close()

	pid := registerPilotWithAu(t, srv, "ShopTester", 1000000)

	// ACV sends client slot category bytes (EBOOT 0x01D134A0) in RPC 1078.F4!
	cases := []struct {
		name         string
		lineupID     uint32
		clientF4     uint32
		wantCat      uint32
		wantSyncSlot int32
	}{
		{"RightArm(10)", 10, 10, 10, 10},
		{"LeftArm(11)", 10, 11, 10, 11},
		{"HangerR(15)", 10, 15, 10, 10},
		{"HangerL(16)", 10, 16, 10, 11},
		{"OveredBay12", 11, 12, 11, 12},
		{"OveredBay13", 14, 13, 11, 12},
		{"Shoulder(14)", 12, 14, 12, 14},
		{"Recon(9)", 13, 9, 13, 9},
	}
	wantSlotByID := make(map[uint64]int32, len(cases)+1)
	var lastArmID uint64
	for _, tc := range cases {
		st, body := callRPCTest(t, srv, "ShopTester", 1078, RequestBuyPlayerShopForParts{
			F1: pid, F2: 1, F3: tc.lineupID, F4: tc.clientF4, F5: 10000,
		})
		if st != 0 {
			t.Fatalf("1078 %s failed with status=%d", tc.name, st)
		}
		var item ACVItemData
		_ = UnmarshalProto(body, &item)
		if item.F2 != tc.wantCat {
			t.Fatalf("1078 %s returned cat=%d, want %d", tc.name, item.F2, tc.wantCat)
		}
		wantSlotByID[item.F1] = tc.wantSyncSlot
		if tc.wantCat == 10 {
			lastArmID = item.F1
		}
	}

	// Sell an Arm Unit to populate Junk Shop, then buy it back using Left Arm client category F4=11.
	if st, _ := callRPCTest(t, srv, "ShopTester", 1079, RequestSellPartsAtPlayerShop{F1: pid, F2: lastArmID}); st != 0 {
		t.Fatalf("1079 sell arm unit failed: %d", st)
	}
	delete(wantSlotByID, lastArmID)
	_, junkBody := callRPCTest(t, srv, "ShopTester", 1126, RequestGetPlayerShopLineupForJunkParts{F1: pid, F2: 1})
	var junkList PlayerShopLineupForPartsList
	_ = UnmarshalProto(junkBody, &junkList)
	if len(junkList.F1) == 0 {
		t.Fatal("expected sold arm unit in junk shop")
	}
	st, junkBuyBody := callRPCTest(t, srv, "ShopTester", 1078, RequestBuyPlayerShopForParts{
		F1: pid, F2: shopIDJunk, F3: junkList.F1[0].F2, F4: 11, F5: junkList.F1[0].F5,
	})
	if st != 0 {
		t.Fatalf("1078 junk shop buy with LeftArm F4=11 failed: %d", st)
	}
	var junkBought ACVItemData
	_ = UnmarshalProto(junkBuyBody, &junkBought)
	wantSlotByID[junkBought.F1] = 11 // Must preserve buyer's Left Arm slot (0x0B), NOT server cat 10!

	// Verify RPC 1033 returns client slot categories (0x0A/0x0B/0x09/0x0C/0x0E),
	// never raw server categories (which hid Recon/Shoulder/Overed & moved L-Arm to R-Arm).
	assertSyncedSlots := func(s *Server, label string) {
		t.Helper()
		st, b1033 := callRPCTest(t, s, "ShopTester", 1033, RequestGetMyItemIDList{F1: pid, F2: 100, F3: 0})
		if st != 0 {
			t.Fatalf("%s 1033 failed: %d", label, st)
		}
		var sml SmallItemInfoList
		_ = UnmarshalProto(b1033, &sml)
		if len(sml.F1) != len(wantSlotByID) {
			t.Fatalf("%s 1033 item count=%d, want %d", label, len(sml.F1), len(wantSlotByID))
		}
		for _, it := range sml.F1 {
			want, ok := wantSlotByID[it.F1]
			if !ok {
				t.Fatalf("%s 1033 unexpected itemID=%d", label, it.F1)
			}
			if it.F4 != want {
				t.Fatalf("%s 1033 itemID=%d got client slot F4=%d, want %d", label, it.F1, it.F4, want)
			}
		}
	}
	assertSyncedSlots(srv, "pre-restart")

	// Wrong unrelated category (e.g. buying Recon with Head=0) must still fail!
	if st, _ := callRPCTest(t, srv, "ShopTester", 1078, RequestBuyPlayerShopForParts{
		F1: pid, F2: 1, F3: 13, F4: 0, F5: 10000,
	}); st == 0 {
		t.Fatal("1078 accepted mismatched Head category for Recon lineup")
	}

	// Veteran save offline sync (RPC 1144): >512 unchunked KeyItems MUST succeed,
	// AND offline parts must preserve FixedPartsInfo.F3 client slot categories!
	keys := make([]SyncKeyItemInfo, 650)
	for i := range keys {
		keys[i] = SyncKeyItemInfo{F1: keyItemPrefixDecal | 1, F2: uint32(i + 1)}
	}
	if st, _ := callRPCTest(t, srv, "ShopTester", 1144, RequestSyncOfflineData{
		F1: pid,
		F2: []FixedPartsInfo{
			{F1: 10, F2: 910, F3: 11}, // Left Arm offline weapon
			{F1: 13, F2: 913, F3: 9},  // Offline Recon unit
			{F1: 12, F2: 912, F3: 14}, // Offline Shoulder unit
			{F1: 11, F2: 911, F3: 12}, // Offline Overed weapon
		},
		F4: keys,
	}); st != 0 {
		t.Fatalf("1144 with 650 offline key items + slot parts failed: %d", st)
	}
	// Verify persistence across server restart + legacy SlotCategory==0 fallback!
	srv.Close()
	srv2 := newShopTestServer(t, dir, cat)
	defer srv2.Close()
	// Also inject a legacy persisted OwnedPart with SlotCategory==0 for Recon (server cat 13)
	// to verify fallback translates 13 -> 0x09 (Recon) instead of 0x0D (unused L Back).
	srv2.mu.Lock()
	p2 := srv2.lookupPlayer("ShopTester")
	legacyReconID := srv2.allocItemIDLocked()
	p2.items = append(p2.items, OwnedPart{ItemID: legacyReconID, Category: 13, PartsID: 999, Price: 1000})
	srv2.mu.Unlock()

	_, b1033 := callRPCTest(t, srv2, "ShopTester", 1033, RequestGetMyItemIDList{F1: pid, F2: 100, F3: 0})
	var sml2 SmallItemInfoList
	_ = UnmarshalProto(b1033, &sml2)
	gotByID := make(map[uint64]int32, len(sml2.F1))
	gotByPartsID := make(map[uint32]int32, len(sml2.F1))
	for _, it := range sml2.F1 {
		gotByID[it.F1] = it.F4
		gotByPartsID[it.F3] = it.F4
	}
	for id, want := range wantSlotByID {
		if gotByID[id] != want {
			t.Fatalf("post-restart 1033 itemID=%d got F4=%d, want %d", id, gotByID[id], want)
		}
	}
	for pidPart, want := range map[uint32]int32{910: 11, 913: 9, 912: 14, 911: 12, 999: 9} {
		if gotByPartsID[pidPart] != want {
			t.Fatalf("post-restart 1033 partsID=%d got F4=%d, want %d", pidPart, gotByPartsID[pidPart], want)
		}
	}
}

func TestLoadStateNormalizesLegacyClientPartCategories(t *testing.T) {
	dir := t.TempDir()
	cat := &ShopCatalog{
		Version: 1,
		Parts: []ShopPartEntry{
			{ShopID: 1, LineupID: 10, Category: 10, PartsID: 420, Price: 10000},
			{ShopID: 1, LineupID: 12, Category: 12, PartsID: 600, Price: 10000},
			{ShopID: 1, LineupID: 13, Category: 13, PartsID: 700, Price: 10000},
		},
	}
	srv := newShopTestServer(t, dir, cat)
	pid := registerPilotWithAu(t, srv, "LegacyPilot", 500000)

	// Inject pre-1e7d4ae raw client slot categories (9=Recon, 14=Shoulder, 15/16=Hanger Arm)
	// directly into persisted state, then restart the server and verify auto-repair.
	srv.mu.Lock()
	p := srv.players["legacypilot"]
	p.items = []OwnedPart{
		{ItemID: 10001, Category: 9, PartsID: 700, Price: 10000},  // Recon -> 13
		{ItemID: 10002, Category: 14, PartsID: 600, Price: 10000}, // Shoulder -> 12
		{ItemID: 10003, Category: 15, PartsID: 420, Price: 10000}, // Hanger R -> 10
		{ItemID: 10004, Category: 16, PartsID: 420, Price: 10000}, // Hanger L -> 10
		{ItemID: 10005, Category: 10, PartsID: 420, Price: 10000}, // Already valid ArmUnit -> 10
	}
	srv.junkPool = []JunkListing{
		{LineupID: 1, Part: OwnedPart{ItemID: 10099, Category: 15, PartsID: 420, Price: 5000}},
	}
	srv.stateGen++
	if err := srv.persistSnapshot(srv.snapshotPersistedStateLocked(), srv.stateGen); err != nil {
		srv.mu.Unlock()
		t.Fatalf("persist legacy snapshot: %v", err)
	}
	srv.mu.Unlock()
	_ = srv.Close()

	// Reload from disk.
	srv2 := newShopTestServer(t, dir, cat)
	defer srv2.Close()

	st, body := callRPCTest(t, srv2, "LegacyPilot", 1029, RequestGetItemDataList{
		F1: []uint64{10001, 10002, 10003, 10004, 10005},
	})
	_ = pid
	if st != 0 {
		t.Fatalf("1029 after reload failed: %d", st)
	}
	var list ItemDataList
	if err := UnmarshalProto(body, &list); err != nil {
		t.Fatalf("unmarshal 1029: %v", err)
	}
	want := map[uint64]uint32{
		10001: 13,
		10002: 12,
		10003: 10,
		10004: 10,
		10005: 10,
	}
	if len(list.F1) != len(want) {
		t.Fatalf("got %d items, want %d", len(list.F1), len(want))
	}
	for _, it := range list.F1 {
		if it.F2 != want[it.F1] {
			t.Fatalf("item %d got category %d, want %d", it.F1, it.F2, want[it.F1])
		}
	}
	srv2.mu.Lock()
	if len(srv2.junkPool) != 1 || srv2.junkPool[0].Part.Category != 10 {
		srv2.mu.Unlock()
		t.Fatalf("junk pool legacy category not normalized: %+v", srv2.junkPool)
	}
	srv2.mu.Unlock()
}

func TestShopTeamLevelUnlockGatingAndTeamPointsProgression(t *testing.T) {
	dir := t.TempDir()
	cat := &ShopCatalog{
		Version: 1,
		Parts: []ShopPartEntry{
			{ShopID: 1, LineupID: 1, Category: 0, PartsID: 110, Price: 10000, UnlockTeamLevel: 0},
			{ShopID: 1, LineupID: 2, Category: 0, PartsID: 120, Price: 15000, UnlockTeamLevel: 5},
		},
		TeamLevelExp:      []uint64{0, 100, 200, 300, 400, 500, 700},
		MissionTeamPoints: map[uint32]uint32{501: 100},
	}
	srv := newShopTestServer(t, dir, cat)
	defer srv.Close()

	pid := registerPilotWithAu(t, srv, "ProgPilot", 200000)
	if st, _ := callRPCTest(t, srv, "ProgPilot", 1006, CreateTeam{
		F3: []byte("ProgTeam"), F4: []byte("PRG"), F7: teamJoinAuto,
		F14: 3, F15: 2,
	}); st != 0 {
		t.Fatalf("CreateTeam failed: %d", st)
	}

	// At Team Level 0, only UnlockTeamLevel==0 part (lineup 1) appears in RPC 1076; buying lineup 2 is rejected.
	st, b1076 := callRPCTest(t, srv, "ProgPilot", 1076, RequestGetPlayerShopLineupForParts{
		F1: pid, F2: []uint32{0}, F3: 0, F4: 64,
	})
	var list0 PlayerShopLineupForPartsList
	if st != 0 || UnmarshalProto(b1076, &list0) != nil || len(list0.F1) != 1 || list0.F1[0].F2 != 1 {
		t.Fatalf("Lv0 1076 list = %+v (st=%d), want only lineup 1", list0.F1, st)
	}
	if st, _ := callRPCTest(t, srv, "ProgPilot", 1078, RequestBuyPlayerShopForParts{
		F1: pid, F2: 1, F3: 2, F4: 0, F5: 15000,
	}); st == 0 {
		t.Fatal("Lv0 pilot bought Team Level 5 locked part")
	}

	// Run 5 missions (5 x 100 pts = 500 pts -> Team Level 5); verify BattleRewardInfo returns real team points (never player Au!)
	// and never corrupts TeamInfo.F14 (Title) or F15 (Soldier).
	var lastRes BattleNormalResult
	for run := 1; run <= 5; run++ {
		st, rb := callRPCTest(t, srv, "ProgPilot", 1089, RegisterBattleNormalResult{
			F1: pid,
			F2: BattleNormalInfo{
				F1: 1, F2: uint32(run), F3: 1, F5: 501, F6: 5000,
			},
		})
		if st != 0 {
			t.Fatalf("run %d RPC 1089 failed: %d", run, st)
		}
		if err := UnmarshalProto(rb, &lastRes); err != nil || len(lastRes.F1) != 1 {
			t.Fatalf("run %d decode 1089: err=%v len=%d", run, err, len(lastRes.F1))
		}
		rew := lastRes.F1[0]
		if rew.F10 != 100 || rew.F11 != uint64(run*100) || rew.F14 != uint32(run) {
			t.Fatalf("run %d BattleRewardInfo team fields = F10=%d F11=%d F14=%d, want 100/%d/%d",
				run, rew.F10, rew.F11, rew.F14, run*100, run)
		}
	}

	st, tb := callRPCTest(t, srv, "ProgPilot", 1005, GetTeamInfo{F1: 1})
	var ti TeamInfo
	if st != 0 || UnmarshalProto(tb, &ti) != nil {
		t.Fatalf("GetTeamInfo failed: st=%d", st)
	}
	if ti.F14 != 3 || ti.F15 != 2 || ti.F21 != 500 || ti.F22 != 5 || ti.F31 != 500 || ti.F32 != 700 {
		t.Fatalf("post-progression TeamInfo = F14=%d F15=%d F21=%d F22=%d F31=%d F32=%d, want 3/2/500/5/500/700",
			ti.F14, ti.F15, ti.F21, ti.F22, ti.F31, ti.F32)
	}

	// At Team Level 5, both parts appear in 1076 and lineup 2 can now be purchased!
	st, b1076Lv5 := callRPCTest(t, srv, "ProgPilot", 1076, RequestGetPlayerShopLineupForParts{
		F1: pid, F2: []uint32{0}, F3: 0, F4: 64,
	})
	var list5 PlayerShopLineupForPartsList
	if st != 0 || UnmarshalProto(b1076Lv5, &list5) != nil || len(list5.F1) != 2 {
		t.Fatalf("Lv5 1076 list = %+v (st=%d), want 2 parts", list5.F1, st)
	}
	if st, _ := callRPCTest(t, srv, "ProgPilot", 1078, RequestBuyPlayerShopForParts{
		F1: pid, F2: 1, F3: 2, F4: 0, F5: 15000,
	}); st != 0 {
		t.Fatalf("Lv5 pilot buy locked part failed: %d", st)
	}
}

func TestBulletItemAndExplodeDataAllTypesRoundTrip(t *testing.T) {
	putF32 := func(b []byte, off int, v float32) {
		binary.BigEndian.PutUint32(b[off:off+4], math.Float32bits(v))
	}

	// Verify all 11 BulletParam types (F10=1..11) marshal & unmarshal losslessly
	// with exact binary-verified field mappings and repeated slice lengths.
	for btype := uint32(1); btype <= 11; btype++ {
		sz := expectedBulletRecordSize(btype)
		if sz == 0 {
			t.Fatalf("bullet_type %d returned size 0", btype)
		}
		raw := make([]byte, sz)
		binary.BigEndian.PutUint32(raw[0:4], btype)
		raw[4], raw[5], raw[6], raw[7] = 11, 22, 33, 44
		putF32(raw, 0x08, 12.5)
		putF32(raw, 0x0C, 3.25)

		switch btype {
		case 1: // Rigid
			putF32(raw, 0x2C, 99.5)
			binary.BigEndian.PutUint16(raw[0x30:0x32], 1234)
			binary.BigEndian.PutUint16(raw[0x32:0x34], 5678)
			putF32(raw, 0x34, 0.75)
		case 2: // Energy
			binary.BigEndian.PutUint32(raw[0x28:0x2C], ^uint32(4)) // -5
			binary.BigEndian.PutUint16(raw[0x2C:0x2E], 42)
			binary.BigEndian.PutUint16(raw[0x2E:0x30], 84)
			putF32(raw, 0x30, 1.5)
		case 3: // Missile
			raw[0x22], raw[0x23] = 7, 8
			raw[0x42], raw[0x43] = 9, 10
			binary.BigEndian.PutUint16(raw[0x5E:0x60], 0xFFFE) // -2
			raw[0x7A], raw[0x7B] = 11, 12
			putF32(raw, 0x88, 180.0)
			putF32(raw, 0x8C, 2.5)
			for i := 0; i < 12; i++ {
				raw[0x90+i] = byte(100 + i)
			}
		case 4: // Explosion
			raw[0x3C], raw[0x3D] = 5, 6
			for i := 0; i < 18; i++ {
				raw[0x3E+i] = byte(i + 1)
			}
		case 5: // Blade
			raw[0x20] = 3
			raw[0x21], raw[0x22], raw[0x23] = 1, 2, 3
			putF32(raw, 0x24, 2.25)
		case 6: // LaunchEnemy
			copy(raw[0x20:0x30], "sg-gat1")
			copy(raw[0x30:0x40], "e8000")
			// Leave +0x40..+0x60 empty to verify non-nil empty bytes emission (IsInit 0x3FFF).
		case 7: // ECM
			binary.BigEndian.PutUint16(raw[0x20:0x22], 0xFFFF) // -1
			binary.BigEndian.PutUint16(raw[0x22:0x24], 300)
			putF32(raw, 0x24, 45.0)
		case 8: // Decoy
			binary.BigEndian.PutUint16(raw[0x20:0x22], 120)
			binary.BigEndian.PutUint16(raw[0x22:0x24], 0xFFFB) // -5
			putF32(raw, 0x24, 15.0)
			for i := 0; i < 8; i++ {
				raw[0x28+i] = byte(20 + i)
			}
			putF32(raw, 0x30, 6.5)
			putF32(raw, 0x34, 7.5)
		case 9: // Glue
			binary.BigEndian.PutUint32(raw[0x20:0x24], 77)
			raw[0x3E], raw[0x3F] = 13, 14
			binary.BigEndian.PutUint32(raw[0x40:0x44], 88)
			raw[0x44], raw[0x45] = 4, 5
			binary.BigEndian.PutUint16(raw[0x46:0x48], 99)
		case 10: // StatusError
			binary.BigEndian.PutUint16(raw[0x20:0x22], 10)
			binary.BigEndian.PutUint16(raw[0x28:0x2A], 0xFFF0) // -16
			raw[0x36] = 9
			for i := 0; i < 29; i++ {
				raw[0x37+i] = byte(i)
			}
		case 11: // Recon
			for i := 0; i < 16; i++ {
				raw[0x10+i] = byte(i + 1)
				raw[0x34+i] = byte(50 + i)
			}
			binary.BigEndian.PutUint16(raw[0x2C:0x2E], 0xFFFC) // -4
		}

		bul, gotType := buildBulletItem(raw)
		if bul == nil || gotType != btype {
			t.Fatalf("type %d: buildBulletItem = (%v, %d)", btype, bul, gotType)
		}
		wire, err := MarshalProto(bul)
		if err != nil {
			t.Fatalf("type %d: MarshalProto: %v", btype, err)
		}
		var rt BulletItem
		if err := UnmarshalProto(wire, &rt); err != nil {
			t.Fatalf("type %d: UnmarshalProto: %v", btype, err)
		}
		switch btype {
		case 1:
			if rt.F8 == nil || rt.F8.F1 != 1 || rt.F8.F6 != 12.5 || rt.F8.F16 != 1234 || rt.F8.F17 != 5678 || rt.F8.F18 != 0.75 {
				t.Fatalf("type 1 mismatch: %+v", rt.F8)
			}
		case 2:
			if rt.F2 == nil || rt.F2.F1 != 2 || rt.F2.F14 != -5 || rt.F2.F15 != 42 || rt.F2.F17 != 1.5 {
				t.Fatalf("type 2 mismatch: %+v", rt.F2)
			}
		case 3:
			if rt.F5 == nil || rt.F5.F1 != 3 || len(rt.F5.F14) != 2 || len(rt.F5.F24) != 2 || len(rt.F5.F47) != 2 || len(rt.F5.F56) != 12 || rt.F5.F33 != -2 || rt.F5.F54 != 180.0 || rt.F5.F56[11] != 111 {
				t.Fatalf("type 3 mismatch: %+v", rt.F5)
			}
		case 4:
			if rt.F7 == nil || rt.F7.F1 != 4 || rt.F7.F19 != 5 || len(rt.F7.F21) != 18 || rt.F7.F21[17] != 18 {
				t.Fatalf("type 4 mismatch: %+v", rt.F7)
			}
		case 5:
			if rt.F4 == nil || rt.F4.F1 != 5 || rt.F4.F6 != 12.5 || rt.F4.F12 != 3 || len(rt.F4.F13) != 3 || rt.F4.F14 != 2.25 {
				t.Fatalf("type 5 mismatch: %+v", rt.F4)
			}
		case 6:
			if rt.F9 == nil || rt.F9.F1 != 6 || string(rt.F9.F12) != "sg-gat1" || string(rt.F9.F13) != "e8000" || rt.F9.F14 == nil || len(rt.F9.F14) != 0 {
				t.Fatalf("type 6 mismatch: %+v", rt.F9)
			}
		case 7:
			if rt.F1 == nil || rt.F1.F1 != 7 || rt.F1.F12 != -1 || rt.F1.F13 != 300 || rt.F1.F14 != 45.0 {
				t.Fatalf("type 7 mismatch: %+v", rt.F1)
			}
		case 8:
			if rt.F3 == nil || rt.F3.F1 != 8 || rt.F3.F13 != -5 || len(rt.F3.F15) != 8 || rt.F3.F16 != 6.5 || rt.F3.F17 != 7.5 {
				t.Fatalf("type 8 mismatch: %+v", rt.F3)
			}
		case 9:
			if rt.F6 == nil || rt.F6.F1 != 9 || rt.F6.F12 != 77 || len(rt.F6.F20) != 2 || rt.F6.F21 != 88 || rt.F6.F24 != 99 {
				t.Fatalf("type 9 mismatch: %+v", rt.F6)
			}
		case 10:
			if rt.F12 == nil || rt.F12.F1 != 10 || rt.F12.F15 != -16 || rt.F12.F22 != 9 || len(rt.F12.F23) != 29 || rt.F12.F23[28] != 28 {
				t.Fatalf("type 10 mismatch: %+v", rt.F12)
			}
		case 11:
			if rt.F13 == nil || rt.F13.F1 != 11 || len(rt.F13.F8) != 16 || rt.F13.F12 != -4 || len(rt.F13.F16) != 16 || rt.F13.F16[15] != 65 {
				t.Fatalf("type 11 mismatch: %+v", rt.F13)
			}
		}
	}

	// Verify ExplodeData.F10 (BulletAriseST, 36B) wire round-trip.
	eraw := make([]byte, expectedExplodeRecordSize)
	binary.BigEndian.PutUint32(eraw[0x00:0x04], 4001)
	binary.BigEndian.PutUint32(eraw[0x04:0x08], ^uint32(0)) // -1
	binary.BigEndian.PutUint32(eraw[0x08:0x0C], 25)
	binary.BigEndian.PutUint32(eraw[0x0C:0x10], 50)
	eraw[0x10], eraw[0x11], eraw[0x12], eraw[0x13] = 1, 2, 3, 4
	putF32(eraw, 0x14, 15.0)
	putF32(eraw, 0x18, 30.0)
	putF32(eraw, 0x1C, 0.5)
	putF32(eraw, 0x20, 1.25)

	exp := buildExplodeData(eraw)
	if exp == nil || exp.F10 == nil {
		t.Fatal("buildExplodeData returned nil")
	}
	ewire, err := MarshalProto(exp)
	if err != nil {
		t.Fatalf("MarshalProto(ExplodeData): %v", err)
	}
	var ert ExplodeData
	if err := UnmarshalProto(ewire, &ert); err != nil {
		t.Fatalf("UnmarshalProto(ExplodeData): %v", err)
	}
	if ert.F10 == nil || ert.F10.F1 != 4001 || ert.F10.F2 != -1 || ert.F10.F5 != 1 || ert.F10.F9 != 15.0 || ert.F10.F10 != 30.0 || ert.F10.F12 != 1.25 {
		t.Fatalf("ExplodeData round-trip mismatch: %+v", ert.F10)
	}
}

func TestShopCatalogBulletAndExplodeValidation(t *testing.T) {
	badCases := []struct {
		name string
		cat  *ShopCatalog
	}{
		{
			name: "invalid bullet base64",
			cat:  &ShopCatalog{Version: 1, Bullets: map[uint32]string{10060: "%%%bad%%%"}},
		},
		{
			name: "truncated bullet",
			cat:  &ShopCatalog{Version: 1, Bullets: map[uint32]string{10060: base64.StdEncoding.EncodeToString([]byte{0, 5})}},
		},
		{
			name: "unsupported bullet_type 0",
			cat:  &ShopCatalog{Version: 1, Bullets: map[uint32]string{10060: base64.StdEncoding.EncodeToString(make([]byte, 40))}},
		},
		{
			name: "wrong bullet stride for blade",
			cat: func() *ShopCatalog {
				b := make([]byte, 56) // blade must be 40B
				binary.BigEndian.PutUint32(b[0:4], 5)
				return &ShopCatalog{Version: 1, Bullets: map[uint32]string{10060: base64.StdEncoding.EncodeToString(b)}}
			}(),
		},
		{
			name: "wrong explode stride",
			cat:  &ShopCatalog{Version: 1, Explodes: map[uint32]string{60110: base64.StdEncoding.EncodeToString(make([]byte, 32))}},
		},
	}
	for _, tc := range badCases {
		if _, err := compileShopCatalog(tc.cat); err == nil {
			t.Fatalf("%s: expected compileShopCatalog error, got nil", tc.name)
		}
	}
}

func TestShopRPCsPopulateBulletItemAndExplodeData(t *testing.T) {
	dir := t.TempDir()
	putF32 := func(b []byte, off int, v float32) {
		binary.BigEndian.PutUint32(b[off:off+4], math.Float32bits(v))
	}

	// Cat 10 Laser Blade (KO-4T5, pid=330, bul_id=10060, exp_id=0, growable)
	bladePartRaw := make([]byte, 416)
	binary.BigEndian.PutUint16(bladePartRaw[0x00:0x02], 330)
	binary.BigEndian.PutUint16(bladePartRaw[0x02:0x04], 330)
	binary.BigEndian.PutUint32(bladePartRaw[0x04:0x08], 25000)
	bladePartRaw[0x0C] = 10
	bladePartRaw[0x0D] = 1 // growable
	binary.BigEndian.PutUint32(bladePartRaw[0x134+0x08:0x134+0x0C], 10060)
	putF32(bladePartRaw, 0x134+0x58, 3500.0) // base attack power

	// Cat 12 Shoulder Missile (pid=110, bul_id=50110, exp_id=60110)
	shoulderRaw := make([]byte, 452)
	binary.BigEndian.PutUint16(shoulderRaw[0x00:0x02], 110)
	binary.BigEndian.PutUint16(shoulderRaw[0x02:0x04], 110)
	binary.BigEndian.PutUint32(shoulderRaw[0x04:0x08], 30000)
	shoulderRaw[0x0C] = 12
	binary.BigEndian.PutUint32(shoulderRaw[0x15C+0x08:0x15C+0x0C], 50110)
	binary.BigEndian.PutUint32(shoulderRaw[0x15C+0x10:0x15C+0x14], 60110)

	// Cat 0 Head (non-weapon)
	headRaw := make([]byte, 324)
	binary.BigEndian.PutUint16(headRaw[0x00:0x02], 100)
	binary.BigEndian.PutUint16(headRaw[0x02:0x04], 100)
	binary.BigEndian.PutUint32(headRaw[0x04:0x08], 10000)

	// BulletBlade row (40B, type=5, len=12.0, width=2.0)
	bladeBulRaw := make([]byte, 40)
	binary.BigEndian.PutUint32(bladeBulRaw[0x00:0x04], 5)
	putF32(bladeBulRaw, 0x08, 12.0)
	putF32(bladeBulRaw, 0x24, 2.0)

	// BulletMissile row (156B, type=3, speed=140.0)
	misBulRaw := make([]byte, 156)
	binary.BigEndian.PutUint32(misBulRaw[0x00:0x04], 3)
	putF32(misBulRaw, 0x08, 140.0)

	// BulletArise row (36B, r1=18.0, r2=36.0)
	expRaw := make([]byte, 36)
	binary.BigEndian.PutUint32(expRaw[0x00:0x04], 4000)
	putF32(expRaw, 0x14, 18.0)
	putF32(expRaw, 0x18, 36.0)

	cat := &ShopCatalog{
		Version: 1,
		Parts: []ShopPartEntry{
			{ShopID: 1, LineupID: 1, Category: 10, PartsID: 330, Price: 25000, RawParamB64: base64.StdEncoding.EncodeToString(bladePartRaw)},
			{ShopID: 1, LineupID: 2, Category: 12, PartsID: 110, Price: 30000, RawParamB64: base64.StdEncoding.EncodeToString(shoulderRaw)},
			{ShopID: 1, LineupID: 3, Category: 0, PartsID: 100, Price: 10000, RawParamB64: base64.StdEncoding.EncodeToString(headRaw)},
		},
		Bullets: map[uint32]string{
			10060: base64.StdEncoding.EncodeToString(bladeBulRaw),
			50110: base64.StdEncoding.EncodeToString(misBulRaw),
		},
		Explodes: map[uint32]string{
			60110: base64.StdEncoding.EncodeToString(expRaw),
		},
	}

	srv := newShopTestServer(t, dir, cat)
	defer srv.Close()
	pid := registerPilotWithAu(t, srv, "BladePilot", 200000)

	// 1. RPC 1077 (single shop item) returns real F6 + F10=5 for laser blade, F6 + F7 + F10=3 for shoulder, nil/0 for head.
	st, b1077 := callRPCTest(t, srv, "BladePilot", 1077, RequestGetPlayerShopForPartsData{F1: pid, F2: 1, F3: 1})
	var s1077 PlayerShopForPartsLineupData
	if st != 0 || UnmarshalProto(b1077, &s1077) != nil {
		t.Fatalf("1077 blade failed: st=%d", st)
	}
	if s1077.F10 != 5 || s1077.F6 == nil || s1077.F6.F4 == nil || s1077.F6.F4.F6 != 12.0 || s1077.F6.F4.F14 != 2.0 || s1077.F7 != nil {
		t.Fatalf("1077 blade F6/F7/F10 wrong: F10=%d F6=%+v F7=%+v", s1077.F10, s1077.F6, s1077.F7)
	}

	// 2. RPC 1154 (batch shop items) covers all 3 items cleanly.
	st, b1154 := callRPCTest(t, srv, "BladePilot", 1154, RequestGetPlayerShopForPartsDataList{
		F1: pid,
		F2: []PlayerShopLineupData{{F1: 1, F2: 1}, {F1: 1, F2: 2}, {F1: 1, F2: 3}},
	})
	var s1154 PlayerShopItemDataList
	if st != 0 || UnmarshalProto(b1154, &s1154) != nil || len(s1154.F1) != 3 {
		t.Fatalf("1154 batch failed: st=%d len=%d", st, len(s1154.F1))
	}
	shItem := s1154.F1[1].F3
	if shItem.F10 != 3 || shItem.F6 == nil || shItem.F6.F5 == nil || shItem.F6.F5.F6 != 140.0 ||
		shItem.F7 == nil || shItem.F7.F10 == nil || shItem.F7.F10.F9 != 18.0 || shItem.F7.F10.F10 != 36.0 {
		t.Fatalf("1154 shoulder F6/F7/F10 wrong: F10=%d F6=%+v F7=%+v", shItem.F10, shItem.F6, shItem.F7)
	}
	hdItem := s1154.F1[2].F3
	if hdItem.F10 != 0 || hdItem.F6 != nil || hdItem.F7 != nil {
		t.Fatalf("1154 head unexpectedly has bullet/explode: F10=%d F6=%v F7=%v", hdItem.F10, hdItem.F6, hdItem.F7)
	}

	// 3. RPC 1078 (buy laser blade with Power tuning) -> ACVItemData carries F6 + F10=5.
	st, b1078 := callRPCTest(t, srv, "BladePilot", 1078, RequestBuyPlayerShopForParts{
		F1: pid, F2: 1, F3: 1, F4: 10, F5: 25000, F6: []byte("KO-4T5"), F7: 2,
	})
	var bought ACVItemData
	if st != 0 || UnmarshalProto(b1078, &bought) != nil {
		t.Fatalf("1078 buy blade failed: st=%d", st)
	}
	if bought.F10 != 5 || bought.F6 == nil || bought.F6.F4 == nil || bought.F6.F4.F6 != 12.0 || bought.F6.F4.F14 != 2.0 {
		t.Fatalf("1078 bought blade missing BulletBladeST: F10=%d F6=%+v", bought.F10, bought.F6)
	}

	// 4. Grow the blade 1/9 via RPC 1089 and verify RPC 1029 still returns intact F6 + F10=5 alongside grown F5!
	if st, _ := callRPCTest(t, srv, "BladePilot", 1089, RegisterBattleNormalResult{
		F1: pid,
		F2: BattleNormalInfo{F1: 1, F2: 1, F3: 1, F5: 501, F6: 1000, F12: []uint64{bought.F1}},
	}); st != 0 {
		t.Fatalf("1089 grow blade failed: st=%d", st)
	}
	st, b1029 := callRPCTest(t, srv, "BladePilot", 1029, RequestGetItemDataList{F1: []uint64{bought.F1}})
	var l1029 ItemDataList
	if st != 0 || UnmarshalProto(b1029, &l1029) != nil || len(l1029.F1) != 1 {
		t.Fatalf("1029 grown blade failed: st=%d len=%d", st, len(l1029.F1))
	}
	grown := l1029.F1[0]
	if grown.F18 != 1 || grown.F10 != 5 || grown.F6 == nil || grown.F6.F4 == nil || grown.F6.F4.F6 != 12.0 || grown.F6.F4.F14 != 2.0 {
		t.Fatalf("1029 grown blade lost BulletBladeST: curGrow=%d F10=%d F6=%+v", grown.F18, grown.F10, grown.F6)
	}

	// 5. Sell the grown blade into the Junk Shop (1079) and verify RPC 1127 & 1155 also carry F6 + F10=5!
	if st, _ := callRPCTest(t, srv, "BladePilot", 1079, RequestSellPartsAtPlayerShop{F1: pid, F2: bought.F1}); st != 0 {
		t.Fatalf("1079 sell blade failed: st=%d", st)
	}
	st, b1127 := callRPCTest(t, srv, "BladePilot", 1127, RequestGetPlayerShopForPartsData{F1: pid, F2: shopIDJunk, F3: 1})
	var j1127 ACVItemData
	if st != 0 || UnmarshalProto(b1127, &j1127) != nil || j1127.F10 != 5 || j1127.F6 == nil || j1127.F6.F4 == nil {
		t.Fatalf("1127 junk blade missing F6: st=%d F10=%d F6=%+v", st, j1127.F10, j1127.F6)
	}
	st, b1155 := callRPCTest(t, srv, "BladePilot", 1155, RequestGetPlayerShopForPartsDataList{
		F1: pid, F2: []PlayerShopLineupData{{F1: shopIDJunk, F2: 1}},
	})
	var j1155 PlayerShopForJunkPartsDataList
	if st != 0 || UnmarshalProto(b1155, &j1155) != nil || len(j1155.F1) != 1 || j1155.F1[0].F3.F10 != 5 || j1155.F1[0].F3.F6 == nil || j1155.F1[0].F3.F6.F4 == nil {
		t.Fatalf("1155 junk batch blade missing F6: st=%d len=%d", st, len(j1155.F1))
	}
}
