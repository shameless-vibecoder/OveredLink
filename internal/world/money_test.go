// SPDX-License-Identifier: MIT
package world

import (
	"encoding/binary"
	"testing"
)

func TestLegacyUserInfoF11MigrationOnLoad(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := openWorldStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate pre-fix v.overed.link state.json where money was stored in p.Money
	// while p.Info.F11 stayed 0 (causing RPC 1002 to wipe local GPROG+0x074F0 to 0).
	// Also include a second player whose money was only in Info.F11.
	legacy := persistedState{
		Version:    stateFileVersion,
		WorldEpoch: "legacy-money-epoch",
		NextPlayer: 2,
		NextTeam:   0,
		Players: map[string]persistedPlayer{
			"gilgamesh": {
				Info:  UserInfo{F1: 1, F2: []byte("Gilgamesh"), F4: []byte("Gilgamesh"), F11: 0},
				Money: 100000,
			},
			"enkidu": {
				Info:  UserInfo{F1: 2, F2: []byte("Enkidu"), F4: []byte("Enkidu"), F11: 42000},
				Money: 0,
			},
		},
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

	callOK := func(identity string, id uint32, req any) []byte {
		t.Helper()
		st, body := callRPCTest(t, srv, identity, id, req)
		if st != 0 {
			t.Fatalf("RPC %d for %s failed: status=%#x", id, identity, st)
		}
		return body
	}

	// RPC 1001, 1002, 1023, 1024 must all return F11 == p.money immediately on load.
	var u1, u2 UserInfo
	if err := UnmarshalProto(callOK("Gilgamesh", 1001, GetUserInfo{F1: []byte("Gilgamesh")}), &u1); err != nil {
		t.Fatal(err)
	}
	if u1.F11 != 100000 {
		t.Fatalf("RPC 1001 Gilgamesh F11 = %d, want 100000", u1.F11)
	}
	if err := UnmarshalProto(callOK("Gilgamesh", 1002, GetUserInfoByPlayerID{F1: 1}), &u1); err != nil {
		t.Fatal(err)
	}
	if u1.F11 != 100000 {
		t.Fatalf("RPC 1002 Gilgamesh F11 = %d, want 100000", u1.F11)
	}
	if err := UnmarshalProto(callOK("Enkidu", 1002, GetUserInfoByPlayerID{F1: 2}), &u2); err != nil {
		t.Fatal(err)
	}
	if u2.F11 != 42000 {
		t.Fatalf("RPC 1002 Enkidu F11 = %d, want 42000", u2.F11)
	}

	var listByName, listByID UserInfoList
	if err := UnmarshalProto(callOK("Gilgamesh", 1023, GetUserInfoList{F1: [][]byte{[]byte("Gilgamesh"), []byte("Enkidu")}}), &listByName); err != nil {
		t.Fatal(err)
	}
	if len(listByName.F1) != 2 || listByName.F1[0].F11 != 100000 || listByName.F1[1].F11 != 42000 {
		t.Fatalf("RPC 1023 F11 mismatch: %+v", listByName.F1)
	}
	if err := UnmarshalProto(callOK("Gilgamesh", 1024, GetUserInfoListByPlayerID{F1: []uint32{1, 2}}), &listByID); err != nil {
		t.Fatal(err)
	}
	if len(listByID.F1) != 2 || listByID.F1[0].F11 != 100000 || listByID.F1[1].F11 != 42000 {
		t.Fatalf("RPC 1024 F11 mismatch: %+v", listByID.F1)
	}

	// Mutating UserInfo RPCs (1004 ModifyUserInfo, 1006 CreateTeam) must also preserve F11.
	var mod UserInfo
	if err := UnmarshalProto(callOK("Gilgamesh", 1004, ModifyUserInfo{F1: 1, F2: []byte("Gilgamesh"), F3: []byte("Hello")}), &mod); err != nil {
		t.Fatal(err)
	}
	if mod.F11 != 100000 {
		t.Fatalf("RPC 1004 F11 = %d, want 100000", mod.F11)
	}
	var createdTeam UserInfo
	if err := UnmarshalProto(callOK("Gilgamesh", 1006, CreateTeam{F3: []byte("Uruk"), F4: []byte("URK")}), &createdTeam); err != nil {
		t.Fatal(err)
	}
	if createdTeam.F11 != 100000 {
		t.Fatalf("RPC 1006 F11 = %d, want 100000", createdTeam.F11)
	}
}

func TestSyncMoneyFlowsAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	newSrv := func() *Server {
		t.Helper()
		s, err := New(Config{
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
		return s
	}

	srv := newSrv()
	syncMoney := func(s *Server, id string, q RequestSyncMoney) uint64 {
		t.Helper()
		st, body := callRPCTest(t, s, id, 1145, q)
		if st != 0 {
			t.Fatalf("RPC 1145 for %s failed: status=%#x", id, st)
		}
		var res SyncMoneyResult
		if err := UnmarshalProto(body, &res); err != nil {
			t.Fatal(err)
		}
		return res.F1
	}
	getF11 := func(s *Server, id string, pid uint32) uint64 {
		t.Helper()
		st, body := callRPCTest(t, s, id, 1002, GetUserInfoByPlayerID{F1: pid})
		if st != 0 {
			t.Fatalf("RPC 1002 failed: %#x", st)
		}
		var ui UserInfo
		if err := UnmarshalProto(body, &ui); err != nil {
			t.Fatal(err)
		}
		return ui.F11
	}

	// 1. Brand-new player migrating offline save (185,000 Au offline, 100,000 default online).
	st, regBody := callRPCTest(t, srv, "NewPilot", 1073, RequestRegisterPlayer{F2: []byte("NewPilot")})
	if st != 0 {
		t.Fatalf("RPC 1073 failed: %#x", st)
	}
	var reg UserInfo
	if err := UnmarshalProto(regBody, &reg); err != nil {
		t.Fatal(err)
	}
	if got := syncMoney(srv, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1001, F3: 185000, F4: 100000}); got != 185000 {
		t.Fatalf("first sync = %d, want 185000", got)
	}
	if f11 := getF11(srv, "NewPilot", reg.F1); f11 != 185000 {
		t.Fatalf("UserInfo.F11 after first sync = %d, want 185000", f11)
	}

	// 2. Retrying same timestamp F2=1001 must be strictly idempotent (no doubling).
	if got := syncMoney(srv, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1001, F3: 185000, F4: 100000}); got != 185000 {
		t.Fatalf("idempotent retry = %d, want 185000", got)
	}

	// 3. Returning after earning +50,000 Au offline (F3=235000, F4=185000).
	if got := syncMoney(srv, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1002, F3: 235000, F4: 185000}); got != 235000 {
		t.Fatalf("offline earn delta = %d, want 235000", got)
	}

	// 4. Returning after spending -85,000 Au in Offline Shop (F3=150000, F4=235000).
	if got := syncMoney(srv, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1003, F3: 150000, F4: 235000}); got != 150000 {
		t.Fatalf("offline spend delta = %d, want 150000", got)
	}

	// 5. Second console / older save with no offline delta (F3 == F4 == 100000) preserves 150,000 Au.
	if got := syncMoney(srv, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1004, F3: 100000, F4: 100000}); got != 150000 {
		t.Fatalf("zero-delta older save = %d, want 150000", got)
	}

	// 6. Spending all remaining Au offline (F3=0, F4=150000) zeroes cleanly without underflow.
	if got := syncMoney(srv, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1005, F3: 0, F4: 150000}); got != 0 {
		t.Fatalf("spend-to-zero = %d, want 0", got)
	}

	// 7. Clamping above maxPlayerMoney (999,999,999).
	if got := syncMoney(srv, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1006, F3: 5_000_000_000, F4: 0}); got != maxPlayerMoney {
		t.Fatalf("clamped money = %d, want %d", got, maxPlayerMoney)
	}

	// 8. Cross-player F1 spoof rejected.
	if st, _ := callRPCTest(t, srv, "NewPilot", 1145, RequestSyncMoney{F1: reg.F1 + 99, F2: 1007, F3: 100, F4: 0}); st == 0 {
		t.Fatal("expected cross-player F1 spoof on RPC 1145 to fail")
	}

	// 9. Restart server and verify persisted LastMoneySyncTS stays idempotent!
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	srv2 := newSrv()
	defer srv2.Close()
	if got := syncMoney(srv2, "NewPilot", RequestSyncMoney{F1: reg.F1, F2: 1006, F3: 1, F4: 500000}); got != maxPlayerMoney {
		t.Fatalf("post-restart idempotent ts replay mutated money: got %d, want %d", got, maxPlayerMoney)
	}
	if f11 := getF11(srv2, "NewPilot", reg.F1); f11 != maxPlayerMoney {
		t.Fatalf("post-restart UserInfo.F11 = %d, want %d", f11, maxPlayerMoney)
	}
}

func TestLegacyRecoverySyncMoneyNoDoubleNoShrink(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := openWorldStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-fix player: server had 100000, info.F11 was 0, moneySynced was false,
	// so client's GPROG+0x074F0 was wiped to 0 while GPROG+0x27768 still had 100000.
	if err := st.saveState(persistedState{
		Version:    stateFileVersion,
		WorldEpoch: "legacy-recovery",
		NextPlayer: 2,
		Players: map[string]persistedPlayer{
			"pilot1": {Info: UserInfo{F1: 1, F2: []byte("Pilot1"), F4: []byte("Pilot1")}, Money: 100000},
			"pilot2": {Info: UserInfo{F1: 2, F2: []byte("Pilot2"), F4: []byte("Pilot2")}, Money: 100000},
		},
	}); err != nil {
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

	// Pilot1 sends F3=100000, F4=0 (wiped online slot): must stay 100000 (not double to 200000!).
	status, body := callRPCTest(t, srv, "Pilot1", 1145, RequestSyncMoney{F1: 1, F2: 500, F3: 100000, F4: 0})
	if status != 0 {
		t.Fatalf("Pilot1 1145 status=%#x", status)
	}
	var res1 SyncMoneyResult
	if err := UnmarshalProto(body, &res1); err != nil {
		t.Fatal(err)
	}
	if res1.F1 != 100000 {
		t.Fatalf("Pilot1 recovery = %d, want 100000 (no doubling)", res1.F1)
	}

	// Pilot2 earned +50000 offline before reconnect (F3=150000, F4=0): adopts higher 150000 cleanly!
	status, body = callRPCTest(t, srv, "Pilot2", 1145, RequestSyncMoney{F1: 2, F2: 600, F3: 150000, F4: 0})
	if status != 0 {
		t.Fatalf("Pilot2 1145 status=%#x", status)
	}
	var res2 SyncMoneyResult
	if err := UnmarshalProto(body, &res2); err != nil {
		t.Fatal(err)
	}
	if res2.F1 != 150000 {
		t.Fatalf("Pilot2 higher offline recovery = %d, want 150000", res2.F1)
	}
}

func TestBattleNormalPayoutAccountingAndSecurity(t *testing.T) {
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

	callOK := func(id string, rpc uint32, req any) []byte {
		t.Helper()
		st, body := callRPCTest(t, srv, id, rpc, req)
		if st != 0 {
			t.Fatalf("RPC %d for %s failed: %#x", rpc, id, st)
		}
		return body
	}

	var uHost, uGuest UserInfo
	_ = UnmarshalProto(callOK("Host", 1006, CreateTeam{F3: []byte("Alpha"), F4: []byte("ALP")}), &uHost)
	_ = UnmarshalProto(callOK("Guest", 1003, CreateUserInfo{}), &uGuest)
	callOK("Host", 1145, RequestSyncMoney{F1: uHost.F1, F2: 1, F3: 100000, F4: 0})
	callOK("Guest", 1145, RequestSyncMoney{F1: uGuest.F1, F2: 1, F3: 50000, F4: 0})

	// 1. Solo clear with real mission reward F6=60000, repair=3500, ammo=6500 -> +50000 net -> 150000 Au;
	// BattleRewardInfo.F11/F13 carry Team Cumulative Points (500 for Story Mission 0 -> Lv 2), NOT player Au!
	var res BattleNormalResult
	_ = UnmarshalProto(callOK("Host", 1089, RegisterBattleNormalResult{
		F1: uHost.F1,
		F2: BattleNormalInfo{
			F1: 1, F2: 1, F3: 1, F6: 60000,
			F10: []BattleNormalInfoPerPlayer{{F1: uHost.F1, F2: 3500, F3: 6500}},
		},
	}), &res)
	if len(res.F1) != 1 || res.F1[0].F5 != 60000 || res.F1[0].F6 != 50000 || res.F1[0].F10 != 500 || res.F1[0].F11 != 500 || res.F1[0].F14 != 2 {
		t.Fatalf("solo clear reward = %+v, want F5=60000 F6=50000 F10=500 F11=500 F14=2", res.F1)
	}
	var hostUI UserInfo
	_ = UnmarshalProto(callOK("Host", 1002, GetUserInfoByPlayerID{F1: uHost.F1}), &hostUI)
	if hostUI.F11 != 150000 {
		t.Fatalf("solo clear UserInfo.F11 = %d, want 150000", hostUI.F11)
	}

	// 2. Solo failed/aborted sortie (F3=2, F6=0, repair=12000, ammo=8000 -> net -20000 -> 130000 Au, 0 team pts earned).
	// Verify signed negative int32 F6 round-trips cleanly on the protobuf wire.
	rawFail := callOK("Host", 1089, RegisterBattleNormalResult{
		F1: uHost.F1,
		F2: BattleNormalInfo{
			F1: 1, F2: 1, F3: 2, F6: 0,
			F10: []BattleNormalInfoPerPlayer{{F1: uHost.F1, F2: 12000, F3: 8000}},
		},
	})
	_ = UnmarshalProto(rawFail, &res)
	if len(res.F1) != 1 || res.F1[0].F5 != 0 || res.F1[0].F6 != -20000 || res.F1[0].F10 != 0 || res.F1[0].F11 != 500 {
		t.Fatalf("solo fail reward = %+v, want F5=0 F6=-20000 F10=0 F11=500", res.F1)
	}
	_ = UnmarshalProto(callOK("Host", 1002, GetUserInfoByPlayerID{F1: uHost.F1}), &hostUI)
	if hostUI.F11 != 130000 {
		t.Fatalf("solo fail UserInfo.F11 = %d, want 130000", hostUI.F11)
	}

	// 3. Anti-griefing: Host cannot drain Guest via spoofed repair/ammo expenses!
	_ = UnmarshalProto(callOK("Host", 1089, RegisterBattleNormalResult{
		F1: uHost.F1,
		F2: BattleNormalInfo{
			F1: 1, F2: 1, F3: 2, F6: 0,
			F10: []BattleNormalInfoPerPlayer{
				{F1: uHost.F1, F2: 0, F3: 0},
				{F1: uGuest.F1, F2: 90000, F3: 90000},
			},
		},
	}), &res)
	var guestUI UserInfo
	_ = UnmarshalProto(callOK("Host", 1002, GetUserInfoByPlayerID{F1: uGuest.F1}), &guestUI)
	if len(res.F1) != 2 || res.F1[1].F6 != 0 || guestUI.F11 != 50000 {
		t.Fatalf("anti-griefing failed: guest reward = %+v, guestUI.F11=%d want 50000", res.F1, guestUI.F11)
	}

	// 4. Forged huge F6 capped at maxMissionGrossReward; caller F1 spoof rejected.
	if st, _ := callRPCTest(t, srv, "Host", 1089, RegisterBattleNormalResult{F1: uGuest.F1}); st == 0 {
		t.Fatal("expected caller F1 spoof on RPC 1089 to fail")
	}
	_ = UnmarshalProto(callOK("Host", 1089, RegisterBattleNormalResult{
		F1: uHost.F1,
		F2: BattleNormalInfo{
			F1: 1, F2: 1, F3: 1, F6: 999_999_999,
			F10: []BattleNormalInfoPerPlayer{{F1: uHost.F1}},
		},
	}), &res)
	_ = UnmarshalProto(callOK("Host", 1002, GetUserInfoByPlayerID{F1: uHost.F1}), &hostUI)
	if res.F1[0].F5 != maxMissionGrossReward || res.F1[0].F6 != int32(maxMissionGrossReward) || hostUI.F11 != 130000+maxMissionGrossReward {
		t.Fatalf("gross cap failed: rew=%+v hostUI.F11=%d", res.F1[0], hostUI.F11)
	}

	// 5. Payouts survive server restart and appear in RPC 1002 UserInfo.F11.
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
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
	st, body := callRPCTest(t, srv2, "Host", 1002, GetUserInfoByPlayerID{F1: uHost.F1})
	if st != 0 {
		t.Fatalf("post-restart RPC 1002 status=%#x", st)
	}
	var after UserInfo
	_ = UnmarshalProto(body, &after)
	if after.F11 != 130000+maxMissionGrossReward {
		t.Fatalf("post-restart Host F11 = %d, want %d", after.F11, 130000+maxMissionGrossReward)
	}
}

func TestArbitrationBattleCreditsMoneyIdempotently(t *testing.T) {
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             rsaKey(t),
		DataDir:                t.TempDir(),
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var uA UserInfo
	st, body := callRPCTest(t, srv, "ArbPilot", 1006, CreateTeam{F3: []byte("Conquerors"), F4: []byte("CNQ")})
	if st != 0 {
		t.Fatalf("1006 failed: %#x", st)
	}
	_ = UnmarshalProto(body, &uA)
	callRPCTest(t, srv, "ArbPilot", 1145, RequestSyncMoney{F1: uA.F1, F2: 1, F3: 100000, F4: 0})

	// 1083 prepare -> 1085 start -> 1090 calc -> 1086 register (idempotent: credit +25000 ONCE).
	st, prepBody := callRPCTest(t, srv, "ArbPilot", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uA.F1, F2: uA.F3, F3: 1, F4: true, F6: 13, F7: 1, F8: 1, F10: 1, F11: 11,
	})
	if st != 0 {
		t.Fatalf("1083 failed: %#x", st)
	}
	var arbKey ArbitrationBattleSessionKey
	_ = UnmarshalProto(prepBody, &arbKey)
	if arbKey.F1 == 0 {
		t.Fatal("expected non-zero arbitration key")
	}
	if st, _ := callRPCTest(t, srv, "ArbPilot", 1085, RequestArbitrationBattleStart{F1: uA.F1, F2: arbKey.F1}); st != 0 {
		t.Fatalf("1085 failed: %#x", st)
	}
	arbReq := RequestRegisterArbitrationBattleResult{
		F1: uA.F1, F2: arbKey.F1, F3: uA.F3, F4: 0, F5: 1, F6: 2, F7: 13, F8: 1, F9: 1, F10: 1, F11: 11,
	}
	st, r1090 := callRPCTest(t, srv, "ArbPilot", 1090, RequestCalcArbitrateBattleResult{F1: arbReq})
	if st != 0 {
		t.Fatalf("1090 failed: %#x", st)
	}
	var rew BattleRewardInfo
	_ = UnmarshalProto(r1090, &rew)
	if rew.F5 != 25000 || rew.F6 != 25000 || rew.F10 != 300 || rew.F11 != 300 || rew.F14 != 1 {
		t.Fatalf("1090 reward = %+v, want F5=25000 F6=25000 F10=300 F11=300 F14=1", rew)
	}
	// Follow-up 1086 with same arbKey MUST NOT double-credit!
	if st, _ := callRPCTest(t, srv, "ArbPilot", 1086, arbReq); st != 0 {
		t.Fatalf("idempotent 1086 failed: %#x", st)
	}
	st, uBody := callRPCTest(t, srv, "ArbPilot", 1002, GetUserInfoByPlayerID{F1: uA.F1})
	if st != 0 {
		t.Fatalf("1002 failed: %#x", st)
	}
	var ui UserInfo
	_ = UnmarshalProto(uBody, &ui)
	if ui.F11 != 125000 {
		t.Fatalf("post-arbitration UserInfo.F11 = %d, want 125000", ui.F11)
	}

	// Second arbitration battle (loss: F5=2, F6=1) credits +10000 ONCE -> 135000.
	st, prepBody2 := callRPCTest(t, srv, "ArbPilot", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uA.F1, F2: uA.F3, F3: 1, F4: true, F6: 13, F7: 1, F8: 2, F10: 1, F11: 12,
	})
	if st != 0 {
		t.Fatalf("second 1083 failed: %#x", st)
	}
	var arbKey2 ArbitrationBattleSessionKey
	_ = UnmarshalProto(prepBody2, &arbKey2)
	if st, _ := callRPCTest(t, srv, "ArbPilot", 1085, RequestArbitrationBattleStart{F1: uA.F1, F2: arbKey2.F1}); st != 0 {
		t.Fatalf("second 1085 failed: %#x", st)
	}
	arbLoss := RequestRegisterArbitrationBattleResult{
		F1: uA.F1, F2: arbKey2.F1, F3: uA.F3, F4: 0, F5: 2, F6: 1, F7: 13, F8: 1, F9: 2, F10: 1, F11: 12,
	}
	st, r1090Loss := callRPCTest(t, srv, "ArbPilot", 1090, RequestCalcArbitrateBattleResult{F1: arbLoss})
	if st != 0 {
		t.Fatalf("loss 1090 failed: %#x", st)
	}
	var rewLoss BattleRewardInfo
	_ = UnmarshalProto(r1090Loss, &rewLoss)
	if rewLoss.F5 != 10000 || rewLoss.F6 != 10000 || rewLoss.F10 != 100 || rewLoss.F11 != 400 || rewLoss.F14 != 2 {
		t.Fatalf("loss 1090 reward = %+v, want F5=10000 F6=10000 F10=100 F11=400 F14=2", rewLoss)
	}
	if st, _ := callRPCTest(t, srv, "ArbPilot", 1086, arbLoss); st != 0 {
		t.Fatalf("idempotent loss 1086 failed: %#x", st)
	}
	st, uBody2 := callRPCTest(t, srv, "ArbPilot", 1002, GetUserInfoByPlayerID{F1: uA.F1})
	if st != 0 {
		t.Fatalf("second 1002 failed: %#x", st)
	}
	_ = UnmarshalProto(uBody2, &ui)
	if ui.F11 != 135000 {
		t.Fatalf("post-loss UserInfo.F11 = %d, want 135000", ui.F11)
	}
}

func TestShopEmptyListRPCsReturnOK(t *testing.T) {
	srv := startWorld(t)
	ss := &session{identity: "ShopPilot"}
	for _, rpcID := range []uint32{1076, 1080, 1082, 1126, 1154, 1155} {
		srv.mu.Lock()
		resp, _ := srv.dispatch(ss, RPC{ID: rpcID})
		srv.mu.Unlock()
		if len(resp) < 16 {
			t.Fatalf("RPC %d short response: %x", rpcID, resp)
		}
		if got := binary.BigEndian.Uint32(resp[:4]); got != 0 {
			t.Fatalf("RPC %d status = %#x, want 0 (OK)", rpcID, got)
		}
	}
}
