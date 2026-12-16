// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"
)

func TestPhase2MercenaryLifecycleSearchMessagesAndRankings(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	// Register two pilots: MercAce (mercenary) and ClientLead (hiring team leader)
	for _, id := range []string{"MercAce", "ClientLead"} {
		if st, _ := callRPCTest(t, srv, id, 1003, CreateUserInfo{}); st != 0 {
			t.Fatalf("CreateUserInfo(%s) failed", id)
		}
	}
	// MercAce uploads AC assembly data (1075)
	acBlob := []byte("AC_BUILD_HEAVY_BIPED_SNIPER")
	if st, _ := callRPCTest(t, srv, "MercAce", 1075, RequestRegisterACData{F1: 1, F2: acBlob}); st != 0 {
		t.Fatalf("RegisterACData failed status=%d", st)
	}
	// ClientLead creates a team (1006)
	if st, _ := callRPCTest(t, srv, "ClientLead", 1006, CreateTeam{F3: []byte("IronDogs"), F4: []byte("IDG")}); st != 0 {
		t.Fatalf("CreateTeam failed status=%d", st)
	}

	// MercAce registers as a live mercenary (1133) with an exact 0x390-byte MercenaryData blob
	// (including 512B waiting-room payload @ +0x188) and heartbeats (1143).
	mercBlob := make([]byte, 0x390)
	copy(mercBlob[0x188:], []byte("WAITING_ROOM_NRSessionSearchResult_PAYLOAD"))
	if st, _ := callRPCTest(t, srv, "MercAce", 1133, RequestRegisterMercenary{
		F1: 1, F2: 13, F3: 4, F4: 7, F5: mercBlob,
	}); st != 0 {
		t.Fatalf("RequestRegisterMercenary failed status=%d", st)
	}
	if st, _ := callRPCTest(t, srv, "MercAce", 1143, RequestContinueMercenaryRegistrationTask{F1: 1}); st != 0 {
		t.Fatalf("RequestContinueMercenaryRegistrationTask failed status=%d", st)
	}

	// ClientLead searches mercenaries (1135) -> F2=pilotName, F3=onlineID, F5=rank(7=F), F6=acType0, F7=acType1, F10=NAT(2)!
	st, body := callRPCTest(t, srv, "ClientLead", 1135, RequestSearchMercenary{F3: []byte("merc")})
	if st != 0 {
		t.Fatalf("RequestSearchMercenary failed status=%d", st)
	}
	var searchRes SearchMercenaryResultList
	if err := UnmarshalProto(body, &searchRes); err != nil || len(searchRes.F8) != 1 {
		t.Fatalf("SearchMercenaryResultList mismatch: err=%v len=%d", err, len(searchRes.F8))
	}
	got := searchRes.F8[0]
	if got.F1 != 1 || string(got.F2) != "MercAce" || string(got.F3) != "MercAce" ||
		got.F5 != defaultMercenaryRank || got.F6 != 4 || got.F7 != 7 || got.F10 != defaultMercenaryNAT {
		t.Fatalf("unexpected search entry: %+v", got)
	}

	// ClientLead inspects MercAce's 0x390-byte MercenaryData blob (1099) — must NOT be truncated!
	st, body = callRPCTest(t, srv, "ClientLead", 1099, RequestGetMercenaryData{F1: 2, F2: 1})
	var md MercenaryData
	if st != 0 || UnmarshalProto(body, &md) != nil || !bytes.Equal(md.F1, mercBlob) {
		t.Fatalf("RequestGetMercenaryData mismatch: st=%d len=%d", st, len(md.F1))
	}

	// ClientLead inspects MercAce's ACData via RPC 1074 (F1=caller=2, F2=target=1) — must return target's ACData!
	st, body = callRPCTest(t, srv, "ClientLead", 1074, RequestGetACData{F1: 2, F2: 1})
	var acd ACData
	if st != 0 || UnmarshalProto(body, &acd) != nil || !bytes.Equal(acd.F1, acBlob) {
		t.Fatalf("RequestGetACData(F1=caller,F2=target) mismatch: st=%d got=%q want=%q", st, acd.F1, acBlob)
	}

	// ClientLead sends hire/thank-you message (1115: F1=caller, F2=callerTeam, F3[]={F1=recipient, F2=kind});
	// rapid duplicate within cooldown is rejected.
	if st, _ := callRPCTest(t, srv, "ClientLead", 1115, RequestSendMessageToMercenary{
		F1: 2, F2: 1, F3: []SendMercenaryMessageInfo{{F1: 1, F2: 7}},
	}); st != 0 {
		t.Fatalf("RequestSendMessageToMercenary failed status=%d", st)
	}
	if st, _ := callRPCTest(t, srv, "ClientLead", 1115, RequestSendMessageToMercenary{
		F1: 2, F2: 1, F3: []SendMercenaryMessageInfo{{F1: 1, F2: 7}},
	}); st == 0 {
		t.Fatal("rapid duplicate RequestSendMessageToMercenary bypassed cooldown")
	}

	// Verify WorldStatus reports active mercenary
	ws := srv.StatusSnapshot()
	if ws.ActiveMercenaries != 1 {
		t.Fatalf("ActiveMercenaries=%d want 1", ws.ActiveMercenaries)
	}

	// Restart server: verify mercenary profile, sorties, messages, and rankings survive on disk
	srv2, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	st, body = callRPCTest(t, srv2, "MercAce", 1116, RequestGetMercenaryMessageList{F1: 1})
	var mlist GetMercenaryMessageInfoList
	if st != 0 || UnmarshalProto(body, &mlist) != nil || len(mlist.F1) != 1 || string(mlist.F1[0].F5) != "IronDogs" {
		t.Fatalf("persisted mercenary messages mismatch: st=%d entries=%+v", st, mlist.F1)
	}
	st, body = callRPCTest(t, srv2, "MercAce", 1121, RequestGetMercenaryRankingInfoList{F2: 0, F3: 10})
	var rlist MercenaryRankingInfoList
	if st != 0 || UnmarshalProto(body, &rlist) != nil || len(rlist.F1) != 1 || rlist.F1[0].F6 != 0 {
		t.Fatalf("mercenary ranking mismatch: st=%d entries=%+v", st, rlist.F1)
	}
	st, body = callRPCTest(t, srv2, "MercAce", 1122, RequestGetSelfMercenaryRankingInfo{F1: 1})
	var selfR MercenaryRankingInfo
	if st != 0 || UnmarshalProto(body, &selfR) != nil || selfR.F1 != 1 || selfR.F6 != 0 {
		t.Fatalf("self mercenary ranking mismatch: st=%d entry=%+v", st, selfR)
	}
	// RPC 1108 sends F1=callerPlayer, F2=world constant 13 (must not read player 13).
	// Default starting Mercenary Rank is 7 (F Rank; wire enum 1=S .. 7=F).
	st, body = callRPCTest(t, srv2, "MercAce", 1108, RequestGetMercenaryRank{F1: 1, F2: 13})
	var mr MercenaryRankInfo
	if st != 0 || UnmarshalProto(body, &mr) != nil || mr.F1 != defaultMercenaryRank {
		t.Fatalf("mercenary rank mismatch: st=%d rank=%d want=%d", st, mr.F1, defaultMercenaryRank)
	}
	st, body = callRPCTest(t, srv2, "MercAce", 1161, RequestGetUsableNpcMercenaryList{F1: 1, F2: 1})
	if st != 0 {
		t.Fatalf("RequestGetUsableNpcMercenaryList status=%d", st)
	}

	// Unregister clears live mercenary listing
	if st, _ := callRPCTest(t, srv, "MercAce", 1134, RequestUnregisterMercenary{F1: 1}); st != 0 {
		t.Fatalf("RequestUnregisterMercenary status=%d", st)
	}
	if srv.StatusSnapshot().ActiveMercenaries != 0 {
		t.Fatal("ActiveMercenaries should be 0 after unregister")
	}
}

func TestPhase2BattleAndMatchingSessionsBridgedToRPCN(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"HostPilot", "GuestPilot", "Intruder"} {
		callRPCTest(t, srv, id, 1003, CreateUserInfo{})
	}

	// 1. GameSession create (1011) + join (1012) + check-in (1013)
	st, body := callRPCTest(t, srv, "HostPilot", 1011, CreateGameSessionInfo{F1: 2, F2: 3})
	var gsi GameSessionInfo
	if st != 0 || UnmarshalProto(body, &gsi) != nil || gsi.F1 == 0 || gsi.F2 != 1 {
		t.Fatalf("CreateGameSessionInfo: st=%d gsi=%+v", st, gsi)
	}
	st, body = callRPCTest(t, srv, "GuestPilot", 1012, JoinGameSessionInfo{F1: gsi.F1, F2: 2})
	if st != 0 {
		t.Fatalf("JoinGameSessionInfo failed st=%d", st)
	}
	if st, _ := callRPCTest(t, srv, "HostPilot", 1013, CheckInGameSessionResult{F1: gsi.F1}); st != 0 {
		t.Fatalf("CheckInGameSessionResult failed st=%d", st)
	}
	// Non-participant Intruder cannot keep someone else's game session alive via 1013
	if st, _ := callRPCTest(t, srv, "Intruder", 1013, CheckInGameSessionResult{F1: gsi.F1}); st == 0 {
		t.Fatal("non-participant Intruder checked in to another pilot's game session")
	}

	// 2. BattleSession create (1100), atomic lock (1101), double-lock rejected, unlock (1102)
	if st, _ := callRPCTest(t, srv, "HostPilot", 1100, RequestCreateBattleSession{F1: 1, F2: []byte("RPCN_ROOM_777")}); st != 0 {
		t.Fatalf("RequestCreateBattleSession failed st=%d", st)
	}
	st, body = callRPCTest(t, srv, "GuestPilot", 1101, RequestLockBattleSession{F1: 1})
	var lockRes LockBattleSessionResult
	if st != 0 || UnmarshalProto(body, &lockRes) != nil || !lockRes.F1 || lockRes.F2 == 0 {
		t.Fatalf("RequestLockBattleSession failed: st=%d res=%+v", st, lockRes)
	}
	// Intruder cannot lock already-locked session nor unlock it!
	st, body = callRPCTest(t, srv, "Intruder", 1101, RequestLockBattleSession{F1: 1})
	var lockRes2 LockBattleSessionResult
	if st != 0 || UnmarshalProto(body, &lockRes2) != nil || lockRes2.F1 {
		t.Fatalf("Intruder locked an already-locked battle session: %+v", lockRes2)
	}
	if st, _ := callRPCTest(t, srv, "Intruder", 1102, RequestUnlockBattleSession{F2: lockRes.F2}); st == 0 {
		t.Fatal("Intruder unlocked someone else's battle session")
	}
	// Guest unlocks cleanly
	if st, _ := callRPCTest(t, srv, "GuestPilot", 1102, RequestUnlockBattleSession{F2: lockRes.F2}); st != 0 {
		t.Fatalf("GuestPilot unlock failed st=%d", st)
	}

	// 3. MatchingSession registration (1123), continue (1132), AreaMatchingStatus (1160), unregister (1124)
	const rpcnRoomID uint64 = 0x0001000100001234
	if st, _ := callRPCTest(t, srv, "HostPilot", 1123, RequestRegisterMatchingSession{
		F1: 1, F3: 2, F4: rpcnRoomID, F5: 1, F11: []byte("COOP_BOSS"), F14: 3,
	}); st != 0 {
		t.Fatalf("RequestRegisterMatchingSession failed st=%d", st)
	}
	// Intruder cannot hijack or unregister HostPilot's matching session
	if st, _ := callRPCTest(t, srv, "Intruder", 1123, RequestRegisterMatchingSession{F4: rpcnRoomID}); st == 0 {
		t.Fatal("Intruder overwrote HostPilot's matching session")
	}
	if st, _ := callRPCTest(t, srv, "Intruder", 1124, RequestUnregisterMatchingSession{F2: rpcnRoomID}); st == 0 {
		t.Fatal("Intruder unregistered HostPilot's matching session")
	}
	if st, _ := callRPCTest(t, srv, "HostPilot", 1132, RequestContinueMatchingSessionRegistration{F1: rpcnRoomID}); st != 0 {
		t.Fatalf("RequestContinueMatchingSessionRegistration failed st=%d", st)
	}

	st, body = callRPCTest(t, srv, "GuestPilot", 1160, RequestGetAreaMatchingStatus{F1: 1, F2: 3})
	var ams AreaMatchingStatusList
	if st != 0 || UnmarshalProto(body, &ams) != nil || len(ams.F1) != 8 {
		t.Fatalf("AreaMatchingStatusList mismatch: st=%d len=%d list=%+v", st, len(ams.F1), ams.F1)
	}
	foundArea2 := false
	for _, a := range ams.F1 {
		if a.F2 > 2 {
			t.Fatalf("AreaMatchingStatus.F2 must be a valid protobuf enum <=2, got %+v", a)
		}
		if a.F1 == 2 && a.F3 == 1 {
			foundArea2 = true
		}
	}
	if !foundArea2 {
		t.Fatalf("Area 2 active matching session not reported: %+v", ams.F1)
	}
	// Request with F2=0 returns all 8 areas for both valid mode enums (1 and 2).
	st, body = callRPCTest(t, srv, "GuestPilot", 1160, RequestGetAreaMatchingStatus{F1: 1, F2: 0})
	var amsAll AreaMatchingStatusList
	if st != 0 || UnmarshalProto(body, &amsAll) != nil || len(amsAll.F1) != 16 {
		t.Fatalf("AreaMatchingStatusList(F2=0) mismatch: st=%d len=%d", st, len(amsAll.F1))
	}
	for _, a := range amsAll.F1 {
		if a.F1 < 1 || a.F1 > 8 || (a.F2 != 1 && a.F2 != 2) {
			t.Fatalf("invalid AreaMatchingStatus entry: %+v", a)
		}
	}

	if srv.StatusSnapshot().ActiveSessions != 2 {
		t.Fatalf("ActiveSessions=%d want 2 (1 battle + 1 matching)", srv.StatusSnapshot().ActiveSessions)
	}

	// Expiry sweep clears stale matching sessions
	srv.mu.Lock()
	srv.matchingSessions[rpcnRoomID].lastSeen = time.Now().UTC().Add(-matchingSessionTTL - time.Second)
	srv.sweepExpiredSessionsLocked(time.Now().UTC())
	srv.mu.Unlock()
	if len(srv.matchingSessions) != 0 {
		t.Fatal("expired matching session not swept")
	}
}
