// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"testing"
)

func callRPCTest(t *testing.T, srv *Server, identity string, rpcID uint32, req any) (uint32, []byte) {
	t.Helper()
	var body []byte
	if req != nil {
		b, err := MarshalProto(req)
		if err != nil {
			t.Fatalf("MarshalProto RPC %d: %v", rpcID, err)
		}
		body = b
	}
	ss := &session{id: 1, identity: identity}
	srv.mu.Lock()
	resp, _ := srv.dispatch(ss, RPC{ID: rpcID, Correlation: 1, Body: body})
	srv.mu.Unlock()
	if len(resp) < 16 {
		t.Fatalf("RPC %d short status prefix (%dB)", rpcID, len(resp))
	}
	status := binary.BigEndian.Uint32(resp[:4])
	return status, resp[16:]
}

func TestPhase2TeamLifecycleAuthorizationAndPersistence(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	// Register three pilots: Alpha (leader), Bravo (member), Charlie (applicant)
	for _, id := range []string{"Alpha", "Bravo", "Charlie"} {
		st, _ := callRPCTest(t, srv, id, 1003, CreateUserInfo{})
		if st != 0 {
			t.Fatalf("CreateUserInfo(%s) status=%d", id, st)
		}
	}

	// Alpha creates password-protected team "RavenNest"
	st, body := callRPCTest(t, srv, "Alpha", 1006, CreateTeam{
		F3: []byte("RavenNest"),
		F4: []byte("RVN"),
		F8: []byte("secret123"),
	})
	if st != 0 {
		t.Fatalf("CreateTeam failed status=%d", st)
	}
	var alphaInfo UserInfo
	if err := UnmarshalProto(body, &alphaInfo); err != nil || alphaInfo.F3 != 1 {
		t.Fatalf("CreateTeam UserInfo: err=%v team=%d", err, alphaInfo.F3)
	}

	// Bravo cannot auto-join password-protected team
	if st, _ := callRPCTest(t, srv, "Bravo", 1040, RequestJoinTeamForAutoType{F2: 1}); st == 0 {
		t.Fatal("auto-join succeeded on password-protected team")
	}
	// Wrong password rejected
	if st, _ := callRPCTest(t, srv, "Bravo", 1039, RequestJoinTeamForPasswordType{F2: 1, F3: []byte("wrong")}); st == 0 {
		t.Fatal("wrong team password accepted")
	}
	// Correct password succeeds
	if st, _ := callRPCTest(t, srv, "Bravo", 1039, RequestJoinTeamForPasswordType{F2: 1, F3: []byte("secret123")}); st != 0 {
		t.Fatalf("password join failed status=%d", st)
	}

	// Bravo (non-leader) cannot call ModifyLeaderChangableTeamInfo (1041) or SwitchTeamLeader (1036)
	if st, _ := callRPCTest(t, srv, "Bravo", 1041, ModifyLeaderChangableTeamInfo{F1: 1, F22: []byte("hacked")}); st == 0 {
		t.Fatal("non-leader modified leader-only team info")
	}
	if st, _ := callRPCTest(t, srv, "Bravo", 1036, SwitchTeamLeader{F1: 1, F2: 2, F3: 2}); st == 0 {
		t.Fatal("non-leader switched team leader")
	}

	// Bravo (member) CAN update member-changeable team info (1007) and team comment (1066)
	col := ColorARGB32{F1: 255, F2: 200, F3: 100, F4: 50}
	if st, body := callRPCTest(t, srv, "Bravo", 1007, ModifyMemberChangableTeamInfo{
		F1:  1,
		F11: &col,
		F24: []byte("Sortie ready"),
	}); st != 0 {
		t.Fatalf("ModifyMemberChangableTeamInfo failed status=%d", st)
	} else {
		var ti TeamInfo
		if err := UnmarshalProto(body, &ti); err != nil || string(ti.F17) != "Sortie ready" || ti.F12.F2 != 200 {
			t.Fatalf("unexpected TeamInfo: err=%v F17=%q F12=%+v", err, ti.F17, ti.F12)
		}
	}
	if st, _ := callRPCTest(t, srv, "Bravo", 1066, RequestUpdateTeamMemberComment{F1: 2, F2: 1, F3: []byte("Bring sniper cannons")}); st != 0 {
		t.Fatalf("RequestUpdateTeamMemberComment failed status=%d", st)
	}
	// Bravo updates own team member info via 1042 (F1=caller, F2=team, F3=PlayerRank, F4=statusFlags).
	// Leadership lives in TeamInfo.F8 (must remain Alpha=1), while F2/F3 update freely!
	if st, _ := callRPCTest(t, srv, "Bravo", 1042, RequestUpdateMemberTeamInfo{F1: 2, F2: 1, F3: 1, F4: 7}); st != 0 {
		t.Fatalf("RequestUpdateMemberTeamInfo failed status=%d", st)
	}
	st, body = callRPCTest(t, srv, "Alpha", 1005, GetTeamInfo{F1: 1})
	if st != 0 {
		t.Fatalf("GetTeamInfo after 1042 failed status=%d", st)
	}
	var tiAfter1042 TeamInfo
	if err := UnmarshalProto(body, &tiAfter1042); err != nil {
		t.Fatalf("unmarshal TeamInfo after 1042: %v", err)
	}
	if tiAfter1042.F8 != 1 {
		t.Fatalf("expected leader F8 to stay Alpha (1), got %d", tiAfter1042.F8)
	}
	if _, bm := findTeamMember(tiAfter1042, 2); bm.F2 != 1 || bm.F3 != 7 {
		t.Fatalf("expected Bravo F2=1 (PlayerRank) and F3=7, got %+v", bm)
	}
	// Non-leader setting non-leader F2=2 and F3=9 persists both fields cleanly.
	if st, _ := callRPCTest(t, srv, "Bravo", 1042, RequestUpdateMemberTeamInfo{F1: 2, F2: 1, F3: 2, F4: 9}); st != 0 {
		t.Fatalf("RequestUpdateMemberTeamInfo (F3=2, F4=9) failed status=%d", st)
	}
	st, body = callRPCTest(t, srv, "Alpha", 1005, GetTeamInfo{F1: 1})
	if st != 0 || UnmarshalProto(body, &tiAfter1042) != nil {
		t.Fatalf("GetTeamInfo after second 1042 failed status=%d", st)
	}
	if _, bm := findTeamMember(tiAfter1042, 2); bm.F2 != 2 || bm.F3 != 9 {
		t.Fatalf("expected Bravo F2=2 and F3=9, got %+v", bm)
	}

	// Charlie requests join (1014): first verify F4=2 (reject) keeps Charlie out of team 1,
	// then Charlie reapplies and Alpha approves via F4=1 (1016/1037).
	if st, _ := callRPCTest(t, srv, "Charlie", 1014, RequestJoinTeam{F1: 3, F2: 1}); st != 0 {
		t.Fatalf("RequestJoinTeam failed status=%d", st)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1037, VoteJoinTeamRequest{F1: 1, F2: 1, F3: 3, F4: 2}); st != 0 {
		t.Fatalf("VoteJoinTeamRequest reject (F4=2) failed status=%d", st)
	}
	st, body = callRPCTest(t, srv, "Charlie", 1001, GetUserInfo{F1: []byte("Charlie")})
	var charlieUI UserInfo
	if st != 0 || UnmarshalProto(body, &charlieUI) != nil || charlieUI.F3 != 0 {
		t.Fatalf("expected rejected Charlie to stay on team 0, got status=%d team=%d", st, charlieUI.F3)
	}
	if st, _ := callRPCTest(t, srv, "Charlie", 1014, RequestJoinTeam{F1: 3, F2: 1}); st != 0 {
		t.Fatalf("RequestJoinTeam retry failed status=%d", st)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1016, VoteJoinTeamRequest{F1: 1, F2: 1, F3: 3, F4: 1}); st != 0 {
		t.Fatalf("VoteJoinTeamRequest approve (F4=1) failed status=%d", st)
	}
	// Verify VoteKickMember (1038) with F4=2 (reject) does NOT kick Charlie.
	if st, _ := callRPCTest(t, srv, "Alpha", 1038, RequestVoteKickTeamRequest{F1: 1, F2: 1, F3: 3, F4: 2}); st != 0 {
		t.Fatalf("VoteKickMember reject (F4=2) failed status=%d", st)
	}
	st, body = callRPCTest(t, srv, "Charlie", 1001, GetUserInfo{F1: []byte("Charlie")})
	if st != 0 || UnmarshalProto(body, &charlieUI) != nil || charlieUI.F3 != 1 {
		t.Fatalf("expected Charlie to remain on team 1 after reject kick vote (F4=2), got status=%d team=%d", st, charlieUI.F3)
	}
	// Leader (Alpha=1) transfers leadership to Bravo=2 via SwitchTeamLeader (1036: F1=team, F2=target, F3=caller), then Bravo hands it back
	if st, _ := callRPCTest(t, srv, "Alpha", 1036, SwitchTeamLeader{F1: 1, F2: 2, F3: 1}); st != 0 {
		t.Fatalf("SwitchTeamLeader Alpha->Bravo failed status=%d", st)
	}
	if st, _ := callRPCTest(t, srv, "Bravo", 1036, SwitchTeamLeader{F1: 1, F2: 1, F3: 2}); st != 0 {
		t.Fatalf("SwitchTeamLeader Bravo->Alpha failed status=%d", st)
	}

	// Verify batch lookups: GetUserInfoList (1023), GetUserInfoListByPlayerID (1024), GetTeamInfoList (1025), Search filter (1019)
	st, body = callRPCTest(t, srv, "Alpha", 1023, GetUserInfoList{F1: [][]byte{[]byte("Alpha"), []byte("Charlie")}})
	if st != 0 {
		t.Fatalf("GetUserInfoList status=%d", st)
	}
	var uil UserInfoList
	if err := UnmarshalProto(body, &uil); err != nil || len(uil.F1) != 2 || uil.F1[1].F3 != 1 {
		t.Fatalf("GetUserInfoList unexpected: err=%v len=%d", err, len(uil.F1))
	}
	st, body = callRPCTest(t, srv, "Alpha", 1019, RequestSearchTeamIDList{
		F1: 32,
		F3: []TeamSearchItem{{F1: 1, F2: []byte("nest")}},
	})
	if st != 0 {
		t.Fatalf("SearchTeamIDList status=%d", st)
	}
	var sid SearchTeamIDList
	if err := UnmarshalProto(body, &sid); err != nil || len(sid.F1) != 1 || sid.F1[0] != 1 {
		t.Fatalf("SearchTeamIDList filter mismatch: %+v", sid.F1)
	}

	// Emblems & UGC: Alpha registers UGC emblem (1104), sets team emblem (1055), sets player emblem (1056)
	embBytes := []byte("PNG_TEST_EMBLEM_DATA_1234567890")
	st, body = callRPCTest(t, srv, "Alpha", 1104, RequestRegisterEmblem{F2: embBytes})
	if st != 0 {
		t.Fatalf("RequestRegisterEmblem status=%d", st)
	}
	var regUGC RegisterdEmblemUGCID
	if err := UnmarshalProto(body, &regUGC); err != nil || regUGC.F1 == 0 {
		t.Fatalf("RegisterdEmblemUGCID invalid: err=%v id=%d", err, regUGC.F1)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1060, RequestCheckValidUGCID{F1: regUGC.F1}); st != 0 {
		t.Fatalf("RequestCheckValidUGCID failed for valid ID %d", regUGC.F1)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1060, RequestCheckValidUGCID{F1: 999999}); st == 0 {
		t.Fatal("RequestCheckValidUGCID accepted unknown UGC ID")
	}

	// Bravo cannot steal Alpha's UGC for Bravo's personal player emblem
	if st, _ := callRPCTest(t, srv, "Bravo", 1061, RequestSetPlayerEmblemByUGCID{F2: regUGC.F1}); st == 0 {
		t.Fatal("Bravo stole Alpha's private UGC for player emblem")
	}
	// Offline/preset emblem sync on first World Mode login (F2=120 + raw F3 bytes) must succeed
	offlineEmb := []byte("OFFLINE_LOCAL_EMBLEM_120")
	if st, _ := callRPCTest(t, srv, "Bravo", 1061, RequestSetPlayerEmblemByUGCID{F2: 120, F3: offlineEmb}); st != 0 {
		t.Fatalf("Bravo offline emblem sync via 1061 failed status=%d", st)
	}
	if st, body := callRPCTest(t, srv, "Bravo", 1054, RequestGetPlayerEmblem{}); st != 0 {
		t.Fatalf("RequestGetPlayerEmblem for Bravo failed status=%d", st)
	} else {
		var pe PlayerEmblem
		if err := UnmarshalProto(body, &pe); err != nil || string(pe.F1) != string(offlineEmb) || pe.F2 != 120 {
			t.Fatalf("Bravo synced emblem mismatch: err=%v F1=%q F2=%d", err, string(pe.F1), pe.F2)
		}
	}
	// Bravo (non-leader) CANNOT overwrite team emblem (1055 or 1062)
	if st, _ := callRPCTest(t, srv, "Bravo", 1062, RequestSetTeamEmblemByUGCID{F1: 1, F3: regUGC.F1}); st == 0 {
		t.Fatal("non-leader Bravo attached team emblem via 1062")
	}
	if st, _ := callRPCTest(t, srv, "Bravo", 1055, RequestSetTeamEmblem{F1: 1, F2: []byte("BAD")}); st == 0 {
		t.Fatal("non-leader Bravo overwrote team emblem via 1055")
	}
	// Alpha (team leader) can set a preset/local team emblem (F3=91 + raw F4 bytes) via 1062
	presetTeamEmb := []byte("PRESET_TEAM_SHARK_91")
	if st, body := callRPCTest(t, srv, "Alpha", 1062, RequestSetTeamEmblemByUGCID{F1: 1, F2: 1, F3: 91, F4: presetTeamEmb}); st != 0 {
		t.Fatalf("RequestSetTeamEmblemByUGCID preset failed status=%d", st)
	} else {
		var ti TeamInfo
		if err := UnmarshalProto(body, &ti); err != nil || ti.F6 != 91 {
			t.Fatalf("preset team emblem mismatch: err=%v F6=%d", err, ti.F6)
		}
	}
	if st, body := callRPCTest(t, srv, "Alpha", 1053, RequestGetTeamEmblem{F1: 1}); st != 0 {
		t.Fatalf("RequestGetTeamEmblem preset failed status=%d", st)
	} else {
		var te TeamEmblem
		if err := UnmarshalProto(body, &te); err != nil || !bytes.Equal(te.F1, presetTeamEmb) || te.F2 != 91 {
			t.Fatalf("preset team emblem round-trip mismatch: err=%v F1=%q F2=%d", err, string(te.F1), te.F2)
		}
	}
	// Alpha (team leader & UGC owner) attaches UGC to their team via 1062
	if st, body := callRPCTest(t, srv, "Alpha", 1062, RequestSetTeamEmblemByUGCID{F1: 1, F3: regUGC.F1}); st != 0 {
		t.Fatalf("RequestSetTeamEmblemByUGCID failed status=%d", st)
	} else {
		var ti TeamInfo
		if err := UnmarshalProto(body, &ti); err != nil || ti.F6 != regUGC.F1 {
			t.Fatalf("team emblem UGC mismatch: err=%v F6=%d", err, ti.F6)
		}
	}
	// Alpha sets personal emblem via 1056
	playerEmb := []byte("PILOT_CREST_BYTES")
	if st, _ := callRPCTest(t, srv, "Alpha", 1056, RequestSetPlayerEmblem{F2: playerEmb}); st != 0 {
		t.Fatalf("RequestSetPlayerEmblem failed status=%d", st)
	}

	// Restart server from disk and verify team, password hash, comments, and emblems survived!
	srv2, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatalf("restart New: %v", err)
	}
	st, body = callRPCTest(t, srv2, "Alpha", 1053, RequestGetTeamEmblem{F1: 1})
	if st != 0 {
		t.Fatalf("RequestGetTeamEmblem after restart status=%d", st)
	}
	var te TeamEmblem
	if err := UnmarshalProto(body, &te); err != nil || !bytes.Equal(te.F1, embBytes) || te.F2 != regUGC.F1 {
		t.Fatalf("persisted TeamEmblem mismatch: err=%v len=%d ugc=%d", err, len(te.F1), te.F2)
	}
	st, body = callRPCTest(t, srv2, "Alpha", 1065, RequestGetTeamMemberCommentList{F2: 1})
	if st != 0 {
		t.Fatalf("RequestGetTeamMemberCommentList after restart status=%d", st)
	}
	var cl TeamMemberCommentList
	if err := UnmarshalProto(body, &cl); err != nil || len(cl.F1) != 3 {
		t.Fatalf("persisted comments len=%d err=%v", len(cl.F1), err)
	}
	foundBravoCmt := false
	for _, c := range cl.F1 {
		if c.F1 == 2 && string(c.F2) == "Bring sniper cannons" {
			foundBravoCmt = true
		}
	}
	if !foundBravoCmt {
		t.Fatalf("Bravo comment lost across restart: %+v", cl.F1)
	}

	// Alpha leaves team -> Bravo automatically promoted to leader; Bravo leaves -> Charlie promoted; Charlie leaves -> team deleted
	if st, _ := callRPCTest(t, srv2, "Alpha", 1021, RequestLeaveTeam{F2: 1}); st != 0 {
		t.Fatalf("Alpha RequestLeaveTeam status=%d", st)
	}
	st, body = callRPCTest(t, srv2, "Bravo", 1005, GetTeamInfo{F1: 1, F2: 2})
	var ti TeamInfo
	if st != 0 || UnmarshalProto(body, &ti) != nil || !isTeamLeader(ti, 2) {
		t.Fatalf("Bravo not promoted to leader: %+v", ti.F7)
	}
	// Bravo kicks Charlie via 1022 (F1=caller=2, F2=team=1, F3=target=3, F4=1)
	if st, _ := callRPCTest(t, srv2, "Bravo", 1022, RequestVoteKickTeamRequest{F1: 2, F2: 1, F3: 3, F4: 1}); st != 0 {
		t.Fatalf("leader kick failed status=%d", st)
	}
	// Bravo leaves -> empty team removed
	if st, _ := callRPCTest(t, srv2, "Bravo", 1021, RequestLeaveTeam{F2: 1}); st != 0 {
		t.Fatalf("Bravo leave failed status=%d", st)
	}
	if len(srv2.teams) != 0 {
		t.Fatalf("expected empty team deleted, remaining=%d", len(srv2.teams))
	}
}

func TestPhase2SecurityHardeningAndAsyncPersist(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{
		PrivateKey: key,
		DataDir:    dir,
		GateAddr:   "127.0.0.1:0",
		GameAddr:   "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}

	callRPCTest(t, srv, "Owner", 1003, CreateUserInfo{})
	callRPCTest(t, srv, "Guesser", 1003, CreateUserInfo{})
	if st, _ := callRPCTest(t, srv, "Owner", 1006, CreateTeam{
		F3: []byte("LockTeam"), F4: []byte("LCK"), F8: []byte("rightpw"),
	}); st != 0 {
		t.Fatalf("CreateTeam failed: %d", st)
	}

	// 1. Brute-force throttle: after teamPwMaxFails wrong guesses, even rightpw is locked out.
	for i := 0; i < teamPwMaxFails; i++ {
		if st, _ := callRPCTest(t, srv, "Guesser", 1039, RequestJoinTeamForPasswordType{
			F2: 1, F3: []byte("wrongpw"),
		}); st == 0 {
			t.Fatalf("wrong password accepted on attempt %d", i)
		}
	}
	if st, _ := callRPCTest(t, srv, "Guesser", 1039, RequestJoinTeamForPasswordType{
		F2: 1, F3: []byte("rightpw"),
	}); st == 0 {
		t.Fatal("brute-force throttle failed to lock out after repeated wrong passwords")
	}

	// 2. Per-player UGC quota: maxUGCPerPlayer succeeds, next one fails.
	for i := 0; i < maxUGCPerPlayer; i++ {
		if st, _ := callRPCTest(t, srv, "Owner", 1104, RequestRegisterEmblem{F2: []byte("EMB")}); st != 0 {
			t.Fatalf("UGC register %d failed: %d", i, st)
		}
	}
	if st, _ := callRPCTest(t, srv, "Owner", 1104, RequestRegisterEmblem{F2: []byte("OVER")}); st == 0 {
		t.Fatal("per-player UGC quota was bypassed")
	}

	// 3. Async coalesced persist flushes cleanly on Close() and survives reload.
	if err := srv.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	srv2, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatalf("reload after async Close failed: %v", err)
	}
	if _, ok := srv2.teams[1]; !ok {
		t.Fatal("team lost after async persist Close() flush")
	}
	if len(srv2.ugcOwners) != maxUGCPerPlayer {
		t.Fatalf("ugcOwners=%d want %d after reload", len(srv2.ugcOwners), maxUGCPerPlayer)
	}
}

func TestSearchTeamIDListPredicatesAndWireFormat(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key, DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"LeadA", "LeadB", "LeadC", "LeadClosed", "Searcher"} {
		if st, _ := callRPCTest(t, srv, id, 1003, CreateUserInfo{}); st != 0 {
			t.Fatalf("CreateUserInfo(%s) status=%d", id, st)
		}
	}

	// Team 1: "Ur" (Free/Auto join=2, default unset attrs 0) — exact live repro case
	if st, _ := callRPCTest(t, srv, "LeadA", 1006, CreateTeam{
		F3: []byte("Ur"), F4: []byte("UR"), F7: teamJoinAuto, F14: 1, F15: 1, F20: 1,
	}); st != 0 {
		t.Fatalf("CreateTeam Ur failed: %d", st)
	}
	// Team 2: "RavenNest" (Password join=3, Lang=2, Nat=3, Stance=4, Base=5)
	if st, _ := callRPCTest(t, srv, "LeadB", 1006, CreateTeam{
		F3: []byte("RavenNest"), F4: []byte("RVN"), F7: teamJoinPassword, F8: []byte("pw"),
		F9: 2, F10: 3, F11: 4, F14: 1, F15: 1, F20: 1, F22: 5,
	}); st != 0 {
		t.Fatalf("CreateTeam RavenNest failed: %d", st)
	}
	// Team 3: "Anatolia" (Screening/Approval join=1, Lang=2, Nat=7, Stance=4, Base=9)
	if st, _ := callRPCTest(t, srv, "LeadC", 1006, CreateTeam{
		F3: []byte("Anatolia"), F4: []byte("ANA"), F7: teamJoinApproval,
		F9: 2, F10: 7, F11: 4, F14: 1, F15: 1, F20: 1, F22: 9,
	}); st != 0 {
		t.Fatalf("CreateTeam Anatolia failed: %d", st)
	}
	// Team 4: "BlackOut" (Closed join=0) — exempt from SearchTeamIDList per ACV Tip 88
	if st, _ := callRPCTest(t, srv, "LeadClosed", 1006, CreateTeam{
		F3: []byte("BlackOut"), F4: []byte("BLK"), F7: teamJoinClosed,
		F9: 2, F10: 3, F11: 4, F14: 1, F15: 1, F20: 1, F22: 5,
	}); st != 0 {
		t.Fatalf("CreateTeam BlackOut failed: %d", st)
	}

	// Helper to send raw ACV-style wire bytes to RPC 1019 and decode SearchTeamIDList.
	searchRaw := func(wire []byte) []uint32 {
		t.Helper()
		ss := &session{identity: "Searcher"}
		srv.mu.Lock()
		resp, _ := srv.dispatch(ss, RPC{ID: 1019, Body: wire})
		srv.mu.Unlock()
		if len(resp) < 16 {
			t.Fatalf("short 1019 response: %d", len(resp))
		}
		var out SearchTeamIDList
		if err := UnmarshalProto(resp[16:], &out); err != nil {
			t.Fatalf("unmarshal SearchTeamIDList: %v", err)
		}
		return out.F1
	}

	// 1. Exact wire bytes ACV sends when clicking Search with NO filters:
	//    F1=32, F2=0, F3=TeamSearchItem{F1=1, F2=""}, F4=1
	var noFilterWire ProtoWriter
	noFilterWire.Varint(1, 32)
	noFilterWire.Varint(2, 0)
	var emptyNameCond ProtoWriter
	emptyNameCond.Varint(1, 1)
	emptyNameCond.Bytes(2, []byte{})
	noFilterWire.Bytes(3, emptyNameCond)
	noFilterWire.Varint(4, 1)
	got := searchRaw(noFilterWire)
	if len(got) != 3 {
		t.Fatalf("no-filter search returned %v, want 3 teams", got)
	}

	// 2. Exact wire bytes ACV sends when searching by Team Name "ur" (case-insensitive):
	var urWire ProtoWriter
	urWire.Varint(1, 32)
	urWire.Varint(2, 0)
	var urCond ProtoWriter
	urCond.Varint(1, 1)
	urCond.Bytes(2, []byte("ur"))
	urWire.Bytes(3, urCond)
	urWire.Varint(4, 1)
	got = searchRaw(urWire)
	if len(got) != 1 || got[0] != 1 {
		t.Fatalf("name search 'ur' returned %v, want [1]", got)
	}

	// 3. Exact wire bytes for multi-checkbox JoinType OR (2=Free/Auto OR 3=Password):
	var joinWire ProtoWriter
	joinWire.Varint(1, 32)
	joinWire.Varint(2, 0)
	var jAuto, jPass ProtoWriter
	jAuto.Varint(1, 7)
	jAuto.Varint(8, uint64(teamJoinAuto))
	jPass.Varint(1, 7)
	jPass.Varint(8, uint64(teamJoinPassword))
	joinWire.Bytes(3, jAuto)
	joinWire.Bytes(3, jPass)
	joinWire.Varint(4, 0) // ascending ID order
	got = searchRaw(joinWire)
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("joinType (2 OR 3) returned %v, want [1 2]", got)
	}

	// 4. Combined AND across distinct filter kinds: Language=2 AND Base=5 -> [2] (RavenNest)
	st, body := callRPCTest(t, srv, "Searcher", 1019, RequestSearchTeamIDList{
		F1: 32,
		F3: []TeamSearchItem{
			{F1: 3, F4: 2}, // Language=2
			{F1: 6, F7: 5}, // Base=5
			{F1: 8, F9: 1}, // Activity=Active
		},
	})
	if st != 0 {
		t.Fatalf("combined search status=%d", st)
	}
	var out SearchTeamIDList
	if err := UnmarshalProto(body, &out); err != nil || len(out.F1) != 1 || out.F1[0] != 2 {
		t.Fatalf("combined Lang=2&Base=5 returned %v (err=%v), want [2]", out.F1, err)
	}

	// 5. ModifyMemberChangableTeamInfo (1007) updates Lang/Nat/Base/Stance and is immediately searchable.
	u11, u12, u13, u14 := uint32(11), uint32(12), uint32(13), uint32(14)
	if st, _ := callRPCTest(t, srv, "LeadA", 1007, ModifyMemberChangableTeamInfo{
		F1: 1, F8: &u11, F9: &u12, F23: &u13, F10: &u14,
	}); st != 0 {
		t.Fatalf("ModifyMemberChangableTeamInfo status=%d", st)
	}
	st, body = callRPCTest(t, srv, "Searcher", 1019, RequestSearchTeamIDList{
		F1: 32,
		F3: []TeamSearchItem{
			{F1: 3, F4: 11},
			{F1: 4, F5: 12},
			{F1: 6, F7: 13},
			{F1: 5, F6: 14},
		},
	})
	if st != 0 {
		t.Fatalf("post-modify search status=%d", st)
	}
	if err := UnmarshalProto(body, &out); err != nil || len(out.F1) != 1 || out.F1[0] != 1 {
		t.Fatalf("post-modify search returned %v (err=%v), want [1]", out.F1, err)
	}

	// 6. Pagination (F1=1 limit, F2=1 offset, F4=0 ascending) -> [2]
	st, body = callRPCTest(t, srv, "Searcher", 1019, RequestSearchTeamIDList{
		F1: 1, F2: 1, F4: 0,
	})
	if st != 0 {
		t.Fatalf("paginated search status=%d", st)
	}
	if err := UnmarshalProto(body, &out); err != nil || len(out.F1) != 1 || out.F1[0] != 2 {
		t.Fatalf("paginated search returned %v (err=%v), want [2]", out.F1, err)
	}

	// 7. Non-matching search returns empty SearchTeamIDList (status 0)
	st, body = callRPCTest(t, srv, "Searcher", 1019, RequestSearchTeamIDList{
		F1: 32,
		F3: []TeamSearchItem{{F1: 1, F2: []byte("DoesNotExist")}},
	})
	if st != 0 {
		t.Fatalf("non-matching search status=%d", st)
	}
	if err := UnmarshalProto(body, &out); err != nil || len(out.F1) != 0 {
		t.Fatalf("non-matching search returned %v (err=%v), want []", out.F1, err)
	}

	// 8. RPC 1005 (GetTeamInfo) looks up by F1=teamID even when F2=playerID differs (live ACV wire shape).
	st, body = callRPCTest(t, srv, "Searcher", 1005, GetTeamInfo{F1: 2, F2: 999})
	var gotTeam TeamInfo
	if st != 0 || UnmarshalProto(body, &gotTeam) != nil || gotTeam.F1 != 2 || string(gotTeam.F3) != "RavenNest" {
		t.Fatalf("RPC 1005 GetTeamInfo{F1:2, F2:999} returned status=%d team=%+v, want ID=2 RavenNest", st, gotTeam)
	}

	// 9. RPC 1070 (RequestGetTeamKeyItemList) returns OK empty TeamKeyItemList;
	// RPC 1077 & 1127 return explicit error instead of invalid empty OK bodies.
	st, _ = callRPCTest(t, srv, "LeadA", 1070, GetTeamInfo{F1: 1, F2: 1})
	if st != 0 {
		t.Fatalf("RPC 1070 status=%d, want 0", st)
	}
	for _, rpcID := range []uint32{1077, 1127} {
		if st, _ := callRPCTest(t, srv, "LeadA", rpcID, GetTeamInfo{F1: 1, F2: 1}); st == 0 {
			t.Fatalf("RPC %d unexpectedly returned OK empty body", rpcID)
		}
	}
}

func TestFreeEnlistmentClearsPasswordAndAutoRepairsLegacyState(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()

	// Create password-protected team, then switch to Free Enlistment (teamJoinAuto)
	// while client still transmits a non-empty cached password buffer in q.F7.
	if st, _ := callRPCTest(t, srv, "LeadFree", 1006, CreateTeam{
		F3: []byte("TestTeamPlsIgnore"), F4: []byte("TST"), F7: teamJoinPassword, F8: []byte("oldpw"),
		F14: 1, F15: 1, F20: 1,
	}); st != 0 {
		t.Fatalf("CreateTeam failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "LeadFree", 1041, ModifyLeaderChangableTeamInfo{
		F1: 1, F6: teamJoinAuto, F7: []byte("stale-buffer-pw"), F18: 1,
	}); st != 0 {
		t.Fatalf("ModifyLeaderChangableTeamInfo to Free failed: %d", st)
	}
	// Another pilot must immediately be able to join via RPC 1040 (Free Enlistment).
	if st, _ := callRPCTest(t, srv, "Joiner1", 1040, RequestJoinTeamForAutoType{F2: 1}); st != 0 {
		t.Fatalf("RPC 1040 Free Enlistment join failed after mode switch: status=%d", st)
	}

	// Simulate a legacy persisted team with F16=teamJoinAuto AND a stray PasswordHash,
	// then reload from disk and verify startup auto-repair allows RPC 1040.
	srv.mu.Lock()
	srv.teamExtras[1].PasswordSalt = "deadbeef"
	srv.teamExtras[1].PasswordHash = "pbkdf2$cafebabe"
	srv.stateGen++
	if err := srv.persistSnapshot(srv.snapshotPersistedStateLocked(), srv.stateGen); err != nil {
		srv.mu.Unlock()
		t.Fatalf("persist broken legacy team: %v", err)
	}
	srv.mu.Unlock()
	_ = srv.Close()

	srv2, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	defer srv2.Close()

	if st, _ := callRPCTest(t, srv2, "Joiner2", 1040, RequestJoinTeamForAutoType{F2: 1}); st != 0 {
		t.Fatalf("RPC 1040 Free Enlistment join failed after startup auto-repair: status=%d", st)
	}
}

func TestTeamDissolveReleasesConquestTerritories(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	if st, _ := callRPCTest(t, srv, "SoloLead", 1006, CreateTeam{
		F3: []byte("SoloTerrTeam"), F4: []byte("SOL"), F7: teamJoinAuto,
		F14: 1, F15: 1, F20: 1,
	}); st != 0 {
		t.Fatalf("CreateTeam failed: %d", st)
	}

	// Assign a Conquest territory block & custom defense blob to team 1.
	srv.mu.Lock()
	var ownedBid uint32
	for bid, b := range srv.territories {
		ownedBid = bid
		b.OwnerTeamID = 1
		b.Durability = 500
		b.HasCustomDefense = true
		b.LockedByTeamID = 1
		b.LockExpiresUnix = 9999999999
		srv.landMemBlobs[bid] = []byte("fake-defense-layout")
		break
	}
	srv.mu.Unlock()
	if ownedBid == 0 {
		t.Fatalf("expected at least one default territory block")
	}

	// Leaving solo team dissolves it and must release owned territories back to NPC.
	if st, _ := callRPCTest(t, srv, "SoloLead", 1021, RequestLeaveTeam{F2: 1}); st != 0 {
		t.Fatalf("LeaveTeam (1021) failed: %d", st)
	}

	srv.mu.Lock()
	b := srv.territories[ownedBid]
	_, hasTeam := srv.teams[1]
	_, hasLand := srv.landMemBlobs[ownedBid]
	srv.mu.Unlock()
	if hasTeam {
		t.Fatalf("expected team 1 to be dissolved")
	}
	if b.OwnerTeamID != 0 || b.LockedByTeamID != 0 || b.HasCustomDefense || b.Durability != defaultBlockDurability {
		t.Fatalf("territory %d still orphaned after dissolve: %+v", ownedBid, b)
	}
	if hasLand {
		t.Fatalf("expected custom defense blob for block %d to be cleared", ownedBid)
	}
}

func TestTeamDataPartialUpdateLeaderF8AndCrossTeamJoinFlows(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register 4 pilots so each can own a team and switch teams without prior LeaveTeam (1021).
	pids := map[string]uint32{}
	for _, id := range []string{"Alpha", "Bravo", "Charlie", "Delta"} {
		st, body := callRPCTest(t, srv, id, 1003, CreateUserInfo{})
		if st != 0 {
			t.Fatalf("CreateUserInfo(%s) failed: %d", id, st)
		}
		var u UserInfo
		if err := UnmarshalProto(body, &u); err != nil {
			t.Fatal(err)
		}
		pids[id] = u.F1
	}

	// Alpha creates Screening team (team 1), Bravo creates Free team (2),
	// Charlie creates Password team (3), Delta creates Free team (4).
	if st, _ := callRPCTest(t, srv, "Alpha", 1006, CreateTeam{
		F3: []byte("ScreenTeam"), F4: []byte("SCR"), F7: teamJoinApproval,
		F14: 1, F15: 2, F20: 3,
	}); st != 0 {
		t.Fatalf("CreateTeam Alpha failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Bravo", 1006, CreateTeam{
		F3: []byte("BravoSolo"), F4: []byte("BRV"), F7: teamJoinAuto,
	}); st != 0 {
		t.Fatalf("CreateTeam Bravo failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Charlie", 1006, CreateTeam{
		F3: []byte("PassTeam"), F4: []byte("PAS"), F7: teamJoinPassword, F8: []byte("pw123"),
	}); st != 0 {
		t.Fatalf("CreateTeam Charlie failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Delta", 1006, CreateTeam{
		F3: []byte("FreeTeam"), F4: []byte("FRE"), F7: teamJoinAuto,
	}); st != 0 {
		t.Fatalf("CreateTeam Delta failed: %d", st)
	}

	// 1. Verify TeamInfo.F8 == leader player ID and RPC 1007 single-field edits never clobber other fields.
	st, b1 := callRPCTest(t, srv, "Alpha", 1005, GetTeamInfo{F1: 1})
	if st != 0 {
		t.Fatalf("GetTeamInfo(1) failed: %d", st)
	}
	var ti TeamInfo
	if err := UnmarshalProto(b1, &ti); err != nil {
		t.Fatal(err)
	}
	if ti.F8 != pids["Alpha"] {
		t.Fatalf("TeamInfo.F8 = %d, want Alpha (%d)", ti.F8, pids["Alpha"])
	}
	u32 := func(v uint32) *uint32 { return &v }
	if st, _ := callRPCTest(t, srv, "Alpha", 1007, ModifyMemberChangableTeamInfo{F1: 1, F8: u32(5)}); st != 0 {
		t.Fatalf("1007 opbase failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1007, ModifyMemberChangableTeamInfo{F1: 1, F9: u32(6)}); st != 0 {
		t.Fatalf("1007 lang failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1007, ModifyMemberChangableTeamInfo{F1: 1, F10: u32(7)}); st != 0 {
		t.Fatalf("1007 stance failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1007, ModifyMemberChangableTeamInfo{F1: 1, F13: u32(12)}); st != 0 {
		t.Fatalf("1007 title failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1007, ModifyMemberChangableTeamInfo{F1: 1, F14: u32(9)}); st != 0 {
		t.Fatalf("1007 soldier failed: %d", st)
	}
	if st, body := callRPCTest(t, srv, "Alpha", 1007, ModifyMemberChangableTeamInfo{F1: 1, F24: []byte("Find and destroy!")}); st != 0 {
		t.Fatalf("1007 sortie text failed: %d", st)
	} else {
		var got TeamInfo
		if err := UnmarshalProto(body, &got); err != nil {
			t.Fatal(err)
		}
		if got.F9 != 5 || got.F10 != 6 || got.F11 != 7 || got.F14 != 12 || got.F15 != 9 || string(got.F17) != "Find and destroy!" {
			t.Fatalf("partial 1007 clobbered fields: F9=%d F10=%d F11=%d F14=%d F15=%d F17=%q",
				got.F9, got.F10, got.F11, got.F14, got.F15, string(got.F17))
		}
	}

	// 2. Bravo (currently leader of solo team 2) joins Password team 3 directly via RPC 1039 (no 1021).
	if st, _ := callRPCTest(t, srv, "Bravo", 1039, RequestJoinTeamForPasswordType{F2: 3, F3: []byte("pw123")}); st != 0 {
		t.Fatalf("in-team Bravo 1039 join team 3 failed: %d", st)
	}
	st, ub := callRPCTest(t, srv, "Bravo", 1002, GetUserInfoByPlayerID{F1: pids["Bravo"]})
	var bu UserInfo
	if st != 0 || UnmarshalProto(ub, &bu) != nil || bu.F3 != 3 {
		t.Fatalf("Bravo team after 1039 = %d, want 3", bu.F3)
	}

	// 3. Bravo (currently in team 3) joins Free team 4 directly via RPC 1040 (no 1021).
	if st, _ := callRPCTest(t, srv, "Bravo", 1040, RequestJoinTeamForAutoType{F2: 4}); st != 0 {
		t.Fatalf("in-team Bravo 1040 join team 4 failed: %d", st)
	}
	st, ub = callRPCTest(t, srv, "Bravo", 1002, GetUserInfoByPlayerID{F1: pids["Bravo"]})
	if st != 0 || UnmarshalProto(ub, &bu) != nil || bu.F3 != 4 {
		t.Fatalf("Bravo team after 1040 = %d, want 4", bu.F3)
	}

	// 4. Bravo (currently in team 4) applies to Screening team 1 (1014), Alpha approves (1016),
	//    Bravo sees approval (1018) and switches into team 1 via 1015!
	if st, _ := callRPCTest(t, srv, "Bravo", 1014, RequestJoinTeam{F1: pids["Bravo"], F2: 1}); st != 0 {
		t.Fatalf("in-team Bravo 1014 apply team 1 failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "Alpha", 1016, VoteJoinTeamRequest{F1: pids["Alpha"], F2: 1, F3: pids["Bravo"], F4: 1}); st != 0 {
		t.Fatalf("Alpha 1016 approve in-team Bravo failed: %d", st)
	}
	st, apBody := callRPCTest(t, srv, "Bravo", 1018, GetJoiningTeamStatus{F1: pids["Bravo"]})
	var approvals JoiningTeamStatus
	if st != 0 || UnmarshalProto(apBody, &approvals) != nil || len(approvals.F1) != 1 || approvals.F1[0].F1 != 1 || approvals.F1[0].F2 != 1 {
		t.Fatalf("1018 approvals for Bravo = %+v (st=%d), want [{F1:1 F2:1}]", approvals.F1, st)
	}
	if st, _ := callRPCTest(t, srv, "Bravo", 1015, RequestMoveTeam{F1: pids["Bravo"], F2: 1}); st != 0 {
		t.Fatalf("in-team Bravo 1015 accept screening team 1 failed: %d", st)
	}
	st, ub = callRPCTest(t, srv, "Bravo", 1002, GetUserInfoByPlayerID{F1: pids["Bravo"]})
	if st != 0 || UnmarshalProto(ub, &bu) != nil || bu.F3 != 1 {
		t.Fatalf("Bravo team after 1015 = %d, want 1", bu.F3)
	}

	// 5. Legacy snapshot with TeamInfo.F8 == 0 auto-repairs to leader PID on reload.
	srv.mu.Lock()
	tm1 := srv.teams[1]
	tm1.F8 = 0
	srv.teams[1] = tm1
	srv.stateGen++
	if err := srv.persistSnapshot(srv.snapshotPersistedStateLocked(), srv.stateGen); err != nil {
		srv.mu.Unlock()
		t.Fatalf("persist legacy F8=0: %v", err)
	}
	srv.mu.Unlock()
	_ = srv.Close()

	srv2, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("reload srv2: %v", err)
	}
	defer srv2.Close()
	st, b2 := callRPCTest(t, srv2, "Alpha", 1005, GetTeamInfo{F1: 1})
	var ti2 TeamInfo
	if st != 0 || UnmarshalProto(b2, &ti2) != nil || ti2.F8 != pids["Alpha"] {
		t.Fatalf("reloaded TeamInfo.F8 = %d, want Alpha (%d)", ti2.F8, pids["Alpha"])
	}
}
