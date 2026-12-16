// SPDX-License-Identifier: MIT
package world

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResetPlayerForUploadSoloAndTeamHandoff(t *testing.T) {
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

	// 1. Resetting an unknown player is a clean no-op with Existed=false.
	res0, err := srv.ResetPlayerForUpload("NobodyHere")
	if err != nil {
		t.Fatalf("ResetPlayerForUpload(unknown) err: %v", err)
	}
	if res0.Existed {
		t.Fatalf("expected Existed=false for unknown user, got %+v", res0)
	}

	// 2. Register SoloPilot via RPC 1073, populate parts (incl. grown), junk listing, team + territory.
	st, _ := callRPCTest(t, srv, "SoloPilot", 1073, RequestRegisterPlayer{F2: []byte("SoloPilot")})
	if st != 0 {
		t.Fatalf("RPC 1073 SoloPilot failed: %#x", st)
	}
	var uSolo UserInfo
	st, body := callRPCTest(t, srv, "SoloPilot", 1001, GetUserInfo{F1: []byte("SoloPilot")})
	if st != 0 {
		t.Fatalf("RPC 1001 SoloPilot failed: %#x", st)
	}
	if err := UnmarshalProto(body, &uSolo); err != nil {
		t.Fatal(err)
	}
	if uSolo.F1 == 0 {
		t.Fatalf("expected non-zero player ID")
	}

	// Seed rich state on SoloPilot (money, parts, grown part, junk pool, solo team, territory).
	srv.mu.Lock()
	p := srv.playersByID[uSolo.F1]
	p.money = 250000
	p.info.F11 = 250000
	p.items = []OwnedPart{
		{ItemID: 10001, Category: 1, PartsID: 100, CurGrow: 0, MaxGrow: 0},
		{ItemID: 10002, Category: 2, PartsID: 200, CurGrow: 5, MaxGrow: 10, IsCustom: true},
	}
	srv.junkPool = append(srv.junkPool,
		JunkListing{LineupID: 1, Part: OwnedPart{ItemID: 10099, CreatorPSN: "SoloPilot"}},
		JunkListing{LineupID: 2, Part: OwnedPart{ItemID: 10100, CreatorPSN: "OtherPilot"}},
	)
	tid := uint32(77)
	p.info.F3 = tid
	srv.teams[tid] = normalizeTeamInfo(TeamInfo{
		F1: tid,
		F3: []byte("SOLO_SQD"),
		F7: []TeamMemberInfo{{F1: uSolo.F1, F2: 1}},
	})
	for _, b := range srv.territories {
		b.OwnerTeamID = tid
		b.HasCustomDefense = true
		break
	}
	srv.mu.Unlock()

	// Verify PilotCardSummary exposes PartsCount and GrownParts before reset.
	card := srv.LookupPilotCard("SoloPilot")
	if !card.Found || card.PartsCount != 2 || card.GrownParts != 1 || card.TeamName != "SOLO_SQD" {
		t.Fatalf("unexpected pilot card before reset: %+v", card)
	}

	resSolo, err := srv.ResetPlayerForUpload("SoloPilot")
	if err != nil {
		t.Fatalf("ResetPlayerForUpload(SoloPilot) err: %v", err)
	}
	if !resSolo.Existed || resSolo.PrevMoney != 250000 || resSolo.PrevPartsCount != 2 ||
		resSolo.PrevGrownParts != 1 || !resSolo.TeamDissolved || !resSolo.BackupTaken {
		t.Fatalf("unexpected solo reset result: %+v", resSolo)
	}
	if _, err := os.Stat(filepath.Join(dir, "backups")); err != nil {
		t.Fatalf("expected backup directory to exist: %v", err)
	}

	// RPC 1001 must now return error status 1 (detail 0x1C USER_NOT_FOUND) so ACV runs
	// offline->online upload (1073->1145->1144), and LookupPilotCard must report Found=false.
	stAfter, _ := callRPCTest(t, srv, "SoloPilot", 1001, GetUserInfo{F1: []byte("SoloPilot")})
	if stAfter != 1 {
		t.Fatalf("RPC 1001 after reset = %#x, want 0x1 (error + detail 0x1C USER_NOT_FOUND)", stAfter)
	}
	if cAfter := srv.LookupPilotCard("SoloPilot"); cAfter.Found {
		t.Fatalf("LookupPilotCard after reset still Found: %+v", cAfter)
	}
	// OtherPilot's junk listing must survive while SoloPilot's was removed; territory must be released.
	srv.mu.Lock()
	if len(srv.junkPool) != 1 || srv.junkPool[0].Part.CreatorPSN != "OtherPilot" {
		srv.mu.Unlock()
		t.Fatalf("unexpected junkPool after reset: %+v", srv.junkPool)
	}
	for _, b := range srv.territories {
		if b.OwnerTeamID == tid {
			srv.mu.Unlock()
			t.Fatalf("territory %d still owned by dissolved team %d", b.ID, tid)
		}
	}
	srv.mu.Unlock()

	// 3. Two-member team: resetting leader must preserve team and transfer leadership to remaining member.
	if st, _ := callRPCTest(t, srv, "LeaderA", 1073, RequestRegisterPlayer{F2: []byte("LeaderA")}); st != 0 {
		t.Fatalf("RPC 1073 LeaderA failed: %#x", st)
	}
	if st, _ := callRPCTest(t, srv, "MemberB", 1073, RequestRegisterPlayer{F2: []byte("MemberB")}); st != 0 {
		t.Fatalf("RPC 1073 MemberB failed: %#x", st)
	}
	srv.mu.Lock()
	pA := srv.players["leadera"]
	pB := srv.players["memberb"]
	tid2 := uint32(88)
	pA.info.F3 = tid2
	pB.info.F3 = tid2
	srv.teams[tid2] = normalizeTeamInfo(TeamInfo{
		F1: tid2,
		F3: []byte("DUO_SQD"),
		F7: []TeamMemberInfo{{F1: pA.info.F1, F2: 1}, {F1: pB.info.F1, F2: 0}},
	})
	pidB := pB.info.F1
	srv.mu.Unlock()

	resDuo, err := srv.ResetPlayerForUpload("LeaderA")
	if err != nil {
		t.Fatalf("ResetPlayerForUpload(LeaderA) err: %v", err)
	}
	if !resDuo.Existed || resDuo.TeamDissolved || resDuo.PrevTeamName != "DUO_SQD" {
		t.Fatalf("unexpected duo reset result: %+v", resDuo)
	}
	srv.mu.Lock()
	tr, ok := srv.teams[tid2]
	if !ok || len(tr.F7) != 1 || tr.F7[0].F1 != pidB || tr.F8 != pidB {
		srv.mu.Unlock()
		t.Fatalf("expected team %d handed off to pid %d (leader F8=%d), got ok=%v F8=%d %+v", tid2, pidB, pidB, ok, tr.F8, tr.F7)
	}
	srv.mu.Unlock()
}
