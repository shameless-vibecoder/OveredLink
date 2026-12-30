// SPDX-License-Identifier: MIT
package world

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAutonomous60DaySchedule0000ZAndWeeklyBosses(t *testing.T) {
	key := rsaKey(t)
	dir := t.TempDir()
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             key,
		DataDir:                dir,
		SeasonDays:             60,
		BossRotateHours:        168,
		AllBossesWeekend:       true,
		AutoResetTerritories:   true,
		PublishBossMissions:    true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Season boundaries must be aligned to exact 00:00:00Z.
	start := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC) // Monday 00:00Z
	end := start.AddDate(0, 0, 60)                         // 2027-02-12 00:00Z
	srv.mu.Lock()
	srv.season = SeasonState{
		Number:    1,
		Name:      "Season 1",
		StartUnix: start.Unix(),
		EndUnix:   end.Unix(),
	}
	// 1. Campaign days 1..56 are not in Finale.
	for wk := 0; wk < 8; wk++ {
		probe := start.AddDate(0, 0, wk*7+3).Add(12 * time.Hour)
		if _, _, finActive := srv.finaleWindowAtLocked(probe); finActive {
			t.Fatalf("week %d unexpectedly in finale", wk+1)
		}
	}

	// 2. Mon-Fri weekly featured boss stays consistent Monday through Friday (no Thursday drift!).
	mon := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) // Mon
	thu := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC) // Thu
	fri := time.Date(2026, 12, 18, 23, 59, 0, 0, time.UTC)
	sat := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) // Sat 00:00Z -> All 5 Surge!
	sun := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nextMon := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

	actMon, upMon, modeMon := srv.bossScheduleAtLocked(mon)
	actThu, _, modeThu := srv.bossScheduleAtLocked(thu)
	actFri, _, modeFri := srv.bossScheduleAtLocked(fri)
	if modeMon != "weekly" || modeThu != "weekly" || modeFri != "weekly" {
		t.Fatalf("expected weekly mode Mon-Fri, got %q/%q/%q", modeMon, modeThu, modeFri)
	}
	if len(actMon) != 1 || len(actThu) != 1 || len(actFri) != 1 {
		t.Fatalf("expected 1 featured boss Mon-Fri, got %d/%d/%d", len(actMon), len(actThu), len(actFri))
	}
	if actMon[0].ID != actThu[0].ID || actMon[0].ID != actFri[0].ID {
		t.Fatalf("weekly boss drifted mid-week: mon=%d thu=%d fri=%d", actMon[0].ID, actThu[0].ID, actFri[0].ID)
	}
	if actMon[0].ID < 3000 || actMon[0].ID > 3004 || actMon[0].AreaName == "" {
		t.Fatalf("expected retail boss ID 3000..3004 with AreaName, got %+v", actMon[0])
	}
	if time.Unix(actMon[0].StartUnix, 0).UTC() != time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC) ||
		time.Unix(actMon[0].EndUnix, 0).UTC() != sat {
		t.Fatalf("unexpected Mon-Fri boss window: %v -> %v", time.Unix(actMon[0].StartUnix, 0).UTC(), time.Unix(actMon[0].EndUnix, 0).UTC())
	}
	if len(upMon) != 1 || upMon[0].StartUnix != nextMon.Unix() {
		t.Fatalf("expected next Monday upcoming boss, got %+v", upMon)
	}

	// 3. Weekend Surge (Sat 00:00Z - Mon 00:00Z): all 5 bosses active, next Monday boss previewed.
	actSat, upSat, modeSat := srv.bossScheduleAtLocked(sat)
	actSun, _, modeSun := srv.bossScheduleAtLocked(sun)
	if modeSat != "weekend_surge" || modeSun != "weekend_surge" || len(actSat) != 5 || len(actSun) != 5 {
		t.Fatalf("expected 5 bosses during weekend surge, got sat=(%s,%d) sun=(%s,%d)", modeSat, len(actSat), modeSun, len(actSun))
	}
	if len(upSat) != 1 || upSat[0].ID != upMon[0].ID || upSat[0].StartUnix != nextMon.Unix() {
		t.Fatalf("weekend surge upcoming mismatch: %+v vs %+v", upSat, upMon)
	}

	// Next Monday rotates cleanly to the next boss in DefaultBossCatalog.
	actNextMon, _, _ := srv.bossScheduleAtLocked(nextMon)
	if len(actNextMon) != 1 || actNextMon[0].ID != upMon[0].ID || actNextMon[0].ID == actMon[0].ID {
		t.Fatalf("next Monday did not rotate to upcoming boss: got %+v want %+v", actNextMon, upMon)
	}

	// 4. Final 4 days (Days 57..60): Season Finale -> all 5 bosses active even on a Tuesday!
	finaleTue := end.Add(-72 * time.Hour) // 3 days before 2027-02-12 00:00Z -> Tuesday 2027-02-09 00:00Z
	_, finEnd, finActive := srv.finaleWindowAtLocked(finaleTue)
	actFin, _, modeFin := srv.bossScheduleAtLocked(finaleTue)
	if !finActive || finEnd != end.Unix() || modeFin != "finale" || len(actFin) != 5 {
		t.Fatalf("expected 4-day season finale with all 5 bosses, got finActive=%v mode=%q len=%d", finActive, modeFin, len(actFin))
	}
	if actFin[0].EndUnix != end.Unix() {
		t.Fatalf("finale end %d != season end %d", actFin[0].EndUnix, end.Unix())
	}

	// 5. Dynamic @Welcome page reflects Finale & 00:00Z timestamp.
	pages := srv.buildWelcomeMessagesLocked(finaleTue)
	if len(pages) == 0 || !strings.Contains(string(pages[0].F3), "FINALE") || !strings.Contains(string(pages[0].F2), "00:00Z") {
		t.Fatalf("unexpected finale @Welcome page: %+v", pages)
	}

	// 6. Hall of Fame winner ranks by Blocks Held -> Wins -> Members, and auto-rollover resets territories at 00:00Z!
	srv.teams[1] = normalizeTeamInfo(TeamInfo{F1: 1, F3: []byte("BigPassiveSquad"), F7: []TeamMemberInfo{{F1: 1}, {F1: 2}, {F1: 3}, {F1: 4}}})
	srv.teams[2] = normalizeTeamInfo(TeamInfo{F1: 2, F3: []byte("ConquestChamps"), F7: []TeamMemberInfo{{F1: 5}}})
	if srv.teams[2].F36 < 2 {
		t.Fatalf("expected TeamInfo.F36 >= 2 for Extra Mission launch gate, got %d", srv.teams[2].F36)
	}
	// Team 2 holds 2 territory blocks; Team 1 holds 0 blocks despite 4 members.
	var claimed int
	for _, tb := range srv.territories {
		tb.OwnerTeamID = 2
		claimed++
		if claimed == 2 {
			break
		}
	}
	srv.mu.Unlock()

	// Verify RPC 1044 WorldInfo satisfies ACV's F2 <= F3 <= F6 invariant at 00:00:00Z.
	req1044, err := MarshalProto(RequestGetWorldInfo{F1: 13})
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	resp1044, _ := srv.dispatch(&session{identity: "Tester"}, RPC{ID: 1044, Body: req1044})
	srv.mu.Unlock()
	body1044, err := ResponseBody(resp1044)
	if err != nil {
		t.Fatalf("RPC 1044 response: %v", err)
	}
	var wi WorldInfo
	if err := UnmarshalProto(body1044, &wi); err != nil {
		t.Fatalf("unmarshal WorldInfo: %v", err)
	}
	if !reflect.DeepEqual(wi.F2, wi.F3) || !reflect.DeepEqual(wi.F3, wi.F6) || wi.F3.F1 != 2027 || wi.F3.F2 != 2 || wi.F3.F3 != 12 || wi.F3.F4 != 0 || wi.F3.F5 != 0 {
		t.Fatalf("WorldInfo F2/F3/F6 must equal season end 2027-02-12 00:00Z, got F2=%+v F3=%+v F6=%+v", wi.F2, wi.F3, wi.F6)
	}

	// Verify RPC 1131 emits valid retail IDs 3000..3004 and all 7 required UTC DateTime tags at 00:00:00Z.
	srv.mu.Lock()
	protoBosses := srv.activeBossProtoListLocked(finaleTue)
	srv.mu.Unlock()
	if len(protoBosses) != 5 {
		t.Fatalf("RPC 1131 expected 5 bosses during finale, got %d", len(protoBosses))
	}
	for _, pb := range protoBosses {
		if pb.F1 < 3000 || pb.F1 > 3004 || pb.F2.F1 != 2027 || pb.F3.F4 != 0 || pb.F3.F5 != 0 {
			t.Fatalf("unexpected RPC 1131 BossMissionInfo: %+v", pb)
		}
		rawDT, err := MarshalProto(pb.F3)
		if err != nil {
			t.Fatalf("marshal DateTime: %v", err)
		}
		fields, err := ParseProto(rawDT)
		if err != nil || len(fields) != 7 {
			t.Fatalf("DateTime at 00:00:00Z must emit all 7 required fields (mask 0x7F), got %d fields err=%v", len(fields), err)
		}
	}

	// Trigger autonomous rollover 5 seconds after 2027-02-12 00:00:00Z.
	rolloverNow := end.Add(5 * time.Second)
	srv.checkAutonomousSeasonRollover(rolloverNow)

	srv.mu.Lock()
	if srv.season.Number != 2 {
		t.Fatalf("expected Season 2 after rollover, got %+v", srv.season)
	}
	if time.Unix(srv.season.StartUnix, 0).UTC() != end {
		t.Fatalf("Season 2 start drifted off 00:00Z: got %v want %v", time.Unix(srv.season.StartUnix, 0).UTC(), end)
	}
	wantS2End := end.AddDate(0, 0, 60)
	if time.Unix(srv.season.EndUnix, 0).UTC() != wantS2End {
		t.Fatalf("Season 2 end drifted off 00:00Z: got %v want %v", time.Unix(srv.season.EndUnix, 0).UTC(), wantS2End)
	}
	if len(srv.hallOfFame) != 1 || srv.hallOfFame[0].TopTeam != "ConquestChamps" {
		t.Fatalf("HallOfFame should rank by blocks held (ConquestChamps), got %+v", srv.hallOfFame)
	}
	for _, tb := range srv.territories {
		if tb.OwnerTeamID != 0 {
			t.Fatalf("territory block %d was not auto-reset on rollover (owner=%d)", tb.ID, tb.OwnerTeamID)
		}
	}
	srv.mu.Unlock()

	// Pre-rollover world backup should have been saved under <dir>/backups.
	baks, err := os.ReadDir(filepath.Join(dir, "backups"))
	if err != nil || len(baks) == 0 {
		t.Fatalf("expected pre-rollover world backup in %s/backups, got entries=%v err=%v", dir, baks, err)
	}
}

func TestSeasonRolloverArchivesTerritoryTotalsTeamsAndPilotStandings(t *testing.T) {
	key := rsaKey(t)
	dir := t.TempDir()
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             key,
		DataDir:                dir,
		SeasonDays:             60,
		BossRotateHours:        168,
		AllBossesWeekend:       true,
		AutoResetTerritories:   true,
		PublishBossMissions:    true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 60)

	srv.mu.Lock()
	srv.season = SeasonState{
		Number:    1,
		Name:      "Season 1",
		StartUnix: start.Unix(),
		EndUnix:   end.Unix(),
	}
	srv.teams[1] = TeamInfo{F1: 1, F3: []byte("Squad Alpha"), F4: []byte("ALP"), F7: []TeamMemberInfo{{F1: 101}, {F1: 102}}}
	srv.teams[2] = TeamInfo{F1: 2, F3: []byte("Squad Bravo"), F4: []byte("BRV"), F7: []TeamMemberInfo{{F1: 103}}}
	srv.nextTeam = 3
	srv.nextPlayer = 104
	srv.teamExtras[1] = &teamExtra{Wins: 9, Losses: 2}
	srv.teamExtras[2] = &teamExtra{Wins: 4, Losses: 3}

	srv.players["raven_ace"] = &player{
		info:  UserInfo{F1: 101, F2: []byte("Raven_Ace"), F3: 1},
		money: 777777,
		items: []OwnedPart{{ItemID: 1, CurGrow: 5}, {ItemID: 2, CurGrow: 3}, {ItemID: 3, CurGrow: 0}},
	}
	srv.players["lynx_two"] = &player{
		info:  UserInfo{F1: 102, F2: []byte("Lynx_Two"), F3: 1},
		items: []OwnedPart{{ItemID: 4, CurGrow: 1}},
	}
	srv.players["merc_vet"] = &player{
		info:  UserInfo{F1: 103, F2: []byte("Merc_Vet"), F3: 2},
		items: []OwnedPart{{ItemID: 5, CurGrow: 2}},
	}
	srv.mercProfiles[101] = &mercenaryProfile{Rank: 1, Sorties: 18}
	srv.mercProfiles[103] = &mercenaryProfile{Rank: 2, Sorties: 11}

	// Assign 14 blocks to Squad Alpha and 5 blocks to Squad Bravo (19/24 claimed).
	var blockIDs []uint32
	for bid := range srv.territories {
		blockIDs = append(blockIDs, bid)
	}
	for i, bid := range blockIDs {
		if i < 14 {
			srv.territories[bid].OwnerTeamID = 1
			srv.territories[bid].BattlesWon = 1
		} else if i < 19 {
			srv.territories[bid].OwnerTeamID = 2
			srv.territories[bid].BattlesWon = 1
		}
	}
	srv.mu.Unlock()

	srv.checkAutonomousSeasonRollover(end.Add(2 * time.Second))
	snap := srv.SeasonsSnapshot()
	if !snap.Enabled || snap.Title != "acv" || snap.Season.Number != 2 {
		t.Fatalf("unexpected SeasonsSnapshot header: %+v", snap)
	}
	if len(snap.BossCatalog) != len(DefaultBossCatalog) {
		t.Fatalf("expected %d bosses in BossCatalog, got %d", len(DefaultBossCatalog), len(snap.BossCatalog))
	}
	if len(snap.Archives) != 1 {
		t.Fatalf("expected 1 archived season, got %+v", snap.Archives)
	}
	rec := snap.Archives[0]
	if rec.Number != 1 || rec.StartUnix != start.Unix() || rec.EndUnix != end.Unix() {
		t.Fatalf("unexpected archived season timestamps: %+v", rec)
	}
	if rec.TopTeam != "Squad Alpha" || rec.TopTeamTag != "ALP" {
		t.Fatalf("expected Squad Alpha [ALP] champion, got %+v", rec)
	}
	if rec.TotalBlocks != 24 || rec.ClaimedBlocks != 19 || rec.BattlesFought < 19 {
		t.Fatalf("unexpected territory/battle totals: total=%d claimed=%d battles=%d", rec.TotalBlocks, rec.ClaimedBlocks, rec.BattlesFought)
	}
	if len(rec.TopTeams) != 2 || rec.TopTeams[0].Blocks != 14 || rec.TopTeams[1].Blocks != 5 {
		t.Fatalf("unexpected archived TopTeams: %+v", rec.TopTeams)
	}
	if len(rec.TopPilots) != 3 || rec.TopPilots[0].Pilot != "Raven_Ace" || rec.TopPilots[0].MercRank != "S" || rec.TopPilots[0].MercSorties != 18 || rec.TopPilots[0].GrownParts != 2 {
		t.Fatalf("unexpected archived TopPilots: %+v", rec.TopPilots)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("close server: %v", err)
	}

	// Reload from disk and confirm persisted archive snapshot survives restart.
	srv2, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             key,
		DataDir:                dir,
		SeasonDays:             60,
		AutoResetTerritories:   true,
		PublishBossMissions:    true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	snap2 := srv2.SeasonsSnapshot()
	if len(snap2.Archives) != 1 || len(snap2.Archives[0].TopPilots) != 3 || snap2.Archives[0].ClaimedBlocks != 19 {
		t.Fatalf("reloaded archive lost enriched fields: %+v", snap2.Archives)
	}
}
