// SPDX-License-Identifier: MIT
package acvd

import (
	"fmt"
	"sort"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

func (s *Server) handleGetWorldBasicInfo() ([]byte, uint32, uint32) {
	s.mu.Lock()
	season := s.season
	s.mu.Unlock()

	areas := make([]AreaBasicInfo, 0, len(DefaultVerdictAreas))
	for _, spec := range DefaultVerdictAreas {
		cities := make([]CityBasicInfo, 0, spec.Cities)
		for c := uint32(1); c <= spec.Cities; c++ {
			cities = append(cities, CityBasicInfo{
				CityID: spec.ID*100 + c,
				Kind:   1,
			})
		}
		areas = append(areas, AreaBasicInfo{
			AreaID:         spec.ID,
			DefaultFaction: spec.DefaultFaction,
			RegionType:     spec.RegionType,
			Cities:         cities,
		})
	}
	startT := time.Unix(season.StartUnix, 0).UTC()
	endT := time.Unix(season.EndUnix, 0).UTC()
	info := WorldBasicInfo{
		WorldID:     VerdictWarWorldID,
		WorldStart:  DateTimeFromTime(startT),
		SeasonNum:   season.Number,
		Areas:       areas,
		WorldStatus: 1,
		FactionIDs:  []uint32{FactionSirius, FactionVenide, FactionEvergreen},
		Season: SeasonInfo{
			SeasonID: season.Number,
			Status:   1,
			WarCycle: 1,
			Start:    DateTimeFromTime(startT),
			End:      DateTimeFromTime(endT),
		},
		Flags: 0,
	}
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleGetWorldCurrentInfo() ([]byte, uint32, uint32) {
	now := time.Now().UTC()
	s.mu.Lock()
	season := s.season
	areas := make([]AreaCurrentInfo, 0, len(DefaultVerdictAreas))
	for _, spec := range DefaultVerdictAreas {
		a := s.areas[spec.ID]
		if a == nil {
			continue
		}
		areas = append(areas, AreaCurrentInfo{
			AreaID:             a.ID,
			ControllingFaction: a.ControllingFaction,
			UpdatedAt:          DateTimeFromTime(time.Unix(a.UpdatedUnix, 0).UTC()),
			Power:              a.Power,
		})
	}
	activeBosses := s.activeBossesLocked(now)
	events := make([]WorldWarEventInfo, 0, len(activeBosses))
	for _, b := range activeBosses {
		rem := uint32(0)
		if b.EndUnix > now.Unix() {
			rem = uint32(b.EndUnix - now.Unix())
		}
		events = append(events, WorldWarEventInfo{
			EventID:    uint64(season.Number)*100 + uint64(b.ID),
			BossID:     b.ID,
			AreaID:     b.AreaID,
			State:      1,
			StartsAt:   DateTimeFromTime(time.Unix(b.StartUnix, 0).UTC()),
			RemainingS: rem,
		})
	}
	headlines := append([]HeadLineNews(nil), s.headlines...)
	s.mu.Unlock()

	cur := WorldCurrentInfo{
		WorldID:   VerdictWarWorldID,
		SeasonID:  season.Number,
		Phase:     season.Phase,
		Areas:     areas,
		Status:    1,
		ServerNow: DateTimeFromTime(now),
		Events:    events,
		Headlines: headlines,
	}
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(cur))
	return []byte(w), 0, 0
}

func (s *Server) handleGetFactionSelection() ([]byte, uint32, uint32) {
	// Offer all 3 Verdict War factions (Sirius=1, Venide=2, Evergreen Family=3).
	var w worldcore.ProtoWriter
	for _, fid := range []uint32{FactionSirius, FactionVenide, FactionEvergreen} {
		var ow worldcore.ProtoWriter
		ow.Varint(1, uint64(fid))
		w.Bytes(1, []byte(ow))
	}
	w.Varint(2, 0)
	return []byte(w), 0, 0
}

func (s *Server) handleJoinFaction(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	fid, ok := firstFieldVarint(fields, 1)
	if !ok || fid < 1 || fid > 3 {
		if fid2, ok2 := firstFieldVarint(fields, 2); ok2 && fid2 >= 1 && fid2 <= 3 {
			fid = fid2
		} else {
			fid = uint64(FactionSirius)
		}
	}
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		p.FactionID = uint32(fid)
		if p.TeamID != 0 {
			if t, ok := s.teams[p.TeamID]; ok {
				t.FactionID = uint32(fid)
				for _, mid := range t.Members {
					if mp := s.playersByID[mid]; mp != nil {
						mp.FactionID = uint32(fid)
					}
				}
			}
		}
		s.markDirtyLocked()
	}
	s.mu.Unlock()

	var w worldcore.ProtoWriter
	w.Varint(1, fid)
	w.Varint(2, 0)
	return []byte(w), 0, 0
}

func (s *Server) handleGetFactionStruggleResult() ([]byte, uint32, uint32) {
	s.mu.Lock()
	counts := [4]uint32{}
	for _, a := range s.areas {
		if a.ControllingFaction >= 1 && a.ControllingFaction <= 3 {
			counts[a.ControllingFaction]++
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	for _, fid := range []uint32{FactionSirius, FactionVenide, FactionEvergreen} {
		var fw worldcore.ProtoWriter
		fw.Varint(1, uint64(fid))
		fw.Varint(2, uint64(counts[fid]))
		fw.Varint(3, uint64(counts[fid]*100))
		fw.Varint(4, 1)
		w.Bytes(1, []byte(fw))
	}
	return []byte(w), 0, 0
}

func (s *Server) handleGetTerritoryInfo(payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	areaID, _ := firstFieldVarint(fields, 1)
	if areaID == 0 {
		areaID = 1
	}
	power := int32(1000)
	s.mu.Lock()
	if a, ok := s.areas[uint32(areaID)]; ok {
		power = a.Power
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Varint(1, areaID)
	w.Int32(2, power)
	return []byte(w), 0, 0
}

func (s *Server) handleGetTerritoryCannonLayout(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	areaID, _ := firstFieldVarint(fields, 1)
	slot, _ := firstFieldVarint(fields, 2)
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var teamID uint32
	if p != nil {
		teamID = p.TeamID
	}
	s.mu.Unlock()

	blobName := fmt.Sprintf("t%d_a%d_s%d.bin", teamID, areaID, slot)
	data, _ := s.readBlob("land", blobName)
	var w worldcore.ProtoWriter
	w.Varint(2, areaID)
	w.Bytes(3, nonNilBytes(data))
	w.Varint(4, slot)
	return []byte(w), 0, 0
}

func (s *Server) handleUpdateTerritoryCannonLayout(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	areaID, _ := firstFieldVarint(fields, 1)
	slot, _ := firstFieldVarint(fields, 2)
	data := firstFieldBytes(fields, 4)
	if len(data) > maxBlobBytes {
		return nil, 1, 2
	}
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var teamID uint32
	if p != nil {
		teamID = p.TeamID
	}
	s.queueWriteBlobLocked("land", fmt.Sprintf("t%d_a%d_s%d.bin", teamID, areaID, slot), data)
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleRestoreTerritory(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	areaID, _ := firstFieldVarint(fields, 2)
	if areaID == 0 {
		areaID = 1
	}
	s.mu.Lock()
	power := int32(1000)
	if a, ok := s.areas[uint32(areaID)]; ok {
		a.Power += 100
		if a.Power > 2000 {
			a.Power = 2000
		}
		a.UpdatedUnix = time.Now().Unix()
		power = a.Power
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Int32(1, power)
	return []byte(w), 0, 0
}

func (s *Server) handleGetWorldLog() ([]byte, uint32, uint32) {
	now := time.Now().UTC()
	s.mu.Lock()
	season := s.season
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(VerdictWarWorldID))
	w.Varint(2, uint64(season.Number))
	w.Bytes(6, marshalPB(DateTimeFromTime(time.Unix(season.StartUnix, 0).UTC())))
	w.Bytes(7, marshalPB(DateTimeFromTime(now)))
	return []byte(w), 0, 0
}

// --- Matchmaking / Sortie Lifecycle ---

func (s *Server) handleRegisterPrepare(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	areaID, _ := firstFieldVarint(fields, 1)
	if areaID == 0 || areaID > 7 {
		areaID = 1
	}
	missionID, _ := firstFieldVarint(fields, 2)
	sortieKind, _ := firstFieldVarint(fields, 3)

	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var teamID uint32
	if p != nil {
		teamID = p.TeamID
	}
	pid := s.nextPrepID
	s.nextPrepID++
	s.prepares[pid] = &PrepareTicket{
		PrepareID:  pid,
		TeamID:     teamID,
		HostID:     gs.playerID,
		AreaID:     uint32(areaID),
		MissionID:  uint32(missionID),
		SortieKind: uint32(sortieKind),
		CreatedAt:  time.Now(),
	}
	gs.prepareID = pid
	s.mu.Unlock()

	var w worldcore.ProtoWriter
	w.Varint(1, pid)
	return []byte(w), 0, 0
}

func (s *Server) handleCancelPrepare(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	s.mu.Lock()
	if !ok || pid == 0 {
		pid = gs.prepareID
	}
	delete(s.prepares, pid)
	if gs.prepareID == pid {
		gs.prepareID = 0
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleBattleStart(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	if pid != 0 {
		delete(s.prepares, pid)
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleNotifyMatchRoomInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	matchID, _ := firstFieldVarint(fields, 1)
	roomInfo := firstFieldBytes(fields, 2)

	var targets []uint32
	s.mu.Lock()
	if gs.teamSessionID != 0 {
		if ts, ok := s.teamSessions[gs.teamSessionID]; ok {
			for pid := range ts.Members {
				if pid != gs.playerID {
					targets = append(targets, pid)
				}
			}
		}
	}
	s.mu.Unlock()

	if len(targets) > 0 && len(roomInfo) > 0 {
		var pw worldcore.ProtoWriter
		pw.Varint(1, matchID)
		pw.Varint(2, matchID)
		pw.Bytes(3, roomInfo)
		body := []byte(pw)
		for _, pid := range targets {
			s.SendTypedPush(pid, PushSubtypeMatchRoomInfo, body)
		}
	}
	return nil, 0, 0
}

func (s *Server) applyBattleOutcomeLocked(p *PlayerRecord, areaID uint32, victory bool, bossKill bool, grossReward, expenses uint64) BattleRewardInfo {
	if grossReward > 5_000_000 {
		grossReward = 5_000_000
	}
	if expenses > grossReward {
		expenses = grossReward
	}
	netReward := grossReward - expenses
	if victory && netReward == 0 {
		netReward = 25_000
		grossReward = 25_000
	}
	if p.Money+netReward > maxPlayerMoney {
		p.Money = maxPlayerMoney
	} else {
		p.Money += netReward
	}
	var teamPts uint64
	if victory {
		p.Wins++
		p.Score += 100
		teamPts = 150
	} else {
		p.Losses++
		p.Score += 25
		teamPts = 30
	}
	if bossKill {
		p.BossDefeats++
		p.Score += 500
		teamPts += 350
	}
	if p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			t.TeamPoints += uint32(teamPts)
			if victory {
				t.Wins++
			} else {
				t.Losses++
			}
			t.TeamLevel = 1 + t.TeamPoints/500
			t.UpdatedUnix = time.Now().Unix()
		}
	}
	// Apply Verdict War territorial influence on the active front.
	if areaID >= 1 && areaID <= 7 && p.FactionID >= 1 && p.FactionID <= 3 {
		if a, ok := s.areas[areaID]; ok && victory {
			a.BattlesWon++
			switch p.FactionID {
			case FactionSirius:
				a.SiriusPoints += 100
			case FactionVenide:
				a.VenidePoints += 100
			case FactionEvergreen:
				a.EvergreenPoints += 100
			}
			if a.ControllingFaction == p.FactionID {
				a.Power += 50
				if a.Power > 2000 {
					a.Power = 2000
				}
			} else {
				a.Power -= 100
				if a.Power <= 0 {
					a.ControllingFaction = p.FactionID
					a.Power = 1000
				}
			}
			a.UpdatedUnix = time.Now().Unix()
		}
	}
	s.markDirtyLocked()
	return BattleRewardInfo{
		GrossReward: grossReward,
		Expenses:    expenses,
		NetReward:   netReward,
		NewMoney:    p.Money,
		TeamPoints:  teamPts,
		RankDelta:   1,
	}
}

func (s *Server) handleRegisterBattleResult(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	areaID, _ := firstFieldVarint(fields, 2)
	if areaID == 0 || areaID > 7 {
		areaID = 1
	}
	resultCode, _ := firstFieldVarint(fields, 3)
	gross, _ := firstFieldVarint(fields, 4)
	exp, _ := firstFieldVarint(fields, 5)
	victory := resultCode == 1 || resultCode == 0
	bossKill := false
	if bk, ok := firstFieldVarint(fields, 6); ok && bk != 0 {
		bossKill = true
	}

	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var reward BattleRewardInfo
	var tr TeamRankInfo
	if p != nil {
		reward = s.applyBattleOutcomeLocked(p, uint32(areaID), victory, bossKill, gross, exp)
		if p.TeamID != 0 {
			if t, ok := s.teams[p.TeamID]; ok {
				tr = TeamRankInfo{Rank: t.TeamLevel, Points: t.TeamPoints, Wins: t.Wins, Losses: t.Losses}
			}
		}
	}
	s.mu.Unlock()

	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(reward))
	w.Bytes(2, marshalPB(tr))
	return []byte(w), 0, 0
}

func (s *Server) handleRegisterNormalBattleResult(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	areaID, _ := firstFieldVarint(fields, 2)
	if areaID == 0 || areaID > 7 {
		areaID = 1
	}
	gross, _ := firstFieldVarint(fields, 5)

	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var reward BattleRewardInfo
	if p != nil {
		reward = s.applyBattleOutcomeLocked(p, uint32(areaID), true, false, gross, 0)
	}
	s.mu.Unlock()

	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(reward))
	return []byte(w), 0, 0
}

func (s *Server) handleGetTeamRecord(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var wins, losses, pts, lvl uint32
	if p := s.playersByID[gs.playerID]; p != nil && p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			wins, losses, pts, lvl = t.Wins, t.Losses, t.TeamPoints, t.TeamLevel
		}
	}
	s.mu.Unlock()
	var winRate float32
	if total := wins + losses; total > 0 {
		winRate = float32(wins) * 100.0 / float32(total)
	}
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(wins))
	w.Varint(2, uint64(losses))
	w.Float(3, winRate)
	w.Varint(5, uint64(pts))
	w.Varint(6, uint64(lvl))
	return []byte(w), 0, 0
}

func (s *Server) handleGetBattleRecord(gs *gameSession) ([]byte, uint32, uint32) {
	return nil, 0, 0
}

func (s *Server) handleGetMyTeamMedalInfo(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	for i := 1; i <= 8; i++ {
		w.Varint(i, 0)
	}
	return []byte(w), 0, 0
}

// --- Leaderboards / Rankings ---

func (s *Server) handleGetPlayerRankingList() ([]byte, uint32, uint32) {
	s.mu.Lock()
	list := make([]*PlayerRecord, 0, len(s.playersByID))
	for _, p := range s.playersByID {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Score != list[j].Score {
			return list[i].Score > list[j].Score
		}
		return list[i].PlayerID < list[j].PlayerID
	})
	if len(list) > 50 {
		list = list[:50]
	}
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(len(list)))
	for i, p := range list {
		w.Bytes(2, marshalPB(PlayerRankingInfo{
			PlayerID:  p.PlayerID,
			OnlineID:  nonNilStringBytes(p.OnlineID),
			PilotName: nonNilStringBytes(p.PilotName),
			Rank:      int32(i + 1),
			Score:     p.Score,
		}))
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetMyPlayerRankingInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var info PlayerRankingInfo
	if p != nil {
		info = PlayerRankingInfo{
			PlayerID:  p.PlayerID,
			OnlineID:  nonNilStringBytes(p.OnlineID),
			PilotName: nonNilStringBytes(p.PilotName),
			Rank:      1,
			Score:     p.Score,
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleGetPlayerRankingDetail(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var score uint32
	if p := s.playersByID[gs.playerID]; p != nil {
		score = p.Score
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Int32(1, 1)
	w.Bytes(2, marshalPB(RankingBasicInfo{Rank: 1, Score: score}))
	return []byte(w), 0, 0
}

func (s *Server) handleGetTeamRankingInfoList() ([]byte, uint32, uint32) {
	s.mu.Lock()
	list := make([]*TeamRecord, 0, len(s.teams))
	for _, t := range s.teams {
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].TeamPoints != list[j].TeamPoints {
			return list[i].TeamPoints > list[j].TeamPoints
		}
		return list[i].TeamID < list[j].TeamID
	})
	if len(list) > 50 {
		list = list[:50]
	}
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(len(list)))
	for i, t := range list {
		w.Bytes(2, marshalPB(TeamRankingInfo{
			TeamID: t.TeamID,
			Name:   nonNilStringBytes(t.Name),
			Rank:   int32(i + 1),
			Score:  t.TeamPoints,
		}))
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetMyTeamRankingInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var info TeamRankingInfo
	if p := s.playersByID[gs.playerID]; p != nil && p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			info = TeamRankingInfo{
				TeamID: t.TeamID,
				Name:   nonNilStringBytes(t.Name),
				Rank:   1,
				Score:  t.TeamPoints,
			}
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleGetTeamRankingDetail(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var pts uint32
	if p := s.playersByID[gs.playerID]; p != nil && p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			pts = t.TeamPoints
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Int32(1, 1)
	w.Bytes(2, marshalPB(RankingBasicInfo{Rank: 1, Score: pts}))
	return []byte(w), 0, 0
}

func (s *Server) handleGetDefeatRankingList() ([]byte, uint32, uint32) {
	s.mu.Lock()
	list := make([]*PlayerRecord, 0, len(s.playersByID))
	for _, p := range s.playersByID {
		if p.BossDefeats > 0 {
			list = append(list, p)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].BossDefeats > list[j].BossDefeats })
	if len(list) > 50 {
		list = list[:50]
	}
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(len(list)))
	for i, p := range list {
		w.Bytes(2, marshalPB(DefeatRankingInfo{
			Rank:      uint32(i + 1),
			PlayerID:  p.PlayerID,
			OnlineID:  nonNilStringBytes(p.OnlineID),
			PilotName: nonNilStringBytes(p.PilotName),
			BossID:    1,
			Defeats:   p.BossDefeats,
		}))
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetMyDefeatRankingInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var info DefeatRankingInfo
	if p := s.playersByID[gs.playerID]; p != nil {
		info = DefeatRankingInfo{
			Rank:      1,
			PlayerID:  p.PlayerID,
			OnlineID:  nonNilStringBytes(p.OnlineID),
			PilotName: nonNilStringBytes(p.PilotName),
			BossID:    1,
			Defeats:   p.BossDefeats,
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleGetDefeatRankingInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var defs uint32
	if p := s.playersByID[gs.playerID]; p != nil {
		defs = p.BossDefeats
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Varint(1, 1)
	w.Bytes(2, marshalPB(RankingBasicInfo{Rank: 1, Score: defs}))
	return []byte(w), 0, 0
}
