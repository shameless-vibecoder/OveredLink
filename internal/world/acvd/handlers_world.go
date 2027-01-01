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
	if areaID == 0 || areaID > 7 {
		areaID = 1
	}
	const restoreTPCost = uint32(100)
	const restoreAuCost = uint64(10_000)

	s.mu.Lock()
	power := int32(1000)
	p := s.playersByID[gs.playerID]
	if a, ok := s.areas[uint32(areaID)]; ok {
		paid := false
		if p != nil && p.TeamID != 0 {
			if t, ok := s.teams[p.TeamID]; ok && t.TeamPoints >= restoreTPCost {
				t.TeamPoints -= restoreTPCost
				paid = true
			}
		}
		if !paid && p != nil && p.Money >= restoreAuCost {
			p.Money -= restoreAuCost
			paid = true
		}
		if !paid {
			s.mu.Unlock()
			return nil, 1, 4
		}
		if a.FrontlineBase == 0 || a.FrontlineBase > 8 {
			a.FrontlineBase = 1
		}
		a.BaseAP += 100
		if a.BaseAP > 1000 {
			a.BaseAP = 1000
		}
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
	for _, spec := range DefaultVerdictAreas {
		cities := make([]CityBasicInfo, 0, spec.Cities)
		for c := uint32(1); c <= spec.Cities; c++ {
			cities = append(cities, CityBasicInfo{CityID: spec.ID*100 + c, Kind: 1})
		}
		w.Bytes(4, marshalPB(AreaBasicInfo{
			AreaID:         spec.ID,
			DefaultFaction: spec.DefaultFaction,
			RegionType:     spec.RegionType,
			Cities:         cities,
		}))
	}
	w.Bytes(6, marshalPB(DateTimeFromTime(time.Unix(season.StartUnix, 0).UTC())))
	w.Bytes(7, marshalPB(DateTimeFromTime(now)))
	return []byte(w), 0, 0
}

// --- Matchmaking / Sortie Lifecycle ---

func (s *Server) handleRegisterPrepare(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	_, hasF4 := firstFieldVarint(fields, 4)
	f5, hasF5 := firstFieldVarint(fields, 5)
	f8, hasF8 := firstFieldVarint(fields, 8)
	sortieKind, _ := firstFieldVarint(fields, 3)

	var areaID uint64
	var missionID uint32
	var isSpecial bool

	if hasF4 || hasF8 {
		// Retail BLUS31194 RequestRegisterPrepare (func_00F3B590 -> func_01856438, 14 fields):
		//   F1=SeasonNum, F2=SeasonPhase, F3=SortieKind (1=Normal, 2=Special),
		//   F4=TeamMode (1|5), F5=BossEventID, F6=Members, F7=Mercs, F8=AreaID (1..7).
		if hasF8 && f8 >= 1 && f8 <= 7 {
			areaID = f8
		}
		isSpecial = sortieKind == 2 || (hasF5 && f5 != 0)
		if hasF5 && f5 >= 3000 && f5 < 4000 {
			missionID = uint32(f5)
		} else if hasF5 && f5 >= 1 && int(f5) <= len(DefaultSpecialBosses) {
			bs := DefaultSpecialBosses[f5-1]
			if areaID == 0 {
				areaID = uint64(bs.AreaID)
			}
			missionID = bs.MissionID
		}
	} else {
		// Compact synthetic test payload support (F1=AreaID, F2=MissionID>=3000, F3=1|2 Special).
		areaID, _ = firstFieldVarint(fields, 1)
		if f2, ok := firstFieldVarint(fields, 2); ok && f2 >= 3000 && f2 < 4000 {
			missionID = uint32(f2)
		}
		isSpecial = sortieKind == 1 || sortieKind == 2
		if f10, ok := firstFieldVarint(fields, 10); ok && f10 != 0 {
			isSpecial = true
		}
	}
	if areaID == 0 || areaID > 7 {
		areaID = 1
	}

	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var teamID, factionID uint32
	if p != nil {
		teamID = p.TeamID
		factionID = p.FactionID
	}
	pid := s.nextPrepID
	s.nextPrepID++
	s.prepares[pid] = &PrepareTicket{
		PrepareID:  pid,
		TeamID:     teamID,
		FactionID:  factionID,
		HostID:     gs.playerID,
		AreaID:     uint32(areaID),
		MissionID:  uint32(missionID),
		SortieKind: uint32(sortieKind),
		IsSpecial:  isSpecial,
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
	if pid == 0 {
		pid = gs.prepareID
	}
	if prep, ok := s.prepares[pid]; ok {
		prep.Negotiating = false
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleStartNegotiate(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	s.mu.Lock()
	if prep, ok := s.prepares[gs.prepareID]; ok {
		prep.Negotiating = true
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleCancelNegotiate(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	s.mu.Lock()
	if prep, ok := s.prepares[gs.prepareID]; ok {
		prep.Negotiating = false
		if prep.MatchedPrepareID != 0 {
			delete(s.prepares, prep.MatchedPrepareID)
		}
		delete(s.prepares, gs.prepareID)
		gs.prepareID = 0
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleReportBriefingEnd(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	return nil, 0, 0
}

func (s *Server) handleReportBattleSessionDisconnect(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	s.mu.Lock()
	if gs.prepareID != 0 {
		delete(s.prepares, gs.prepareID)
		gs.prepareID = 0
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleNotifyMatchRoomInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	matchID, _ := firstFieldVarint(fields, 1)
	roomInfo := firstFieldBytes(fields, 2)

	seen := map[uint32]bool{gs.playerID: true}
	var targets []uint32
	addTarget := func(pid uint32) {
		if pid != 0 && !seen[pid] {
			seen[pid] = true
			targets = append(targets, pid)
		}
	}

	s.mu.Lock()
	// Relay to own team session members.
	for _, pid := range s.sessionRecipientsLocked(gs.playerID) {
		addTarget(pid)
	}
	// Relay to matched opposing team session members if this is a PvP match.
	prepID := matchID
	if prepID == 0 {
		prepID = gs.prepareID
	}
	if prep, ok := s.prepares[prepID]; ok && prep.OpponentHostID != 0 {
		for _, pid := range s.sessionRecipientsLocked(prep.OpponentHostID) {
			addTarget(pid)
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

// Retail playerexp2ratevaluelv.bin thresholds (Lv 0..30).
func playerRankFromExp(exp uint32) uint32 {
	// Lv1=750, Lv2=1500, Lv3=2250, Lv4=3050, ... up to Lv30=29350.
	if exp < 750 {
		return 1
	}
	lv := 1 + exp/950
	if lv > 30 {
		lv = 30
	}
	return lv
}

// Retail offlineexp2teamlv.bin curve milestones.
func teamLevelFromPoints(pts uint32) uint32 {
	switch {
	case pts < 200:
		return 1
	case pts < 2000:
		return 1 + pts/200
	case pts < 9000:
		return 10 + (pts-2000)/350
	case pts < 35200:
		return 30 + (pts-9000)/1310
	default:
		lv := 50 + (pts-35200)/5450
		if lv > 1000 {
			lv = 1000
		}
		return lv
	}
}

func (s *Server) applyBattleOutcomeLocked(p *PlayerRecord, areaID uint32, bossID uint32, victory bool, bossKill bool, grossReward, expenses uint64) BattleRewardInfo {
	if grossReward > 5_000_000 {
		grossReward = 5_000_000
	}
	var netReward uint64
	if grossReward >= expenses {
		netReward = grossReward - expenses
	}
	if victory && grossReward == 0 {
		grossReward = 35_000
		netReward = 35_000
	}
	// Apply net reward (expenses can exceed gross in retail, deducting Au down to 0).
	if grossReward >= expenses {
		if p.Money+netReward > maxPlayerMoney {
			p.Money = maxPlayerMoney
		} else {
			p.Money += netReward
		}
	} else {
		deficit := expenses - grossReward
		if deficit >= p.Money {
			p.Money = 0
		} else {
			p.Money -= deficit
		}
	}

	var teamPts uint64
	var expGain uint32
	if victory {
		p.Wins++
		p.Score += 100
		teamPts = 150
		expGain = 400
	} else {
		p.Losses++
		p.Score += 25
		teamPts = 30
		expGain = 100
	}
	if bossKill {
		p.BossDefeats++
		if bossID == 0 {
			bossID = areaID
			if bossID == 0 {
				bossID = 1
			}
		}
		if p.BossDefeatsByID == nil {
			p.BossDefeatsByID = make(map[uint32]uint32)
		}
		p.BossDefeatsByID[bossID]++
		p.Score += 500
		teamPts += 350
		expGain += 800
		// worldnewsparam.bin [14] = Unknown Weapon sighting / defeat.
		s.appendHeadlineLocked(14, bossID, areaID, p.PlayerID, p.TeamID, time.Now())
	}

	oldRank := p.PlayerRank
	p.PlayerExp += expGain
	newRank := playerRankFromExp(p.PlayerExp)
	if newRank > p.PlayerRank {
		p.PlayerRank = newRank
	}
	var rankDelta uint32
	if p.PlayerRank > oldRank {
		rankDelta = p.PlayerRank - oldRank
	}

	// Update Mercenary rolling 5-mission stats if registered.
	if p.MercActive {
		p.MercMatches++
		pay := uint64(0)
		if victory {
			p.MercWins++
			pay = netReward
		}
		p.MercRecentPay = append(p.MercRecentPay, pay)
		if len(p.MercRecentPay) > 5 {
			p.MercRecentPay = p.MercRecentPay[len(p.MercRecentPay)-5:]
		}
	}

	if p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			t.TeamPoints += uint32(teamPts)
			if victory {
				t.Wins++
			} else {
				t.Losses++
			}
			t.TeamLevel = teamLevelFromPoints(t.TeamPoints)
			t.UpdatedUnix = time.Now().Unix()
		}
	}

	// Apply Verdict War 8-base frontline territorial influence (worldareabattlemapparam.bin).
	if areaID >= 1 && areaID <= 7 && p.FactionID >= 1 && p.FactionID <= 3 {
		if a, ok := s.areas[areaID]; ok && victory {
			now := time.Now()
			if a.FrontlineBase == 0 || a.FrontlineBase > 8 {
				a.FrontlineBase = 1
			}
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
				// Defender victory restores frontline Base AP.
				a.BaseAP += 100
				if a.BaseAP > 1000 {
					a.BaseAP = 1000
				}
				a.Power += 50
				if a.Power > 2000 {
					a.Power = 2000
				}
			} else {
				// Attacker victory reduces frontline Base AP; at 0, base falls and advances toward Base 8 (Tower / V DAY).
				dmg := int32(200)
				if bossKill {
					dmg = 400
				}
				a.BaseAP -= dmg
				a.Power -= 100
				if a.BaseAP <= 0 {
					if a.FrontlineBase < 8 {
						a.FrontlineBase++
						a.BaseAP = 1000
						// worldnewsparam.bin [7] = Base fall.
						s.appendHeadlineLocked(7, areaID, a.FrontlineBase, p.FactionID, 0, now)
						if a.FrontlineBase == 8 {
							a.VDayDeadlineUnix = now.Add(24 * time.Hour).Unix()
						}
					} else {
						// Base 8 (Tower) fell: Area flips to attacking faction!
						oldFac := a.ControllingFaction
						a.ControllingFaction = p.FactionID
						a.FrontlineBase = 1
						a.BaseAP = 1000
						a.Power = 1000
						a.VDayDeadlineUnix = 0
						// worldnewsparam.bin [8] = Area / Tower captured.
						s.appendHeadlineLocked(8, areaID, p.FactionID, oldFac, 0, now)
					}
				}
				if a.Power < 100 {
					a.Power = 100
				}
			}
			a.UpdatedUnix = now.Unix()
		}
	}
	s.markDirtyLocked()
	return BattleRewardInfo{
		GrossReward: grossReward,
		Expenses:    expenses,
		NetReward:   netReward,
		NewMoney:    p.Money,
		TeamPoints:  teamPts,
		RankDelta:   rankDelta,
	}
}

func (s *Server) handleRegisterBattleResult(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	matchID, _ := firstFieldVarint(fields, 1)
	areaID, _ := firstFieldVarint(fields, 2)
	if areaID == 0 || areaID > 7 {
		areaID = 1
	}
	resultCode, hasResult := firstFieldVarint(fields, 3)
	gross, _ := firstFieldVarint(fields, 4)
	exp, _ := firstFieldVarint(fields, 5)
	// ResultCode 1 = victory; 0 or >=2 = defeat/draw (only treat explicit 1 as victory when field 3 is set).
	victory := !hasResult || resultCode == 1
	bossKill := false
	if bk, ok := firstFieldVarint(fields, 6); ok && bk != 0 {
		bossKill = true
	}
	bossID, _ := firstFieldVarint(fields, 7)

	var squadmates []uint32
	s.mu.Lock()
	if matchID != 0 {
		delete(s.prepares, matchID)
	}
	if gs.prepareID != 0 {
		delete(s.prepares, gs.prepareID)
		gs.prepareID = 0
	}
	p := s.playersByID[gs.playerID]
	var reward BattleRewardInfo
	var tr TeamRankInfo
	var teamID uint32
	if p != nil {
		teamID = p.TeamID
		reward = s.applyBattleOutcomeLocked(p, uint32(areaID), uint32(bossID), victory, bossKill, gross, exp)
		if p.TeamID != 0 {
			if t, ok := s.teams[p.TeamID]; ok {
				tr = TeamRankInfo{Rank: t.TeamLevel, Points: t.TeamPoints, Wins: t.Wins, Losses: t.Losses}
			}
		}
		for _, pid := range s.sessionRecipientsLocked(gs.playerID) {
			if pid != gs.playerID {
				squadmates = append(squadmates, pid)
			}
		}
	}
	s.mu.Unlock()

	// Notify squadmates via PushRequestBattleResultFixed (subtype 6).
	if len(squadmates) > 0 {
		pushBody := marshalPB(PushBattleResultFixed{
			MatchID:    matchID,
			AreaID:     uint32(areaID),
			ResultCode: uint32(resultCode),
			TeamID:     teamID,
			Reward:     reward,
		})
		for _, pid := range squadmates {
			s.SendTypedPush(pid, PushSubtypeBattleResultFixed, pushBody)
		}
	}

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
	// F6 = result/clear flag (0 = defeat if explicitly 0 when F7 present; 1 = victory).
	victory := true
	if f6, ok := firstFieldVarint(fields, 6); ok {
		victory = f6 != 0
	}
	bossKill := false
	if f7, ok := firstFieldVarint(fields, 7); ok && f7 != 0 {
		bossKill = true
	}

	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var reward BattleRewardInfo
	if p != nil {
		reward = s.applyBattleOutcomeLocked(p, uint32(areaID), uint32(areaID), victory, bossKill, gross, 0)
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

func (s *Server) computePlayerRankLocked(playerID uint32) (int32, uint32) {
	target := s.playersByID[playerID]
	if target == nil {
		return 1, 0
	}
	rank := int32(1)
	for _, p := range s.playersByID {
		if p.PlayerID == target.PlayerID {
			continue
		}
		if p.Score > target.Score || (p.Score == target.Score && p.PlayerID < target.PlayerID) {
			rank++
		}
	}
	return rank, target.Score
}

func (s *Server) computeTeamRankLocked(teamID uint32) (int32, uint32) {
	target := s.teams[teamID]
	if target == nil {
		return 1, 0
	}
	rank := int32(1)
	for _, t := range s.teams {
		if t.TeamID == target.TeamID {
			continue
		}
		if t.TeamPoints > target.TeamPoints || (t.TeamPoints == target.TeamPoints && t.TeamID < target.TeamID) {
			rank++
		}
	}
	return rank, target.TeamPoints
}

func (s *Server) playerBossDefeatsLocked(p *PlayerRecord, bossID uint32) uint32 {
	if p == nil {
		return 0
	}
	if bossID != 0 && len(p.BossDefeatsByID) > 0 {
		return p.BossDefeatsByID[bossID]
	}
	return p.BossDefeats
}

func (s *Server) handleGetMyPlayerRankingInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	info := PlayerRankingInfo{
		OnlineID:  []byte{},
		PilotName: []byte{},
		Rank:      1,
	}
	if p := s.playersByID[gs.playerID]; p != nil {
		rank, score := s.computePlayerRankLocked(p.PlayerID)
		info = PlayerRankingInfo{
			PlayerID:  p.PlayerID,
			OnlineID:  nonNilStringBytes(p.OnlineID),
			PilotName: nonNilStringBytes(p.PilotName),
			Rank:      rank,
			Score:     score,
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleGetPlayerRankingDetail(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	targetID := gs.playerID
	if v, ok := firstFieldVarint(fields, 1); ok && v != 0 {
		targetID = uint32(v)
	}
	s.mu.Lock()
	rank, score := s.computePlayerRankLocked(targetID)
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Int32(1, rank)
	w.Bytes(2, marshalPB(RankingBasicInfo{Rank: uint32(rank), Score: score}))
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
	// TeamRankingInfo (BLUS31194 0x018972D4) requires all 4 fields including non-nil F2 Name.
	info := TeamRankingInfo{
		Name: []byte{},
		Rank: 0,
	}
	if p := s.playersByID[gs.playerID]; p != nil && p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			rank, pts := s.computeTeamRankLocked(t.TeamID)
			info = TeamRankingInfo{
				TeamID: t.TeamID,
				Name:   nonNilStringBytes(t.Name),
				Rank:   rank,
				Score:  pts,
			}
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleGetTeamRankingDetail(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	var teamID uint32
	if v, ok := firstFieldVarint(fields, 1); ok && v != 0 {
		teamID = uint32(v)
	}
	s.mu.Lock()
	if teamID == 0 {
		if p := s.playersByID[gs.playerID]; p != nil {
			teamID = p.TeamID
		}
	}
	rank, pts := s.computeTeamRankLocked(teamID)
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Int32(1, rank)
	w.Bytes(2, marshalPB(RankingBasicInfo{Rank: uint32(rank), Score: pts}))
	return []byte(w), 0, 0
}

func (s *Server) handleGetDefeatRankingList(payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	bossID := uint32(1)
	if v, ok := firstFieldVarint(fields, 1); ok && v != 0 {
		bossID = uint32(v)
	}
	s.mu.Lock()
	type entry struct {
		p    *PlayerRecord
		defs uint32
	}
	list := make([]entry, 0, len(s.playersByID))
	for _, p := range s.playersByID {
		d := s.playerBossDefeatsLocked(p, bossID)
		if d > 0 {
			list = append(list, entry{p: p, defs: d})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].defs != list[j].defs {
			return list[i].defs > list[j].defs
		}
		return list[i].p.PlayerID < list[j].p.PlayerID
	})
	if len(list) > 50 {
		list = list[:50]
	}
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(len(list)))
	for i, e := range list {
		w.Bytes(2, marshalPB(DefeatRankingInfo{
			Rank:      uint32(i + 1),
			PlayerID:  e.p.PlayerID,
			OnlineID:  nonNilStringBytes(e.p.OnlineID),
			PilotName: nonNilStringBytes(e.p.PilotName),
			BossID:    bossID,
			Defeats:   e.defs,
		}))
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetMyDefeatRankingInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	bossID := uint32(1)
	if v, ok := firstFieldVarint(fields, 1); ok && v != 0 {
		bossID = uint32(v)
	}
	s.mu.Lock()
	info := DefeatRankingInfo{
		Rank:      1,
		OnlineID:  []byte{},
		PilotName: []byte{},
		BossID:    bossID,
	}
	if p := s.playersByID[gs.playerID]; p != nil {
		myDefs := s.playerBossDefeatsLocked(p, bossID)
		rank := uint32(1)
		for _, other := range s.playersByID {
			if other.PlayerID == p.PlayerID {
				continue
			}
			od := s.playerBossDefeatsLocked(other, bossID)
			if od > myDefs || (od == myDefs && other.PlayerID < p.PlayerID) {
				rank++
			}
		}
		info = DefeatRankingInfo{
			Rank:      rank,
			PlayerID:  p.PlayerID,
			OnlineID:  nonNilStringBytes(p.OnlineID),
			PilotName: nonNilStringBytes(p.PilotName),
			BossID:    bossID,
			Defeats:   myDefs,
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleGetDefeatRankingInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	bossID := uint32(1)
	if v, ok := firstFieldVarint(fields, 1); ok && v != 0 {
		bossID = uint32(v)
	}
	s.mu.Lock()
	var defs uint32
	rank := int32(1)
	if p := s.playersByID[gs.playerID]; p != nil {
		defs = s.playerBossDefeatsLocked(p, bossID)
		for _, other := range s.playersByID {
			if other.PlayerID == p.PlayerID {
				continue
			}
			od := s.playerBossDefeatsLocked(other, bossID)
			if od > defs || (od == defs && other.PlayerID < p.PlayerID) {
				rank++
			}
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(bossID))
	w.Bytes(2, marshalPB(RankingBasicInfo{Rank: uint32(rank), Score: defs}))
	return []byte(w), 0, 0
}
