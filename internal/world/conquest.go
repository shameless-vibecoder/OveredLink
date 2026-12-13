// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxLandDataBytes       = 65536
	maxHeadlineNews        = 64
	maxArbitrationSessions = 256
	territoryLockTTL       = 15 * time.Minute
	arbitrationSessionTTL  = 30 * time.Minute
	defaultBlockDurability = 1000
	attackerWinDamage      = 500
	defenderWinRepair      = 100
	defaultConquestWorldID = 13 // BLUS30516 hardcoded WorldID (0x0D)
	conquestDistrictsCount = 3  // ACV maps 3 districts per area (func_00907398: 1..3)
)

// ConquestAreaSpec describes one of Armored Core V's 8 continental Conquest areas.
// Wire AreaIDs 1..8 map to client MenuParam AreaIDs 100..107 (func_00FE439C: id + 99)
// and FMG strings 51910..51917 (func_00FE45FC: clientAreaID + 51810).
type ConquestAreaSpec struct {
	ID   uint32 `json:"id"`
	Code string `json:"code"`
	Name string `json:"name"`
	// Normalized 0..1 coordinates on the tactical continental map overlay.
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// DefaultConquestAreas defines the 8 official retail ACV territory areas (wire IDs 1..8).
var DefaultConquestAreas = []ConquestAreaSpec{
	{ID: 1, Code: "SEC-01", Name: "Mining Sector", X: 0.22, Y: 0.28},
	{ID: 2, Code: "SEC-02", Name: "Huge Canyon", X: 0.42, Y: 0.24},
	{ID: 3, Code: "SEC-03", Name: "Abandoned City", X: 0.62, Y: 0.29},
	{ID: 4, Code: "SEC-04", Name: "Alpine Base", X: 0.80, Y: 0.34},
	{ID: 5, Code: "SEC-05", Name: "Executive Sector", X: 0.25, Y: 0.63},
	{ID: 6, Code: "SEC-06", Name: "Abandoned Facility", X: 0.46, Y: 0.68},
	{ID: 7, Code: "SEC-07", Name: "Marine Facility", X: 0.66, Y: 0.66},
	{ID: 8, Code: "SEC-08", Name: "Urban Area", X: 0.82, Y: 0.69},
}

// TerritoryBlock represents a single persistent Conquest territory block.
type TerritoryBlock struct {
	ID               uint32 `json:"id"`
	AreaID           uint32 `json:"area_id"`
	DistrictID       uint32 `json:"district_id"`
	SectionID        uint32 `json:"section_id"`
	Name             string `json:"name"`
	OwnerTeamID      uint32 `json:"owner_team_id"`
	Durability       uint32 `json:"durability"`
	DefensePoints    uint32 `json:"defense_points"`
	BattlesWon       uint32 `json:"battles_won"`
	BattlesLost      uint32 `json:"battles_lost"`
	HasCustomDefense bool   `json:"has_custom_defense,omitempty"`
	CapturedUnix     int64  `json:"captured_unix,omitempty"`
	UpdatedUnix      int64  `json:"updated_unix,omitempty"`
	LockedByTeamID   uint32 `json:"locked_by_team_id,omitempty"`
	LockExpiresUnix  int64  `json:"lock_expires_unix,omitempty"`
}

// HeadlineEvent records notable Conquest captures, defenses, and season milestones.
type HeadlineEvent struct {
	ID          uint64 `json:"id"`
	Category    uint32 `json:"category"` // 1=capture, 2=defense, 3=season, 4=boss
	AreaID      uint32 `json:"area_id,omitempty"`
	BlockID     uint32 `json:"block_id,omitempty"`
	TeamID      uint32 `json:"team_id,omitempty"`
	TeamName    string `json:"team_name,omitempty"`
	Opponent    string `json:"opponent,omitempty"`
	Title       string `json:"title"`
	Summary     string `json:"summary"`
	CreatedUnix int64  `json:"created_unix"`
}

// TerritoryBlockView is the public read-only view exported to /api/world/status & /api/world/territories.
type TerritoryBlockView struct {
	ID               uint32 `json:"id"`
	AreaID           uint32 `json:"area_id"`
	DistrictID       uint32 `json:"district_id"`
	Name             string `json:"name"`
	OwnerTeamID      uint32 `json:"owner_team_id"`
	OwnerTeamName    string `json:"owner_team_name,omitempty"`
	OwnerTeamTag     string `json:"owner_team_tag,omitempty"`
	Durability       uint32 `json:"durability"`
	DefensePoints    uint32 `json:"defense_points"`
	BattlesWon       uint32 `json:"battles_won"`
	BattlesLost      uint32 `json:"battles_lost"`
	HasCustomDefense bool   `json:"has_custom_defense,omitempty"`
	Contested        bool   `json:"contested,omitempty"`
	UpdatedUnix      int64  `json:"updated_unix,omitempty"`
}

// ConquestAreaView summarizes territory control for one of the 8 ACV areas.
type ConquestAreaView struct {
	ID            uint32               `json:"id"`
	Code          string               `json:"code"`
	Name          string               `json:"name"`
	X             float64              `json:"x"`
	Y             float64              `json:"y"`
	LeaderTeamID  uint32               `json:"leader_team_id,omitempty"`
	LeaderTeam    string               `json:"leader_team,omitempty"`
	LeaderTag     string               `json:"leader_tag,omitempty"`
	ClaimedBlocks int                  `json:"claimed_blocks"`
	TotalBlocks   int                  `json:"total_blocks"`
	Contested     bool                 `json:"contested,omitempty"`
	Blocks        []TerritoryBlockView `json:"blocks"`
}

// ConquestSnapshot summarizes global Conquest Territory control for web UI & Admin TUI.
type ConquestSnapshot struct {
	Enabled       bool               `json:"enabled"`
	TotalBlocks   int                `json:"total_blocks"`
	ClaimedBlocks int                `json:"claimed_blocks"`
	Contested     int                `json:"contested"`
	Areas         []ConquestAreaView `json:"areas"`
	Headlines     []HeadlineEvent    `json:"headlines,omitempty"`
}

// BossOverride lets admins force a specific boss or all-bosses surge without restarting.
type BossOverride struct {
	Mode   string `json:"mode,omitempty"` // "", "auto", "all", "single"
	BossID uint32 `json:"boss_id,omitempty"`
}

type arbitrationSession struct {
	key            uint64
	ownerPlayerID  uint32
	attackerTeamID uint32
	defenderTeamID uint32
	areaID         uint32
	districtID     uint32
	blockID        uint32
	battleType     uint32
	locked         bool
	started        bool
	startedAt      time.Time
	createdAt      time.Time
	expiresAt      time.Time
}

type arbitrationResultCache struct {
	ownerPlayerID uint32
	reward        BattleRewardInfo
	expiresAt     time.Time
}

var districtSuffixes = []string{"Alpha", "Bravo", "Gamma"}

func defaultTerritories(nowUnix int64) map[uint32]*TerritoryBlock {
	out := make(map[uint32]*TerritoryBlock, len(DefaultConquestAreas)*conquestDistrictsCount)
	for _, a := range DefaultConquestAreas {
		for d := uint32(1); d <= conquestDistrictsCount; d++ {
			bid := a.ID*10 + d
			out[bid] = &TerritoryBlock{
				ID:            bid,
				AreaID:        a.ID,
				DistrictID:    d,
				SectionID:     1,
				Name:          fmt.Sprintf("%s %s", a.Name, districtSuffixes[d-1]),
				OwnerTeamID:   0,
				Durability:    defaultBlockDurability,
				DefensePoints: 200,
				UpdatedUnix:   nowUnix,
			}
		}
	}
	return out
}

func cloneTerritoryBlock(b *TerritoryBlock) *TerritoryBlock {
	if b == nil {
		return nil
	}
	cp := *b
	return &cp
}

// ensureTerritoriesInitializedLocked seeds the 8 areas x 3 districts (24 blocks)
// on first start and seamlessly migrates legacy 7-area / 4-district state.json
// maps without dropping player/team ownership or custom defense blobs.
func (s *Server) ensureTerritoriesInitializedLocked(now time.Time) bool {
	nowUnix := now.UTC().Unix()
	if len(s.territories) == 0 {
		s.territories = defaultTerritories(nowUnix)
		return true
	}

	changed := false
	canonical := make(map[uint32]struct{}, len(DefaultConquestAreas)*conquestDistrictsCount)
	for _, a := range DefaultConquestAreas {
		for d := uint32(1); d <= conquestDistrictsCount; d++ {
			bid := a.ID*10 + d
			canonical[bid] = struct{}{}
			wantName := fmt.Sprintf("%s %s", a.Name, districtSuffixes[d-1])
			b := s.territories[bid]
			if b == nil {
				s.territories[bid] = &TerritoryBlock{
					ID:            bid,
					AreaID:        a.ID,
					DistrictID:    d,
					SectionID:     1,
					Name:          wantName,
					OwnerTeamID:   0,
					Durability:    defaultBlockDurability,
					DefensePoints: 200,
					UpdatedUnix:   nowUnix,
				}
				changed = true
			} else {
				if b.ID != bid || b.AreaID != a.ID || b.DistrictID != d || b.Name != wantName {
					b.ID = bid
					b.AreaID = a.ID
					b.DistrictID = d
					if b.SectionID == 0 {
						b.SectionID = 1
					}
					b.Name = wantName
					changed = true
				}
			}
		}
	}

	// Collect any legacy blocks outside the canonical 8x3 layout (e.g. legacy DistrictID == 4).
	var legacyIDs []uint32
	for bid := range s.territories {
		if _, ok := canonical[bid]; !ok {
			legacyIDs = append(legacyIDs, bid)
		}
	}
	if len(legacyIDs) > 0 {
		sort.Slice(legacyIDs, func(i, j int) bool { return legacyIDs[i] < legacyIDs[j] })
		for _, bid := range legacyIDs {
			old := s.territories[bid]
			if old != nil && old.OwnerTeamID != 0 {
				// Preserve claimed ownership onto an unclaimed canonical slot (prefer same AreaID).
				var dst *TerritoryBlock
				for d := uint32(1); d <= conquestDistrictsCount; d++ {
					if cand := s.territories[old.AreaID*10+d]; cand != nil && cand.OwnerTeamID == 0 {
						dst = cand
						break
					}
				}
				if dst == nil {
					for _, a := range DefaultConquestAreas {
						for d := uint32(1); d <= conquestDistrictsCount; d++ {
							if cand := s.territories[a.ID*10+d]; cand != nil && cand.OwnerTeamID == 0 {
								dst = cand
								break
							}
						}
						if dst != nil {
							break
						}
					}
				}
				if dst != nil {
					dst.OwnerTeamID = old.OwnerTeamID
					dst.Durability = old.Durability
					dst.DefensePoints = old.DefensePoints
					dst.BattlesWon = old.BattlesWon
					dst.BattlesLost = old.BattlesLost
					dst.HasCustomDefense = old.HasCustomDefense
					dst.CapturedUnix = old.CapturedUnix
					dst.UpdatedUnix = old.UpdatedUnix
					dst.LockedByTeamID = old.LockedByTeamID
					dst.LockExpiresUnix = old.LockExpiresUnix
					if blob, ok := s.landMemBlobs[bid]; ok && len(blob) > 0 {
						s.landMemBlobs[dst.ID] = blob
						s.queueSaveBlobLocked("land", dst.ID, blob)
					}
				}
			}
			delete(s.territories, bid)
			delete(s.landMemBlobs, bid)
			s.queueDeleteBlobLocked("land", bid)
			changed = true
		}
	}
	return changed
}

func (s *Server) findBlockLocked(areaID, districtID, blockID uint32) *TerritoryBlock {
	if blockID != 0 {
		if b := s.territories[blockID]; b != nil {
			return b
		}
	}
	if areaID != 0 && districtID != 0 {
		if b := s.territories[areaID*10+districtID]; b != nil {
			return b
		}
	}
	if areaID != 0 {
		for _, b := range s.sortedBlocksLocked() {
			if b.AreaID == areaID {
				return b
			}
		}
	}
	return nil
}

func (s *Server) sortedBlocksLocked() []*TerritoryBlock {
	ids := make([]uint32, 0, len(s.territories))
	for id := range s.territories {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]*TerritoryBlock, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.territories[id])
	}
	return out
}

func (s *Server) teamNameAndTagLocked(teamID uint32) (string, string) {
	if teamID == 0 {
		return "", ""
	}
	tm, ok := s.teams[teamID]
	if !ok {
		return fmt.Sprintf("Team #%d", teamID), ""
	}
	name := strings.TrimSpace(string(tm.F3))
	if name == "" {
		name = fmt.Sprintf("Team #%d", teamID)
	}
	return name, strings.TrimSpace(string(tm.F4))
}

func (s *Server) addHeadlineLocked(ev HeadlineEvent) {
	s.nextHeadline++
	ev.ID = s.nextHeadline
	if ev.CreatedUnix == 0 {
		ev.CreatedUnix = time.Now().UTC().Unix()
	}
	s.headlines = append(s.headlines, ev)
	if len(s.headlines) > maxHeadlineNews {
		s.headlines = append([]HeadlineEvent(nil), s.headlines[len(s.headlines)-maxHeadlineNews:]...)
	}
}

func (s *Server) sweepConquestLocked(now time.Time) {
	nowUnix := now.UTC().Unix()
	for _, b := range s.territories {
		if b.LockedByTeamID != 0 && b.LockExpiresUnix > 0 && nowUnix >= b.LockExpiresUnix {
			b.LockedByTeamID = 0
			b.LockExpiresUnix = 0
		}
	}
	for k, a := range s.arbitrations {
		if !a.expiresAt.IsZero() && now.After(a.expiresAt) {
			delete(s.arbitrations, k)
		}
	}
	for k, c := range s.arbResults {
		if !c.expiresAt.IsZero() && now.After(c.expiresAt) {
			delete(s.arbResults, k)
		}
	}
}

func (s *Server) cleanupPlayerConquestLocked(playerID uint32) {
	for k, a := range s.arbitrations {
		if a.ownerPlayerID == playerID {
			if b := s.territories[a.blockID]; b != nil && b.LockedByTeamID == a.attackerTeamID {
				b.LockedByTeamID = 0
				b.LockExpiresUnix = 0
			}
			delete(s.arbitrations, k)
		}
	}
}

func randomArbitrationKey() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(b[:]) & 0x7FFFFFFFFFFFFFFF
	if v == 0 {
		v = 1
	}
	return v, nil
}

func (s *Server) clearLandBlobLocked(bid uint32) {
	delete(s.landMemBlobs, bid)
	s.queueDeleteBlobLocked("land", bid)
}

func (s *Server) clearAllLandBlobsLocked() {
	seen := make(map[uint32]struct{}, len(s.landMemBlobs)+len(s.territories))
	for bid := range s.landMemBlobs {
		seen[bid] = struct{}{}
	}
	for bid := range s.territories {
		seen[bid] = struct{}{}
	}
	s.landMemBlobs = make(map[uint32][]byte)
	for bid := range seen {
		s.queueDeleteBlobLocked("land", bid)
	}
}

func (s *Server) buildWorldDataForAreaMenuLocked(worldID uint32, now time.Time) WorldDataForAreaMenu {
	if worldID == 0 {
		worldID = defaultConquestWorldID
	}
	s.ensureTerritoriesInitializedLocked(now)
	sortedBlocks := s.sortedBlocksLocked()
	areas := make([]AreaDataForAreaMenu, 0, len(DefaultConquestAreas))
	for _, spec := range DefaultConquestAreas {
		counts := make(map[uint32]int)
		teamPts := make(map[uint32]uint64)
		total := 0
		areaBlocks := make([]*TerritoryBlock, 0, conquestDistrictsCount)
		for _, b := range sortedBlocks {
			if b.AreaID != spec.ID {
				continue
			}
			areaBlocks = append(areaBlocks, b)
			total++
			counts[b.OwnerTeamID]++
			if b.OwnerTeamID != 0 {
				teamPts[b.OwnerTeamID] += uint64(b.DefensePoints + b.BattlesWon*100)
			}
		}

		// Compute top-3 area team rankings (func_00FE4A3C reads District 3's top-3 slots as Area Leaders).
		type rankAcc struct {
			teamID uint32
			blocks int
			points uint64
		}
		areaAcc := make([]rankAcc, 0, len(teamPts))
		for tid, pts := range teamPts {
			areaAcc = append(areaAcc, rankAcc{teamID: tid, blocks: counts[tid], points: pts})
		}
		sort.Slice(areaAcc, func(i, j int) bool {
			if areaAcc[i].blocks != areaAcc[j].blocks {
				return areaAcc[i].blocks > areaAcc[j].blocks
			}
			if areaAcc[i].points != areaAcc[j].points {
				return areaAcc[i].points > areaAcc[j].points
			}
			return areaAcc[i].teamID < areaAcc[j].teamID
		})
		areaTopRanks := make([]DistrictRankingInfo, 0, 3)
		for i, ra := range areaAcc {
			if i >= 3 {
				break
			}
			tname, _ := s.teamNameAndTagLocked(ra.teamID)
			areaTopRanks = append(areaTopRanks, DistrictRankingInfo{
				F1: ra.teamID,
				F2: []byte(tname),
				F3: ra.points,
				F4: uint32(i + 1),
			})
		}

		districts := make([]DistrictDataForAreaMenu, 0, len(areaBlocks))
		for _, b := range areaBlocks {
			var ranks []DistrictRankingInfo
			if b.DistrictID == conquestDistrictsCount {
				ranks = areaTopRanks
			} else if b.OwnerTeamID != 0 {
				tname, _ := s.teamNameAndTagLocked(b.OwnerTeamID)
				ranks = append(ranks, DistrictRankingInfo{
					F1: b.OwnerTeamID,
					F2: []byte(tname),
					F3: uint64(b.DefensePoints + b.BattlesWon*100),
					F4: 1,
				})
			}
			districts = append(districts, DistrictDataForAreaMenu{
				F1: DistrictInfo{
					F1: worldID,
					F2: spec.ID,
					F3: b.DistrictID,
					F4: b.OwnerTeamID,
					F5: b.Durability,
					F6: b.DefensePoints,
					F7: b.BattlesWon,
				},
				F2: ranks,
			})
		}
		if total == 0 {
			total = 1
		}
		var occs []OccupationInfo
		var topTeam uint32
		topCount := 0
		for tid, c := range counts {
			pct := float32(c) * 100.0 / float32(total)
			occs = append(occs, OccupationInfo{F1: tid, F2: pct})
			if tid != 0 && (c > topCount || (c == topCount && (topTeam == 0 || tid < topTeam))) {
				topTeam = tid
				topCount = c
			}
		}
		sort.Slice(occs, func(i, j int) bool {
			if occs[i].F2 != occs[j].F2 {
				return occs[i].F2 > occs[j].F2
			}
			return occs[i].F1 < occs[j].F1
		})
		areas = append(areas, AreaDataForAreaMenu{
			F1: AreaInfo{
				F1: worldID,
				F2: spec.ID,
				F3: topTeam,
				F4: []byte(spec.Name),
				F5: occs,
				F6: uint32(total),
				F7: uint32(topCount),
				F8: 0,
				F9: uint32(total),
			},
			F2: districts,
		})
	}
	grades := []WorldDataTerritoryGrade{
		{F1: 1, F2: 0.0, F3: 25.0, F4: 1, F5: 100, F6: 1, F7: 0},
		{F1: 2, F2: 25.0, F3: 50.0, F4: 2, F5: 250, F6: 2, F7: 0},
		{F1: 3, F2: 50.0, F3: 100.0, F4: 3, F5: 500, F6: 3, F7: 0},
	}
	return WorldDataForAreaMenu{
		F1: worldID,
		F2: areas,
		F3: grades,
	}
}

func (s *Server) teamTerritoryStatsLocked(areaID uint32) []AreaRankingInfo {
	type acc struct {
		teamID uint32
		blocks []uint32
		wins   uint32
		points uint64
	}
	byTeam := make(map[uint32]*acc)
	for tid := range s.teams {
		byTeam[tid] = &acc{teamID: tid}
	}
	for _, b := range s.sortedBlocksLocked() {
		if areaID != 0 && b.AreaID != areaID {
			continue
		}
		if b.OwnerTeamID == 0 {
			continue
		}
		a := byTeam[b.OwnerTeamID]
		if a == nil {
			a = &acc{teamID: b.OwnerTeamID}
			byTeam[b.OwnerTeamID] = a
		}
		a.blocks = append(a.blocks, b.ID)
		a.wins += b.BattlesWon
		a.points += uint64(b.Durability) + uint64(b.DefensePoints) + uint64(b.BattlesWon)*250
	}
	list := make([]AreaRankingInfo, 0, len(byTeam))
	for _, a := range byTeam {
		tname, _ := s.teamNameAndTagLocked(a.teamID)
		list = append(list, AreaRankingInfo{
			F2: nonNilBytes([]byte(tname)),
			F3: a.teamID,
			F4: areaID,
			F5: uint32(len(a.blocks)),
			F7: a.points,
			F8: a.wins,
			F9: uint32(len(a.blocks)),
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].F5 != list[j].F5 {
			return list[i].F5 > list[j].F5
		}
		if list[i].F7 != list[j].F7 {
			return list[i].F7 > list[j].F7
		}
		return list[i].F3 < list[j].F3
	})
	for i := range list {
		list[i].F1 = uint32(i + 1)
	}
	return list
}

func blockDynamicProto(b *TerritoryBlock, now time.Time) BlockDynamicInfo {
	capT := now
	if b.CapturedUnix > 0 {
		capT = time.Unix(b.CapturedUnix, 0).UTC()
	}
	updT := now
	if b.UpdatedUnix > 0 {
		updT = time.Unix(b.UpdatedUnix, 0).UTC()
	}
	locked := b.LockedByTeamID != 0 && b.LockExpiresUnix > now.UTC().Unix()
	return BlockDynamicInfo{
		F1:  b.OwnerTeamID,
		F2:  b.Durability,
		F3:  b.DefensePoints,
		F4:  dateTimeFrom(capT),
		F6:  dateTimeFrom(updT),
		F7:  b.BattlesWon,
		F8:  b.BattlesLost,
		F9:  0,
		F10: locked,
		F11: b.HasCustomDefense,
	}
}

// dispatchConquest handles Phase 3 Conquest, Territory, Defense Land Data,
// Battle Lot, Arbitration, Area Ranking, Headline News, and Cannon RPCs.
// Called under s.mu.
func (s *Server) dispatchConquest(ss *session, r RPC) ([]byte, bool, bool) {
	decode := func(m any) bool { return UnmarshalProto(r.Body, m) == nil }
	now := time.Now().UTC()
	s.ensureTerritoriesInitializedLocked(now)

	switch r.ID {
	case 1010: // RequestGetAreaIDList -> AreaIDList
		var q RequestGetAreaIDList
		if !decode(&q) {
			return rpcError(), false, true
		}
		ids := make([]uint32, 0, len(DefaultConquestAreas))
		for _, a := range DefaultConquestAreas {
			ids = append(ids, a.ID)
		}
		return marshalOK(AreaIDList{F1: ids}), false, true

	case 1088: // RequestGetWorldDataForAreaMenu -> WorldDataForAreaMenu
		var q RequestGetWorldDataForAreaMenu
		if !decode(&q) {
			return rpcError(), false, true
		}
		return marshalOK(s.buildWorldDataForAreaMenuLocked(q.F2, now)), false, true

	case 1087: // RequestGetTeamOwnBlockInfoList -> OwnTeamBlockInfoList
		var q RequestGetTeamOwnBlockInfoList
		if !decode(&q) {
			return rpcError(), false, true
		}
		teamID := q.F2
		if teamID == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				teamID = p.info.F3
			}
		}
		var out []OwnTeamBlockInfo
		if teamID != 0 {
			for _, b := range s.sortedBlocksLocked() {
				if b.OwnerTeamID != teamID {
					continue
				}
				if q.F4 >= 1 && q.F4 <= uint32(len(DefaultConquestAreas)) && b.AreaID != q.F4 {
					continue
				}
				capT := now
				if b.CapturedUnix > 0 {
					capT = time.Unix(b.CapturedUnix, 0).UTC()
				}
				updT := now
				if b.UpdatedUnix > 0 {
					updT = time.Unix(b.UpdatedUnix, 0).UTC()
				}
				var lockState uint32
				if b.LockedByTeamID != 0 && b.LockExpiresUnix > now.Unix() {
					lockState = 1
				}
				out = append(out, OwnTeamBlockInfo{
					F1:  b.AreaID,
					F2:  b.DistrictID,
					F3:  b.SectionID,
					F4:  b.ID,
					F5:  b.Durability,
					F6:  b.DefensePoints,
					F7:  normalizeUpdateDateInfo(UpdateDateInfo{F4: dateTimeFrom(updT)}),
					F8:  b.BattlesWon,
					F9:  b.BattlesLost,
					F10: 1,
					F11: boolToU32(b.HasCustomDefense),
					F12: 1,
					F13: lockState,
					F14: dateTimeFrom(capT),
				})
			}
		}
		return marshalOK(OwnTeamBlockInfoList{F1: out}), false, true

	case 1058: // RequestGetBlockLandData -> BlockLandData
		var q RequestGetBlockLandData
		if !decode(&q) {
			return rpcError(), false, true
		}
		b := s.findBlockLocked(q.F3, q.F4, q.F6)
		if b == nil {
			return marshalOK(BlockLandData{F1: []byte{}}), false, true
		}
		blob := s.landMemBlobs[b.ID]
		if len(blob) == 0 {
			if ov, found, deleted := s.lookupOverlayBlobLocked("land", uint64(b.ID), false); found {
				if !deleted {
					blob = ov
				}
			} else if s.store != nil {
				blob = s.store.loadBlob("land", b.ID, maxLandDataBytes)
			}
		}
		return marshalOK(BlockLandData{F1: nonNilBytes(blob)}), false, true

	case 1059: // RequestUpdateBlockLandData -> EMPTY
		var q RequestUpdateBlockLandData
		if !decode(&q) || len(q.F7) > maxLandDataBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		b := s.findBlockLocked(q.F3, q.F4, q.F6)
		if b == nil || b.OwnerTeamID != p.info.F3 {
			return rpcError(), false, true
		}
		prevBlob := s.landMemBlobs[b.ID]
		prevHas := b.HasCustomDefense
		prevDef := b.DefensePoints
		prevUpd := b.UpdatedUnix
		blob := bytes.Clone(q.F7)
		s.landMemBlobs[b.ID] = blob
		b.HasCustomDefense = len(blob) > 0
		if q.F8 > 0 && q.F8 <= 100000 {
			b.DefensePoints = q.F8
		}
		b.UpdatedUnix = now.Unix()
		if err := s.persistBlobWhileUnlocking("land", b.ID, blob); err != nil {
			s.landMemBlobs[b.ID] = prevBlob
			b.HasCustomDefense, b.DefensePoints, b.UpdatedUnix = prevHas, prevDef, prevUpd
			return rpcError(), false, true
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1096: // RequestGetAttackableNPCBlock -> AttackableNPCBlock
		var q RequestGetAttackableNPCBlock
		if !decode(&q) {
			return rpcError(), false, true
		}
		for _, b := range s.sortedBlocksLocked() {
			if q.F4 != 0 && b.AreaID != q.F4 {
				continue
			}
			if q.F5 != 0 && b.DistrictID != q.F5 {
				continue
			}
			if b.OwnerTeamID == 0 && (b.LockedByTeamID == 0 || now.Unix() >= b.LockExpiresUnix) {
				return marshalOK(AttackableNPCBlock{
					F1: true,
					F2: defaultConquestWorldID,
					F3: b.AreaID,
					F4: b.DistrictID,
					F5: b.SectionID,
					F6: b.ID,
					F7: 1,
				}), false, true
			}
		}
		return marshalOK(AttackableNPCBlock{F1: false, F2: defaultConquestWorldID}), false, true

	case 1113: // RequestNpcDecisiveBattleLot -> NpcDecisiveBattleLotResult
		var q RequestNpcDecisiveBattleLot
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return marshalOK(NpcDecisiveBattleLotResult{F1: defaultConquestWorldID, F8: false}), false, true
		}
		for _, b := range s.sortedBlocksLocked() {
			if q.F3 != 0 && b.AreaID != q.F3 {
				continue
			}
			if b.OwnerTeamID != p.info.F3 && (b.LockedByTeamID == 0 || now.Unix() >= b.LockExpiresUnix) {
				b.LockedByTeamID = p.info.F3
				b.LockExpiresUnix = now.Add(territoryLockTTL).Unix()
				return marshalOK(NpcDecisiveBattleLotResult{
					F1: defaultConquestWorldID,
					F2: b.AreaID,
					F3: b.DistrictID,
					F4: b.SectionID,
					F5: b.ID,
					F6: b.OwnerTeamID,
					F8: true,
				}), false, true
			}
		}
		return marshalOK(NpcDecisiveBattleLotResult{F1: defaultConquestWorldID, F8: false}), false, true

	case 1114: // RequestUnlockNpcDecisiveBattle -> EMPTY
		var q RequestUnlockNpcDecisiveBattle
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p != nil {
			if b := s.findBlockLocked(q.F3, q.F4, q.F6); b != nil && b.LockedByTeamID == p.info.F3 {
				b.LockedByTeamID = 0
				b.LockExpiresUnix = 0
			}
		}
		return OKResponse(nil), false, true

	case 1138: // RequestDefenderDecisiveBattleLot -> DefenderDecisiveBattleLotResult
		var q RequestDefenderDecisiveBattleLot
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return marshalOK(DefenderDecisiveBattleLotResult{F1: false, F2: []byte{}}), false, true
		}
		// Find any territory owned by caller's team that is currently under attack (locked).
		for _, b := range s.sortedBlocksLocked() {
			if b.OwnerTeamID == p.info.F3 && b.LockedByTeamID != 0 && now.Unix() < b.LockExpiresUnix {
				return marshalOK(DefenderDecisiveBattleLotResult{
					F1: true,
					F2: []byte{},
					F3: b.AreaID,
					F4: b.DistrictID,
					F5: b.SectionID,
					F6: b.ID,
					F7: b.LockedByTeamID,
				}), false, true
			}
		}
		return marshalOK(DefenderDecisiveBattleLotResult{F1: false, F2: []byte{}}), false, true

	case 1139: // RequestAttackMissionBattleLot -> AttackMissionBattleLotResult
		var q RequestAttackMissionBattleLot
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		var target *TerritoryBlock
		if q.F7 != 0 {
			cand := s.findBlockLocked(q.F4, q.F5, q.F7)
			if cand != nil && cand.OwnerTeamID != p.info.F3 &&
				(cand.LockedByTeamID == 0 || cand.LockedByTeamID == p.info.F3 || now.Unix() >= cand.LockExpiresUnix) {
				target = cand
			}
		}
		if target == nil {
			areaSet := make(map[uint32]bool, len(q.F3)+1)
			if q.F4 != 0 {
				areaSet[q.F4] = true
			}
			for _, aid := range q.F3 {
				areaSet[aid] = true
			}
			for _, b := range s.sortedBlocksLocked() {
				if len(areaSet) > 0 && !areaSet[b.AreaID] {
					continue
				}
				if b.OwnerTeamID == p.info.F3 {
					continue
				}
				if !q.F9 && b.OwnerTeamID == 0 {
					continue
				}
				if b.LockedByTeamID == 0 || b.LockedByTeamID == p.info.F3 || now.Unix() >= b.LockExpiresUnix {
					target = b
					break
				}
			}
		}
		if target == nil {
			// Fallback to any unlocked non-self block so solo/small servers can always invade.
			for _, b := range s.sortedBlocksLocked() {
				if b.OwnerTeamID != p.info.F3 && (b.LockedByTeamID == 0 || now.Unix() >= b.LockExpiresUnix) {
					target = b
					break
				}
			}
		}
		if target == nil {
			return marshalOK(AttackMissionBattleLotResult{
				F6: BlockDynamicInfo{F4: dateTimeFrom(now), F6: dateTimeFrom(now)},
				F7: []byte{},
				F8: 1,
			}), false, true
		}
		target.LockedByTeamID = p.info.F3
		target.LockExpiresUnix = now.Add(territoryLockTTL).Unix()
		return marshalOK(AttackMissionBattleLotResult{
			F1: target.AreaID,
			F2: target.DistrictID,
			F3: target.SectionID,
			F4: target.ID,
			F5: target.OwnerTeamID,
			F6: blockDynamicProto(target, now),
			F7: []byte{},
			F8: 0,
		}), false, true

	case 1083: // RequestRegisterArbitrationBattlePrepare -> ArbitrationBattleSessionKey
		var q RequestRegisterArbitrationBattlePrepare
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		if _, ok := s.teams[p.info.F3]; !ok {
			return rpcError(), false, true
		}
		// Never allow a caller to prepare arbitration on behalf of another team.
		if q.F2 != 0 && q.F2 != p.info.F3 {
			return rpcError(), false, true
		}
		attackerID := p.info.F3
		b := s.findBlockLocked(q.F6, q.F7, q.F8)
		if b == nil || b.OwnerTeamID == attackerID {
			return rpcError(), false, true
		}
		if b.LockedByTeamID != 0 && b.LockedByTeamID != attackerID && now.Unix() < b.LockExpiresUnix {
			return rpcError(), false, true
		}
		if len(s.arbitrations) >= maxArbitrationSessions {
			s.sweepConquestLocked(now)
			if len(s.arbitrations) >= maxArbitrationSessions {
				return rpcError(), false, true
			}
		}
		var key uint64
		for i := 0; i < 8; i++ {
			k, err := randomArbitrationKey()
			if err != nil {
				return rpcError(), false, true
			}
			if s.arbitrations[k] == nil && s.arbResults[k] == nil {
				key = k
				break
			}
		}
		if key == 0 {
			return rpcError(), false, true
		}
		defenderID := b.OwnerTeamID
		locked := false
		if q.F4 {
			b.LockedByTeamID = attackerID
			b.LockExpiresUnix = now.Add(territoryLockTTL).Unix()
			locked = true
		}
		s.arbitrations[key] = &arbitrationSession{
			key:            key,
			ownerPlayerID:  p.info.F1,
			attackerTeamID: attackerID,
			defenderTeamID: defenderID,
			areaID:         b.AreaID,
			districtID:     b.DistrictID,
			blockID:        b.ID,
			battleType:     q.F3,
			locked:         locked,
			createdAt:      now,
			expiresAt:      now.Add(arbitrationSessionTTL),
		}
		return marshalOK(ArbitrationBattleSessionKey{F1: key}), false, true

	case 1084: // RequestCancelArbitrationBattlePrepare -> EMPTY
		var q RequestCancelArbitrationBattlePrepare
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		if a := s.arbitrations[q.F3]; a != nil && a.ownerPlayerID == p.info.F1 {
			if b := s.territories[a.blockID]; b != nil && b.LockedByTeamID == a.attackerTeamID {
				b.LockedByTeamID = 0
				b.LockExpiresUnix = 0
			}
			delete(s.arbitrations, q.F3)
		}
		return OKResponse(nil), false, true

	case 1085: // RequestArbitrationBattleStart -> EMPTY
		var q RequestArbitrationBattleStart
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		a := s.arbitrations[q.F2]
		if p == nil || a == nil || a.ownerPlayerID != p.info.F1 || (!a.expiresAt.IsZero() && now.After(a.expiresAt)) {
			return rpcError(), false, true
		}
		a.started = true
		if a.startedAt.IsZero() {
			a.startedAt = now
		}
		a.expiresAt = now.Add(arbitrationSessionTTL)
		// Refresh territory lock alongside arbitration TTL so battles running past
		// territoryLockTTL (15m) never have their lock swept out from under them.
		if a.locked {
			if b := s.territories[a.blockID]; b != nil && (b.LockedByTeamID == 0 || b.LockedByTeamID == a.attackerTeamID) {
				b.LockedByTeamID = a.attackerTeamID
				b.LockExpiresUnix = a.expiresAt.Unix()
			}
		}
		return OKResponse(nil), false, true

	case 1086: // RequestRegisterArbitrationBattleResult -> EMPTY
		var q RequestRegisterArbitrationBattleResult
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		_, applied, ok := s.applyArbitrationResultLocked(p, &q, now)
		if !ok {
			return rpcError(), false, true
		}
		if applied {
			_ = s.persistStateWhileUnlocking()
		}
		return OKResponse(nil), false, true

	case 1090: // RequestCalcArbitrateBattleResult -> BattleRewardInfo
		var q RequestCalcArbitrateBattleResult
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		reward, applied, ok := s.applyArbitrationResultLocked(p, &q.F1, now)
		if !ok {
			return rpcError(), false, true
		}
		if applied {
			_ = s.persistStateWhileUnlocking()
		}
		return marshalOK(reward), false, true

	case 1089: // RegisterBattleNormalResult -> BattleNormalResult
		var q RegisterBattleNormalResult
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false, true
		}
		// In co-op sorties, only the host calls RPC 1089 (func_008E1FD4 -> func_0174DE9C)
		// with every sortie member in q.F2.F10 (BattleNormalInfoPerPlayer), then forwards
		// each BattleRewardInfo entry in BattleNormalResult.F1 over P2P (func_008E22A0)
		// while guests wait for packets tagged with their own playerID (func_008E21B4 /
		// func_008E2528). Emit one BattleRewardInfo per unique participant in q.F2.F10
		// (capped at maxSessionParticipants), falling back to the caller when F10 is empty.
		//
		// Binary-verified BLUS30516 accounting (func_007A2698 / func_00260E70 / func_00269078 /
		// func_00759014):
		//   BattleNormalInfo.F6  = base gross mission reward (0 on failed/aborted sortie)
		//   PerPlayer.F2         = repair cost, PerPlayer.F3 = ammo cost
		//   BattleRewardInfo.F5  = total gross mission reward (acct+0x2208)
		//   BattleRewardInfo.F6  = signed net payout = grossShare - (repair + ammo) (acct+0x2210,
		//                          applied to local Au by func_00759014; gross share is reconstructed
		//                          as F6 + ammo + repair at acct+0x220C)
		totalGross := q.F2.F6
		if totalGross > maxMissionGrossReward {
			totalGross = maxMissionGrossReward
		}
		if totalGross == 0 && q.F2.F3 == 1 {
			totalGross = defaultNormalReward
		}
		inputLimit := min(len(q.F2.F10), maxSessionParticipants*2)
		participants := make([]BattleNormalInfoPerPlayer, 0, min(max(1, inputLimit), maxSessionParticipants))
		seen := make(map[uint32]bool, min(inputLimit, maxSessionParticipants))
		for _, pp := range q.F2.F10[:inputLimit] {
			if pp.F1 == 0 || seen[pp.F1] {
				continue
			}
			if len(participants) >= maxSessionParticipants {
				break
			}
			seen[pp.F1] = true
			participants = append(participants, pp)
		}
		if len(participants) == 0 {
			participants = append(participants, BattleNormalInfoPerPlayer{F1: p.info.F1})
		}
		grossShare := totalGross / uint64(len(participants))

		type participantBackup struct {
			member      *player
			prevMoney   uint64
			prevF11     uint64
			prevItems   []OwnedPart
			prevKeys    []OwnedKeyItem
			prevClaimed map[string]bool
			prevNotices []PlayerNotice
		}
		backups := make([]participantBackup, 0, len(participants))
		backedUp := make(map[uint32]bool, len(participants))
		prevTeams := make(map[uint32]TeamInfo)
		prevNextItem := s.nextItemID
		prevNextSerial := s.nextKeyItemSerial
		prevNextNotice := s.nextNoticeID
		dirty := false

		// Snapshot every participating player (and their team) up front so persist failure rolls back cleanly.
		memberList := make([]*player, 0, len(participants))
		for _, pp := range participants {
			member := s.playersByID[pp.F1]
			if member == nil && pp.F1 == p.info.F1 {
				member = p
			}
			if member != nil && !backedUp[member.info.F1] {
				backedUp[member.info.F1] = true
				memberList = append(memberList, member)
				backups = append(backups, participantBackup{
					member:      member,
					prevMoney:   member.money,
					prevF11:     member.info.F11,
					prevItems:   cloneOwnedParts(member.items),
					prevKeys:    cloneOwnedKeyItems(member.keyItems),
					prevClaimed: cloneStringSet(member.claimedRewards),
					prevNotices: clonePlayerNotices(member.notices),
				})
				if member.info.F3 != 0 {
					if tm, ok := s.teams[member.info.F3]; ok {
						if _, saved := prevTeams[member.info.F3]; !saved {
							prevTeams[member.info.F3] = tm
						}
					}
				}
			}
		}

		// Grow equipped server Arm Units reported in BattleNormalInfo.F12 (client immediately
		// refetches them via RPC 1029 right after 1089).
		if s.growEquippedArmUnitsLocked(memberList, q.F2.F12) {
			dirty = true
		}

		rewards := make([]BattleRewardInfo, 0, len(participants))
		for _, pp := range participants {
			member := s.playersByID[pp.F1]
			if member == nil && pp.F1 == p.info.F1 {
				member = p
			}
			repair := min(uint64(pp.F2), maxMissionExpense)
			ammo := min(pp.F3, maxMissionExpense)
			netDelta := int64(grossShare) - int64(repair+ammo)
			if netDelta > int64(maxPlayerMoney) {
				netDelta = int64(maxPlayerMoney)
			} else if netDelta < -int64(maxPlayerMoney) {
				netDelta = -int64(maxPlayerMoney)
			}
			// Never allow another sortie host to drain a non-caller's balance via spoofed expenses.
			if member != nil && member != p && netDelta < 0 {
				netDelta = 0
			}
			teamID := p.info.F3
			var money uint64
			var integrated []IntegratedRewardInfo
			if member != nil {
				teamID = member.info.F3
				prevMoney, prevF11 := member.money, member.info.F11
				money = addPlayerMoneyLocked(member, netDelta)
				if member.money != prevMoney || member.info.F11 != prevF11 {
					dirty = true
				}
				if q.F2.F3 == 1 {
					if got, changed := s.grantMissionAndSubQuestRewardsLocked(member, q.F2.F5, q.F2.F11, now); changed {
						dirty = true
						integrated = got
						money = member.money
					}
				}
			}
			rewards = append(rewards, BattleRewardInfo{
				F1:  pp.F1,
				F2:  teamID,
				F3:  q.F2.F1,
				F4:  q.F2.F2,
				F5:  totalGross,
				F6:  int32(netDelta),
				F11: money,
				F15: integrated,
			})
		}
		if dirty {
			if err := s.persistStateWhileUnlocking(); err != nil {
				for _, b := range backups {
					b.member.money = b.prevMoney
					b.member.info.F11 = b.prevF11
					b.member.items = b.prevItems
					b.member.keyItems = b.prevKeys
					b.member.claimedRewards = b.prevClaimed
					b.member.notices = b.prevNotices
				}
				for tid, tm := range prevTeams {
					s.teams[tid] = tm
				}
				s.nextItemID = prevNextItem
				s.nextKeyItemSerial = prevNextSerial
				s.nextNoticeID = prevNextNotice
				return rpcError(), false, true
			}
		}
		return marshalOK(BattleNormalResult{F1: rewards}), false, true

	case 1137: // RequestRegisterAchievementSubQuest -> AchievementSubQuestReward (meta-achievements 901..904)
		var q RequestRegisterAchievementSubQuest
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return marshalOK(AchievementSubQuestReward{}), false, true
		}
		prevMoney, prevF11 := p.money, p.info.F11
		prevItems := cloneOwnedParts(p.items)
		prevKeys := cloneOwnedKeyItems(p.keyItems)
		prevClaimed := cloneStringSet(p.claimedRewards)
		prevNextItem := s.nextItemID
		prevNextSerial := s.nextKeyItemSerial

		granted, mutated := s.grantMetaAchievementRewardsLocked(p, q.F2, now)
		if mutated {
			if err := s.persistStateWhileUnlocking(); err != nil {
				p.money, p.info.F11 = prevMoney, prevF11
				p.items = prevItems
				p.keyItems = prevKeys
				p.claimedRewards = prevClaimed
				s.nextItemID = prevNextItem
				s.nextKeyItemSerial = prevNextSerial
				return rpcError(), false, true
			}
		}
		return marshalOK(AchievementSubQuestReward{F1: granted}), false, true

	case 1119: // RequestGetAreaRanking -> AreaRankingSimpleInfoList
		var q RequestGetAreaRanking
		if !decode(&q) {
			return rpcError(), false, true
		}
		// func_0174974C: F1=caller, F2=13, F3=selector/areaID, F5=count, F6=offset.
		full := s.teamTerritoryStatsLocked(q.F3)
		start := int(q.F6)
		if start < 0 || start > len(full) {
			start = len(full)
		}
		limit := int(q.F5)
		if limit <= 0 || limit > 50 {
			limit = 50
		}
		end := start + limit
		if end > len(full) {
			end = len(full)
		}
		var list []AreaRankingSimpleInfo
		for _, r := range full[start:end] {
			list = append(list, AreaRankingSimpleInfo{
				F1: r.F1,
				F2: nonNilBytes(r.F2),
				F3: r.F3,
				F5: r.F5,
				F6: uint32(r.F7),
			})
		}
		return marshalOK(AreaRankingSimpleInfoList{F1: list}), false, true

	case 1120: // RequestGetTeamAreaRanking -> AreaRankingInfo
		var q RequestGetTeamAreaRanking
		if !decode(&q) {
			return rpcError(), false, true
		}
		teamID := q.F2
		if teamID == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				teamID = p.info.F3
			}
		}
		for _, r := range s.teamTerritoryStatsLocked(q.F3) {
			if r.F3 == teamID {
				return marshalOK(r), false, true
			}
		}
		tname, _ := s.teamNameAndTagLocked(teamID)
		return marshalOK(AreaRankingInfo{
			F1: 0,
			F2: nonNilBytes([]byte(tname)),
			F3: teamID,
			F4: q.F3,
		}), false, true

	case 1128: // RequestGetHeadlineNewsList -> HeadlineNewsList
		var q RequestGetHeadlineNewsList
		if !decode(&q) {
			return rpcError(), false, true
		}
		ids := make([]uint64, 0, len(s.headlines))
		for i := len(s.headlines) - 1; i >= 0; i-- {
			if q.F2 != 0 && s.headlines[i].Category != q.F2 {
				continue
			}
			ids = append(ids, s.headlines[i].ID)
		}
		return marshalOK(HeadlineNewsList{F1: uint32(len(ids)), F2: ids}), false, true

	case 1129: // RequestGetHeadlineNewsData -> HeadlineNewsArticleList
		var q RequestGetHeadlineNewsData
		if !decode(&q) {
			return rpcError(), false, true
		}
		want := make(map[uint64]bool, len(q.F2))
		for _, id := range q.F2 {
			want[id] = true
		}
		var out []HeadlineNewsArticle
		for i := len(s.headlines) - 1; i >= 0; i-- {
			h := s.headlines[i]
			if len(want) > 0 && !want[h.ID] {
				continue
			}
			out = append(out, HeadlineNewsArticle{
				F1:  uint32(h.ID),
				F2:  h.Category,
				F3:  h.AreaID,
				F4:  h.BlockID,
				F5:  h.TeamID,
				F6:  []byte(h.TeamName),
				F8:  []byte(h.Opponent),
				F9:  []byte(h.Title),
				F10: h.ID,
				F13: []byte(h.Summary),
				F14: dateTimeFrom(time.Unix(h.CreatedUnix, 0).UTC()),
				F15: []byte{},
			})
		}
		return marshalOK(HeadlineNewsArticleList{F1: out}), false, true

	case 1130: // RequestGetAvailableCannonList -> AvailableCannonList (customlayoutenemyparam.bin 3110..3572)
		var q RequestGetAvailableCannonList
		if !decode(&q) {
			return rpcError(), false, true
		}
		var ids []uint32
		if s.shopCatalog != nil && len(s.shopCatalog.availableCannons) > 0 {
			ids = append([]uint32(nil), s.shopCatalog.availableCannons...)
		}
		return marshalOK(AvailableCannonList{F1: ids}), false, true
	}

	return nil, false, false
}

func boolToU32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func (s *Server) applyArbitrationResultLocked(p *player, q *RequestRegisterArbitrationBattleResult, now time.Time) (BattleRewardInfo, bool, bool) {
	if p == nil || q == nil || q.F2 == 0 {
		return BattleRewardInfo{}, false, false
	}
	// Idempotently return cached outcome when the client calls both 1090 and 1086
	// (or retries over UDP) for the same arbitration session key.
	if cached := s.arbResults[q.F2]; cached != nil && !now.After(cached.expiresAt) {
		if cached.ownerPlayerID != p.info.F1 {
			return BattleRewardInfo{}, false, false
		}
		return cached.reward, false, true
	}
	arb := s.arbitrations[q.F2]
	if arb == nil || arb.ownerPlayerID != p.info.F1 || !arb.started || (!arb.expiresAt.IsZero() && now.After(arb.expiresAt)) {
		return BattleRewardInfo{}, false, false
	}
	if s.cfg.MinArbitrationDuration > 0 && !arb.startedAt.IsZero() && now.Sub(arb.startedAt) < s.cfg.MinArbitrationDuration {
		return BattleRewardInfo{}, false, false
	}
	attackerTeam := arb.attackerTeamID
	if attackerTeam == 0 || p.info.F3 != attackerTeam {
		return BattleRewardInfo{}, false, false
	}
	if _, exists := s.teams[attackerTeam]; !exists {
		return BattleRewardInfo{}, false, false
	}
	b := s.territories[arb.blockID]
	if b == nil || b.OwnerTeamID == attackerTeam {
		return BattleRewardInfo{}, false, false
	}
	// Reject only if a DIFFERENT team currently holds the block lock (allowing
	// legitimate long battles to complete even if their own lock expired/swept).
	if arb.locked && b.LockedByTeamID != 0 && b.LockedByTeamID != attackerTeam {
		return BattleRewardInfo{}, false, false
	}
	// Consume arbitration only after all authorization checks pass.
	delete(s.arbitrations, q.F2)

	areaID := arb.areaID
	blockID := arb.blockID
	won := q.F3 != 0
	var creditReward uint64 = 10000
	if won {
		creditReward = 25000
	}
	if b.LockedByTeamID == attackerTeam {
		b.LockedByTeamID = 0
		b.LockExpiresUnix = 0
	}
	b.UpdatedUnix = now.Unix()
	prevOwner := b.OwnerTeamID
	prevName, _ := s.teamNameAndTagLocked(prevOwner)
	if prevName == "" {
		prevName = "NPC Garrison"
	}
	attName, _ := s.teamNameAndTagLocked(attackerTeam)
	if won && attackerTeam != prevOwner {
		// Clamp client-supplied damage to server constant so a modified client cannot
		// one-shot full-durability player blocks with arbitrary uint32 values.
		dmg := q.F10
		if dmg == 0 || dmg > attackerWinDamage {
			dmg = attackerWinDamage
		}
		// NPC blocks capture in one decisive sortie; player-owned blocks drop durability until 0.
		if prevOwner == 0 || dmg >= b.Durability {
			b.OwnerTeamID = attackerTeam
			b.Durability = defaultBlockDurability
			b.BattlesWon = 1
			b.BattlesLost = 0
			b.CapturedUnix = now.Unix()
			b.HasCustomDefense = false
			s.clearLandBlobLocked(b.ID)
			if attName != "" {
				s.addHeadlineLocked(HeadlineEvent{
					Category:    1,
					AreaID:      b.AreaID,
					BlockID:     b.ID,
					TeamID:      attackerTeam,
					TeamName:    attName,
					Opponent:    prevName,
					Title:       fmt.Sprintf("%s captured %s", attName, b.Name),
					Summary:     fmt.Sprintf("%s seized %s from %s.", attName, b.Name, prevName),
					CreatedUnix: now.Unix(),
				})
			}
			s.pushTeamNoticeLocked(attackerTeam, noticeTypeTerritoryObtained, now)
			if prevOwner != 0 {
				s.pushTeamNoticeLocked(prevOwner, noticeTypeTerritoryLost, now)
			}
		} else {
			b.Durability -= dmg
			b.BattlesLost++
		}
		if _, ok := s.teams[attackerTeam]; ok {
			s.ensureTeamExtraLocked(attackerTeam).Wins++
		}
		if prevOwner != 0 {
			if _, ok := s.teams[prevOwner]; ok {
				s.ensureTeamExtraLocked(prevOwner).Losses++
			}
		}
	} else if !won && prevOwner != 0 {
		b.BattlesWon++
		if b.Durability+defenderWinRepair <= defaultBlockDurability {
			b.Durability += defenderWinRepair
		} else {
			b.Durability = defaultBlockDurability
		}
		defName, _ := s.teamNameAndTagLocked(prevOwner)
		if defName != "" {
			s.addHeadlineLocked(HeadlineEvent{
				Category:    2,
				AreaID:      b.AreaID,
				BlockID:     b.ID,
				TeamID:      prevOwner,
				TeamName:    defName,
				Opponent:    attName,
				Title:       fmt.Sprintf("%s defended %s", defName, b.Name),
				Summary:     fmt.Sprintf("%s repelled an assault on %s.", defName, b.Name),
				CreatedUnix: now.Unix(),
			})
		}
		if _, ok := s.teams[prevOwner]; ok {
			s.ensureTeamExtraLocked(prevOwner).Wins++
		}
		if _, ok := s.teams[attackerTeam]; ok {
			s.ensureTeamExtraLocked(attackerTeam).Losses++
		}
	}
	// Grow equipped server Arm Units reported in RequestRegisterArbitrationBattleResult.F16
	// once per arbitration session (cached in arbResults so 1090+1086 never double-grow).
	arbPlayers := []*player{p}
	for _, pp := range q.F15 {
		if mp := s.playersByID[pp.F1]; mp != nil && mp != p {
			arbPlayers = append(arbPlayers, mp)
		}
	}
	s.growEquippedArmUnitsLocked(arbPlayers, q.F16)

	newMoney := addPlayerMoneyLocked(p, int64(creditReward))
	reward := BattleRewardInfo{
		F1:  p.info.F1,
		F2:  attackerTeam,
		F3:  areaID,
		F4:  blockID,
		F5:  creditReward,
		F6:  int32(creditReward),
		F11: newMoney,
		F22: won,
	}
	if len(s.arbResults) >= maxArbitrationSessions {
		s.sweepConquestLocked(now)
		for k := range s.arbResults {
			if len(s.arbResults) < maxArbitrationSessions {
				break
			}
			delete(s.arbResults, k)
		}
	}
	s.arbResults[q.F2] = &arbitrationResultCache{
		ownerPlayerID: p.info.F1,
		reward:        reward,
		expiresAt:     now.Add(10 * time.Minute),
	}
	return reward, true, true
}

// ConquestSnapshotLocked builds the public Conquest territory & headline snapshot. Must hold s.mu.
func (s *Server) conquestSnapshotLocked(now time.Time) ConquestSnapshot {
	s.ensureTerritoriesInitializedLocked(now)
	nowUnix := now.UTC().Unix()
	snap := ConquestSnapshot{
		Enabled: true,
		Areas:   make([]ConquestAreaView, 0, len(DefaultConquestAreas)),
	}
	sortedBlocks := s.sortedBlocksLocked()
	for _, spec := range DefaultConquestAreas {
		av := ConquestAreaView{
			ID:   spec.ID,
			Code: spec.Code,
			Name: spec.Name,
			X:    spec.X,
			Y:    spec.Y,
		}
		counts := make(map[uint32]int)
		for _, b := range sortedBlocks {
			if b.AreaID != spec.ID {
				continue
			}
			tname, ttag := s.teamNameAndTagLocked(b.OwnerTeamID)
			contested := b.LockedByTeamID != 0 && nowUnix < b.LockExpiresUnix
			av.TotalBlocks++
			snap.TotalBlocks++
			if b.OwnerTeamID != 0 {
				av.ClaimedBlocks++
				snap.ClaimedBlocks++
				counts[b.OwnerTeamID]++
			}
			if contested {
				av.Contested = true
				snap.Contested++
			}
			av.Blocks = append(av.Blocks, TerritoryBlockView{
				ID:               b.ID,
				AreaID:           b.AreaID,
				DistrictID:       b.DistrictID,
				Name:             b.Name,
				OwnerTeamID:      b.OwnerTeamID,
				OwnerTeamName:    tname,
				OwnerTeamTag:     ttag,
				Durability:       b.Durability,
				DefensePoints:    b.DefensePoints,
				BattlesWon:       b.BattlesWon,
				BattlesLost:      b.BattlesLost,
				HasCustomDefense: b.HasCustomDefense,
				Contested:        contested,
				UpdatedUnix:      b.UpdatedUnix,
			})
		}
		bestCnt := 0
		for tid, c := range counts {
			if c > bestCnt || (c == bestCnt && (av.LeaderTeamID == 0 || tid < av.LeaderTeamID)) {
				bestCnt = c
				av.LeaderTeamID = tid
			}
		}
		if av.LeaderTeamID != 0 {
			av.LeaderTeam, av.LeaderTag = s.teamNameAndTagLocked(av.LeaderTeamID)
		}
		snap.Areas = append(snap.Areas, av)
	}
	// Newest headlines first (up to 12 for web display).
	n := len(s.headlines)
	limit := n
	if limit > 12 {
		limit = 12
	}
	snap.Headlines = make([]HeadlineEvent, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		snap.Headlines = append(snap.Headlines, s.headlines[i])
	}
	return snap
}

// TerritoriesSnapshot returns the thread-safe Conquest territory snapshot for /api/world/territories.
func (s *Server) TerritoriesSnapshot() ConquestSnapshot {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepConquestLocked(now)
	return s.conquestSnapshotLocked(now)
}

// ---- Administrative Control Methods (used by OveredLink Admin API / TUI / CLI) ----

// AdminWorldDetail holds full operator state for the Admin TUI & CLI.
type AdminWorldDetail struct {
	Status               WorldStatus             `json:"status"`
	SeasonDays           int                     `json:"season_days"`
	BossRotateHours      int                     `json:"boss_rotate_hours"`
	AllBossWeekend       bool                    `json:"all_boss_weekend"`
	AutoResetTerritories bool                    `json:"auto_reset_territories"`
	PublishBosses        bool                    `json:"publish_bosses"`
	BossOverride         BossOverride            `json:"boss_override"`
	DataDir              string                  `json:"data_dir,omitempty"`
	GateAddr             string                  `json:"gate_addr"`
	GameAddr             string                  `json:"game_addr"`
	Catalog              AdminShopCatalogSummary `json:"catalog"`
	WelcomePages         []AdminWelcomePageView  `json:"welcome_pages,omitempty"`
	JunkShop             []AdminJunkListingView  `json:"junk_shop,omitempty"`
	Pilots               []AdminPilotInfo        `json:"pilots"`
	Teams                []AdminTeamInfo         `json:"teams"`
	Conquest             ConquestSnapshot        `json:"conquest"`
}

type AdminPilotInfo struct {
	ID             uint32 `json:"id"`
	OnlineID       string `json:"online_id"`
	TeamID         uint32 `json:"team_id"`
	TeamName       string `json:"team_name,omitempty"`
	Money          uint64 `json:"money"`
	Online         bool   `json:"online"`
	LastSeenUnix   int64  `json:"last_seen_unix,omitempty"`
	PartsCount     int    `json:"parts_count"`
	GrownParts     int    `json:"grown_parts"`
	KeyItemsCount  int    `json:"key_items_count"`
	NoticesCount   int    `json:"notices_count"`
	ClaimedRewards int    `json:"claimed_rewards"`
	InventoryCap   int    `json:"inventory_cap"`
}

type AdminTeamInfo struct {
	ID        uint32   `json:"id"`
	Name      string   `json:"name"`
	Tag       string   `json:"tag,omitempty"`
	Members   []string `json:"members"`
	Blocks    int      `json:"blocks"`
	Wins      uint32   `json:"wins"`
	HasEmblem bool     `json:"has_emblem,omitempty"`
}

func (s *Server) AdminDetail() AdminWorldDetail {
	now := time.Now().UTC()
	s.mu.Lock()
	s.sweepConquestLocked(now)
	onlineMap := make(map[string]bool)
	for _, ss := range s.sessions {
		if ss.peer != nil {
			onlineMap[strings.ToLower(ss.identity)] = true
		}
	}
	pilots := make([]AdminPilotInfo, 0, len(s.players))
	for k, p := range s.players {
		pilots = append(pilots, s.buildAdminPilotInfoLocked(k, p, onlineMap[k]))
	}
	sort.Slice(pilots, func(i, j int) bool {
		if pilots[i].Online != pilots[j].Online {
			return pilots[i].Online
		}
		return pilots[i].ID < pilots[j].ID
	})

	blockCounts := make(map[uint32]int)
	for _, b := range s.territories {
		if b.OwnerTeamID != 0 {
			blockCounts[b.OwnerTeamID]++
		}
	}
	teams := make([]AdminTeamInfo, 0, len(s.teams))
	for _, tm := range s.teams {
		tname, ttag := s.teamNameAndTagLocked(tm.F1)
		var mems []string
		for _, m := range tm.F7 {
			if p := s.playersByID[m.F1]; p != nil {
				mems = append(mems, string(p.info.F2))
			}
		}
		var wins uint32
		var hasEmb bool
		if ex := s.teamExtras[tm.F1]; ex != nil {
			wins = ex.Wins
			hasEmb = len(ex.emblem) > 0 || ex.EmblemUGC != 0
		}
		teams = append(teams, AdminTeamInfo{
			ID:        tm.F1,
			Name:      tname,
			Tag:       ttag,
			Members:   mems,
			Blocks:    blockCounts[tm.F1],
			Wins:      wins,
			HasEmblem: hasEmb,
		})
	}
	sort.Slice(teams, func(i, j int) bool {
		if teams[i].Blocks != teams[j].Blocks {
			return teams[i].Blocks > teams[j].Blocks
		}
		return teams[i].ID < teams[j].ID
	})
	conquest := s.conquestSnapshotLocked(now)
	gateStr := s.cfg.GateAddr
	if s.gate != nil {
		gateStr = s.gate.Addr().String()
	}
	gameStr := s.cfg.GameAddr
	if s.game != nil {
		gameStr = s.game.LocalAddr().String()
	}
	det := AdminWorldDetail{
		SeasonDays:           clampSeasonDays(s.cfg.SeasonDays),
		BossRotateHours:      clampBossHours(s.cfg.BossRotateHours),
		AllBossWeekend:       s.cfg.AllBossesWeekend,
		AutoResetTerritories: s.cfg.AutoResetTerritories,
		PublishBosses:        s.cfg.PublishBossMissions,
		BossOverride:         s.bossOverride,
		DataDir:              s.cfg.DataDir,
		GateAddr:             gateStr,
		GameAddr:             gameStr,
		Catalog:              s.adminShopCatalogSummaryLocked(),
		WelcomePages:         s.adminWelcomePagesLocked(now),
		JunkShop:             s.adminJunkShopLocked(),
		Pilots:               pilots,
		Teams:                teams,
		Conquest:             conquest,
	}
	s.mu.Unlock()
	det.Status = s.StatusSnapshot()
	return det
}

func (s *Server) AdminAdvanceSeason(resetTerritories bool) (SeasonState, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	topName := ""
	if top := s.topTeamsLocked(1); len(top) > 0 {
		topName = top[0].Name
	}
	prevSeason := s.season
	s.hallOfFame = append(s.hallOfFame, SeasonRecord{
		Number:     prevSeason.Number,
		Name:       prevSeason.Name,
		EndUnix:    now.Unix(),
		TopTeam:    topName,
		TeamCount:  len(s.teams),
		PilotCount: len(s.players),
	})
	if len(s.hallOfFame) > 24 {
		s.hallOfFame = s.hallOfFame[len(s.hallOfFame)-24:]
	}
	days := clampSeasonDays(s.cfg.SeasonDays)
	nextNum := prevSeason.Number + 1
	start := utcMidnight(now)
	s.season = SeasonState{
		Number:    nextNum,
		Name:      fmt.Sprintf("Season %d", nextNum),
		StartUnix: start.Unix(),
		EndUnix:   start.AddDate(0, 0, days).Unix(),
	}
	if resetTerritories {
		s.clearAllLandBlobsLocked()
		s.territories = defaultTerritories(now.Unix())
	}
	s.addHeadlineLocked(HeadlineEvent{
		Category:    3,
		TeamName:    topName,
		Title:       fmt.Sprintf("%s has begun!", s.season.Name),
		Summary:     fmt.Sprintf("%s concluded. Leading squad: %s.", prevSeason.Name, nonEmptyOr(topName, "None")),
		CreatedUnix: now.Unix(),
	})
	err := s.persistStateWhileUnlocking()
	res := s.season
	s.mu.Unlock()
	return res, err
}

func nonEmptyOr(s, fb string) string {
	if strings.TrimSpace(s) == "" {
		return fb
	}
	return s
}

func (s *Server) AdminSetSeasonDays(days int) (SeasonState, error) {
	if days < 1 || days > 365 {
		return SeasonState{}, fmt.Errorf("season days must be between 1 and 365")
	}
	s.mu.Lock()
	s.cfg.SeasonDays = days
	start := utcMidnight(time.Unix(s.season.StartUnix, 0).UTC())
	if s.season.StartUnix <= 0 {
		start = utcMidnight(time.Now().UTC())
	}
	s.season.StartUnix = start.Unix()
	s.season.EndUnix = start.AddDate(0, 0, days).Unix()
	err := s.persistStateWhileUnlocking()
	res := s.season
	s.mu.Unlock()
	return res, err
}

func (s *Server) AdminSetBossOverride(mode string, bossID uint32) (BossOverride, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "", "auto":
		mode = "auto"
		bossID = 0
	case "all":
		bossID = 0
	case "single":
		if bossID == 0 {
			return BossOverride{}, fmt.Errorf("boss_id required for single mode")
		}
		catalog := s.bossCatalog()
		resolved := uint32(0)
		for _, b := range catalog {
			if b.ID == bossID {
				resolved = b.ID
				break
			}
		}
		// Convenience: also accept 1-based slot index (1..len(catalog)) in addition to retail mission IDs (3000..3004).
		if resolved == 0 && bossID >= 1 && int(bossID) <= len(catalog) {
			resolved = catalog[bossID-1].ID
		}
		if resolved == 0 {
			return BossOverride{}, fmt.Errorf("unknown boss ID %d (use 3000..3004 or slot 1..%d)", bossID, len(catalog))
		}
		bossID = resolved
	default:
		return BossOverride{}, fmt.Errorf("invalid boss mode %q (use auto, all, or single)", mode)
	}
	s.mu.Lock()
	s.bossOverride = BossOverride{Mode: mode, BossID: bossID}
	err := s.persistStateWhileUnlocking()
	res := s.bossOverride
	s.mu.Unlock()
	return res, err
}

func (s *Server) AdminSetBossFlags(weekendAll, publish *bool) error {
	s.mu.Lock()
	if weekendAll != nil {
		s.cfg.AllBossesWeekend = *weekendAll
	}
	if publish != nil {
		s.cfg.PublishBossMissions = *publish
	}
	s.mu.Unlock()
	return nil
}

func (s *Server) AdminSetAutoResetTerritories(enabled bool) {
	s.mu.Lock()
	s.cfg.AutoResetTerritories = enabled
	s.mu.Unlock()
}

func (s *Server) AdminDeleteTeam(teamID uint32) error {
	if teamID == 0 {
		return errors.New("team ID must be non-zero")
	}
	s.mu.Lock()
	if _, ok := s.teams[teamID]; !ok {
		s.mu.Unlock()
		return fmt.Errorf("team %d not found", teamID)
	}
	delete(s.teams, teamID)
	delete(s.teamExtras, teamID)
	for _, p := range s.players {
		if p.info.F3 == teamID {
			p.info.F3 = 0
		}
	}
	for _, b := range s.territories {
		if b.OwnerTeamID == teamID {
			b.OwnerTeamID = 0
			b.Durability = defaultBlockDurability
			b.HasCustomDefense = false
			s.clearLandBlobLocked(b.ID)
		}
		if b.LockedByTeamID == teamID {
			b.LockedByTeamID = 0
			b.LockExpiresUnix = 0
		}
	}
	err := s.persistStateWhileUnlocking()
	s.mu.Unlock()
	return err
}

func (s *Server) AdminSetTerritoryOwner(blockID, teamID uint32) (TerritoryBlock, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	s.ensureTerritoriesInitializedLocked(now)
	b := s.territories[blockID]
	if b == nil {
		s.mu.Unlock()
		return TerritoryBlock{}, fmt.Errorf("territory block %d not found", blockID)
	}
	if teamID != 0 {
		if _, ok := s.teams[teamID]; !ok {
			s.mu.Unlock()
			return TerritoryBlock{}, fmt.Errorf("team %d not found", teamID)
		}
	}
	b.OwnerTeamID = teamID
	b.Durability = defaultBlockDurability
	b.LockedByTeamID = 0
	b.LockExpiresUnix = 0
	b.UpdatedUnix = now.Unix()
	if teamID != 0 {
		b.CapturedUnix = now.Unix()
		tname, _ := s.teamNameAndTagLocked(teamID)
		s.addHeadlineLocked(HeadlineEvent{
			Category:    1,
			AreaID:      b.AreaID,
			BlockID:     b.ID,
			TeamID:      teamID,
			TeamName:    tname,
			Title:       fmt.Sprintf("%s assigned %s", tname, b.Name),
			Summary:     fmt.Sprintf("Administrator assigned %s to %s.", b.Name, tname),
			CreatedUnix: now.Unix(),
		})
	} else {
		b.CapturedUnix = 0
		b.HasCustomDefense = false
		s.clearLandBlobLocked(b.ID)
	}
	cp := *b
	err := s.persistStateWhileUnlocking()
	s.mu.Unlock()
	return cp, err
}

func (s *Server) AdminResetTerritories() error {
	now := time.Now().UTC()
	s.mu.Lock()
	s.clearAllLandBlobsLocked()
	s.territories = defaultTerritories(now.Unix())
	s.addHeadlineLocked(HeadlineEvent{
		Category:    3,
		Title:       "All Conquest territories reset to NPC control",
		Summary:     "Territory ownership was reset by server administrator.",
		CreatedUnix: now.Unix(),
	})
	err := s.persistStateWhileUnlocking()
	s.mu.Unlock()
	return err
}

// AdminBackup writes an atomic timestamped JSON snapshot of the live world state into
// <DataDir>/backups/ (or destFile if non-empty) and returns the written path.
func (s *Server) AdminBackup(destFile string) (string, error) {
	s.mu.Lock()
	snap := s.snapshotPersistedStateLocked()
	dataDir := s.cfg.DataDir
	s.mu.Unlock()

	if destFile == "" {
		if dataDir == "" {
			return "", errors.New("world server is running in memory-only mode; specify a backup file path")
		}
		bdir := filepath.Join(dataDir, "backups")
		if err := os.MkdirAll(bdir, 0700); err != nil {
			return "", err
		}
		destFile = filepath.Join(bdir, fmt.Sprintf("world_state_%s.json", time.Now().UTC().Format("20060102_150405")))
	} else {
		if err := os.MkdirAll(filepath.Dir(destFile), 0700); err != nil {
			return "", err
		}
	}
	snap.Version = stateFileVersion
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := writeFileAtomicSync(filepath.Dir(destFile), filepath.Base(destFile), raw, 0600); err != nil {
		return "", err
	}
	return destFile, nil
}
