// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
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
	LockedByArbKey   uint64 `json:"locked_by_arb_key,omitempty"`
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
	peerKey        uint64 // paired opponent arbitration key linked by RPC 1085
	ownerPlayerID  uint32
	isAttacker     bool
	attackerTeamID uint32
	defenderTeamID uint32
	areaID         uint32
	districtID     uint32
	sectionID      uint32
	blockID        uint32
	battleType     uint32
	seasonGen      uint32
	locked         bool
	started        bool
	startedAt      time.Time
	createdAt      time.Time
	expiresAt      time.Time
}

// arbitrationOutcome is the canonical, battle-scoped settlement record shared by
// both paired arbitration keys (attacker + defender) and all squad teammates.
type arbitrationOutcome struct {
	seasonGen      uint32
	areaID         uint32
	blockID        uint32
	attackerTeamID uint32
	defenderTeamID uint32
	attWon         bool
	defWon         bool
	territoryDone  bool
	teamPtsDone    map[uint32]bool
	grownItemsDone map[uint64]bool
	byPlayer       map[uint32]BattleRewardInfo
	expiresAt      time.Time
}

type arbitrationResultSlot struct {
	isAttacker    bool
	ownerPlayerID uint32
	outcome       *arbitrationOutcome
}

type normalSortieReceiptKey struct {
	sessionID   uint64
	correlation uint32
	bodyHash    [32]byte
}

type gameSessionSortieKey struct {
	gameSessionID uint64
	bodyHash      [32]byte
}

type normalSortieReceipt struct {
	result    BattleNormalResult
	expiresAt time.Time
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
// Returns a recoverable error without mutating or deleting legacy state if more
// legacy blocks are claimed than unclaimed canonical slots exist.
func (s *Server) ensureTerritoriesInitializedLocked(now time.Time) (bool, error) {
	nowUnix := now.UTC().Unix()
	if len(s.territories) == 0 {
		s.territories = defaultTerritories(nowUnix)
		return true, nil
	}

	changed := false
	canonical := make(map[uint32]struct{}, len(DefaultConquestAreas)*conquestDistrictsCount)
	var missingCanonical []TerritoryBlock
	for _, a := range DefaultConquestAreas {
		for d := uint32(1); d <= conquestDistrictsCount; d++ {
			bid := a.ID*10 + d
			canonical[bid] = struct{}{}
			wantName := fmt.Sprintf("%s %s", a.Name, districtSuffixes[d-1])
			b := s.territories[bid]
			if b == nil {
				missingCanonical = append(missingCanonical, TerritoryBlock{
					ID:            bid,
					AreaID:        a.ID,
					DistrictID:    d,
					SectionID:     1,
					Name:          wantName,
					OwnerTeamID:   0,
					Durability:    defaultBlockDurability,
					DefensePoints: 200,
					UpdatedUnix:   nowUnix,
				})
			}
		}
	}

	// Collect any legacy blocks outside the canonical 8x3 layout (e.g. legacy DistrictID == 4).
	var legacyIDs []uint32
	claimedLegacy := 0
	for bid, old := range s.territories {
		if _, ok := canonical[bid]; !ok {
			legacyIDs = append(legacyIDs, bid)
			if old != nil && old.OwnerTeamID != 0 {
				claimedLegacy++
			}
		}
	}
	if claimedLegacy > 0 {
		unclaimedCanonical := len(missingCanonical)
		for bid := range canonical {
			if b := s.territories[bid]; b != nil && b.OwnerTeamID == 0 {
				unclaimedCanonical++
			}
		}
		if claimedLegacy > unclaimedCanonical {
			return false, fmt.Errorf("legacy territory migration aborted: %d claimed legacy blocks exceed %d available canonical slots",
				claimedLegacy, unclaimedCanonical)
		}
	}

	for i := range missingCanonical {
		cp := missingCanonical[i]
		s.territories[cp.ID] = &cp
		changed = true
	}
	for _, a := range DefaultConquestAreas {
		for d := uint32(1); d <= conquestDistrictsCount; d++ {
			bid := a.ID*10 + d
			wantName := fmt.Sprintf("%s %s", a.Name, districtSuffixes[d-1])
			b := s.territories[bid]
			if b == nil {
				continue
			}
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
	return changed, nil
}

func (s *Server) findBlockLocked(areaID, districtID, blockID uint32) *TerritoryBlock {
	if blockID != 0 {
		b := s.territories[blockID]
		if b == nil {
			return nil
		}
		if areaID != 0 && b.AreaID != areaID {
			return nil
		}
		if districtID != 0 && b.DistrictID != districtID {
			return nil
		}
		return b
	}
	if areaID != 0 && districtID != 0 {
		return s.territories[areaID*10+districtID]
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

func (s *Server) releaseBlockLockByArbLocked(b *TerritoryBlock, teamID uint32, arbKey uint64) {
	if b == nil || teamID == 0 || b.LockedByTeamID != teamID {
		return
	}
	if b.LockedByArbKey != 0 && arbKey != 0 && b.LockedByArbKey != arbKey {
		return
	}
	b.LockedByTeamID = 0
	b.LockedByArbKey = 0
	b.LockExpiresUnix = 0
}

func (s *Server) sweepConquestLocked(now time.Time) {
	nowUnix := now.UTC().Unix()
	for _, b := range s.territories {
		if b.LockedByTeamID != 0 && b.LockExpiresUnix > 0 && nowUnix >= b.LockExpiresUnix {
			b.LockedByTeamID = 0
			b.LockedByArbKey = 0
			b.LockExpiresUnix = 0
		}
	}
	for k, a := range s.arbitrations {
		if !a.expiresAt.IsZero() && now.After(a.expiresAt) {
			delete(s.arbitrations, k)
		}
	}
	for k, slot := range s.arbResults {
		if slot == nil || slot.outcome == nil || (!slot.outcome.expiresAt.IsZero() && now.After(slot.outcome.expiresAt)) {
			delete(s.arbResults, k)
		}
	}
	for k, rec := range s.normalSortieReceipts {
		if rec == nil || (!rec.expiresAt.IsZero() && now.After(rec.expiresAt)) {
			delete(s.normalSortieReceipts, k)
		}
	}
	for k, rec := range s.gameSessionReceipts {
		if rec == nil || (!rec.expiresAt.IsZero() && now.After(rec.expiresAt)) {
			delete(s.gameSessionReceipts, k)
		}
	}
}

func (s *Server) cleanupPlayerConquestLocked(playerID uint32) {
	for k, a := range s.arbitrations {
		// Preserve started arbitrations across transient disconnects so active matches
		// can still settle; never let a Defender disconnect clear the Attacker's lock.
		if a.ownerPlayerID != playerID || a.started {
			continue
		}
		if a.isAttacker && a.locked {
			if b := s.territories[a.blockID]; b != nil {
				s.releaseBlockLockByArbLocked(b, a.attackerTeamID, a.key)
			}
		}
		delete(s.arbitrations, k)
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
	s.territoryGen++
	s.queueDeleteBlobLocked("land", bid)
}

func (s *Server) collectAndClearAllLandBlobsLocked() []uint32 {
	seen := make(map[uint32]struct{}, len(s.landMemBlobs)+len(s.territories))
	for bid := range s.landMemBlobs {
		seen[bid] = struct{}{}
	}
	for bid := range s.territories {
		seen[bid] = struct{}{}
	}
	s.landMemBlobs = make(map[uint32][]byte)
	s.territoryGen++
	ids := make([]uint32, 0, len(seen))
	for bid := range seen {
		ids = append(ids, bid)
	}
	return ids
}

func (s *Server) clearAllLandBlobsLocked() {
	for _, bid := range s.collectAndClearAllLandBlobsLocked() {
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
	// Binary-verified (func_00FBB330 / func_00FBAD1C): F1=blockID, F2=ownerTeamID.
	return BlockDynamicInfo{
		F1:  b.ID,
		F2:  b.OwnerTeamID,
		F3:  b.Durability,
		F4:  dateTimeFrom(capT),
		F6:  dateTimeFrom(updT),
		F7:  b.BattlesWon,
		F8:  b.BattlesLost,
		F9:  0,
		F10: locked,
		F11: b.HasCustomDefense,
	}
}

// blockAvailableForTeamLocked reports whether teamID may acquire or reuse a
// territory lock on b. Active locks held by another team or already bound to a
// prepared/started arbitration (LockedByArbKey != 0) are never overwritten.
func (s *Server) blockAvailableForTeamLocked(b *TerritoryBlock, teamID uint32, now time.Time) bool {
	if b == nil {
		return false
	}
	if b.LockedByTeamID == 0 || now.Unix() >= b.LockExpiresUnix {
		return true
	}
	return b.LockedByTeamID == teamID && b.LockedByArbKey == 0
}

// releaseUnstartedTeamLocksLocked clears stale unbacked territory locks held by teamID
// without disturbing locks backed by started arbitrations, another teammate's prepared match,
// or another teammate's active matchmaking reservation.
func (s *Server) releaseUnstartedTeamLocksLocked(teamID, callerPlayerID uint32, now time.Time) {
	if teamID == 0 {
		return
	}
	protectedBlocks := make(map[uint32]bool)
	for _, a := range s.arbitrations {
		if a.attackerTeamID == teamID && (a.started || (callerPlayerID != 0 && a.ownerPlayerID != callerPlayerID)) {
			protectedBlocks[a.blockID] = true
		}
	}
	for _, ms := range s.matchingSessions {
		if ms.reservedBlockID != 0 && ms.isReserved(now) &&
			(ms.reservedByTeam == teamID || ms.teamID == teamID) &&
			(callerPlayerID == 0 || (ms.reservedByPID != callerPlayerID && ms.ownerPID != callerPlayerID)) {
			protectedBlocks[ms.reservedBlockID] = true
		}
	}
	for _, b := range s.territories {
		if b.LockedByTeamID == teamID && !protectedBlocks[b.ID] {
			b.LockedByTeamID = 0
			b.LockedByArbKey = 0
			b.LockExpiresUnix = 0
		}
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
		var matched []OwnTeamBlockInfo
		if teamID != 0 {
			for _, b := range s.sortedBlocksLocked() {
				if b.OwnerTeamID != teamID {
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
				// Binary-verified (func_00FB9350 -> func_00FE42A0):
				// F1=WorldID(13), F2=AreaID(1..8), F3=DistrictID(1..3), F4=SectionID(1..8), F5=BlockID.
				matched = append(matched, OwnTeamBlockInfo{
					F1:  defaultConquestWorldID,
					F2:  b.AreaID,
					F3:  b.DistrictID,
					F4:  b.SectionID,
					F5:  b.ID,
					F6:  b.Durability,
					F7:  normalizeUpdateDateInfo(UpdateDateInfo{F4: dateTimeFrom(updT)}),
					F8:  b.DefensePoints,
					F9:  b.BattlesWon,
					F10: b.BattlesLost,
					F11: boolToU32(b.HasCustomDefense),
					F12: 1,
					F13: lockState,
					F14: dateTimeFrom(capT),
				})
			}
		}
		// F3=offset, F4=limit (1..512, Val2 0x0177EBB0).
		offset := int(q.F3)
		limit := int(q.F4)
		if limit <= 0 || limit > 512 {
			limit = 512
		}
		var out []OwnTeamBlockInfo
		if offset < len(matched) {
			end := offset + limit
			if end > len(matched) {
				end = len(matched)
			}
			out = matched[offset:end]
		}
		return marshalOK(OwnTeamBlockInfoList{F1: out}), false, true

	case 1058: // RequestGetBlockLandData -> BlockLandData
		var q RequestGetBlockLandData
		if !decode(&q) {
			return rpcError(), false, true
		}
		b := s.findBlockLocked(q.F3, q.F4, q.F6)
		if b == nil || !b.HasCustomDefense {
			if b != nil {
				delete(s.landMemBlobs, b.ID)
			}
			return marshalOK(BlockLandData{F1: []byte{}}), false, true
		}
		blob := s.landMemBlobs[b.ID]
		if len(blob) == 0 {
			bid := b.ID
			genBefore := s.blobGen
			blob = s.loadBlobWhileUnlocking("land", bid, maxLandDataBytes)
			if len(blob) > 0 && s.blobGen == genBefore {
				if curBlk := s.territories[bid]; curBlk != nil && curBlk.HasCustomDefense && len(s.landMemBlobs[bid]) == 0 {
					s.landMemBlobs[bid] = bytes.Clone(blob)
				}
			}
		}
		return marshalOK(BlockLandData{F1: nonNilBytes(blob)}), false, true

	case 1059: // RequestUpdateBlockLandData -> EMPTY
		// Binary-verified (Ser 0x01796348): F2=teamID, F3=worldID(13), F4=areaID(1..8),
		// F5=sectionID(1..8), F6=blockID, F7=landData, F8=districtID(1..3).
		var q RequestUpdateBlockLandData
		if !decode(&q) || len(q.F7) > maxLandDataBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		if q.F2 != 0 && q.F2 != p.info.F3 {
			return rpcError(), false, true
		}
		b := s.findBlockLocked(q.F4, q.F8, q.F6)
		if b == nil || b.OwnerTeamID != p.info.F3 {
			return rpcError(), false, true
		}
		prevBlob := s.landMemBlobs[b.ID]
		prevHas := b.HasCustomDefense
		prevUpd := b.UpdatedUnix
		prevTerrGen := s.territoryGen
		blob := bytes.Clone(q.F7)
		s.landMemBlobs[b.ID] = blob
		b.HasCustomDefense = len(blob) > 0
		b.UpdatedUnix = now.Unix()
		s.territoryGen++
		if err := s.persistBlobWhileUnlocking("land", b.ID, blob); err != nil {
			s.landMemBlobs[b.ID] = prevBlob
			b.HasCustomDefense, b.UpdatedUnix = prevHas, prevUpd
			s.territoryGen = prevTerrGen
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
		s.releaseUnstartedTeamLocksLocked(p.info.F3, p.info.F1, now)
		for _, b := range s.sortedBlocksLocked() {
			if q.F3 != 0 && b.AreaID != q.F3 {
				continue
			}
			if b.OwnerTeamID != p.info.F3 && (b.LockedByTeamID == 0 || now.Unix() >= b.LockExpiresUnix) {
				b.LockedByTeamID = p.info.F3
				b.LockedByArbKey = 0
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
			if b := s.findBlockLocked(q.F3, q.F4, q.F6); b != nil && b.LockedByTeamID == p.info.F3 && b.LockedByArbKey == 0 {
				b.LockedByTeamID = 0
				b.LockedByArbKey = 0
				b.LockExpiresUnix = 0
			}
		}
		return OKResponse(nil), false, true

	case 1138: // RequestDefenderDecisiveBattleLot -> DefenderDecisiveBattleLotResult
		// Binary-verified (Ser 0x017819C0 / 0x0179D10C):
		// Req: F3=worldID(13), F4=areaID(1..8), F5=districtID(1..3), F6=sectionID(1..8), F7=blockID.
		// Resp: F1=matched, F2=Attacker's 512-byte 1123.F11 NRSessionSearchResult (MUST be 512 bytes when F1==true!),
		//       F3=worldID(13), F4=areaID, F5=districtID, F6=sectionID, F7=blockID.
		var q RequestDefenderDecisiveBattleLot
		if !decode(&q) {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		s.sweepConquestLocked(now)
		p := s.getOrCreatePlayer(ss.identity)
		noMatch := func(area, dist, sec, bid uint32) []byte {
			if area == 0 {
				area = 1
			}
			if dist == 0 {
				dist = 1
			}
			if sec == 0 {
				sec = 1
			}
			return marshalOK(DefenderDecisiveBattleLotResult{
				F1: false,
				F2: []byte{},
				F3: defaultConquestWorldID,
				F4: area,
				F5: dist,
				F6: sec,
				F7: bid,
			})
		}
		if p == nil || p.info.F3 == 0 {
			return noMatch(q.F4, q.F5, q.F6, q.F7), false, true
		}
		worldID := q.F3
		if worldID == 0 {
			worldID = defaultConquestWorldID
		}
		isUnlocked := func(cand *TerritoryBlock) bool {
			return cand != nil && (cand.LockedByTeamID == 0 || now.Unix() >= cand.LockExpiresUnix)
		}
		b := s.findBlockLocked(q.F4, q.F5, q.F7)
		if b == nil || b.OwnerTeamID != p.info.F3 || !isUnlocked(b) {
			// Fall back to any unlocked block owned by caller's team in the requested area.
			// Never overwrite an active attacker's lock on a contested block!
			b = nil
			for _, cand := range s.sortedBlocksLocked() {
				if cand.OwnerTeamID == p.info.F3 && (q.F4 == 0 || cand.AreaID == q.F4) && isUnlocked(cand) {
					b = cand
					break
				}
			}
		}
		if b == nil {
			return noMatch(q.F4, q.F5, q.F6, q.F7), false, true
		}
		// Match against a waiting Attacker using the shared Conquest eligibility predicate
		// (strict FIFO by createdAt, never lastSeen, so heartbeats never push hosts back).
		var best *matchingSession
		for _, ms := range s.matchingSessions {
			if !s.isConquestCandidateLocked(ms, true, worldID, b.AreaID, p.info.F1, p.info.F3, q.F10, now) {
				continue
			}
			if best == nil || ms.createdAt.Before(best.createdAt) || (ms.createdAt.Equal(best.createdAt) && ms.id < best.id) {
				best = ms
			}
		}
		if best == nil {
			return noMatch(b.AreaID, b.DistrictID, b.SectionID, b.ID), false, true
		}
		blob := bytes.Clone(best.meta)
		attTeam := best.teamID
		// Reserve rather than deleting so a failed P2P join automatically requeues the host.
		best.reservedUntil = now.Add(matchingReservationTTL)
		best.reservedByTeam = p.info.F3
		best.reservedByPID = p.info.F1
		best.reservedBlockID = b.ID
		if attTeam != 0 {
			b.LockedByTeamID = attTeam
			b.LockedByArbKey = 0
			b.LockExpiresUnix = now.Add(matchingReservationTTL).Unix()
		}
		return marshalOK(DefenderDecisiveBattleLotResult{
			F1: true,
			F2: blob,
			F3: defaultConquestWorldID,
			F4: b.AreaID,
			F5: b.DistrictID,
			F6: b.SectionID,
			F7: b.ID,
		}), false, true

	case 1139: // RequestAttackMissionBattleLot -> AttackMissionBattleLotResult
		// Binary-verified (Ser 0x01781798 / 0x01796AEC):
		// Req: F3=participantPlayerIDs, F4=worldID(13), F5=areaID(1..8), F6=matchType,
		//      F7=squadSize(4), F8=lotKind(1=Normal Attack, 2=Invasion).
		// Resp: F1=resultType, F2=worldID(13), F3=areaID, F4=districtID, F5=sectionID,
		//       F6=BlockDynamicInfo(F1=blockID, F2=ownerTeamID), F7=512-byte Defender 1123.F11, F8=npcEnemyGroupID.
		var q RequestAttackMissionBattleLot
		if !decode(&q) {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		s.sweepConquestLocked(now)
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		worldID := q.F4
		if worldID == 0 {
			worldID = defaultConquestWorldID
		}
		areaID := q.F5
		if areaID == 0 || areaID > uint32(len(DefaultConquestAreas)) {
			areaID = 1
		}
		s.releaseUnstartedTeamLocksLocked(p.info.F3, p.info.F1, now)

		// Step 1: Check for a waiting human Defender in this area using the shared
		// Conquest predicate, strictly verifying cand.OwnerTeamID == ms.teamID.
		var bestDef *matchingSession
		var bestDefBlock *TerritoryBlock
		for _, ms := range s.matchingSessions {
			if !s.isConquestCandidateLocked(ms, false, worldID, areaID, p.info.F1, p.info.F3, q.F10, now) {
				continue
			}
			if ms.teamID == 0 {
				continue
			}
			cand := s.findBlockLocked(ms.areaID, ms.districtID, ms.blockID)
			if cand == nil || cand.OwnerTeamID != ms.teamID || cand.OwnerTeamID == p.info.F3 {
				continue
			}
			if !s.blockAvailableForTeamLocked(cand, p.info.F3, now) {
				continue
			}
			if bestDef == nil || ms.createdAt.Before(bestDef.createdAt) || (ms.createdAt.Equal(bestDef.createdAt) && ms.id < bestDef.id) {
				bestDef = ms
				bestDefBlock = cand
			}
		}
		if bestDef != nil && bestDefBlock != nil {
			blob := bytes.Clone(bestDef.meta)
			// Reserve rather than deleting so a failed P2P join requeues the Defender.
			bestDef.reservedUntil = now.Add(matchingReservationTTL)
			bestDef.reservedByTeam = p.info.F3
			bestDef.reservedByPID = p.info.F1
			bestDef.reservedBlockID = bestDefBlock.ID
			bestDefBlock.LockedByTeamID = p.info.F3
			bestDefBlock.LockedByArbKey = 0
			bestDefBlock.LockExpiresUnix = now.Add(matchingReservationTTL).Unix()
			return marshalOK(AttackMissionBattleLotResult{
				F1: 4, // PvP Defender matched (valid in both F8==1 normal and F8==2 invasion!)
				F2: defaultConquestWorldID,
				F3: bestDefBlock.AreaID,
				F4: bestDefBlock.DistrictID,
				F5: bestDefBlock.SectionID,
				F6: blockDynamicProto(bestDefBlock, now),
				F7: blob,
				F8: 0,
			}), false, true
		}

		// Step 2: No human Defender waiting. Pick an unlocked non-own target block.
		canLock := func(b *TerritoryBlock) bool {
			return s.blockAvailableForTeamLocked(b, p.info.F3, now)
		}
		var target *TerritoryBlock
		if q.F8 == 2 {
			// Invasion (F8==2) strictly requires F1 in 1..4 (human Defender interception via 1138).
			// Prefer unlocked enemy player-owned blocks so attackers are not stranded on an NPC block
			// that no team can ever defend via 1138.
			for _, b := range s.sortedBlocksLocked() {
				if b.AreaID == areaID && b.OwnerTeamID != 0 && b.OwnerTeamID != p.info.F3 && canLock(b) {
					target = b
					break
				}
			}
			if target == nil {
				for _, b := range s.sortedBlocksLocked() {
					if b.OwnerTeamID != 0 && b.OwnerTeamID != p.info.F3 && canLock(b) {
						target = b
						break
					}
				}
			}
		}
		if target == nil {
			for _, b := range s.sortedBlocksLocked() {
				if b.AreaID != areaID || b.OwnerTeamID == p.info.F3 {
					continue
				}
				if canLock(b) {
					target = b
					break
				}
			}
		}
		if target == nil {
			// Fallback to any unlocked non-own block across all areas so small servers stay playable.
			for _, b := range s.sortedBlocksLocked() {
				if b.OwnerTeamID != p.info.F3 && canLock(b) {
					target = b
					break
				}
			}
		}
		if target == nil {
			// Caller's team owns every unlocked territory; return safe "no defender / wait" code 2
			// (never 0 or >=5 for F8==2!).
			fb := s.findBlockLocked(areaID, 1, 0)
			if fb == nil {
				return rpcError(), false, true
			}
			return marshalOK(AttackMissionBattleLotResult{
				F1: 2,
				F2: defaultConquestWorldID,
				F3: fb.AreaID,
				F4: fb.DistrictID,
				F5: fb.SectionID,
				F6: blockDynamicProto(fb, now),
				F7: []byte{},
				F8: 0,
			}), false, true
		}

		// Invasion lot (req.F8 == 2, callback func_01896160) strictly requires F1 in {1,2,3,4}:
		// return F1=2 so Attacker creates a Matching2 room and registers via 1123 (F2=true).
		// Normal Attack (req.F8 == 1, callback func_01895128):
		//   - NPC-owned block (OwnerTeamID == 0): F1=5 (immediate NPC Defense Battle, F8=1).
		//   - Player-owned block (OwnerTeamID != 0): F1=2 (host & register 1123 F2=true so
		//     defending team can intercept via 1138; falls back to NPC 1113 if nobody joins).
		if q.F8 != 2 && target.OwnerTeamID == 0 {
			target.LockedByTeamID = p.info.F3
			target.LockedByArbKey = 0
			target.LockExpiresUnix = now.Add(territoryLockTTL).Unix()
			return marshalOK(AttackMissionBattleLotResult{
				F1: 5, // NPC Defense Battle
				F2: defaultConquestWorldID,
				F3: target.AreaID,
				F4: target.DistrictID,
				F5: target.SectionID,
				F6: blockDynamicProto(target, now),
				F7: []byte{},
				F8: 1, // NPC enemy group ID (param table 0x7A)
			}), false, true
		}
		return marshalOK(AttackMissionBattleLotResult{
			F1: 2, // Unmatched -> host room & register 1123 (F2=true)
			F2: defaultConquestWorldID,
			F3: target.AreaID,
			F4: target.DistrictID,
			F5: target.SectionID,
			F6: blockDynamicProto(target, now),
			F7: []byte{},
			F8: 0,
		}), false, true

	case 1083: // RequestRegisterArbitrationBattlePrepare -> ArbitrationBattleSessionKey
		// Binary-verified (Ser 0x01783DF8, Val2 0x01786B28):
		// F1=playerID, F2=teamID, F3=battleType(1|2), F4=isAttacker(true=Attacker, false=Defender),
		// F6=worldID(13), F7=areaID(1..8), F8=districtID(1..3), F9=districtInfo.F6, F10=sectionID(1..8), F11=blockID.
		var q RequestRegisterArbitrationBattlePrepare
		if !decode(&q) {
			s.cfg.Logger.Printf("RPC 1083 reject: decode failed (identity=%q)", ss.identity)
			return rpcError(), false, true
		}
		s.sweepConquestLocked(now)
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			s.cfg.Logger.Printf("RPC 1083 reject: caller has no team (identity=%q)", ss.identity)
			return rpcError(), false, true
		}
		if _, ok := s.teams[p.info.F3]; !ok {
			s.cfg.Logger.Printf("RPC 1083 reject: team %d not found (pid=%d)", p.info.F3, p.info.F1)
			return rpcError(), false, true
		}
		if q.F2 != 0 && q.F2 != p.info.F3 {
			s.cfg.Logger.Printf("RPC 1083 reject: team mismatch req=%d player=%d", q.F2, p.info.F3)
			return rpcError(), false, true
		}
		if q.F6 != 0 && q.F6 != defaultConquestWorldID {
			s.cfg.Logger.Printf("RPC 1083 reject: unexpected worldID=%d (pid=%d)", q.F6, p.info.F1)
			return rpcError(), false, true
		}
		b := s.findBlockLocked(q.F7, q.F8, q.F11)
		if b == nil {
			s.cfg.Logger.Printf("RPC 1083 reject: block not found (world=%d area=%d dist=%d sec=%d block=%d isAtt=%v)",
				q.F6, q.F7, q.F8, q.F10, q.F11, q.F4)
			return rpcError(), false, true
		}
		callerTeam := p.info.F3
		var attackerID, defenderID uint32
		locked := false
		if q.F4 {
			// Attacker preparing battle against an enemy or NPC block.
			if b.OwnerTeamID == callerTeam {
				s.cfg.Logger.Printf("RPC 1083 reject: attacker team %d owns block %d", callerTeam, b.ID)
				return rpcErrorCode(1, rpcErrTerritoryChanged), false, true
			}
			if !s.blockAvailableForTeamLocked(b, callerTeam, now) {
				s.cfg.Logger.Printf("RPC 1083 reject: block %d locked by team %d arb=%d (caller=%d)", b.ID, b.LockedByTeamID, b.LockedByArbKey, callerTeam)
				return rpcError(), false, true
			}
			// Prevent a single player or team from locking all Conquest territories at once:
			// release any prior unstarted prepare owned by caller, cap active attacker locks
			// at 1 per player and 2 per team.
			playerActiveAtt := 0
			teamActiveAtt := 0
			for ak, existing := range s.arbitrations {
				if !existing.isAttacker || !existing.locked {
					continue
				}
				if existing.ownerPlayerID == p.info.F1 && !existing.started {
					if eb := s.territories[existing.blockID]; eb != nil && eb.LockedByArbKey == ak {
						eb.LockedByTeamID = 0
						eb.LockedByArbKey = 0
						eb.LockExpiresUnix = 0
					}
					delete(s.arbitrations, ak)
					continue
				}
				if existing.ownerPlayerID == p.info.F1 {
					playerActiveAtt++
				}
				if existing.attackerTeamID == callerTeam {
					teamActiveAtt++
				}
			}
			if playerActiveAtt >= 1 || teamActiveAtt >= 2 {
				s.cfg.Logger.Printf("RPC 1083 reject: attacker lock cap reached (pid=%d team=%d playerAtt=%d teamAtt=%d)",
					p.info.F1, callerTeam, playerActiveAtt, teamActiveAtt)
				return rpcError(), false, true
			}
			attackerID = callerTeam
			defenderID = b.OwnerTeamID
			locked = true
		} else {
			// Defender preparing battle for their own block (do NOT clobber attacker's lock).
			if b.OwnerTeamID != callerTeam {
				s.cfg.Logger.Printf("RPC 1083 reject: defender team %d does not own block %d (owner=%d)",
					callerTeam, b.ID, b.OwnerTeamID)
				return rpcErrorCode(1, rpcErrTerritoryChanged), false, true
			}
			defenderID = callerTeam
			if b.LockedByTeamID != 0 && b.LockedByTeamID != callerTeam && now.Unix() < b.LockExpiresUnix {
				attackerID = b.LockedByTeamID
			}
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
		if locked {
			b.LockedByTeamID = attackerID
			b.LockedByArbKey = key
			b.LockExpiresUnix = now.Add(territoryLockTTL).Unix()
		}
		secID := q.F10
		if secID == 0 {
			secID = b.SectionID
		}
		s.arbitrations[key] = &arbitrationSession{
			key:            key,
			ownerPlayerID:  p.info.F1,
			isAttacker:     q.F4,
			attackerTeamID: attackerID,
			defenderTeamID: defenderID,
			areaID:         b.AreaID,
			districtID:     b.DistrictID,
			sectionID:      secID,
			blockID:        b.ID,
			battleType:     q.F3,
			seasonGen:      s.season.Number,
			locked:         locked,
			createdAt:      now,
			expiresAt:      now.Add(arbitrationSessionTTL),
		}
		// Consume any reserved matchmaking registration once arbitration preparation begins.
		s.consumeMatchingSessionsForBattleLocked(b.ID, attackerID, defenderID, p.info.F1)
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
		if a := s.arbitrations[q.F3]; a != nil && a.ownerPlayerID == p.info.F1 && !a.started {
			if a.isAttacker && a.locked {
				if b := s.territories[a.blockID]; b != nil {
					s.releaseBlockLockByArbLocked(b, a.attackerTeamID, a.key)
				}
			}
			delete(s.arbitrations, q.F3)
		}
		return OKResponse(nil), false, true

	case 1085: // RequestArbitrationBattleStart -> EMPTY
		// Binary-verified (Ser 0x0176E8D0): F1=roomHostPlayerID (Attacker OR Defender),
		// F2=attackerArbitrationKey, F3=defenderArbitrationKey (0 for NPC).
		var q RequestArbitrationBattleStart
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		// Every valid Conquest battle (PvP or NPC) MUST include an attacker arbitration key (F2 != 0).
		if q.F2 == 0 {
			return rpcError(), false, true
		}
		if q.F3 != 0 && q.F2 == q.F3 {
			return rpcError(), false, true
		}
		att := s.arbitrations[q.F2]
		if att == nil || (!att.expiresAt.IsZero() && now.After(att.expiresAt)) || !att.isAttacker {
			return rpcError(), false, true
		}
		if att.seasonGen != 0 && s.season.Number != 0 && att.seasonGen != s.season.Number {
			return rpcErrorCode(1, rpcErrSeasonReset), false, true
		}
		var def *arbitrationSession
		if q.F3 != 0 {
			def = s.arbitrations[q.F3]
			if def == nil || (!def.expiresAt.IsZero() && now.After(def.expiresAt)) || def.isAttacker {
				return rpcError(), false, true
			}
			if def.seasonGen != 0 && s.season.Number != 0 && def.seasonGen != s.season.Number {
				return rpcErrorCode(1, rpcErrSeasonReset), false, true
			}
		}
		if def != nil {
			// Strictly validate paired PvP sessions: same block, distinct teams, same season, no conflicting pair.
			if att.blockID != def.blockID || att.seasonGen != def.seasonGen {
				return rpcError(), false, true
			}
			if att.attackerTeamID == 0 || def.defenderTeamID == 0 || att.attackerTeamID == def.defenderTeamID {
				return rpcError(), false, true
			}
			if (att.peerKey != 0 && att.peerKey != def.key) || (def.peerKey != 0 && def.peerKey != att.key) {
				return rpcError(), false, true
			}
		}
		// Authorize if caller owns either session or belongs to either participating team.
		authorized := false
		if att.ownerPlayerID == p.info.F1 || (p.info.F3 != 0 && p.info.F3 == att.attackerTeamID) {
			authorized = true
		}
		if def != nil && (def.ownerPlayerID == p.info.F1 || (p.info.F3 != 0 && p.info.F3 == def.defenderTeamID)) {
			authorized = true
		}
		if !authorized {
			return rpcError(), false, true
		}
		if def != nil {
			// Pair both sessions authoritatively so 1090/1086 from either host always
			// agree on attackerTeamID and defenderTeamID and share ONE canonical outcome.
			att.peerKey = def.key
			def.peerKey = att.key
			att.defenderTeamID = def.defenderTeamID
			def.attackerTeamID = att.attackerTeamID
		}
		for _, a := range []*arbitrationSession{att, def} {
			if a == nil {
				continue
			}
			wasStarted := a.started
			a.started = true
			if a.startedAt.IsZero() {
				a.startedAt = now
			}
			// Only extend arbitration & territory lock TTL on the initial false->true start
			// transition; repeat RPC 1085 calls stay idempotent without extending locks forever.
			if !wasStarted {
				a.expiresAt = now.Add(arbitrationSessionTTL)
				if a.isAttacker && a.locked {
					if b := s.territories[a.blockID]; b != nil &&
						(b.LockedByTeamID == 0 || now.Unix() >= b.LockExpiresUnix ||
							(b.LockedByTeamID == a.attackerTeamID && (b.LockedByArbKey == 0 || b.LockedByArbKey == a.key))) {
						b.LockedByTeamID = a.attackerTeamID
						b.LockedByArbKey = a.key
						b.LockExpiresUnix = a.expiresAt.Unix()
					}
				}
			}
			s.consumeMatchingSessionsForBattleLocked(a.blockID, a.attackerTeamID, a.defenderTeamID, a.ownerPlayerID)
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
		if s.persistDegradedLocked() {
			return rpcError(), false, true
		}
		_, applied, ok := s.applyArbitrationResultLocked(p, &q, now)
		if !ok {
			return rpcError(), false, true
		}
		if applied {
			if err := s.persistStateWhileUnlocking(); err != nil {
				s.persistDirty = true
				s.lastPersistErr = err.Error()
				s.wakePersistLocked()
				if s.cfg.Logger != nil {
					s.cfg.Logger.Printf("world arbitration 1086 persist deferred: %v", err)
				}
			}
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
		if s.persistDegradedLocked() {
			return rpcError(), false, true
		}
		reward, applied, ok := s.applyArbitrationResultLocked(p, &q.F1, now)
		if !ok {
			return rpcError(), false, true
		}
		if applied {
			if err := s.persistStateWhileUnlocking(); err != nil {
				s.persistDirty = true
				s.lastPersistErr = err.Error()
				s.wakePersistLocked()
				if s.cfg.Logger != nil {
					s.cfg.Logger.Printf("world arbitration 1090 persist deferred: %v", err)
				}
			}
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
		s.sweepConquestLocked(now)
		// Idempotency receipts prevent UDP/RPC retries or duplicate completion calls
		// for the same active sortie from double-crediting Au, team points, or weapon growth.
		bodyHash := sha256.Sum256(r.Body)
		var corrKey normalSortieReceiptKey
		if ss != nil && ss.id != 0 && ss.conn != nil && r.Correlation != 0 {
			corrKey = normalSortieReceiptKey{
				sessionID:   ss.id,
				correlation: r.Correlation,
				bodyHash:    bodyHash,
			}
			if rec := s.normalSortieReceipts[corrKey]; rec != nil && !now.After(rec.expiresAt) {
				return marshalOK(rec.result), false, true
			}
		}
		var activeGSID uint64
		for id, gs := range s.gameSessions {
			if gs.ownerPID == p.info.F1 {
				activeGSID = id
				break
			}
		}
		var gsReceiptKey gameSessionSortieKey
		if activeGSID != 0 {
			gsReceiptKey = gameSessionSortieKey{
				gameSessionID: activeGSID,
				bodyHash:      bodyHash,
			}
			if rec := s.gameSessionReceipts[gsReceiptKey]; rec != nil && !now.After(rec.expiresAt) {
				return marshalOK(rec.result), false, true
			}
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
		if q.F2.F3 != 1 {
			totalGross = 0
		} else {
			if totalGross > maxMissionGrossReward {
				totalGross = maxMissionGrossReward
			}
			if totalGross == 0 {
				totalGross = defaultNormalReward
			}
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

		if q.F2.F3 == 1 && s.cfg.MinNormalBattleInterval > 0 && !p.lastNormalSortieAt.IsZero() && now.Sub(p.lastNormalSortieAt) < s.cfg.MinNormalBattleInterval {
			return rpcError(), false, true
		}
		// Authorize which non-caller participants may receive server-side state mutations
		// (Au, weapon growth, mission/subquest rewards): only the caller, teammates on the
		// caller's team, or a registered mercenary in a mercenary slot (F4 == 2).
		canMutateParticipant := func(member *player, pp BattleNormalInfoPerPlayer) bool {
			if member == nil {
				return false
			}
			if member == p {
				return true
			}
			if p.info.F3 != 0 && member.info.F3 == p.info.F3 {
				return true
			}
			if pp.F4 == 2 && (s.mercenaries[member.info.F1] != nil || s.mercProfiles[member.info.F1] != nil) {
				return true
			}
			return false
		}
		// Snapshot every authorized participating player (and their team) up front so persist failure rolls back cleanly.
		memberList := make([]*player, 0, len(participants))
		for _, pp := range participants {
			member := s.playersByID[pp.F1]
			if member == nil && pp.F1 == p.info.F1 {
				member = p
			}
			if canMutateParticipant(member, pp) && !backedUp[member.info.F1] {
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

		awardedBaseTeam := make(map[uint32]bool)
		prevTeamLvByTeam := make(map[uint32]uint32)
		rewards := make([]BattleRewardInfo, 0, len(participants))
		for _, pp := range participants {
			member := s.playersByID[pp.F1]
			if member == nil && pp.F1 == p.info.F1 {
				member = p
			}
			authorizedMember := canMutateParticipant(member, pp)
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
			if !authorizedMember {
				netDelta = 0
			}
			teamID := p.info.F3
			var integrated []IntegratedRewardInfo
			var baseTeamPts uint32
			var bonusTeamPts uint32
			var prevTeamLv uint32
			if member != nil {
				teamID = member.info.F3
				if teamID != 0 {
					if savedLv, ok := prevTeamLvByTeam[teamID]; ok {
						prevTeamLv = savedLv
					} else {
						_, prevTeamLv, _ = s.teamLevelSnapshotLocked(teamID)
						prevTeamLvByTeam[teamID] = prevTeamLv
					}
				}
				if authorizedMember {
					prevMoney, prevF11 := member.money, member.info.F11
					_ = addPlayerMoneyLocked(member, netDelta)
					if member.money != prevMoney || member.info.F11 != prevF11 {
						dirty = true
					}
					if q.F2.F3 == 1 {
						if teamID != 0 {
							baseTeamPts = s.missionBaseTeamPointsLocked(q.F2.F5)
							if baseTeamPts > 0 && !awardedBaseTeam[teamID] {
								awardedBaseTeam[teamID] = true
								s.addTeamPointsLocked(teamID, uint64(baseTeamPts), now)
								dirty = true
							}
						}
						if got, sqPts, changed := s.grantMissionAndSubQuestRewardsLocked(member, q.F2.F5, q.F2.F11, now); changed {
							dirty = true
							integrated = got
							bonusTeamPts = sqPts
						}
					}
				}
			}
			// BattleRewardInfo (func_018AC4D0 / func_00269078):
			// F9=bonusTeamPts, F10=totalTeamPtsEarned, F11/F13=teamCumulativePoints (NOT player Au!),
			// F14=newTeamLevel, F18=[startFloor..newFloor, nextThresh], F21=multiplier (1.0f).
			teamTotalPts, teamNewLv, _ := s.teamLevelSnapshotLocked(teamID)
			startLv := prevTeamLv
			if teamNewLv < startLv {
				startLv = teamNewLv
			}
			if teamNewLv > startLv+30 {
				startLv = teamNewLv - 30
			}
			teamThresh := make([]uint64, 0, (teamNewLv-startLv)+2)
			for lv := startLv; lv <= teamNewLv; lv++ {
				teamThresh = append(teamThresh, s.teamLevelThresholdLocked(lv))
			}
			teamThresh = append(teamThresh, s.teamLevelThresholdLocked(teamNewLv+1))
			earnedTeamPts := baseTeamPts + bonusTeamPts
			rewards = append(rewards, BattleRewardInfo{
				F1:  pp.F1,
				F2:  teamID,
				F3:  q.F2.F1,
				F4:  q.F2.F2,
				F5:  totalGross,
				F6:  int32(netDelta),
				F9:  bonusTeamPts,
				F10: earnedTeamPts,
				F11: teamTotalPts,
				F13: teamTotalPts,
				F14: teamNewLv,
				F15: integrated,
				F18: teamThresh,
				F21: 1.0,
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
		if q.F2.F3 == 1 {
			p.lastNormalSortieAt = now
		}
		resMsg := BattleNormalResult{F1: rewards}
		if corrKey.sessionID != 0 && corrKey.correlation != 0 {
			if len(s.normalSortieReceipts) >= 512 {
				s.sweepConquestLocked(now)
				for k := range s.normalSortieReceipts {
					if len(s.normalSortieReceipts) < 512 {
						break
					}
					delete(s.normalSortieReceipts, k)
				}
			}
			s.normalSortieReceipts[corrKey] = &normalSortieReceipt{
				result:    resMsg,
				expiresAt: now.Add(5 * time.Minute),
			}
		}
		if activeGSID != 0 {
			if len(s.gameSessionReceipts) >= 512 {
				s.sweepConquestLocked(now)
				for k := range s.gameSessionReceipts {
					if len(s.gameSessionReceipts) < 512 {
						break
					}
					delete(s.gameSessionReceipts, k)
				}
			}
			s.gameSessionReceipts[gsReceiptKey] = &normalSortieReceipt{
				result:    resMsg,
				expiresAt: now.Add(10 * time.Minute),
			}
		}
		return marshalOK(resMsg), false, true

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

func (s *Server) settleArbitrationPlayerLocked(p *player, isAttacker bool, out *arbitrationOutcome, q *RequestRegisterArbitrationBattleResult, now time.Time) (BattleRewardInfo, bool) {
	if cached, ok := out.byPlayer[p.info.F1]; ok {
		return cached, false
	}
	callerWon := (isAttacker && out.attWon) || (!isAttacker && out.defWon)
	var creditReward uint64 = 10000
	if callerWon {
		creditReward = 25000
	}

	// Grow each reported server Arm Unit at most once per battle across all 1090/1086 calls.
	// Only mark item IDs that actually belong to a participating player so stray/spoofed
	// IDs from one caller cannot block another player's legitimate weapon growth.
	if len(q.F16) > 0 {
		arbPlayers := []*player{p}
		for _, pp := range q.F15 {
			if mp := s.playersByID[pp.F1]; mp != nil && mp != p {
				arbPlayers = append(arbPlayers, mp)
			}
		}
		owned := make(map[uint64]bool)
		for _, mp := range arbPlayers {
			for _, it := range mp.items {
				if it.ItemID >= minServerItemID {
					owned[it.ItemID] = true
				}
			}
		}
		var freshIDs []uint64
		for _, iid := range q.F16 {
			if iid >= minServerItemID && owned[iid] && !out.grownItemsDone[iid] {
				out.grownItemsDone[iid] = true
				freshIDs = append(freshIDs, iid)
			}
		}
		if len(freshIDs) > 0 {
			s.growEquippedArmUnitsLocked(arbPlayers, freshIDs)
		}
	}

	rewardTeam := out.attackerTeamID
	if !isAttacker && out.defenderTeamID != 0 {
		rewardTeam = out.defenderTeamID
	}
	_ = addPlayerMoneyLocked(p, int64(creditReward))
	arbTeamPts := uint32(100)
	if callerWon {
		arbTeamPts = 300
	}
	var teamTotalPts uint64
	var teamNewLv uint32
	var teamThresh []uint64
	if rewardTeam != 0 {
		if !out.teamPtsDone[rewardTeam] {
			out.teamPtsDone[rewardTeam] = true
			_, teamNewLv, teamTotalPts, teamThresh = s.addTeamPointsLocked(rewardTeam, uint64(arbTeamPts), now)
		} else {
			teamTotalPts, teamNewLv, teamThresh = s.teamLevelSnapshotLocked(rewardTeam)
		}
	} else {
		teamTotalPts, teamNewLv, teamThresh = s.teamLevelSnapshotLocked(0)
		arbTeamPts = 0
	}
	reward := BattleRewardInfo{
		F1:  p.info.F1,
		F2:  rewardTeam,
		F3:  out.areaID,
		F4:  out.blockID,
		F5:  creditReward,
		F6:  int32(creditReward),
		F10: arbTeamPts,
		F11: teamTotalPts,
		F13: teamTotalPts,
		F14: teamNewLv,
		F18: teamThresh,
		F21: 1.0,
		F22: callerWon,
	}
	out.byPlayer[p.info.F1] = reward
	return reward, true
}

func (s *Server) applyArbitrationResultLocked(p *player, q *RequestRegisterArbitrationBattleResult, now time.Time) (BattleRewardInfo, bool, bool) {
	if p == nil || q == nil || q.F2 == 0 {
		return BattleRewardInfo{}, false, false
	}
	// If this key (or its paired opponent key) was already settled, authorize caller
	// (host OR teammate on the slot's side) and return/mint their per-player receipt
	// using the canonical battle outcome without double-applying territory changes.
	if slot := s.arbResults[q.F2]; slot != nil && slot.outcome != nil && !now.After(slot.outcome.expiresAt) {
		out := slot.outcome
		callerTeam := p.info.F3
		if slot.ownerPlayerID != p.info.F1 {
			if slot.isAttacker && (callerTeam == 0 || callerTeam != out.attackerTeamID) {
				return BattleRewardInfo{}, false, false
			}
			if !slot.isAttacker && (callerTeam == 0 || callerTeam != out.defenderTeamID) {
				return BattleRewardInfo{}, false, false
			}
		}
		rew, mutated := s.settleArbitrationPlayerLocked(p, slot.isAttacker, out, q, now)
		return rew, mutated, true
	}

	arb := s.arbitrations[q.F2]
	if arb == nil || !arb.started || (!arb.expiresAt.IsZero() && now.After(arb.expiresAt)) {
		return BattleRewardInfo{}, false, false
	}
	callerTeam := p.info.F3
	if arb.ownerPlayerID != p.info.F1 {
		if arb.isAttacker && (callerTeam == 0 || callerTeam != arb.attackerTeamID) {
			return BattleRewardInfo{}, false, false
		}
		if !arb.isAttacker && (callerTeam == 0 || callerTeam != arb.defenderTeamID) {
			return BattleRewardInfo{}, false, false
		}
	}
	if s.cfg.MinArbitrationDuration > 0 && !arb.startedAt.IsZero() && now.Sub(arb.startedAt) < s.cfg.MinArbitrationDuration {
		s.cfg.Logger.Printf("RPC 1086/1090 reject: battle duration %v < min %v (key=%d pid=%d)",
			now.Sub(arb.startedAt).Round(time.Millisecond), s.cfg.MinArbitrationDuration, q.F2, p.info.F1)
		return BattleRewardInfo{}, false, false
	}
	attackerTeam := arb.attackerTeamID
	if attackerTeam == 0 {
		return BattleRewardInfo{}, false, false
	}
	if _, exists := s.teams[attackerTeam]; !exists {
		return BattleRewardInfo{}, false, false
	}
	b := s.territories[arb.blockID]
	if b == nil {
		return BattleRewardInfo{}, false, false
	}

	seasonStale := arb.seasonGen != 0 && s.season.Number != 0 && arb.seasonGen != s.season.Number
	ownerStale := b.OwnerTeamID != arb.defenderTeamID
	attLockKey := arb.key
	if !arb.isAttacker && arb.peerKey != 0 {
		attLockKey = arb.peerKey
	}
	var peerSlot *arbitrationResultSlot
	if arb.peerKey != 0 {
		if ps := s.arbResults[arb.peerKey]; ps != nil && ps.outcome != nil && !now.After(ps.outcome.expiresAt) {
			peerSlot = ps
		}
	}
	if peerSlot == nil && !seasonStale && !ownerStale {
		if arb.isAttacker && b.OwnerTeamID == attackerTeam {
			return BattleRewardInfo{}, false, false
		}
		// Reject only if a DIFFERENT team currently holds the block lock (allowing
		// legitimate long battles to complete even if their own lock expired/swept).
		if arb.isAttacker && arb.locked && b.LockedByTeamID != 0 && b.LockedByTeamID != attackerTeam {
			return BattleRewardInfo{}, false, false
		}
	}

	// Capture peer arbitration before consuming so both keys immediately share one outcome.
	var peerArb *arbitrationSession
	if arb.peerKey != 0 {
		peerArb = s.arbitrations[arb.peerKey]
	}
	delete(s.arbitrations, q.F2)
	if peerArb != nil {
		delete(s.arbitrations, peerArb.key)
	}

	var out *arbitrationOutcome
	if peerSlot != nil {
		out = peerSlot.outcome
	} else {
		// Binary-verified (func_00919FA0): F3=attackerTeamID, F4=defenderTeamID,
		// F5=attackerOutcome (1=WIN, 2=LOSE, 3=DRAW), F6=defenderOutcome (1=WIN, 2=LOSE, 3=DRAW).
		attWon := q.F5 == 1
		defWon := q.F6 == 1
		if attWon && defWon {
			// Contradictory dual-win report -> treat as draw so neither side exploits both wins.
			attWon, defWon = false, false
		}
		defTeam := arb.defenderTeamID
		out = &arbitrationOutcome{
			seasonGen:      arb.seasonGen,
			areaID:         arb.areaID,
			blockID:        arb.blockID,
			attackerTeamID: attackerTeam,
			defenderTeamID: defTeam,
			attWon:         attWon,
			defWon:         defWon,
			territoryDone:  seasonStale || ownerStale,
			teamPtsDone:    make(map[uint32]bool, 2),
			grownItemsDone: make(map[uint64]bool),
			byPlayer:       make(map[uint32]BattleRewardInfo, 4),
			expiresAt:      now.Add(arbitrationSessionTTL),
		}
		if !seasonStale && ownerStale {
			s.releaseBlockLockByArbLocked(b, attackerTeam, attLockKey)
			if s.cfg.Logger != nil {
				s.cfg.Logger.Printf("arbitration key=%d block %d owner changed mid-battle (%d -> %d): settling pilot rewards without mutating reassigned territory",
					q.F2, arb.blockID, arb.defenderTeamID, b.OwnerTeamID)
			}
		}
		if seasonStale && s.cfg.Logger != nil {
			s.cfg.Logger.Printf("arbitration key=%d started in season %d (now season %d): settling pilot rewards without mutating new-season territory block %d",
				q.F2, arb.seasonGen, s.season.Number, arb.blockID)
		}
	}

	// Apply territory state change, headlines, and team W/L ONCE per battle (same season & owner only).
	if !out.territoryDone {
		out.territoryDone = true
		s.releaseBlockLockByArbLocked(b, attackerTeam, attLockKey)
		b.UpdatedUnix = now.Unix()
		prevOwner := b.OwnerTeamID
		prevName, _ := s.teamNameAndTagLocked(prevOwner)
		if prevName == "" {
			prevName = "NPC Garrison"
		}
		attName, _ := s.teamNameAndTagLocked(attackerTeam)
		if out.attWon && attackerTeam != prevOwner {
			// Server-authoritative damage per attacker win (q.F10 is SectionID 1..8, NOT damage).
			dmg := uint32(attackerWinDamage)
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
		} else if out.defWon && prevOwner != 0 {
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
	}

	reward, _ := s.settleArbitrationPlayerLocked(p, arb.isAttacker, out, q, now)

	if len(s.arbResults) >= maxArbitrationSessions*2 {
		s.sweepConquestLocked(now)
		for k := range s.arbResults {
			if len(s.arbResults) < maxArbitrationSessions*2 {
				break
			}
			delete(s.arbResults, k)
		}
	}
	s.arbResults[q.F2] = &arbitrationResultSlot{
		isAttacker:    arb.isAttacker,
		ownerPlayerID: arb.ownerPlayerID,
		outcome:       out,
	}
	if peerArb != nil {
		s.arbResults[peerArb.key] = &arbitrationResultSlot{
			isAttacker:    peerArb.isAttacker,
			ownerPlayerID: peerArb.ownerPlayerID,
			outcome:       out,
		}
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
	seas, _, err := s.AdminAdvanceSeasonWithExpectation(resetTerritories, 0)
	return seas, err
}

// AdminAdvanceSeasonWithExpectation advances the season safely:
//   - If expectedSeason != 0 and the live season has already changed, rejects with an error
//     so concurrent TUI/CLI/autonomous rollovers can never skip two seasons.
//   - When resetTerritories is true on a persisted store, takes and verifies a complete
//     pre-rollover snapshot (JSON + custom defense land blobs) BEFORE resetting territories.
func (s *Server) AdminAdvanceSeasonWithExpectation(resetTerritories bool, expectedSeason uint32) (SeasonState, string, error) {
	s.rolloverMu.Lock()
	defer s.rolloverMu.Unlock()

	s.mu.Lock()
	if expectedSeason != 0 && s.season.Number != expectedSeason {
		cur := s.season.Number
		s.mu.Unlock()
		return SeasonState{}, "", fmt.Errorf("season conflict: current season is %d, expected %d", cur, expectedSeason)
	}
	needBackup := resetTerritories && s.store != nil
	s.mu.Unlock()

	var backupPath string
	var backupGen uint64
	const maxBackupRetries = 3
	for attempt := 0; attempt < maxBackupRetries; attempt++ {
		if needBackup {
			path, gen, err := s.adminBackupVerifiedWithGen("")
			if err != nil {
				return SeasonState{}, "", fmt.Errorf("pre-rollover backup failed (season not advanced): %w", err)
			}
			backupPath = path
			backupGen = gen
		}
		s.mu.Lock()
		if expectedSeason != 0 && s.season.Number != expectedSeason {
			cur := s.season.Number
			s.mu.Unlock()
			return SeasonState{}, backupPath, fmt.Errorf("season conflict: current season is %d, expected %d", cur, expectedSeason)
		}
		if needBackup && s.territoryGen != backupGen {
			s.mu.Unlock()
			if attempt+1 == maxBackupRetries {
				return SeasonState{}, backupPath, errors.New("pre-rollover backup invalidated by concurrent territory defense update; retry season advance")
			}
			continue
		}
		break
	}

	now := time.Now().UTC()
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
	s.clearSeasonEphemeralLocked()
	s.lastRolloverBackupErr = ""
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
	return res, backupPath, err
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
	v := days
	s.overrideSeasonDays = &v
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
	changed := false
	if weekendAll != nil {
		v := *weekendAll
		s.cfg.AllBossesWeekend = v
		s.overrideAllBossesWeekend = &v
		changed = true
	}
	if publish != nil {
		v := *publish
		s.cfg.PublishBossMissions = v
		s.overridePublishBossMissions = &v
		changed = true
	}
	var err error
	if changed {
		err = s.persistStateWhileUnlocking()
	}
	s.mu.Unlock()
	return err
}

func (s *Server) AdminSetAutoResetTerritories(enabled bool) error {
	s.mu.Lock()
	v := enabled
	s.cfg.AutoResetTerritories = v
	s.overrideAutoResetTerritories = &v
	err := s.persistStateWhileUnlocking()
	s.mu.Unlock()
	return err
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
	s.queueDeleteBlobLocked("team_emblems", teamID)
	for ak, a := range s.arbitrations {
		if !a.started && (a.attackerTeamID == teamID || a.defenderTeamID == teamID) {
			delete(s.arbitrations, ak)
		}
	}
	for mid, ms := range s.matchingSessions {
		if ms.teamID == teamID {
			delete(s.matchingSessions, mid)
		}
	}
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
			b.LockedByArbKey = 0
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
	b.LockedByArbKey = 0
	b.LockExpiresUnix = 0
	b.UpdatedUnix = now.Unix()
	s.territoryGen++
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

type worldBackupSnapshot struct {
	persistedState
	LandBlobs map[uint32][]byte `json:"land_blobs,omitempty"`
}

// AdminBackup writes an atomic timestamped JSON snapshot of the live world state
// (including all custom Conquest defense land/*.bin blobs) into <DataDir>/backups/
// (or destFile if non-empty) and returns the written path.
func (s *Server) AdminBackup(destFile string) (string, error) {
	path, _, err := s.adminBackupWithGen(destFile, false)
	return path, err
}

func (s *Server) adminBackupWithGen(destFile string, verifyBeforePublish bool) (string, uint64, error) {
	s.mu.Lock()
	snap := s.snapshotPersistedStateLocked()
	terrGen := s.territoryGen
	dataDir := s.cfg.DataDir
	landBlobs := make(map[uint32][]byte, len(s.landMemBlobs))
	var missingOnDisk []uint32
	for bid, b := range s.territories {
		if b == nil {
			continue
		}
		if raw := s.landMemBlobs[bid]; len(raw) > 0 {
			landBlobs[bid] = bytes.Clone(raw)
		} else if b.HasCustomDefense {
			missingOnDisk = append(missingOnDisk, bid)
		}
	}
	for bid, raw := range s.landMemBlobs {
		if len(raw) > 0 {
			if _, exists := landBlobs[bid]; !exists {
				landBlobs[bid] = bytes.Clone(raw)
			}
		}
	}
	store := s.store
	s.mu.Unlock()

	for _, bid := range missingOnDisk {
		if store != nil {
			if raw := store.loadBlob("land", bid, maxLandDataBytes); len(raw) > 0 {
				landBlobs[bid] = raw
			}
		}
	}

	autoDefaultDest := destFile == ""
	if autoDefaultDest {
		if dataDir == "" {
			return "", 0, errors.New("world server is running in memory-only mode; specify a backup file path")
		}
		bdir := filepath.Join(dataDir, "backups")
		if err := os.MkdirAll(bdir, 0700); err != nil {
			return "", 0, err
		}
		stamp := time.Now().UTC().Format("20060102_150405")
		for i := 0; i < 1000; i++ {
			name := fmt.Sprintf("world_state_%s.json", stamp)
			if i > 0 {
				name = fmt.Sprintf("world_state_%s-%d.json", stamp, i)
			}
			cand := filepath.Join(bdir, name)
			if _, serr := os.Lstat(cand); errors.Is(serr, os.ErrNotExist) {
				destFile = cand
				break
			}
		}
		if destFile == "" {
			return "", 0, errors.New("could not pick a free world backup filename")
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(destFile), 0700); err != nil {
			return "", 0, err
		}
	}
	snap.Version = stateFileVersion
	full := worldBackupSnapshot{
		persistedState: snap,
		LandBlobs:      landBlobs,
	}
	raw, err := json.MarshalIndent(full, "", "  ")
	if err != nil {
		return "", 0, err
	}
	raw = append(raw, '\n')

	if verifyBeforePublish {
		// Stage to a temporary file, read back, and verify complete integrity BEFORE
		// publishing into destFile or pruning older retained backups.
		tmpF, err := os.CreateTemp(filepath.Dir(destFile), ".world_state_verify_*.tmp")
		if err != nil {
			return "", 0, err
		}
		tmpPath := tmpF.Name()
		cleanupTmp := true
		defer func() {
			if cleanupTmp {
				_ = os.Remove(tmpPath)
			}
		}()
		if err := tmpF.Chmod(0600); err != nil {
			_ = tmpF.Close()
			return "", 0, err
		}
		if _, err := tmpF.Write(raw); err != nil {
			_ = tmpF.Close()
			return "", 0, err
		}
		if err := tmpF.Sync(); err != nil {
			_ = tmpF.Close()
			return "", 0, err
		}
		if err := tmpF.Close(); err != nil {
			return "", 0, err
		}
		if err := verifyWorldBackupFile(tmpPath); err != nil {
			return "", 0, err
		}
		if err := os.Rename(tmpPath, destFile); err != nil {
			return "", 0, err
		}
		cleanupTmp = false
		if df, derr := os.Open(filepath.Dir(destFile)); derr == nil {
			_ = df.Sync()
			_ = df.Close()
		}
	} else {
		if err := writeFileAtomicSync(filepath.Dir(destFile), filepath.Base(destFile), raw, 0600); err != nil {
			return "", 0, err
		}
	}

	if autoDefaultDest {
		pruneWorldStateBackups(filepath.Dir(destFile), 16)
	}
	return destFile, terrGen, nil
}

func verifyWorldBackupFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("verify readback %s: %w", path, err)
	}
	var chk worldBackupSnapshot
	if err := json.Unmarshal(raw, &chk); err != nil {
		return fmt.Errorf("verify json %s: %w", path, err)
	}
	if chk.Version != stateFileVersion {
		return fmt.Errorf("verify version %s: got %d want %d", path, chk.Version, stateFileVersion)
	}
	for bid, tb := range chk.Territories {
		if tb.HasCustomDefense && len(chk.LandBlobs[bid]) == 0 {
			return fmt.Errorf("verify land blob %s: block %d marked custom defense but blob missing", path, bid)
		}
	}
	return nil
}

func pruneWorldStateBackups(dir string, keep int) {
	if dir == "" || keep <= 0 {
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	var matched []item
	for _, e := range ents {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "world_state_") || !strings.HasSuffix(name, ".json") {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			matched = append(matched, item{path: filepath.Join(dir, name), mod: info.ModTime()})
		}
	}
	if len(matched) <= keep {
		return
	}
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].mod.Equal(matched[j].mod) {
			return matched[i].mod.After(matched[j].mod)
		}
		return matched[i].path > matched[j].path
	})
	for _, m := range matched[keep:] {
		_ = os.Remove(m.path)
	}
}

func (s *Server) adminBackupVerifiedWithGen(destFile string) (string, uint64, error) {
	return s.adminBackupWithGen(destFile, true)
}

// AdminBackupVerified writes a complete world backup (state JSON + defense land blobs)
// to a temporary file and verifies its integrity before publishing or pruning retained backups.
func (s *Server) AdminBackupVerified(destFile string) (string, error) {
	path, _, err := s.adminBackupVerifiedWithGen(destFile)
	return path, err
}
