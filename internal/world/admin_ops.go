// SPDX-License-Identifier: MIT
package world

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AdminShopCatalogSummary summarizes the loaded v01.03 shop/reward catalog for operators.
type AdminShopCatalogSummary struct {
	Loaded           bool `json:"loaded"`
	Parts            int  `json:"parts"`
	RewardParts      int  `json:"reward_parts"`
	KeyItems         int  `json:"key_items"`
	ExpansionTiers   int  `json:"expansion_tiers"`
	MetaAchievements int  `json:"meta_achievements"`
	MissionClears    int  `json:"mission_clears"`
	SubQuests        int  `json:"subquests"`
	NPCMercs         int  `json:"npc_mercs"`
	DefenseCannons   int  `json:"defense_cannons"`
}

// AdminJunkListingView exposes one player-sold Arm Unit currently in the public Used/Junk Shop.
type AdminJunkListingView struct {
	LineupID    uint32 `json:"lineup_id"`
	Category    uint32 `json:"category"`
	PartsID     uint32 `json:"parts_id"`
	Price       uint32 `json:"price"`
	CustomName  string `json:"custom_name,omitempty"`
	GrowType    int32  `json:"grow_type,omitempty"`
	CurGrow     uint32 `json:"cur_grow,omitempty"`
	MaxGrow     uint32 `json:"max_grow,omitempty"`
	CreatorName string `json:"creator_name,omitempty"`
	ListedUnix  int64  `json:"listed_unix"`
}

// AdminWelcomePageView previews one active in-game @Welcome carousel page (RPC 1093).
type AdminWelcomePageView struct {
	ImageID uint32 `json:"image_id,omitempty"`
	Title   string `json:"title"`
	Body    string `json:"body"`
}

// RetailNoticeCode documents a retail ACV FMG @SystemMsg notice code (RPC 1064).
type RetailNoticeCode struct {
	Code        uint32 `json:"code"`
	Description string `json:"description"`
}

// RetailNoticeCodes returns the curated retail FMG notice codes operators commonly send
// (every valid code 1000..1020, 1500, 2000..2004 is accepted by AdminSendNotice).
func RetailNoticeCodes() []RetailNoticeCode {
	return []RetailNoticeCode{
		{Code: noticeTypeNewShopParts, Description: "New parts are now available. Check the shop."},
		{Code: noticeTypeTeamRankUp, Description: "Team rank has increased."},
		{Code: noticeTypeTerritoryObtained, Description: "Your team obtained a new territory."},
		{Code: noticeTypeTerritoryLost, Description: "Your team lost a territory."},
		{Code: noticeTypeMoneyReceived, Description: "Money has arrived from a team member."},
		{Code: noticeTypePartsReceived, Description: "Parts have arrived from a team member."},
		{Code: noticeTypeEnlistmentRequest, Description: "An enlistment request has been received."},
		{Code: noticeTypeNewTeamMember, Description: "A new member has joined the team."},
		{Code: noticeTypeEnlistmentAccepted, Description: "Your enlistment request was accepted."},
		{Code: noticeTypeEnlistmentRejected, Description: "Your enlistment request was rejected."},
		{Code: noticeTypeTeamDischarged, Description: "You were discharged from your team."},
		{Code: 1500, Description: "Special World Mode system notice (1500)."},
	}
}

func (s *Server) adminShopCatalogSummaryLocked() AdminShopCatalogSummary {
	if s.shopCatalog == nil {
		return AdminShopCatalogSummary{}
	}
	cc := s.shopCatalog
	return AdminShopCatalogSummary{
		Loaded:           cc.totalParts > 0 || cc.totalKeyItems > 0 || len(cc.subQuestRew) > 0,
		Parts:            cc.totalParts,
		RewardParts:      cc.totalRewardParts,
		KeyItems:         cc.totalKeyItems,
		ExpansionTiers:   len(cc.expTiers),
		MetaAchievements: len(cc.metaByID),
		MissionClears:    len(cc.missionClearRew),
		SubQuests:        len(cc.subQuestRew),
		NPCMercs:         len(cc.usableNPCMercs),
		DefenseCannons:   len(cc.availableCannons),
	}
}

func (s *Server) adminJunkShopLocked() []AdminJunkListingView {
	if len(s.junkPool) == 0 {
		return nil
	}
	out := make([]AdminJunkListingView, 0, len(s.junkPool))
	for _, jl := range s.junkPool {
		out = append(out, AdminJunkListingView{
			LineupID:    jl.LineupID,
			Category:    jl.Part.Category,
			PartsID:     jl.Part.PartsID,
			Price:       jl.Part.Price,
			CustomName:  jl.Part.CustomName,
			GrowType:    jl.Part.GrowType,
			CurGrow:     jl.Part.CurGrow,
			MaxGrow:     jl.Part.MaxGrow,
			CreatorName: jl.Part.CreatorName,
			ListedUnix:  jl.ListedUnix,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ListedUnix != out[j].ListedUnix {
			return out[i].ListedUnix > out[j].ListedUnix
		}
		return out[i].LineupID > out[j].LineupID
	})
	return out
}

func (s *Server) adminWelcomePagesLocked(now time.Time) []AdminWelcomePageView {
	pages := s.buildWelcomeMessagesLocked(now)
	if len(pages) == 0 {
		return nil
	}
	out := make([]AdminWelcomePageView, 0, len(pages))
	for _, pg := range pages {
		out = append(out, AdminWelcomePageView{
			ImageID: pg.F1,
			Title:   string(pg.F3),
			Body:    string(pg.F2),
		})
	}
	return out
}

func (s *Server) lookupAdminPilotLocked(target string) (string, *player) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", nil
	}
	if p, ok := s.players[strings.ToLower(t)]; ok && p != nil {
		return strings.ToLower(t), p
	}
	if id, err := strconv.ParseUint(t, 10, 32); err == nil && id > 0 {
		if p := s.playersByID[uint32(id)]; p != nil {
			for k, cand := range s.players {
				if cand == p {
					return k, p
				}
			}
			return strings.ToLower(string(p.info.F2)), p
		}
	}
	return "", nil
}

func (s *Server) buildAdminPilotInfoLocked(key string, p *player, online bool) AdminPilotInfo {
	tname, _ := s.teamNameAndTagLocked(p.info.F3)
	name := string(p.info.F2)
	if name == "" {
		name = key
	}
	grown := 0
	for _, it := range p.items {
		if it.CurGrow > 0 {
			grown++
		}
	}
	return AdminPilotInfo{
		ID:             p.info.F1,
		OnlineID:       name,
		TeamID:         p.info.F3,
		TeamName:       tname,
		Money:          p.money,
		Online:         online,
		LastSeenUnix:   p.lastSeenUnix,
		PartsCount:     len(p.items),
		GrownParts:     grown,
		KeyItemsCount:  len(p.keyItems),
		NoticesCount:   len(p.notices),
		ClaimedRewards: len(p.claimedRewards),
		InventoryCap:   p.maxInventorySlots(),
	}
}

// AdminSetPilotMoney sets a World Mode pilot's authoritative Au balance (syncing UserInfo.F11).
func (s *Server) AdminSetPilotMoney(target string, amount uint64) (AdminPilotInfo, error) {
	if amount > maxPlayerMoney {
		return AdminPilotInfo{}, fmt.Errorf("amount %d exceeds ACV max balance (%d Au)", amount, maxPlayerMoney)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, p := s.lookupAdminPilotLocked(target)
	if p == nil {
		return AdminPilotInfo{}, fmt.Errorf("world pilot %q not found", target)
	}
	oldMoney, oldF11, oldSynced := p.money, p.info.F11, p.moneySynced
	p.money = amount
	p.info.F11 = amount
	p.moneySynced = true
	if err := s.persistStateWhileUnlocking(); err != nil {
		p.money, p.info.F11, p.moneySynced = oldMoney, oldF11, oldSynced
		return AdminPilotInfo{}, err
	}
	online := false
	for _, ss := range s.sessions {
		if ss != nil && ss.peer != nil && strings.EqualFold(ss.identity, key) {
			online = true
			break
		}
	}
	return s.buildAdminPilotInfoLocked(key, p, online), nil
}

// AdminSendNotice queues a valid retail ACV FMG @SystemMsg notice (RPC 1064) for one pilot
// (matched by ID or OnlineID) or all registered pilots when target is "" or "all".
func (s *Server) AdminSendNotice(target string, noticeType uint32) (int, error) {
	if !validRetailNoticeType(noticeType) {
		return 0, fmt.Errorf("invalid retail notice type %d (valid: 1000..1020, 1500, 2000..2004)", noticeType)
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	t := strings.TrimSpace(target)
	if t == "" || strings.EqualFold(t, "all") {
		if len(s.players) == 0 {
			return 0, nil
		}
		// Deterministic ordering by player ID for predictable notice IDs.
		ordered := make([]*player, 0, len(s.players))
		for _, p := range s.players {
			if p != nil {
				ordered = append(ordered, p)
			}
		}
		sort.Slice(ordered, func(i, j int) bool { return ordered[i].info.F1 < ordered[j].info.F1 })
		prev := make([][]PlayerNotice, len(ordered))
		prevNext := s.nextNoticeID
		for i, p := range ordered {
			prev[i] = clonePlayerNotices(p.notices)
			s.pushPlayerNoticeLocked(p, noticeType, now)
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.nextNoticeID = prevNext
			for i, p := range ordered {
				p.notices = prev[i]
			}
			return 0, err
		}
		return len(ordered), nil
	}
	_, p := s.lookupAdminPilotLocked(t)
	if p == nil {
		return 0, fmt.Errorf("world pilot %q not found", target)
	}
	prev := clonePlayerNotices(p.notices)
	prevNext := s.nextNoticeID
	s.pushPlayerNoticeLocked(p, noticeType, now)
	if err := s.persistStateWhileUnlocking(); err != nil {
		s.nextNoticeID = prevNext
		p.notices = prev
		return 0, err
	}
	return 1, nil
}

// AdminKickWorldSession disconnects any active World Mode UDP session(s) for target pilot.
func (s *Server) AdminKickWorldSession(target string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, p := s.lookupAdminPilotLocked(target)
	if p == nil {
		return 0, fmt.Errorf("world pilot %q not found", target)
	}
	var toDrop []uint64
	for id, ss := range s.sessions {
		if ss != nil && strings.EqualFold(ss.identity, key) {
			toDrop = append(toDrop, id)
		}
	}
	for _, id := range toDrop {
		s.deleteSessionLocked(id, s.sessions[id])
	}
	return len(toDrop), nil
}

// AdminDeleteJunkListing removes a single listing from the public Used/Junk Shop (shop_id=2).
func (s *Server) AdminDeleteJunkListing(lineupID uint32) error {
	if lineupID == 0 {
		return fmt.Errorf("lineup_id must be > 0")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, jl := range s.junkPool {
		if jl.LineupID == lineupID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("junk shop listing #%d not found", lineupID)
	}
	old := append([]JunkListing(nil), s.junkPool...)
	s.junkPool = append(s.junkPool[:idx], s.junkPool[idx+1:]...)
	if err := s.persistStateWhileUnlocking(); err != nil {
		s.junkPool = old
		return err
	}
	return nil
}

// ResetPlayerResult summarizes a server-side World Mode player reset performed
// before force-uploading a local GPROG.DAT save.
type ResetPlayerResult struct {
	Existed        bool   `json:"existed"`
	OnlineID       string `json:"online_id"`
	PrevPlayerID   uint32 `json:"prev_player_id,omitempty"`
	PrevMoney      uint64 `json:"prev_money,omitempty"`
	PrevPartsCount int    `json:"prev_parts_count,omitempty"`
	PrevGrownParts int    `json:"prev_grown_parts,omitempty"`
	PrevTeamName   string `json:"prev_team_name,omitempty"`
	TeamDissolved  bool   `json:"team_dissolved,omitempty"`
	KickedSessions int    `json:"kicked_sessions,omitempty"`
	BackupTaken    bool   `json:"backup_taken,omitempty"`
}

// ResetPlayerForUpload removes a pilot's server-side World Mode record so the
// retail ACV client receives RPC 1001 USER_NOT_FOUND (0x1C) on next connect and
// runs its native offline-to-online upload (1073 -> 1145 -> 1144 -> 1109) from
// the player's chosen local GPROG.DAT. A pre-reset world backup snapshot is
// written automatically when disk persistence is enabled.
func (s *Server) ResetPlayerForUpload(target string) (ResetPlayerResult, error) {
	clean := cleanIdentity([]byte(target))
	if clean == "" {
		return ResetPlayerResult{}, fmt.Errorf("invalid pilot identity")
	}

	// Best-effort pre-reset snapshot before mutating live state.
	backupTaken := false
	s.mu.Lock()
	hasPlayer := s.lookupPlayer(clean) != nil
	dataDir := s.cfg.DataDir
	s.mu.Unlock()
	if !hasPlayer {
		return ResetPlayerResult{Existed: false, OnlineID: clean}, nil
	}
	if dataDir != "" {
		if _, berr := s.AdminBackup(""); berr != nil {
			return ResetPlayerResult{}, fmt.Errorf("failed creating pre-reset server backup: %w", berr)
		}
		backupTaken = true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key, p := s.lookupAdminPilotLocked(clean)
	if p == nil {
		return ResetPlayerResult{Existed: false, OnlineID: clean}, nil
	}

	pid := p.info.F1
	prevName := string(p.info.F2)
	if prevName == "" {
		prevName = clean
	}
	prevTeamID := p.info.F3
	prevTeamName, _ := s.teamNameAndTagLocked(prevTeamID)
	grown := 0
	for _, it := range p.items {
		if it.CurGrow > 0 {
			grown++
		}
	}

	// 1. Kick any live World UDP session for this identity.
	kicked := 0
	for sid, ss := range s.sessions {
		if ss != nil && strings.EqualFold(ss.identity, key) {
			s.deleteSessionLocked(sid, ss)
			kicked++
		}
	}

	// 2. Remove from team (promoting a new leader or dissolving if last member).
	tid, commitTeamDeletes, rollbackTeam := s.removePlayerFromTeamLocked(p)
	teamDissolved := tid != 0 && s.teams[tid].F1 == 0
	var clearedTerritories []TerritoryBlock
	var clearedLandIDs []uint32
	if teamDissolved {
		for _, b := range s.territories {
			if b != nil && (b.OwnerTeamID == tid || b.LockedByTeamID == tid) {
				clearedTerritories = append(clearedTerritories, *b)
				if b.OwnerTeamID == tid {
					b.OwnerTeamID = 0
					b.Durability = defaultBlockDurability
					b.HasCustomDefense = false
					delete(s.landMemBlobs, b.ID)
					clearedLandIDs = append(clearedLandIDs, b.ID)
					s.territoryGen++
				}
				if b.LockedByTeamID == tid {
					b.LockedByTeamID = 0
					b.LockExpiresUnix = 0
				}
			}
		}
	}

	// 3. Remove player from maps, mercenary tables, junk pool, pending team requests, and UGC ownership.
	prevMercListing := s.mercenaries[pid]
	prevMercProfile := s.mercProfiles[pid]
	prevJunk := append([]JunkListing(nil), s.junkPool...)
	var ownedUGCs []uint64
	for ugcID, owner := range s.ugcOwners {
		if owner == pid {
			ownedUGCs = append(ownedUGCs, ugcID)
		}
	}

	delete(s.players, key)
	delete(s.playersByID, pid)
	delete(s.mercenaries, pid)
	delete(s.mercProfiles, pid)
	if len(s.junkPool) > 0 {
		kept := s.junkPool[:0]
		for _, jl := range s.junkPool {
			if !strings.EqualFold(jl.Part.CreatorPSN, prevName) {
				kept = append(kept, jl)
			}
		}
		s.junkPool = kept
	}
	for _, ex := range s.teamExtras {
		if ex == nil {
			continue
		}
		ex.JoinRequests = removeUint32Slice(ex.JoinRequests, pid)
		ex.ApprovedApplicants = removeUint32Slice(ex.ApprovedApplicants, pid)
		if ex.JoinVotes != nil {
			delete(ex.JoinVotes, pid)
		}
		if ex.Comments != nil {
			delete(ex.Comments, pid)
		}
		if ex.KickVoteTarget == pid {
			ex.KickVoteTarget = 0
		}
	}
	prevUGCBlobs := make(map[uint64][]byte, len(ownedUGCs))
	for _, ugcID := range ownedUGCs {
		if raw, ok := s.ugcMemBlobs[ugcID]; ok {
			prevUGCBlobs[ugcID] = raw
		}
		delete(s.ugcOwners, ugcID)
		delete(s.ugcMemBlobs, ugcID)
	}

	if err := s.persistStateWhileUnlocking(); err != nil {
		s.players[key] = p
		s.playersByID[pid] = p
		if prevMercListing != nil {
			s.mercenaries[pid] = prevMercListing
		}
		if prevMercProfile != nil {
			s.mercProfiles[pid] = prevMercProfile
		}
		s.junkPool = prevJunk
		for _, ugcID := range ownedUGCs {
			s.ugcOwners[ugcID] = pid
			if raw, ok := prevUGCBlobs[ugcID]; ok {
				s.ugcMemBlobs[ugcID] = raw
			}
		}
		for _, tb := range clearedTerritories {
			cp := tb
			s.territories[tb.ID] = &cp
		}
		if rollbackTeam != nil {
			rollbackTeam()
		}
		return ResetPlayerResult{}, err
	}

	if commitTeamDeletes != nil {
		commitTeamDeletes()
	}
	for _, bid := range clearedLandIDs {
		s.queueDeleteBlobLocked("land", bid)
	}
	for _, ugcID := range ownedUGCs {
		s.queueDeleteBlob64Locked("ugc", ugcID)
	}
	s.queueDeleteBlobLocked("emblems", pid)
	s.queueDeleteBlobLocked("acdata", pid)

	s.cfg.Logger.Printf("world: reset player %q (pid=%d money=%d parts=%d grown=%d team=%q dissolved=%v backup=%v)",
		prevName, pid, p.money, len(p.items), grown, prevTeamName, teamDissolved, backupTaken)

	return ResetPlayerResult{
		Existed:        true,
		OnlineID:       prevName,
		PrevPlayerID:   pid,
		PrevMoney:      p.money,
		PrevPartsCount: len(p.items),
		PrevGrownParts: grown,
		PrevTeamName:   prevTeamName,
		TeamDissolved:  teamDissolved,
		KickedSessions: kicked,
		BackupTaken:    backupTaken,
	}, nil
}

// AdminClearJunkShop purges all listings from the public Used/Junk Shop (shop_id=2).
func (s *Server) AdminClearJunkShop() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.junkPool)
	if n == 0 {
		return 0, nil
	}
	old := append([]JunkListing(nil), s.junkPool...)
	s.junkPool = nil
	if err := s.persistStateWhileUnlocking(); err != nil {
		s.junkPool = old
		return 0, err
	}
	return n, nil
}
