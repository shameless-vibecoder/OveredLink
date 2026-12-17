// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"sort"
	"time"
)

const (
	maxActiveGameSessions     = 256
	maxActiveBattleSessions   = 256
	maxActiveMatchingSessions = 256
	maxSessionParticipants    = 10
	maxSessionMetaBytes       = 1024
	gameSessionTTL            = 60 * time.Minute
	battleSessionTTL          = 30 * time.Minute
	battleLockTTL             = 60 * time.Second
	matchingSessionTTL        = 2 * time.Minute
)

func randomSessionID64() uint64 {
	var b [8]byte
	for i := 0; i < 4; i++ {
		_, _ = rand.Read(b[:])
		v := binary.BigEndian.Uint64(b[:]) & 0x7FFFFFFFFFFFFFFF
		if v != 0 {
			return v
		}
	}
	return 1
}

type gameSession struct {
	id           uint64
	ownerPID     uint32
	mode         uint32
	areaID       uint32
	participants map[uint32]bool
	lastSeen     time.Time
}

type battleSession struct {
	id       uint64
	ownerPID uint32
	teamID   uint32
	lockedBy uint32
	lockedAt time.Time
	meta     []byte
	lastSeen time.Time
}

const (
	matchingSessionBlobSize = 512 // ACV NRSessionSearchResult (func_001FAB58 strictly asserts len == 0x200)
	matchingReservationTTL  = 45 * time.Second
)

type matchingSession struct {
	id              uint64   // matching session ID (F4)
	ownerPID        uint32   // host playerID (F3 / caller)
	teamID          uint32   // host teamID (caller team / F5)
	isAttacker      bool     // F2: true=waiting Attacker, false=waiting Defender
	worldID         uint32   // F6 (13)
	areaID          uint32   // F7 (1..8)
	districtID      uint32   // F8 (0 for Attacker, 1..3 for Defender)
	sectionID       uint32   // F9 (0 for Attacker, 1..8 for Defender)
	blockID         uint32   // F10 (0 for Attacker, blockID for Defender)
	matchType       int32    // F14 (0..2 Conquest, 3 Co-op/Boss)
	mode            uint32   // F1
	meta            []byte   // F11: 512-byte serialized SceNpMatching2 NRSessionSearchResult for Conquest
	participants    []uint32 // F13
	excludeIDs      []uint32 // F15
	seasonGen       uint32   // season number when registered
	createdAt       time.Time
	lastSeen        time.Time
	reservedUntil   time.Time
	reservedByTeam  uint32
	reservedByPID   uint32
	reservedBlockID uint32
}

func (ms *matchingSession) isConquest() bool {
	return ms != nil && ms.matchType <= 2 && len(ms.meta) == matchingSessionBlobSize
}

func (ms *matchingSession) isReserved(now time.Time) bool {
	return ms != nil && !ms.reservedUntil.IsZero() && now.Before(ms.reservedUntil)
}

func (ms *matchingSession) clearReservation() {
	if ms == nil {
		return
	}
	ms.reservedUntil = time.Time{}
	ms.reservedByTeam = 0
	ms.reservedByPID = 0
	ms.reservedBlockID = 0
}

func deterministicMatchingSessionID(ownerPID uint32) uint64 {
	return (uint64(1) << 62) | uint64(ownerPID)
}

func (s *Server) sweepExpiredSessionsLocked(now time.Time) {
	for id, gs := range s.gameSessions {
		if now.Sub(gs.lastSeen) > gameSessionTTL {
			delete(s.gameSessions, id)
		}
	}
	for id, bs := range s.battleSessions {
		if now.Sub(bs.lastSeen) > battleSessionTTL {
			delete(s.battleSessions, id)
			continue
		}
		if bs.lockedBy != 0 && !bs.lockedAt.IsZero() && now.Sub(bs.lockedAt) > battleLockTTL {
			bs.lockedBy = 0
			bs.lockedAt = time.Time{}
		}
	}
	for id, ms := range s.matchingSessions {
		if now.Sub(ms.lastSeen) > matchingSessionTTL {
			delete(s.matchingSessions, id)
			continue
		}
		if !ms.reservedUntil.IsZero() && !now.Before(ms.reservedUntil) {
			if ms.reservedBlockID != 0 {
				if b := s.territories[ms.reservedBlockID]; b != nil && b.LockedByArbKey == 0 && b.LockExpiresUnix <= now.UTC().Unix() {
					b.LockedByTeamID = 0
					b.LockExpiresUnix = 0
				}
			}
			ms.clearReservation()
		}
	}
}

func (s *Server) releaseMatchingReservationsByPlayerLocked(playerID uint32) {
	if playerID == 0 {
		return
	}
	for _, ms := range s.matchingSessions {
		if ms.reservedByPID != playerID {
			continue
		}
		if ms.reservedBlockID != 0 {
			if b := s.territories[ms.reservedBlockID]; b != nil && b.LockedByArbKey == 0 {
				if (ms.isAttacker && b.LockedByTeamID == ms.teamID) || (!ms.isAttacker && b.LockedByTeamID == ms.reservedByTeam) {
					b.LockedByTeamID = 0
					b.LockExpiresUnix = 0
				}
			}
		}
		ms.clearReservation()
	}
}

func (s *Server) consumeMatchingSessionsForBattleLocked(blockID, attTeam, defTeam, callerPID uint32) {
	for id, ms := range s.matchingSessions {
		if !ms.isConquest() {
			continue
		}
		if ms.ownerPID == callerPID && callerPID != 0 {
			delete(s.matchingSessions, id)
			continue
		}
		if ms.reservedBlockID == blockID && blockID != 0 &&
			((ms.isAttacker && ms.teamID == attTeam && (defTeam == 0 || ms.reservedByTeam == defTeam)) ||
				(!ms.isAttacker && ms.teamID == defTeam && (attTeam == 0 || ms.reservedByTeam == attTeam))) {
			delete(s.matchingSessions, id)
		}
	}
}

// isConquestCandidateLocked is the shared Conquest matchmaking eligibility
// predicate used across RPCs 1160, 1138, and 1139 so area activity counts and
// battle-lot matching never diverge.
func (s *Server) isConquestCandidateLocked(ms *matchingSession, wantAttacker bool, worldID, areaID, callerPID, callerTeam uint32, excludeIDs []uint32, now time.Time) bool {
	if !ms.isConquest() || ms.isAttacker != wantAttacker {
		return false
	}
	if ms.seasonGen != 0 && s.season.Number != 0 && ms.seasonGen != s.season.Number {
		return false
	}
	if ms.isReserved(now) {
		return false
	}
	if worldID != 0 && ms.worldID != 0 && ms.worldID != worldID {
		return false
	}
	if areaID != 0 && ms.areaID != areaID {
		return false
	}
	if callerPID != 0 {
		if ms.ownerPID == callerPID || containsUint32(ms.participants, callerPID) {
			return false
		}
		if containsUint32(ms.excludeIDs, callerPID) {
			return false
		}
	}
	if callerTeam != 0 {
		if ms.teamID == callerTeam || containsUint32(ms.excludeIDs, callerTeam) {
			return false
		}
	}
	if len(excludeIDs) > 0 {
		if (ms.ownerPID != 0 && containsUint32(excludeIDs, ms.ownerPID)) ||
			(ms.teamID != 0 && containsUint32(excludeIDs, ms.teamID)) {
			return false
		}
		for _, partPID := range ms.participants {
			if partPID != 0 && containsUint32(excludeIDs, partPID) {
				return false
			}
		}
	}
	return true
}

func (s *Server) cleanupPlayerEphemeralLocked(playerID uint32) {
	if playerID == 0 {
		return
	}
	delete(s.mercenaries, playerID)
	for id, gs := range s.gameSessions {
		if gs.ownerPID == playerID {
			delete(s.gameSessions, id)
		} else {
			delete(gs.participants, playerID)
		}
	}
	for id, bs := range s.battleSessions {
		if bs.ownerPID == playerID {
			delete(s.battleSessions, id)
		} else if bs.lockedBy == playerID {
			bs.lockedBy = 0
			bs.lockedAt = time.Time{}
		}
	}
	s.releaseMatchingReservationsByPlayerLocked(playerID)
	for id, ms := range s.matchingSessions {
		if ms.ownerPID == playerID {
			delete(s.matchingSessions, id)
		}
	}
}

func (s *Server) dispatchSessions(ss *session, r RPC) ([]byte, bool, bool) {
	decode := func(m any) bool { return UnmarshalProto(r.Body, m) == nil }
	now := time.Now().UTC()

	switch r.ID {
	case 1011: // CreateGameSessionInfo
		var q CreateGameSessionInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		// Enforce at most 1 active game session per owner (evict previous on re-create).
		for id, prev := range s.gameSessions {
			if prev.ownerPID == p.info.F1 {
				delete(s.gameSessions, id)
			}
		}
		if len(s.gameSessions) >= maxActiveGameSessions {
			return rpcError(), false, true
		}
		gid := randomSessionID64()
		for s.gameSessions[gid] != nil {
			gid = randomSessionID64()
		}
		gs := &gameSession{
			id:           gid,
			ownerPID:     p.info.F1,
			mode:         q.F1,
			areaID:       q.F2,
			participants: map[uint32]bool{p.info.F1: true},
			lastSeen:     now,
		}
		s.gameSessions[gs.id] = gs
		return marshalOK(GameSessionInfo{
			F1: gs.id,
			F2: gs.ownerPID,
			F3: gs.mode,
			F4: gs.areaID,
		}), false, true

	case 1012: // JoinGameSessionInfo
		var q JoinGameSessionInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		gs := s.gameSessions[q.F1]
		if gs == nil {
			return rpcError(), false, true
		}
		if !gs.participants[p.info.F1] {
			if len(gs.participants) >= maxSessionParticipants {
				return rpcError(), false, true
			}
			gs.participants[p.info.F1] = true
		}
		gs.lastSeen = now
		return marshalOK(GameSessionInfo{
			F1: gs.id,
			F2: gs.ownerPID,
			F3: gs.mode,
			F4: gs.areaID,
		}), false, true

	case 1013: // CheckInGameSessionResult
		var q CheckInGameSessionResult
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		if gs := s.gameSessions[q.F1]; gs != nil {
			if gs.ownerPID != p.info.F1 && !gs.participants[p.info.F1] {
				return rpcError(), false, true
			}
			gs.lastSeen = now
		}
		return OKResponse(nil), false, true

	case 1100: // RequestCreateBattleSession
		var q RequestCreateBattleSession
		if !decode(&q) || len(q.F2) > maxSessionMetaBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		// Update existing session owned by caller if present, else allocate a new one.
		for _, bs := range s.battleSessions {
			if bs.ownerPID == p.info.F1 {
				bs.teamID = p.info.F3
				bs.meta = bytes.Clone(q.F2)
				bs.lockedBy = 0
				bs.lastSeen = now
				return OKResponse(nil), false, true
			}
		}
		if len(s.battleSessions) >= maxActiveBattleSessions {
			return rpcError(), false, true
		}
		bid := randomSessionID64()
		for s.battleSessions[bid] != nil {
			bid = randomSessionID64()
		}
		s.battleSessions[bid] = &battleSession{
			id:       bid,
			ownerPID: p.info.F1,
			teamID:   p.info.F3,
			meta:     bytes.Clone(q.F2),
			lastSeen: now,
		}
		return OKResponse(nil), false, true

	case 1101: // RequestLockBattleSession
		var q RequestLockBattleSession
		if !decode(&q) || len(q.F2) > maxSessionMetaBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		// Binary-verified (Ser 0x01796114): q.F1 is ALWAYS the caller's own playerID,
		// and q.F2 is the target host's PSN OnlineID (UTF-8 bytes).
		// Match host PSN OnlineID (q.F2) FIRST whenever provided — NEVER lock the
		// caller's own session instead when a guest is trying to lock a host!
		var chosen *battleSession
		if len(q.F2) > 0 {
			for _, bs := range s.battleSessions {
				if bytes.Equal(bs.meta, q.F2) {
					if bs.lockedBy == 0 || bs.lockedBy == p.info.F1 {
						chosen = bs
					}
					break
				}
			}
		} else {
			if q.F1 != 0 {
				for _, bs := range s.battleSessions {
					if bs.lockedBy != 0 && bs.lockedBy != p.info.F1 {
						continue
					}
					if bs.ownerPID == q.F1 {
						chosen = bs
						break
					}
				}
				if chosen == nil {
					for _, bs := range s.battleSessions {
						if bs.lockedBy != 0 && bs.lockedBy != p.info.F1 {
							continue
						}
						if bs.teamID != 0 && bs.teamID == q.F1 {
							chosen = bs
							break
						}
					}
				}
			}
			if chosen == nil {
				for _, bs := range s.battleSessions {
					if bs.ownerPID == p.info.F1 && (bs.lockedBy == 0 || bs.lockedBy == p.info.F1) {
						chosen = bs
						break
					}
				}
			}
		}
		if chosen == nil {
			return marshalOK(LockBattleSessionResult{F1: false, F2: 0}), false, true
		}
		// Enforce at most 1 active lock per caller at a time.
		for _, bs := range s.battleSessions {
			if bs != chosen && bs.lockedBy == p.info.F1 {
				bs.lockedBy = 0
				bs.lockedAt = time.Time{}
			}
		}
		if chosen.lockedBy != p.info.F1 {
			chosen.lockedBy = p.info.F1
			chosen.lockedAt = now
		}
		if chosen.ownerPID == p.info.F1 {
			chosen.lastSeen = now
		}
		return marshalOK(LockBattleSessionResult{F1: true, F2: chosen.id}), false, true

	case 1102: // RequestUnlockBattleSession
		var q RequestUnlockBattleSession
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return OKResponse(nil), false, true
		}
		if bs := s.battleSessions[q.F2]; bs != nil {
			if bs.ownerPID != p.info.F1 && bs.lockedBy != p.info.F1 {
				return rpcError(), false, true
			}
			if bs.ownerPID == p.info.F1 {
				delete(s.battleSessions, q.F2)
			} else {
				bs.lockedBy = 0
				bs.lockedAt = time.Time{}
				bs.lastSeen = now
			}
		}
		return OKResponse(nil), false, true

	case 1123: // RequestRegisterMatchingSession (Conquest & Co-op Rendezvous bridged onto RPCN)
		var q RequestRegisterMatchingSession
		if !decode(&q) || len(q.F11) > maxSessionMetaBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		s.ensureTerritoriesInitializedLocked(now)
		mid := q.F4
		if mid == 0 {
			// Deterministic owner-scoped ID so F4==0 retries/refreshes stay on one slot
			// instead of creating an unreachable random registration ID.
			mid = deterministicMatchingSessionID(p.info.F1)
		}
		existing := s.matchingSessions[mid]
		if existing != nil && existing.ownerPID != p.info.F1 {
			return rpcError(), false, true
		}
		// Binary-verified (Ser 0x017A1C70, Val2 0x017A1970):
		// F2=isAttacker, F3=playerID, F4=sessionID, F5=teamID/mode, F6=worldID(13),
		// F7=areaID(1..8), F8=districtID(0 or 1..3), F9=sectionID(0 or 1..8),
		// F10=blockID, F11=512-byte NRSessionSearchResult, F13=participants, F14=matchType, F15=excludeIDs.
		worldID := q.F6
		if worldID == 0 {
			worldID = defaultConquestWorldID
		}
		areaID := q.F7
		if areaID == 0 || areaID > uint32(len(DefaultConquestAreas)) {
			// Fallback for synthetic callers that put areaID in F3 without F7.
			if q.F7 == 0 && q.F3 >= 1 && q.F3 <= uint32(len(DefaultConquestAreas)) && q.F3 != p.info.F1 {
				areaID = q.F3
			} else if areaID == 0 {
				areaID = 1
			}
		}
		teamID := p.info.F3
		if teamID == 0 {
			teamID = q.F5
		}
		distID := q.F8
		secID := q.F9
		blockID := q.F10
		if q.F14 <= 2 {
			// Conquest matchmaking strictly requires team membership (both Attacker and Defender),
			// the 512-byte NRSessionSearchResult blob (func_001FAB58 asserts len == 0x200),
			// and canonical worldID.
			if p.info.F3 == 0 {
				return rpcError(), false, true
			}
			teamID = p.info.F3
			if len(q.F11) != matchingSessionBlobSize || worldID != defaultConquestWorldID {
				return rpcError(), false, true
			}
			if !q.F2 {
				// Waiting Defender must belong to a team and own the registered territory block.
				var defBlk *TerritoryBlock
				if blockID != 0 || distID != 0 {
					defBlk = s.findBlockLocked(areaID, distID, blockID)
				} else {
					for _, cand := range s.sortedBlocksLocked() {
						if cand.AreaID == areaID && cand.OwnerTeamID == teamID {
							defBlk = cand
							break
						}
					}
				}
				if defBlk == nil || defBlk.OwnerTeamID != teamID {
					return rpcError(), false, true
				}
				areaID = defBlk.AreaID
				distID = defBlk.DistrictID
				if secID == 0 {
					secID = defBlk.SectionID
				}
				blockID = defBlk.ID
			}
		}
		// Enforce at most 1 active matching session per owner.
		for id, prev := range s.matchingSessions {
			if prev.ownerPID == p.info.F1 && id != mid {
				delete(s.matchingSessions, id)
			}
		}
		if existing == nil && len(s.matchingSessions) >= maxActiveMatchingSessions {
			return rpcError(), false, true
		}
		createdAt := now
		var reservedUntil time.Time
		var reservedByTeam, reservedByPID, reservedBlockID uint32
		if existing != nil && existing.isAttacker == q.F2 && existing.areaID == areaID &&
			existing.blockID == blockID && existing.matchType == q.F14 && existing.seasonGen == s.season.Number {
			createdAt = existing.createdAt
			if existing.isReserved(now) {
				reservedUntil = existing.reservedUntil
				reservedByTeam = existing.reservedByTeam
				reservedByPID = existing.reservedByPID
				reservedBlockID = existing.reservedBlockID
			}
		}
		participants := make([]uint32, len(q.F13))
		copy(participants, q.F13)
		excludeIDs := make([]uint32, len(q.F15))
		copy(excludeIDs, q.F15)
		s.matchingSessions[mid] = &matchingSession{
			id:              mid,
			ownerPID:        p.info.F1,
			teamID:          teamID,
			isAttacker:      q.F2,
			worldID:         worldID,
			areaID:          areaID,
			districtID:      distID,
			sectionID:       secID,
			blockID:         blockID,
			matchType:       q.F14,
			mode:            q.F1,
			meta:            bytes.Clone(q.F11),
			participants:    participants,
			excludeIDs:      excludeIDs,
			seasonGen:       s.season.Number,
			createdAt:       createdAt,
			lastSeen:        now,
			reservedUntil:   reservedUntil,
			reservedByTeam:  reservedByTeam,
			reservedByPID:   reservedByPID,
			reservedBlockID: reservedBlockID,
		}
		return OKResponse(nil), false, true

	case 1132: // RequestContinueMatchingSessionRegistration
		var q RequestContinueMatchingSessionRegistration
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		var ms *matchingSession
		if q.F1 != 0 {
			ms = s.matchingSessions[q.F1]
		} else {
			ms = s.matchingSessions[deterministicMatchingSessionID(p.info.F1)]
			if ms == nil {
				for _, cand := range s.matchingSessions {
					if cand.ownerPID == p.info.F1 {
						ms = cand
						break
					}
				}
			}
		}
		if ms == nil {
			// Signal explicitly (0x23: registration not found) so clients know their
			// registration expired or was swept instead of spinning on a dead slot.
			return rpcErrorCode(1, rpcErrNotFound), false, true
		}
		if ms.ownerPID != p.info.F1 {
			return rpcError(), false, true
		}
		if ms.seasonGen != 0 && s.season.Number != 0 && ms.seasonGen != s.season.Number {
			delete(s.matchingSessions, ms.id)
			return rpcErrorCode(1, rpcErrSeasonReset), false, true
		}
		ms.lastSeen = now
		return OKResponse(nil), false, true

	case 1124: // RequestUnregisterMatchingSession
		var q RequestUnregisterMatchingSession
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return OKResponse(nil), false, true
		}
		if q.F2 != 0 {
			if ms := s.matchingSessions[q.F2]; ms != nil {
				if ms.ownerPID != p.info.F1 {
					return rpcError(), false, true
				}
				delete(s.matchingSessions, q.F2)
			}
		} else {
			for id, ms := range s.matchingSessions {
				if ms.ownerPID == p.info.F1 {
					delete(s.matchingSessions, id)
				}
			}
		}
		return OKResponse(nil), false, true

	case 1160: // RequestGetAreaMatchingStatus
		var q RequestGetAreaMatchingStatus
		if !decode(&q) {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		s.sweepConquestLocked(now)
		// AreaMatchingStatus.F2 is a protobuf enum accepting only 0..2 (func_017DB6B0);
		// client adapter maps 1 -> 1 and !=1 -> 2, and func_01018760 filters mode 0 -> 1, mode 1 -> 2.
		// Always emit all 8 retail ACV areas (1..8) with valid F2 enum values.
		emitTypes := []uint32{1, 2}
		if q.F2 == 1 {
			emitTypes = []uint32{1}
		} else if q.F2 >= 2 {
			emitTypes = []uint32{2}
		}
		countsByType := map[uint32]map[uint32]uint32{
			1: make(map[uint32]uint32, len(DefaultConquestAreas)),
			2: make(map[uint32]uint32, len(DefaultConquestAreas)),
		}
		for _, spec := range DefaultConquestAreas {
			countsByType[1][spec.ID] = 0
			countsByType[2][spec.ID] = 0
		}
		for _, ms := range s.matchingSessions {
			if ms.matchType <= 2 {
				// Use the shared Conquest eligibility predicate so 1160 counts match
				// the exact pool that 1138 and 1139 can actually match against.
				if !s.isConquestCandidateLocked(ms, ms.isAttacker, defaultConquestWorldID, 0, 0, 0, nil, now) {
					continue
				}
				if !ms.isAttacker {
					blk := s.findBlockLocked(ms.areaID, ms.districtID, ms.blockID)
					if blk == nil || blk.OwnerTeamID == 0 || blk.OwnerTeamID != ms.teamID {
						continue
					}
					if blk.LockedByTeamID != 0 && now.Unix() < blk.LockExpiresUnix {
						continue
					}
				}
			}
			bucket := uint32(2)
			if ms.matchType == 1 || (ms.matchType == 0 && ms.isAttacker) {
				bucket = 1
			}
			if q.F2 != 0 && int32(bucket) != q.F2 && ms.matchType != q.F2 {
				continue
			}
			if ms.areaID >= 1 && ms.areaID <= uint32(len(DefaultConquestAreas)) {
				countsByType[bucket][ms.areaID]++
			}
		}
		out := make([]AreaMatchingStatus, 0, len(DefaultConquestAreas)*len(emitTypes))
		for _, mt := range emitTypes {
			counts := countsByType[mt]
			areas := make([]uint32, 0, len(counts))
			for aid := range counts {
				areas = append(areas, aid)
			}
			sort.Slice(areas, func(i, j int) bool { return areas[i] < areas[j] })
			for _, aid := range areas {
				out = append(out, AreaMatchingStatus{
					F1: aid,
					F2: int32(mt),
					F3: counts[aid],
				})
			}
		}
		return marshalOK(AreaMatchingStatusList{F1: out}), false, true
	}
	return nil, false, false
}
