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
	gameSessionTTL            = 10 * time.Minute
	battleSessionTTL          = 10 * time.Minute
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

type matchingSession struct {
	id        uint64 // RPCN/PSN room or matching session ID (F4)
	ownerPID  uint32
	areaID    uint32
	matchType int32
	mode      uint32
	meta      []byte
	lastSeen  time.Time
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
		}
	}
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
		// Find an unlocked battle session matching exact ownerPID first, then exact teamID
		// (avoiding ID namespace ambiguity), then exact metadata, then caller's own session.
		var chosen *battleSession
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
		if chosen == nil && len(q.F2) > 0 {
			for _, bs := range s.battleSessions {
				if bs.lockedBy != 0 && bs.lockedBy != p.info.F1 {
					continue
				}
				if bytes.Equal(bs.meta, q.F2) {
					chosen = bs
					break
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

	case 1123: // RequestRegisterMatchingSession (Co-op Rendezvous / Mock Battle room bridged onto RPCN)
		var q RequestRegisterMatchingSession
		if !decode(&q) || len(q.F11) > maxSessionMetaBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		s.sweepExpiredSessionsLocked(now)
		mid := q.F4
		if mid == 0 {
			mid = randomSessionID64()
			for s.matchingSessions[mid] != nil {
				mid = randomSessionID64()
			}
		}
		if existing := s.matchingSessions[mid]; existing != nil && existing.ownerPID != p.info.F1 {
			return rpcError(), false, true
		}
		// Enforce at most 1 active matching session per owner.
		for id, prev := range s.matchingSessions {
			if prev.ownerPID == p.info.F1 && id != mid {
				delete(s.matchingSessions, id)
			}
		}
		if _, exists := s.matchingSessions[mid]; !exists && len(s.matchingSessions) >= maxActiveMatchingSessions {
			return rpcError(), false, true
		}
		areaID := q.F3
		if areaID == 0 {
			areaID = 1
		}
		s.matchingSessions[mid] = &matchingSession{
			id:        mid,
			ownerPID:  p.info.F1,
			areaID:    areaID,
			matchType: q.F14,
			mode:      q.F5,
			meta:      bytes.Clone(q.F11),
			lastSeen:  now,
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
		if ms := s.matchingSessions[q.F1]; ms != nil {
			if ms.ownerPID != p.info.F1 {
				return rpcError(), false, true
			}
			ms.lastSeen = now
		}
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
			if q.F2 != 0 && ms.matchType != q.F2 {
				continue
			}
			bucket := uint32(2)
			if ms.matchType == 1 || (q.F2 == 0 && ms.matchType == 0) {
				bucket = 1
			}
			if ms.areaID != 0 {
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
