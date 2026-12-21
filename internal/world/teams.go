// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

const (
	maxTeamMembers          = 20
	maxPendingJoinRequests  = 32
	maxPendingJoinPerPlayer = 8
	maxBatchLookup          = 64
	maxEmblemBytes          = 65536
	maxTeamCommentBytes     = 256
	maxUGCEntries           = 8192
	maxUGCPerPlayer         = 8
	teamPwPBKDF2Iters       = 60000
	teamPwMaxFails          = 5
	teamPwFailWindow        = 5 * time.Minute
	teamPwOpMaxPerMin       = 10
	teamPwOpWindow          = time.Minute

	// Binary-verified ACV JoinType enum (func_008B9918 @ 0x008B9918 + menu.fmg 46780..46783):
	//   0 = Closed    ("Closed" — exempt from searches, no enlistment)
	//   1 = Approval  ("Screening" — RPC 1014 RequestJoinTeam)
	//   2 = Auto/Free ("Free" — RPC 1040 RequestJoinTeamForAutoType / RPC 1015 RequestMoveTeam)
	//   3 = Password  ("Password" — RPC 1039 RequestJoinTeamForPasswordType)
	teamJoinClosed   int32 = 0
	teamJoinApproval int32 = 1
	teamJoinAuto     int32 = 2
	teamJoinPassword int32 = 3
)

func validTeamJoinMode(mode int32) bool {
	return mode >= teamJoinClosed && mode <= teamJoinPassword
}

func (s *Server) allowTeamPasswordOpLocked(playerID uint32, now time.Time) bool {
	if len(s.pwOpLimits) > 4096 {
		for k, b := range s.pwOpLimits {
			if now.After(b.resetAt) {
				delete(s.pwOpLimits, k)
			}
		}
	}
	b := s.pwOpLimits[playerID]
	if b == nil || now.After(b.resetAt) {
		s.pwOpLimits[playerID] = &pwFailBucket{count: 1, resetAt: now.Add(teamPwOpWindow)}
		return true
	}
	if b.count >= teamPwOpMaxPerMin {
		return false
	}
	b.count++
	return true
}

type pwFailKey struct {
	playerID uint32
	teamID   uint32
}

type pwFailBucket struct {
	count   int
	resetAt time.Time
}

type teamExtra struct {
	PasswordSalt       string                      `json:"password_salt,omitempty"`
	PasswordHash       string                      `json:"password_hash,omitempty"`
	EmblemUGC          uint64                      `json:"emblem_ugc,omitempty"`
	Comments           map[uint32]string           `json:"comments,omitempty"`
	JoinRequests       []uint32                    `json:"join_requests,omitempty"`
	JoinVotes          map[uint32]map[uint32]int32 `json:"join_votes,omitempty"` // applicantID -> voterID -> 1(permit)|2(reject)
	ApprovedApplicants []uint32                    `json:"approved_applicants,omitempty"`
	KickVoteTarget     uint32                      `json:"kick_vote_target,omitempty"`
	KeyItems           []OwnedKeyItem              `json:"key_items,omitempty"`
	Wins               uint32                      `json:"wins,omitempty"`
	Losses             uint32                      `json:"losses,omitempty"`
	emblem             []byte                      // stored on disk in team_emblems/<teamID>.bin
}

func cloneTeamExtra(src *teamExtra) *teamExtra {
	if src == nil {
		return nil
	}
	cp := &teamExtra{
		PasswordSalt:   src.PasswordSalt,
		PasswordHash:   src.PasswordHash,
		EmblemUGC:      src.EmblemUGC,
		KickVoteTarget: src.KickVoteTarget,
		Wins:           src.Wins,
		Losses:         src.Losses,
		emblem:         bytes.Clone(src.emblem),
	}
	if len(src.Comments) > 0 {
		cp.Comments = make(map[uint32]string, len(src.Comments))
		for k, v := range src.Comments {
			cp.Comments[k] = v
		}
	}
	if len(src.JoinRequests) > 0 {
		cp.JoinRequests = append([]uint32(nil), src.JoinRequests...)
	}
	if len(src.JoinVotes) > 0 {
		cp.JoinVotes = make(map[uint32]map[uint32]int32, len(src.JoinVotes))
		for appID, votes := range src.JoinVotes {
			vm := make(map[uint32]int32, len(votes))
			for voterID, v := range votes {
				vm[voterID] = v
			}
			cp.JoinVotes[appID] = vm
		}
	}
	if len(src.ApprovedApplicants) > 0 {
		cp.ApprovedApplicants = append([]uint32(nil), src.ApprovedApplicants...)
	}
	if len(src.KeyItems) > 0 {
		cp.KeyItems = cloneOwnedKeyItems(src.KeyItems)
	}
	return cp
}

func pbkdf2HMACSHA256(password, salt []byte, iter int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	dk := make([]byte, len(u))
	copy(dk, u)
	for i := 1; i < iter; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		for j := range dk {
			dk[j] ^= u[j]
		}
	}
	return dk
}

func hashTeamPassword(raw []byte) (saltHex, hashHex string) {
	if len(raw) == 0 {
		return "", ""
	}
	var salt [16]byte
	_, _ = rand.Read(salt[:])
	dk := pbkdf2HMACSHA256(raw, salt[:], teamPwPBKDF2Iters)
	return hex.EncodeToString(salt[:]), "pbkdf2$" + hex.EncodeToString(dk)
}

func verifyTeamPassword(ex *teamExtra, candidate []byte) bool {
	if ex == nil || ex.PasswordHash == "" {
		return len(candidate) == 0
	}
	salt, err1 := hex.DecodeString(ex.PasswordSalt)
	if err1 != nil {
		return false
	}
	if strings.HasPrefix(ex.PasswordHash, "pbkdf2$") {
		want, err2 := hex.DecodeString(strings.TrimPrefix(ex.PasswordHash, "pbkdf2$"))
		if err2 != nil || len(want) != sha256.Size {
			return false
		}
		got := pbkdf2HMACSHA256(candidate, salt, teamPwPBKDF2Iters)
		return subtle.ConstantTimeCompare(got, want) == 1
	}
	// Legacy single-SHA256 hash format compatibility.
	want, err2 := hex.DecodeString(ex.PasswordHash)
	if err2 != nil || len(want) != sha256.Size {
		return false
	}
	h := sha256.New()
	h.Write(salt)
	h.Write(candidate)
	got := h.Sum(nil)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (s *Server) allowTeamPasswordAttemptLocked(playerID, teamID uint32, now time.Time) bool {
	if len(s.pwFails) > 4096 {
		for k, b := range s.pwFails {
			if now.After(b.resetAt) {
				delete(s.pwFails, k)
			}
		}
	}
	b := s.pwFails[pwFailKey{playerID: playerID, teamID: teamID}]
	if b == nil || now.After(b.resetAt) {
		return true
	}
	return b.count < teamPwMaxFails
}

func (s *Server) recordTeamPasswordFailureLocked(playerID, teamID uint32, now time.Time) {
	k := pwFailKey{playerID: playerID, teamID: teamID}
	b := s.pwFails[k]
	if b == nil || now.After(b.resetAt) {
		s.pwFails[k] = &pwFailBucket{count: 1, resetAt: now.Add(teamPwFailWindow)}
		return
	}
	b.count++
}

func (s *Server) countPlayerUGCLocked(playerID uint32) int {
	n := 0
	for _, owner := range s.ugcOwners {
		if owner == playerID {
			n++
		}
	}
	return n
}

func (s *Server) countPlayerPendingJoinsLocked(playerID uint32) int {
	n := 0
	for _, ex := range s.teamExtras {
		if ex != nil && containsUint32(ex.JoinRequests, playerID) {
			n++
		}
	}
	return n
}

func (s *Server) ensureTeamExtraLocked(teamID uint32) *teamExtra {
	ex := s.teamExtras[teamID]
	if ex == nil {
		ex = &teamExtra{}
		s.teamExtras[teamID] = ex
	}
	return ex
}

func findTeamMember(tm TeamInfo, playerID uint32) (int, TeamMemberInfo) {
	for i, m := range tm.F7 {
		if m.F1 == playerID {
			return i, m
		}
	}
	return -1, TeamMemberInfo{}
}

func isTeamLeader(tm TeamInfo, playerID uint32) bool {
	if playerID == 0 || tm.F8 != playerID {
		return false
	}
	idx, _ := findTeamMember(tm, playerID)
	return idx >= 0
}

// teamLevelSnapshotLocked returns a team's current (totalPoints, level, thresholds[curFloor, nextThresh]).
func (s *Server) teamLevelSnapshotLocked(teamID uint32) (uint64, uint32, []uint64) {
	if teamID == 0 {
		return 0, 0, []uint64{0, s.teamLevelThresholdLocked(1)}
	}
	tm, ok := s.teams[teamID]
	if !ok {
		return 0, 0, []uint64{0, s.teamLevelThresholdLocked(1)}
	}
	lv, curFloor, nextThresh := s.teamLevelForPointsLocked(tm.F21)
	return tm.F21, lv, []uint64{curFloor, nextThresh}
}

// addTeamPointsLocked adds pts to teamID's real cumulative Team Points (TeamInfo.F21),
// updates Team Level (F22), floor (F31), and next threshold (F32), pushes noticeTypeTeamRankUp
// on level-up, and returns (prevLevel, newLevel, newTotalPoints, levelThresholdsSlice).
func (s *Server) addTeamPointsLocked(teamID uint32, pts uint64, now time.Time) (uint32, uint32, uint64, []uint64) {
	if teamID == 0 {
		return 0, 0, 0, []uint64{0, s.teamLevelThresholdLocked(1)}
	}
	tm, ok := s.teams[teamID]
	if !ok {
		return 0, 0, 0, []uint64{0, s.teamLevelThresholdLocked(1)}
	}
	prevLv, _, _ := s.teamLevelForPointsLocked(tm.F21)
	if pts > 0 {
		if ^uint64(0)-tm.F21 < pts {
			tm.F21 = ^uint64(0)
		} else {
			tm.F21 += pts
		}
	}
	newLv, curFloor, nextThresh := s.teamLevelForPointsLocked(tm.F21)
	tm.F22 = newLv
	tm.F31 = curFloor
	tm.F32 = nextThresh
	s.teams[teamID] = normalizeTeamInfo(tm)
	if newLv > prevLv {
		s.pushTeamNoticeLocked(teamID, noticeTypeTeamRankUp, now)
	}
	// Build thresholds [exp[prevLv], ..., exp[newLv], exp[newLv+1]] (capped to <=32 entries).
	startLv := prevLv
	if newLv > startLv+30 {
		startLv = newLv - 30
	}
	thresholds := make([]uint64, 0, (newLv-startLv)+2)
	for lv := startLv; lv <= newLv; lv++ {
		thresholds = append(thresholds, s.teamLevelThresholdLocked(lv))
	}
	thresholds = append(thresholds, nextThresh)
	return prevLv, newLv, tm.F21, thresholds
}

func removeUint32Slice(xs []uint32, target uint32) []uint32 {
	out := xs[:0]
	for _, x := range xs {
		if x != target {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func containsUint32(xs []uint32, target uint32) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}

func (s *Server) addPlayerToTeamLocked(teamID uint32, p *player) bool {
	if p == nil || p.info.F3 != 0 {
		return false
	}
	tm, ok := s.teams[teamID]
	if !ok || len(tm.F7) >= maxTeamMembers {
		return false
	}
	if idx, _ := findTeamMember(tm, p.info.F1); idx >= 0 {
		return false
	}
	if len(tm.F7) == 0 || tm.F8 == 0 {
		tm.F8 = p.info.F1
	}
	tm.F7 = append(tm.F7, TeamMemberInfo{F1: p.info.F1, F2: 0, F3: 0})
	tm.F34 = normalizeUpdateDateInfo(UpdateDateInfo{F4: nowDateTime()})
	s.teams[teamID] = normalizeTeamInfo(tm)
	p.info.F3 = teamID
	// Purge this player's pending join requests & votes across all teams once joined.
	for _, ex := range s.teamExtras {
		if ex == nil {
			continue
		}
		if len(ex.JoinRequests) > 0 {
			ex.JoinRequests = removeUint32Slice(ex.JoinRequests, p.info.F1)
		}
		if len(ex.ApprovedApplicants) > 0 {
			ex.ApprovedApplicants = removeUint32Slice(ex.ApprovedApplicants, p.info.F1)
		}
		if ex.JoinVotes != nil {
			delete(ex.JoinVotes, p.info.F1)
		}
	}
	return true
}

// removePlayerFromTeamLocked removes p from their current team, promoting a new
// leader if needed or deleting the team when empty. Returns the affected teamID,
// a commitDeletes closure to invoke ONLY after persistStateWhileUnlocking succeeds,
// and a rollback closure if disk persistence fails.
func (s *Server) removePlayerFromTeamLocked(p *player) (uint32, func(), func()) {
	if p == nil || p.info.F3 == 0 {
		return 0, nil, nil
	}
	tid := p.info.F3
	prevTeam, hadTeam := s.teams[tid]
	prevTeamCopy := prevTeam
	prevTeamCopy.F7 = append([]TeamMemberInfo(nil), prevTeam.F7...)
	prevExtra := cloneTeamExtra(s.teamExtras[tid])

	var prevBlocks map[uint32]TerritoryBlock
	var prevLand map[uint32][]byte
	prevTerrGen := s.territoryGen
	var delTeamEmblem bool
	var delLandIDs []uint32

	p.info.F3 = 0
	if hadTeam {
		members := make([]TeamMemberInfo, 0, len(prevTeam.F7))
		wasLeader := prevTeam.F8 == p.info.F1
		for _, m := range prevTeam.F7 {
			if m.F1 == p.info.F1 {
				continue
			}
			members = append(members, m)
		}
		if len(members) == 0 {
			delete(s.teams, tid)
			delete(s.teamExtras, tid)
			delTeamEmblem = true
			nowUnix := time.Now().Unix()
			for bid, b := range s.territories {
				if b == nil || (b.OwnerTeamID != tid && b.LockedByTeamID != tid) {
					continue
				}
				if prevBlocks == nil {
					prevBlocks = make(map[uint32]TerritoryBlock)
				}
				prevBlocks[bid] = *b
				if b.OwnerTeamID == tid {
					if raw, ok := s.landMemBlobs[bid]; ok {
						if prevLand == nil {
							prevLand = make(map[uint32][]byte)
						}
						prevLand[bid] = bytes.Clone(raw)
					}
					b.OwnerTeamID = 0
					b.Durability = defaultBlockDurability
					b.DefensePoints = 200
					b.HasCustomDefense = false
					b.CapturedUnix = 0
					b.UpdatedUnix = nowUnix
					delete(s.landMemBlobs, bid)
					delLandIDs = append(delLandIDs, bid)
					s.territoryGen++
				}
				if b.LockedByTeamID == tid {
					b.LockedByTeamID = 0
					b.LockedByArbKey = 0
					b.LockExpiresUnix = 0
				}
			}
		} else {
			if wasLeader || prevTeam.F8 == 0 {
				prevTeam.F8 = members[0].F1
			}
			prevTeam.F7 = members
			prevTeam.F34 = normalizeUpdateDateInfo(UpdateDateInfo{F4: nowDateTime()})
			s.teams[tid] = normalizeTeamInfo(prevTeam)
			if ex := s.teamExtras[tid]; ex != nil && ex.Comments != nil {
				delete(ex.Comments, p.info.F1)
			}
		}
	}

	commitDeletes := func() {
		if delTeamEmblem {
			s.queueDeleteBlobLocked("team_emblems", tid)
		}
		for _, bid := range delLandIDs {
			s.queueDeleteBlobLocked("land", bid)
		}
	}
	rollback := func() {
		p.info.F3 = tid
		s.territoryGen = prevTerrGen
		if hadTeam {
			s.teams[tid] = prevTeamCopy
		}
		if prevExtra != nil {
			s.teamExtras[tid] = prevExtra
		}
		for bid, pb := range prevBlocks {
			cp := pb
			s.territories[bid] = &cp
		}
		for bid, raw := range prevLand {
			s.landMemBlobs[bid] = bytes.Clone(raw)
		}
	}
	return tid, commitDeletes, rollback
}

func (s *Server) allocateUGCIDLocked(ownerPlayerID uint32) (uint64, uint64) {
	prev := s.nextUGC
	s.nextUGC++
	id := s.nextUGC
	s.ugcOwners[id] = ownerPlayerID
	return id, prev
}

func (s *Server) dispatchTeamAndEmblem(ss *session, r RPC) ([]byte, bool, bool) {
	decode := func(m any) bool { return UnmarshalProto(r.Body, m) == nil }
	switch r.ID {
	case 1023: // GetUserInfoList
		var q GetUserInfoList
		if !decode(&q) {
			return rpcError(), false, true
		}
		limit := min(len(q.F1), maxBatchLookup)
		out := make([]UserInfo, 0, limit)
		for i := 0; i < limit; i++ {
			id := cleanIdentity(q.F1[i])
			if id == "" {
				continue
			}
			if p := s.lookupPlayer(id); p != nil {
				out = append(out, playerUserInfoLocked(p))
			}
		}
		return marshalOK(UserInfoList{F1: out}), false, true

	case 1024: // GetUserInfoListByPlayerID
		var q GetUserInfoListByPlayerID
		if !decode(&q) {
			return rpcError(), false, true
		}
		limit := min(len(q.F1), maxBatchLookup)
		out := make([]UserInfo, 0, limit)
		for i := 0; i < limit; i++ {
			if p := s.playersByID[q.F1[i]]; p != nil {
				out = append(out, playerUserInfoLocked(p))
			}
		}
		return marshalOK(UserInfoList{F1: out}), false, true

	case 1025: // GetTeamInfoList
		var q GetTeamInfoList
		if !decode(&q) {
			return rpcError(), false, true
		}
		limit := min(len(q.F1), maxBatchLookup)
		out := make([]TeamInfo, 0, limit)
		for i := 0; i < limit; i++ {
			if tm, ok := s.teams[q.F1[i]]; ok {
				out = append(out, normalizeTeamInfo(tm))
			}
		}
		return marshalOK(TeamInfoList{F1: out}), false, true

	case 1009: // GetIDList -> TeamIDList
		var q GetIDList
		if !decode(&q) {
			return rpcError(), false, true
		}
		ids := make([]uint32, 0, len(s.teams))
		for id := range s.teams {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		if len(ids) > maxSearchTeamResults {
			ids = ids[:maxSearchTeamResults]
		}
		return marshalOK(TeamIDList{F1: ids}), false, true

	case 1007: // ModifyMemberChangableTeamInfo
		var q ModifyMemberChangableTeamInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		tid := q.F1
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid {
			return rpcError(), false, true
		}
		if idx, _ := findTeamMember(tm, p.info.F1); idx < 0 {
			return rpcError(), false, true
		}
		prev := tm
		// ModifyMemberChangableTeamInfo (func_016EDF78) serializes ONLY the single edited field
		// and omits untouched fields; apply non-nil pointer fields only so untouched Team Data persists.
		if q.F8 != nil {
			tm.F9 = *q.F8
		}
		if q.F9 != nil {
			tm.F10 = *q.F9
		}
		if q.F23 != nil {
			tm.F24 = *q.F23
		}
		if q.F10 != nil {
			tm.F11 = *q.F10
		}
		if q.F11 != nil {
			tm.F12 = *q.F11
		}
		if q.F13 != nil {
			tm.F14 = *q.F13
		}
		if q.F14 != nil {
			tm.F15 = *q.F14
		}
		if q.F20 != nil {
			tm.F20 = *q.F20
		}
		if q.F24 != nil {
			tm.F17 = trimField(q.F24, maxTeamCommentBytes)
		}
		tm.F34 = normalizeUpdateDateInfo(UpdateDateInfo{F4: nowDateTime()})
		tm = normalizeTeamInfo(tm)
		s.teams[tid] = tm
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.teams[tid] = prev
			return rpcError(), false, true
		}
		return marshalOK(tm), false, true

	case 1041: // ModifyLeaderChangableTeamInfo
		var q ModifyLeaderChangableTeamInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		tid := q.F1
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
			return rpcError(), false, true
		}
		if !validTeamJoinMode(q.F6) {
			return rpcError(), false, true
		}
		var newSalt, newHash string
		setNewPassword := q.F6 == teamJoinPassword && q.F7 != nil && len(q.F7) > 0
		if setNewPassword {
			now := time.Now().UTC()
			if !s.allowTeamPasswordOpLocked(p.info.F1, now) {
				return rpcError(), false, true
			}
			rawPw := trimField(q.F7, maxPlayerFieldBytes)
			// Run 60k-iteration PBKDF2 outside s.mu so other goroutines (Gate/Admin/Status)
			// are not blocked, then re-verify caller leadership under s.mu.
			wasRegistered := ss.id != 0 && s.sessions[ss.id] == ss
			func() {
				s.mu.Unlock()
				defer s.mu.Lock()
				newSalt, newHash = hashTeamPassword(rawPw)
			}()
			if s.closed || (wasRegistered && s.sessions[ss.id] != ss) {
				return rpcError(), false, true
			}
			p = s.lookupPlayer(ss.identity)
			tm, ok = s.teams[tid]
			if p == nil || !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
				return rpcError(), false, true
			}
		}
		prevTeam := tm
		prevExtra := cloneTeamExtra(s.teamExtras[tid])

		tm.F16 = q.F6
		tm.F18 = q.F18
		if q.F22 != nil {
			tm.F27 = trimField(q.F22, maxTeamCommentBytes)
		}
		tm.F33 = normalizeUpdateDateInfo(UpdateDateInfo{F4: nowDateTime()})
		tm = normalizeTeamInfo(tm)
		s.teams[tid] = tm
		if tm.F16 != teamJoinPassword {
			// Non-password enlistment modes (Closed, Screening, Free/Auto) must never
			// retain or accept a password hash — ACV can still transmit a non-empty
			// cached password buffer in q.F7 when switching a team back to Free Enlistment.
			if ex := s.teamExtras[tid]; ex != nil && (ex.PasswordHash != "" || ex.PasswordSalt != "") {
				ex.PasswordSalt = ""
				ex.PasswordHash = ""
			}
		} else if q.F7 != nil {
			ex := s.ensureTeamExtraLocked(tid)
			if len(q.F7) == 0 {
				ex.PasswordSalt = ""
				ex.PasswordHash = ""
			} else {
				ex.PasswordSalt = newSalt
				ex.PasswordHash = newHash
			}
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.teams[tid] = prevTeam
			if prevExtra != nil {
				s.teamExtras[tid] = prevExtra
			} else {
				delete(s.teamExtras, tid)
			}
			return rpcError(), false, true
		}
		return marshalOK(tm), false, true

	case 1008: // AddTeamMember
		var q AddTeamMember
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		tid := q.F1
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
			return rpcError(), false, true
		}
		prevTeam := tm
		prevTeam.F7 = append([]TeamMemberInfo(nil), tm.F7...)
		prevExtra := cloneTeamExtra(s.teamExtras[tid])
		ex := s.teamExtras[tid]
		added := make([]*player, 0, len(q.F2))
		for _, pid := range q.F2 {
			target := s.playersByID[pid]
			if target == nil || target.info.F3 != 0 {
				continue
			}
			// Require a pending join request from target so a team leader cannot
			// forcibly conscript arbitrary teamless pilots.
			if ex == nil || !containsUint32(ex.JoinRequests, pid) {
				continue
			}
			if s.addPlayerToTeamLocked(tid, target) {
				added = append(added, target)
			}
		}
		if len(added) > 0 {
			if err := s.persistStateWhileUnlocking(); err != nil {
				s.teams[tid] = prevTeam
				if prevExtra != nil {
					s.teamExtras[tid] = prevExtra
				}
				for _, ap := range added {
					ap.info.F3 = 0
				}
				return rpcError(), false, true
			}
		}
		return marshalOK(normalizeTeamInfo(s.teams[tid])), false, true

	case 1014: // RequestJoinTeam (approval-based request; allowed while already in another team)
		var q RequestJoinTeam
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || q.F2 == 0 || q.F2 == p.info.F3 {
			return rpcError(), false, true
		}
		tm, ok := s.teams[q.F2]
		if !ok || len(tm.F7) >= maxTeamMembers || tm.F16 == teamJoinClosed {
			return rpcError(), false, true
		}
		ex := s.ensureTeamExtraLocked(q.F2)
		if containsUint32(ex.JoinRequests, p.info.F1) {
			return OKResponse(nil), false, true
		}
		if len(ex.JoinRequests) >= maxPendingJoinRequests || s.countPlayerPendingJoinsLocked(p.info.F1) >= maxPendingJoinPerPlayer {
			return rpcError(), false, true
		}
		prevReqs := append([]uint32(nil), ex.JoinRequests...)
		ex.JoinRequests = append(ex.JoinRequests, p.info.F1)
		s.pushTeamLeaderNoticeLocked(q.F2, noticeTypeEnlistmentRequest, time.Now().UTC())
		if err := s.persistStateWhileUnlocking(); err != nil {
			ex.JoinRequests = prevReqs
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1040: // RequestJoinTeamForAutoType (func_008A5F60 sends 1040 directly even while in another team)
		var q RequestJoinTeamForAutoType
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || q.F2 == 0 || q.F2 == p.info.F3 {
			return rpcError(), false, true
		}
		tm, ok := s.teams[q.F2]
		if !ok || len(tm.F7) >= maxTeamMembers || tm.F16 != teamJoinAuto {
			return rpcError(), false, true
		}
		if ex := s.teamExtras[q.F2]; ex != nil && ex.PasswordHash != "" {
			return rpcError(), false, true
		}
		prevTeam := tm
		prevTeam.F7 = append([]TeamMemberInfo(nil), tm.F7...)
		prevExtra := cloneTeamExtra(s.teamExtras[q.F2])
		_, leaveCommitDeletes, leaveRollback := s.removePlayerFromTeamLocked(p)
		if !s.addPlayerToTeamLocked(q.F2, p) {
			if leaveRollback != nil {
				leaveRollback()
			}
			return rpcError(), false, true
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.teams[q.F2] = prevTeam
			if prevExtra != nil {
				s.teamExtras[q.F2] = prevExtra
			}
			p.info.F3 = 0
			if leaveRollback != nil {
				leaveRollback()
			}
			return rpcError(), false, true
		}
		if leaveCommitDeletes != nil {
			leaveCommitDeletes()
		}
		return OKResponse(nil), false, true

	case 1039: // RequestJoinTeamForPasswordType (client sends 1039 directly even while in another team)
		var q RequestJoinTeamForPasswordType
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || q.F2 == 0 || q.F2 == p.info.F3 {
			return rpcError(), false, true
		}
		tm, ok := s.teams[q.F2]
		if !ok || len(tm.F7) >= maxTeamMembers || tm.F16 != teamJoinPassword {
			return rpcError(), false, true
		}
		exSnap := cloneTeamExtra(s.teamExtras[q.F2])
		if exSnap == nil || exSnap.PasswordHash == "" {
			return rpcError(), false, true
		}
		now := time.Now().UTC()
		if !s.allowTeamPasswordAttemptLocked(p.info.F1, q.F2, now) || !s.allowTeamPasswordOpLocked(p.info.F1, now) {
			return rpcError(), false, true
		}
		cand := trimField(q.F3, maxPlayerFieldBytes)
		pid := p.info.F1
		// Verify PBKDF2 outside s.mu, then re-verify state after re-acquiring s.mu.
		wasRegistered := ss.id != 0 && s.sessions[ss.id] == ss
		var pwOK bool
		func() {
			s.mu.Unlock()
			defer s.mu.Lock()
			pwOK = verifyTeamPassword(exSnap, cand)
		}()
		if s.closed || (wasRegistered && s.sessions[ss.id] != ss) {
			return rpcError(), false, true
		}
		if !pwOK {
			s.recordTeamPasswordFailureLocked(pid, q.F2, now)
			return rpcError(), false, true
		}
		p = s.lookupPlayer(ss.identity)
		tm, ok = s.teams[q.F2]
		curEx := s.teamExtras[q.F2]
		if p == nil || q.F2 == p.info.F3 || !ok || len(tm.F7) >= maxTeamMembers ||
			tm.F16 != teamJoinPassword || curEx == nil || curEx.PasswordHash != exSnap.PasswordHash {
			return rpcError(), false, true
		}
		delete(s.pwFails, pwFailKey{playerID: p.info.F1, teamID: q.F2})
		prevTeam := tm
		prevTeam.F7 = append([]TeamMemberInfo(nil), tm.F7...)
		prevExtra := cloneTeamExtra(s.teamExtras[q.F2])
		_, leaveCommitDeletes, leaveRollback := s.removePlayerFromTeamLocked(p)
		if !s.addPlayerToTeamLocked(q.F2, p) {
			if leaveRollback != nil {
				leaveRollback()
			}
			return rpcError(), false, true
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.teams[q.F2] = prevTeam
			if prevExtra != nil {
				s.teamExtras[q.F2] = prevExtra
			}
			p.info.F3 = 0
			if leaveRollback != nil {
				leaveRollback()
			}
			return rpcError(), false, true
		}
		if leaveCommitDeletes != nil {
			leaveCommitDeletes()
		}
		return OKResponse(nil), false, true

	case 1020: // CancelJoinTeam
		var q CancelJoinTeam
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return OKResponse(nil), false, true
		}
		if ex := s.teamExtras[q.F2]; ex != nil && (containsUint32(ex.JoinRequests, p.info.F1) || containsUint32(ex.ApprovedApplicants, p.info.F1)) {
			prev := cloneTeamExtra(ex)
			ex.JoinRequests = removeUint32Slice(ex.JoinRequests, p.info.F1)
			ex.ApprovedApplicants = removeUint32Slice(ex.ApprovedApplicants, p.info.F1)
			if ex.JoinVotes != nil {
				delete(ex.JoinVotes, p.info.F1)
			}
			if err := s.persistStateWhileUnlocking(); err != nil {
				s.teamExtras[q.F2] = prev
				return rpcError(), false, true
			}
		}
		return OKResponse(nil), false, true

	case 1021: // RequestLeaveTeam
		var q RequestLeaveTeam
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return OKResponse(nil), false, true
		}
		if q.F2 != 0 && q.F2 != p.info.F3 {
			return rpcError(), false, true
		}
		_, commitDeletes, rollback := s.removePlayerFromTeamLocked(p)
		if err := s.persistStateWhileUnlocking(); err != nil {
			if rollback != nil {
				rollback()
			}
			return rpcError(), false, true
		}
		if commitDeletes != nil {
			commitDeletes()
		}
		return OKResponse(nil), false, true

	case 1015: // RequestMoveTeam
		var q RequestMoveTeam
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || q.F2 == 0 || q.F2 == p.info.F3 {
			return rpcError(), false, true
		}
		dstTeam, ok := s.teams[q.F2]
		if !ok || len(dstTeam.F7) >= maxTeamMembers {
			return rpcError(), false, true
		}
		ex := s.teamExtras[q.F2]
		approvedMove := dstTeam.F16 == teamJoinApproval && ex != nil && containsUint32(ex.ApprovedApplicants, p.info.F1)
		autoMove := dstTeam.F16 == teamJoinAuto && (ex == nil || ex.PasswordHash == "")
		if !approvedMove && !autoMove {
			return rpcError(), false, true
		}
		prevDst := dstTeam
		prevDst.F7 = append([]TeamMemberInfo(nil), dstTeam.F7...)
		prevDstEx := cloneTeamExtra(s.teamExtras[q.F2])
		_, leaveCommitDeletes, leaveRollback := s.removePlayerFromTeamLocked(p)
		if !s.addPlayerToTeamLocked(q.F2, p) {
			if leaveRollback != nil {
				leaveRollback()
			}
			return rpcError(), false, true
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.teams[q.F2] = prevDst
			if prevDstEx != nil {
				s.teamExtras[q.F2] = prevDstEx
			}
			p.info.F3 = 0
			if leaveRollback != nil {
				leaveRollback()
			}
			return rpcError(), false, true
		}
		if leaveCommitDeletes != nil {
			leaveCommitDeletes()
		}
		return OKResponse(nil), false, true

	case 1036: // SwitchTeamLeader (func_017565CC: F1=team, F2=targetPlayer, F3=callerPlayer)
		var q SwitchTeamLeader
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		if q.F3 != 0 && uint32(q.F3) != p.info.F1 {
			return rpcError(), false, true
		}
		tid := q.F1
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
			return rpcError(), false, true
		}
		targetPID := uint32(q.F2)
		if targetPID == 0 || targetPID == p.info.F1 {
			return rpcError(), false, true
		}
		tIdx, _ := findTeamMember(tm, targetPID)
		if tIdx < 0 {
			return rpcError(), false, true
		}
		prevLeader := tm.F8
		prevF34 := tm.F34
		tm.F8 = targetPID
		tm.F34 = normalizeUpdateDateInfo(UpdateDateInfo{F4: nowDateTime()})
		s.teams[tid] = normalizeTeamInfo(tm)
		if err := s.persistStateWhileUnlocking(); err != nil {
			tm.F8 = prevLeader
			tm.F34 = prevF34
			s.teams[tid] = normalizeTeamInfo(tm)
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1042: // RequestUpdateMemberTeamInfo (func_01754830/func_0173E710: F1=caller, F2=team, F3=member.F2, F4=member.F3)
		var q RequestUpdateMemberTeamInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		if q.F1 != 0 && q.F1 != p.info.F1 {
			return rpcError(), false, true
		}
		tid := q.F2
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid {
			return rpcError(), false, true
		}
		idx, _ := findTeamMember(tm, p.info.F1)
		if idx < 0 {
			return rpcError(), false, true
		}
		prevMembers := append([]TeamMemberInfo(nil), tm.F7...)
		members := append([]TeamMemberInfo(nil), tm.F7...)
		// TeamMemberInfo.F2 is Player Rank (00..99/M1..A10); TeamInfo.F8 owns leadership.
		members[idx].F2 = q.F3
		members[idx].F3 = q.F4
		tm.F7 = members
		s.teams[tid] = normalizeTeamInfo(tm)
		if err := s.persistStateWhileUnlocking(); err != nil {
			tm.F7 = prevMembers
			s.teams[tid] = normalizeTeamInfo(tm)
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1016, 1037: // VoteJoinTeamRequest (func_01702B68/func_017563D8: F1=caller, F2=team, F3=applicant, F4=1 approve / 2 reject)
		var q VoteJoinTeamRequest
		if !decode(&q) {
			return rpcError(), false, true
		}
		if q.F4 != 1 && q.F4 != 2 {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		if q.F1 != 0 && q.F1 != p.info.F1 {
			return rpcError(), false, true
		}
		tid := q.F2
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
			return rpcError(), false, true
		}
		ex := s.teamExtras[tid]
		if ex == nil || !containsUint32(ex.JoinRequests, q.F3) {
			return OKResponse(nil), false, true
		}
		prevTeam := tm
		prevTeam.F7 = append([]TeamMemberInfo(nil), tm.F7...)
		prevExtras := make(map[uint32]*teamExtra, len(s.teamExtras))
		for id, tex := range s.teamExtras {
			prevExtras[id] = cloneTeamExtra(tex)
		}
		applicant := s.playersByID[q.F3]
		var prevApplicantTeam uint32
		if applicant != nil {
			prevApplicantTeam = applicant.info.F3
		}
		now := time.Now().UTC()
		if q.F4 == 1 && applicant != nil && applicant.info.F3 == 0 {
			if !s.addPlayerToTeamLocked(tid, applicant) {
				return rpcError(), false, true
			}
			s.pushPlayerNoticeLocked(applicant, noticeTypeEnlistmentAccepted, now)
			s.pushTeamNoticeLocked(tid, noticeTypeNewTeamMember, now)
		} else if q.F4 == 1 && applicant != nil && applicant.info.F3 != tid {
			// Applicant is currently in another team: move to ApprovedApplicants so RPC 1018
			// reports status=1 (approved) and they can finalize transfer via RPC 1015.
			ex.JoinRequests = removeUint32Slice(ex.JoinRequests, q.F3)
			if !containsUint32(ex.ApprovedApplicants, q.F3) {
				ex.ApprovedApplicants = append(ex.ApprovedApplicants, q.F3)
			}
			if ex.JoinVotes != nil {
				delete(ex.JoinVotes, q.F3)
			}
			s.pushPlayerNoticeLocked(applicant, noticeTypeEnlistmentAccepted, now)
		} else {
			ex.JoinRequests = removeUint32Slice(ex.JoinRequests, q.F3)
			ex.ApprovedApplicants = removeUint32Slice(ex.ApprovedApplicants, q.F3)
			if ex.JoinVotes != nil {
				delete(ex.JoinVotes, q.F3)
			}
			if applicant != nil && q.F4 == 2 {
				s.pushPlayerNoticeLocked(applicant, noticeTypeEnlistmentRejected, now)
			}
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.teams[tid] = prevTeam
			s.teamExtras = prevExtras
			if applicant != nil {
				applicant.info.F3 = prevApplicantTeam
			}
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1017: // GetOwnTeamVoteStatus -> OwnTeamVoteStatus (F2 in {0=join, 1=kick})
		var q GetOwnTeamVoteStatus
		if !decode(&q) {
			return rpcError(), false, true
		}
		voteCat := q.F4
		if voteCat != 0 && voteCat != 1 {
			voteCat = 0
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return marshalOK(OwnTeamVoteStatus{F2: voteCat}), false, true
		}
		ex := s.teamExtras[p.info.F3]
		if ex == nil || voteCat != 0 {
			return marshalOK(OwnTeamVoteStatus{F2: voteCat}), false, true
		}
		entries := make([]OneVoteStatus, 0, len(ex.JoinRequests)+len(ex.ApprovedApplicants))
		seenApp := make(map[uint32]bool)
		for _, appID := range ex.JoinRequests {
			if appID == 0 || seenApp[appID] {
				continue
			}
			seenApp[appID] = true
			var callerVote int32
			if vm := ex.JoinVotes[appID]; vm != nil {
				if v := vm[p.info.F1]; v == 1 || v == 2 {
					callerVote = v
				}
			}
			entries = append(entries, OneVoteStatus{F1: appID, F2: callerVote, F3: 0})
		}
		for _, appID := range ex.ApprovedApplicants {
			if appID == 0 || seenApp[appID] {
				continue
			}
			seenApp[appID] = true
			entries = append(entries, OneVoteStatus{F1: appID, F2: 1, F3: 1})
		}
		return marshalOK(OwnTeamVoteStatus{F1: entries, F2: voteCat}), false, true

	case 1018: // GetJoiningTeamStatus -> JoiningTeamStatus (F2: 0=pending, 1=approved/joinable)
		var q GetJoiningTeamStatus
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return marshalOK(JoiningTeamStatus{}), false, true
		}
		tids := make([]uint32, 0, len(s.teamExtras))
		for tid := range s.teamExtras {
			tids = append(tids, tid)
		}
		sort.Slice(tids, func(i, j int) bool { return tids[i] < tids[j] })
		var statuses []TeamStatus
		for _, tid := range tids {
			ex := s.teamExtras[tid]
			if ex == nil {
				continue
			}
			if _, ok := s.teams[tid]; !ok {
				continue
			}
			if containsUint32(ex.ApprovedApplicants, p.info.F1) {
				statuses = append(statuses, TeamStatus{F1: tid, F2: 1})
			} else if containsUint32(ex.JoinRequests, p.info.F1) {
				statuses = append(statuses, TeamStatus{F1: tid, F2: 0})
			}
		}
		return marshalOK(JoiningTeamStatus{F1: statuses}), false, true

	case 1022, 1038: // RequestVoteKickTeamRequest/VoteKickMember (func_01757478/func_017561FC: F1=caller, F2=team, F3=target, F4=1 approve / 2 reject)
		var q RequestVoteKickTeamRequest
		if !decode(&q) {
			return rpcError(), false, true
		}
		if q.F4 != 1 && q.F4 != 2 {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		if q.F1 != 0 && q.F1 != p.info.F1 {
			return rpcError(), false, true
		}
		tid := q.F2
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
			return rpcError(), false, true
		}
		target := s.playersByID[q.F3]
		if target == nil || target.info.F1 == p.info.F1 || target.info.F3 != tid {
			return rpcError(), false, true
		}
		if q.F4 == 2 {
			// Leader rejected the kick vote; clear active kick target and keep member.
			if ex := s.teamExtras[tid]; ex != nil && ex.KickVoteTarget == q.F3 {
				ex.KickVoteTarget = 0
				_ = s.persistStateWhileUnlocking()
			}
			return OKResponse(nil), false, true
		}
		if ex := s.teamExtras[tid]; ex != nil && ex.KickVoteTarget == q.F3 {
			ex.KickVoteTarget = 0
		}
		_, commitDeletes, rollback := s.removePlayerFromTeamLocked(target)
		s.pushPlayerNoticeLocked(target, noticeTypeTeamDischarged, time.Now().UTC())
		if err := s.persistStateWhileUnlocking(); err != nil {
			if rollback != nil {
				rollback()
			}
			return rpcError(), false, true
		}
		if commitDeletes != nil {
			commitDeletes()
		}
		return OKResponse(nil), false, true

	case 1105: // RequestGetVoteKickMember
		var q RequestGetVoteKickMember
		if !decode(&q) {
			return rpcError(), false, true
		}
		var target uint32
		if p := s.lookupPlayer(ss.identity); p != nil && p.info.F3 != 0 {
			if ex := s.teamExtras[p.info.F3]; ex != nil {
				target = ex.KickVoteTarget
			}
		}
		return marshalOK(VoteKickMember{F1: target}), false, true

	case 1125: // RequestGetTeamRecord
		var q RequestGetTeamRecord
		if !decode(&q) {
			return rpcError(), false, true
		}
		tid := q.F2
		if tid == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				tid = p.info.F3
			}
		}
		var wins, losses uint32
		if ex := s.teamExtras[tid]; ex != nil {
			wins, losses = ex.Wins, ex.Losses
		}
		var rate float32
		if total := wins + losses; total > 0 {
			rate = float32(wins) / float32(total) * 100.0
		}
		return marshalOK(TeamRecord{F1: wins, F2: losses, F3: rate}), false, true

	case 1065: // RequestGetTeamMemberCommentList
		var q RequestGetTeamMemberCommentList
		if !decode(&q) {
			return rpcError(), false, true
		}
		tid := q.F2
		if tid == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				tid = p.info.F3
			}
		}
		var out []TeamMemberComment
		if tm, ok := s.teams[tid]; ok {
			ex := s.teamExtras[tid]
			for _, m := range tm.F7 {
				var cmt []byte
				if ex != nil && ex.Comments != nil {
					if v, ok := ex.Comments[m.F1]; ok {
						cmt = []byte(v)
					}
				}
				out = append(out, TeamMemberComment{F1: m.F1, F2: nonNilBytes(cmt)})
			}
		}
		return marshalOK(TeamMemberCommentList{F1: out}), false, true

	case 1092: // RequestGetTeamMemberCommentListForWelcomeMessage
		var q RequestGetTeamMemberCommentListForWelcomeMessage
		if !decode(&q) {
			return rpcError(), false, true
		}
		tid := q.F2
		if tid == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				tid = p.info.F3
			}
		}
		var out []TeamMemberCommentForWelcomeMessage
		if tm, ok := s.teams[tid]; ok {
			ex := s.teamExtras[tid]
			for _, m := range tm.F7 {
				if ex != nil && ex.Comments != nil {
					if v, ok := ex.Comments[m.F1]; ok && len(v) > 0 {
						out = append(out, TeamMemberCommentForWelcomeMessage{F1: m.F1, F2: []byte(v)})
					}
				}
			}
		}
		return marshalOK(TeamMemberCommentListForWelcomeMessage{F1: out}), false, true

	case 1066: // RequestUpdateTeamMemberComment (func_01751C78: F1=caller, F2=team, F3=comment)
		var q RequestUpdateTeamMemberComment
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		if q.F1 != 0 && q.F1 != p.info.F1 {
			return rpcError(), false, true
		}
		tid := q.F2
		if tid == 0 {
			tid = p.info.F3
		}
		if p.info.F3 != tid {
			return rpcError(), false, true
		}
		if _, ok := s.teams[tid]; !ok {
			return rpcError(), false, true
		}
		ex := s.ensureTeamExtraLocked(tid)
		if ex.Comments == nil {
			ex.Comments = make(map[uint32]string)
		}
		prev, had := ex.Comments[p.info.F1]
		ex.Comments[p.info.F1] = string(trimField(q.F3, maxTeamCommentBytes))
		if err := s.persistStateWhileUnlocking(); err != nil {
			if had {
				ex.Comments[p.info.F1] = prev
			} else {
				delete(ex.Comments, p.info.F1)
			}
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1104: // RequestRegisterEmblem
		var q RequestRegisterEmblem
		if !decode(&q) || len(q.F2) > maxEmblemBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || len(s.ugcOwners) >= maxUGCEntries || s.countPlayerUGCLocked(p.info.F1) >= maxUGCPerPlayer {
			return rpcError(), false, true
		}
		ugcID, prevNext := s.allocateUGCIDLocked(p.info.F1)
		if err := s.persistBlob64WhileUnlocking("ugc", ugcID, q.F2); err != nil {
			delete(s.ugcOwners, ugcID)
			s.nextUGC = prevNext
			return rpcError(), false, true
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			delete(s.ugcOwners, ugcID)
			s.nextUGC = prevNext
			s.queueDeleteBlob64Locked("ugc", ugcID)
			return rpcError(), false, true
		}
		return marshalOK(RegisterdEmblemUGCID{F1: ugcID}), false, true

	case 1060: // RequestCheckValidUGCID
		var q RequestCheckValidUGCID
		if !decode(&q) {
			return rpcError(), false, true
		}
		if q.F1 != 0 {
			if _, ok := s.ugcOwners[q.F1]; !ok {
				return rpcError(), false, true
			}
		}
		return OKResponse(nil), false, true

	case 1056: // RequestSetPlayerEmblem
		var q RequestSetPlayerEmblem
		if !decode(&q) || len(q.F2) > maxEmblemBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false, true
		}
		prevEmblem, prevUGC := p.emblem, p.emblemUGC
		var prevNextUGC uint64
		allocated := false
		ugcID := p.emblemUGC
		if ugcID == 0 && len(s.ugcOwners) < maxUGCEntries && s.countPlayerUGCLocked(p.info.F1) < maxUGCPerPlayer {
			ugcID, prevNextUGC = s.allocateUGCIDLocked(p.info.F1)
			allocated = true
		}
		p.emblem = bytes.Clone(q.F2)
		p.emblemUGC = ugcID
		if err := s.persistBlobWhileUnlocking("emblems", p.info.F1, p.emblem); err != nil {
			p.emblem, p.emblemUGC = prevEmblem, prevUGC
			if allocated {
				delete(s.ugcOwners, ugcID)
				s.nextUGC = prevNextUGC
			}
			return rpcError(), false, true
		}
		if allocated {
			if err := s.persistBlob64WhileUnlocking("ugc", ugcID, p.emblem); err != nil {
				p.emblem, p.emblemUGC = prevEmblem, prevUGC
				delete(s.ugcOwners, ugcID)
				s.nextUGC = prevNextUGC
				return rpcError(), false, true
			}
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			p.emblem, p.emblemUGC = prevEmblem, prevUGC
			if allocated {
				delete(s.ugcOwners, ugcID)
				s.nextUGC = prevNextUGC
				s.queueDeleteBlob64Locked("ugc", ugcID)
			}
			return rpcError(), false, true
		}
		return marshalOK(PlayerEmblem{F1: nonNilBytes(p.emblem), F2: p.emblemUGC, F3: false}), false, true

	case 1061: // RequestSetPlayerEmblemByUGCID
		var q RequestSetPlayerEmblemByUGCID
		if !decode(&q) || len(q.F3) > maxEmblemBytes {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false, true
		}
		if q.F2 == 0 && len(q.F3) == 0 {
			return OKResponse(nil), false, true
		}
		// Never allow a caller to claim another player's registered UGC emblem ID.
		owner, registered := s.ugcOwners[q.F2]
		if registered && owner != p.info.F1 {
			return rpcError(), false, true
		}
		var blob []byte
		if len(q.F3) > 0 {
			// On first World Mode login with an existing local/Independent save,
			// ACV uploads the player's local emblem bytes in F3 alongside a preset
			// or local ID in F2 (e.g. 120). Accept and persist it so ACV never
			// pops up an emblem-overwrite error dialog.
			blob = bytes.Clone(q.F3)
		} else if registered {
			blob = s.loadBlob64WhileUnlocking("ugc", q.F2, maxEmblemBytes)
			// Re-verify caller still exists after re-acquiring s.mu.
			p = s.lookupPlayer(ss.identity)
			if p == nil {
				return rpcError(), false, true
			}
		} else if q.F2 > 1000 {
			return rpcError(), false, true
		}
		prevEmblem, prevUGC := p.emblem, p.emblemUGC
		p.emblemUGC = q.F2
		if len(blob) > 0 {
			p.emblem = blob
			if err := s.persistBlobWhileUnlocking("emblems", p.info.F1, p.emblem); err != nil {
				p.emblem, p.emblemUGC = prevEmblem, prevUGC
				return rpcError(), false, true
			}
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			p.emblem, p.emblemUGC = prevEmblem, prevUGC
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1053: // RequestGetTeamEmblem
		var q RequestGetTeamEmblem
		if !decode(&q) {
			return rpcError(), false, true
		}
		tid := q.F1
		if tid == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				tid = p.info.F3
			}
		}
		ex := s.teamExtras[tid]
		if ex == nil {
			return marshalOK(TeamEmblem{F1: []byte{}, F2: 0, F3: false}), false, true
		}
		return marshalOK(TeamEmblem{F1: nonNilBytes(ex.emblem), F2: ex.EmblemUGC, F3: false}), false, true

	case 1055: // RequestSetTeamEmblem
		var q RequestSetTeamEmblem
		if !decode(&q) || len(q.F2) > maxEmblemBytes {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		tid := q.F1
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
			return rpcError(), false, true
		}
		prevTeam := tm
		prevExtra := cloneTeamExtra(s.teamExtras[tid])
		ex := s.ensureTeamExtraLocked(tid)
		ugcID := ex.EmblemUGC
		allocated := false
		var prevNextUGC uint64
		if ugcID == 0 && len(s.ugcOwners) < maxUGCEntries && s.countPlayerUGCLocked(p.info.F1) < maxUGCPerPlayer {
			ugcID, prevNextUGC = s.allocateUGCIDLocked(p.info.F1)
			allocated = true
		}
		ex.emblem = bytes.Clone(q.F2)
		ex.EmblemUGC = ugcID
		tm.F6 = ugcID
		tm.F38 = normalizeUpdateDateInfo(UpdateDateInfo{F4: nowDateTime()})
		tm = normalizeTeamInfo(tm)
		s.teams[tid] = tm
		if err := s.persistBlobWhileUnlocking("team_emblems", tid, ex.emblem); err != nil {
			s.teams[tid] = prevTeam
			if prevExtra != nil {
				s.teamExtras[tid] = prevExtra
			} else {
				delete(s.teamExtras, tid)
			}
			if allocated {
				delete(s.ugcOwners, ugcID)
				s.nextUGC = prevNextUGC
			}
			return rpcError(), false, true
		}
		if allocated {
			if err := s.persistBlob64WhileUnlocking("ugc", ugcID, ex.emblem); err != nil {
				s.teams[tid] = prevTeam
				if prevExtra != nil {
					s.teamExtras[tid] = prevExtra
				} else {
					delete(s.teamExtras, tid)
				}
				delete(s.ugcOwners, ugcID)
				s.nextUGC = prevNextUGC
				return rpcError(), false, true
			}
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			s.teams[tid] = prevTeam
			if prevExtra != nil {
				s.teamExtras[tid] = prevExtra
			} else {
				delete(s.teamExtras, tid)
			}
			if allocated {
				delete(s.ugcOwners, ugcID)
				s.nextUGC = prevNextUGC
				s.queueDeleteBlob64Locked("ugc", ugcID)
			}
			return rpcError(), false, true
		}
		return marshalOK(SetTeamEmblemResult{F1: nonNilBytes(ex.emblem), F2: tm}), false, true

	case 1062: // RequestSetTeamEmblemByUGCID
		var q RequestSetTeamEmblemByUGCID
		if !decode(&q) || len(q.F4) > maxEmblemBytes {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || p.info.F3 == 0 {
			return rpcError(), false, true
		}
		tid := q.F1
		if tid == 0 {
			tid = p.info.F3
		}
		tm, ok := s.teams[tid]
		if !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
			return rpcError(), false, true
		}
		owner, registered := s.ugcOwners[q.F3]
		if registered && owner != p.info.F1 {
			return rpcError(), false, true
		}
		var blob []byte
		if len(q.F4) > 0 {
			// When creating or updating a team with a preset or local emblem, ACV
			// sends the preset/local ID in F3 (e.g. 91) and raw emblem bytes in F4.
			blob = bytes.Clone(q.F4)
		} else if registered {
			blob = s.loadBlob64WhileUnlocking("ugc", q.F3, maxEmblemBytes)
			// Re-verify team and leadership after re-acquiring s.mu.
			p = s.lookupPlayer(ss.identity)
			tm, ok = s.teams[tid]
			if p == nil || !ok || p.info.F3 != tid || !isTeamLeader(tm, p.info.F1) {
				return rpcError(), false, true
			}
		} else if q.F3 > 1000 {
			return rpcError(), false, true
		}
		prevTeam := tm
		prevExtra := cloneTeamExtra(s.teamExtras[tid])
		ex := s.ensureTeamExtraLocked(tid)
		rollback1062 := func() {
			s.teams[tid] = prevTeam
			if prevExtra != nil {
				s.teamExtras[tid] = prevExtra
			} else {
				delete(s.teamExtras, tid)
			}
		}
		ex.EmblemUGC = q.F3
		if q.F3 == 0 && len(blob) == 0 {
			ex.emblem = nil
			s.queueDeleteBlobLocked("team_emblems", tid)
		} else if len(blob) > 0 {
			ex.emblem = blob
			if err := s.persistBlobWhileUnlocking("team_emblems", tid, ex.emblem); err != nil {
				rollback1062()
				return rpcError(), false, true
			}
		}
		tm.F6 = q.F3
		tm.F38 = normalizeUpdateDateInfo(UpdateDateInfo{F4: nowDateTime()})
		tm = normalizeTeamInfo(tm)
		s.teams[tid] = tm
		if err := s.persistStateWhileUnlocking(); err != nil {
			rollback1062()
			return rpcError(), false, true
		}
		return marshalOK(tm), false, true
	}
	return nil, false, false
}

// filterTeamIDsLocked evaluates ACV's repeated TeamSearchItem predicates (OR
// within the same predicate kind F1, AND across distinct kinds), orders results
// by SortOrder (q.F4), and applies offset/limit pagination (q.F2 / q.F1).
func (s *Server) filterTeamIDsLocked(q RequestSearchTeamIDList) []uint32 {
	var (
		names         []string
		nameWildcard  bool
		languages     []uint32
		nationalities []uint32
		stances       []uint32
		bases         []uint32
		joinTypes     []uint32
		requireActive bool
	)
	for _, cond := range q.F3 {
		switch cond.F1 {
		case 1: // Team Name substring ("" = match all, which ACV sends when no filter is set)
			needle := strings.ToLower(strings.TrimSpace(strings.TrimRight(string(cond.F2), "\x00")))
			if needle == "" {
				nameWildcard = true
			} else {
				names = append(names, needle)
			}
		case 3: // Language -> TeamInfo.F9
			if cond.F4 > 0 {
				languages = append(languages, cond.F4)
			}
		case 4: // Nationality -> TeamInfo.F10
			if cond.F5 > 0 {
				nationalities = append(nationalities, cond.F5)
			}
		case 5: // Stance -> TeamInfo.F11
			if cond.F6 > 0 {
				stances = append(stances, cond.F6)
			}
		case 6: // Base -> TeamInfo.F24
			if cond.F7 > 0 {
				bases = append(bases, cond.F7)
			}
		case 7: // JoinType (0=Closed, 1=Screening/Approval, 2=Free/Auto, 3=Password; ACV omits F1==7 when unset) -> TeamInfo.F16
			joinTypes = append(joinTypes, cond.F8)
		case 8: // Activity (1=Active teams only)
			if cond.F9 != 0 {
				requireActive = true
			}
		}
	}

	ids := make([]uint32, 0, len(s.teams))
	for id, tm := range s.teams {
		// ACV Tip 88 / linehelp 16673: Closed teams (F16 == 0) are exempt from searches.
		if tm.F16 == teamJoinClosed {
			continue
		}
		if len(names) > 0 && !nameWildcard {
			teamName := strings.ToLower(strings.TrimSpace(strings.TrimRight(string(tm.F3), "\x00")))
			matched := false
			for _, needle := range names {
				if strings.Contains(teamName, needle) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if len(languages) > 0 && !containsUint32(languages, tm.F9) {
			continue
		}
		if len(nationalities) > 0 && !containsUint32(nationalities, tm.F10) {
			continue
		}
		if len(stances) > 0 && !containsUint32(stances, tm.F11) {
			continue
		}
		if len(bases) > 0 && !containsUint32(bases, tm.F24) {
			continue
		}
		if len(joinTypes) > 0 && (tm.F16 < 0 || !containsUint32(joinTypes, uint32(tm.F16))) {
			continue
		}
		if requireActive && len(tm.F7) == 0 {
			continue
		}
		ids = append(ids, id)
	}

	sort.Slice(ids, func(i, j int) bool {
		if q.F4 != 0 {
			ti, tj := s.teams[ids[i]], s.teams[ids[j]]
			if len(ti.F7) != len(tj.F7) {
				return len(ti.F7) > len(tj.F7)
			}
			return ids[i] > ids[j]
		}
		return ids[i] < ids[j]
	})

	if q.F2 > 0 {
		if q.F2 >= uint64(len(ids)) {
			return nil
		}
		ids = ids[q.F2:]
	}
	limit := maxSearchTeamResults
	if q.F1 > 0 && q.F1 < uint64(limit) {
		limit = int(q.F1)
	}
	if len(ids) > limit {
		ids = ids[:limit]
	}
	return ids
}
