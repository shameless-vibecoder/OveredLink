// SPDX-License-Identifier: MIT
package acvd

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

const maxTeamMembers = 20

func hashTeamPassword(raw []byte) string {
	s := strings.TrimRight(string(raw), "\x00")
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("overedlink-acvd-team:" + s))
	return hex.EncodeToString(sum[:])
}

func verifyTeamPassword(storedHash string, supplied []byte) bool {
	if storedHash == "" {
		return true
	}
	got := hashTeamPassword(supplied)
	return subtle.ConstantTimeCompare([]byte(storedHash), []byte(got)) == 1
}

func (s *Server) teamToProtoLocked(t *TeamRecord) TeamInfo {
	members := make([]TeamMemberInfo, 0, len(t.Members))
	for _, pid := range t.Members {
		role := t.MemberRoles[pid]
		if pid == t.LeaderID && role == 0 {
			role = 1
		}
		var pr int32
		if p := s.playersByID[pid]; p != nil {
			pr = int32(p.PlayerRank)
		}
		members = append(members, TeamMemberInfo{
			PlayerID: pid,
			Role:     role,
			Rank:     pr,
			Flags:    0,
		})
	}
	created := UpdateDateInfo{
		F1: 1,
		F2: []byte{},
		F3: []byte{},
		F4: DateTimeFromTime(time.Unix(t.CreatedUnix, 0).UTC()),
		F5: []byte{},
	}
	updated := UpdateDateInfo{
		F1: 1,
		F2: []byte{},
		F3: []byte{},
		F4: DateTimeFromTime(time.Unix(t.UpdatedUnix, 0).UTC()),
		F5: []byte{},
	}
	var terrCount uint32
	if t.FactionID >= 1 && t.FactionID <= 3 {
		for _, a := range s.areas {
			if a != nil && a.ControllingFaction == t.FactionID {
				terrCount++
			}
		}
	}
	return TeamInfo{
		TeamID:       t.TeamID,
		LeaderID:     t.LeaderID,
		Rank:         int32(t.TeamLevel),
		Name:         nonNilStringBytes(t.Name),
		Comment:      nonNilStringBytes(t.Comment),
		JoinType:     t.JoinType,
		PlayStyle:    t.PlayStyle,
		RegionID:     t.RegionID,
		LanguageID:   t.LanguageID,
		FactionID:    t.FactionID,
		TeamLevel:    t.TeamLevel,
		TeamPoints:   t.TeamPoints,
		MemberCount:  uint32(len(t.Members)),
		PasswordHint: nonNilStringBytes(t.PasswordHint),
		EmblemUGC:    t.EmblemUGC,
		CreatedAt:    created,
		ColorMain:    unpackColorARGB32(t.ColorMain),
		UpdatedAt:    updated,
		Recruiting:   t.Recruiting,
		ExtraDate:    updated,
		AreaID:       t.AreaID,
		Tag:          nonNilStringBytes(t.Tag),
		Flags:        0,
		Members:      members,
		TerrCount:    terrCount,
		RankInfo: TeamRankInfo{
			Rank:   t.TeamLevel,
			Points: t.TeamPoints,
			Wins:   t.Wins,
			Losses: t.Losses,
		},
		SeasonWins: t.Wins,
	}
}

func (s *Server) removePlayerFromTeamLocked(playerID, teamID uint32) {
	t, ok := s.teams[teamID]
	if !ok {
		if p := s.playersByID[playerID]; p != nil && p.TeamID == teamID {
			p.TeamID = 0
		}
		return
	}
	kept := make([]uint32, 0, len(t.Members))
	for _, m := range t.Members {
		if m != playerID {
			kept = append(kept, m)
		}
	}
	t.Members = kept
	delete(t.MemberRoles, playerID)
	delete(t.Comments, playerID)
	if p := s.playersByID[playerID]; p != nil && p.TeamID == teamID {
		p.TeamID = 0
	}
	if len(t.Members) == 0 {
		delete(s.teams, teamID)
	} else {
		if t.LeaderID == playerID {
			t.LeaderID = t.Members[0]
			t.MemberRoles[t.LeaderID] = 1
		}
		t.UpdatedUnix = time.Now().Unix()
	}
	s.markDirtyLocked()
}

func (s *Server) handleCreateTeam(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.teams) >= maxTeams {
		return nil, 1, 2
	}
	p := s.playersByID[gs.playerID]
	if p == nil {
		return nil, 1, 1
	}
	if p.TeamID != 0 {
		s.removePlayerFromTeamLocked(p.PlayerID, p.TeamID)
	}
	name := cleanClientString(firstFieldBytes(fields, 3), maxNameBytes)
	if name == "" {
		name = p.PilotName + " Squad"
	}
	pwRaw := firstFieldBytes(fields, 8)
	joinType, _ := firstFieldVarint(fields, 7)
	playStyle, _ := firstFieldVarint(fields, 9)
	regionID, _ := firstFieldVarint(fields, 11)
	if regionID == 0 {
		regionID = uint64(p.RegionID)
	}
	langID, _ := firstFieldVarint(fields, 18)
	recruiting, _ := firstFieldVarint(fields, 21)

	tid := s.nextTeamID
	s.nextTeamID++
	now := time.Now().Unix()
	t := &TeamRecord{
		TeamID:       tid,
		LeaderID:     p.PlayerID,
		Name:         name,
		JoinType:     uint32(joinType),
		PlayStyle:    uint32(playStyle),
		RegionID:     uint32(regionID),
		LanguageID:   uint32(langID),
		FactionID:    p.FactionID,
		TeamLevel:    1,
		Recruiting:   uint32(recruiting),
		AreaID:       1,
		PasswordHash: hashTeamPassword(pwRaw),
		ColorMain:    0xFFD84020,
		ColorSub:     0xFF202830,
		Members:      []uint32{p.PlayerID},
		MemberRoles:  map[uint32]uint32{p.PlayerID: 1},
		Comments:     map[uint32]string{},
		CreatedUnix:  now,
		UpdatedUnix:  now,
	}
	s.teams[tid] = t
	p.TeamID = tid
	s.markDirtyLocked()
	return nil, 0, 0
}

func (s *Server) handleGetTeamInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil || p.TeamID == 0 {
		return nil, 1, 1
	}
	t, ok := s.teams[p.TeamID]
	if !ok {
		p.TeamID = 0
		return nil, 1, 1
	}
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(s.teamToProtoLocked(t)))
	return []byte(w), 0, 0
}

func (s *Server) handleGetTeamInfoList(payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	ids := allFieldVarints(fields, 1)
	if len(ids) > 64 {
		ids = ids[:64]
	}
	var w worldcore.ProtoWriter
	s.mu.Lock()
	for _, id := range ids {
		if t, ok := s.teams[uint32(id)]; ok {
			w.Bytes(1, marshalPB(s.teamToProtoLocked(t)))
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleSearchTeamIDList(payload []byte) ([]byte, uint32, uint32) {
	s.mu.Lock()
	ids := make([]uint32, 0, len(s.teams))
	for id, t := range s.teams {
		if len(t.Members) < maxTeamMembers {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if len(ids) > 64 {
		ids = ids[:64]
	}
	var w worldcore.ProtoWriter
	for _, id := range ids {
		w.Varint(1, uint64(id))
	}
	return []byte(w), 0, 0
}

func (s *Server) joinTeamLocked(p *PlayerRecord, teamID uint32, password []byte, checkPassword bool) (uint32, uint32) {
	t, ok := s.teams[teamID]
	if !ok {
		return 1, 1
	}
	if checkPassword && !verifyTeamPassword(t.PasswordHash, password) {
		return 1, 2
	}
	for _, m := range t.Members {
		if m == p.PlayerID {
			p.TeamID = teamID
			return 0, 0
		}
	}
	if len(t.Members) >= maxTeamMembers {
		return 1, 3
	}
	if p.TeamID != 0 && p.TeamID != teamID {
		s.removePlayerFromTeamLocked(p.PlayerID, p.TeamID)
	}
	t.Members = append(t.Members, p.PlayerID)
	t.MemberRoles[p.PlayerID] = 0
	t.UpdatedUnix = time.Now().Unix()
	p.TeamID = teamID
	if t.FactionID != FactionNone {
		p.FactionID = t.FactionID
	}
	s.markDirtyLocked()
	return 0, 0
}

func (s *Server) handleJoinTeamAuto(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	tid, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil {
		return nil, 1, 1
	}
	e1, e2 := s.joinTeamLocked(p, uint32(tid), nil, false)
	return nil, e1, e2
}

func (s *Server) handleJoinTeamPassword(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	tid, _ := firstFieldVarint(fields, 1)
	pw := firstFieldBytes(fields, 2)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil {
		return nil, 1, 1
	}
	e1, e2 := s.joinTeamLocked(p, uint32(tid), pw, true)
	return nil, e1, e2
}

func (s *Server) handleLeaveTeam(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gs.teamSessionID != 0 {
		s.leaveTeamSessionLocked(gs.playerID, gs.teamSessionID)
		gs.teamSessionID = 0
	}
	if p := s.playersByID[gs.playerID]; p != nil && p.TeamID != 0 {
		s.removePlayerFromTeamLocked(p.PlayerID, p.TeamID)
	}
	return nil, 0, 0
}

func (s *Server) handleSwitchTeamLeader(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	newLeader, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil || p.TeamID == 0 {
		return nil, 1, 1
	}
	t, ok := s.teams[p.TeamID]
	if !ok || t.LeaderID != p.PlayerID {
		return nil, 1, 2
	}
	found := false
	for _, m := range t.Members {
		if m == uint32(newLeader) {
			found = true
			break
		}
	}
	if !found {
		return nil, 1, 3
	}
	t.MemberRoles[t.LeaderID] = 0
	t.LeaderID = uint32(newLeader)
	t.MemberRoles[t.LeaderID] = 1
	t.UpdatedUnix = time.Now().Unix()
	s.markDirtyLocked()
	return nil, 0, 0
}

func (s *Server) handleUpdateLeaderTeamInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil || p.TeamID == 0 {
		return nil, 1, 1
	}
	t, ok := s.teams[p.TeamID]
	if !ok || t.LeaderID != p.PlayerID {
		return nil, 1, 2
	}
	if jt, ok := firstFieldVarint(fields, 1); ok {
		t.JoinType = uint32(jt)
	}
	if pw := firstFieldBytes(fields, 2); pw != nil {
		t.PasswordHash = hashTeamPassword(pw)
	}
	if rec, ok := firstFieldVarint(fields, 3); ok {
		t.Recruiting = uint32(rec)
	}
	if hint := firstFieldBytes(fields, 4); hint != nil {
		t.PasswordHint = cleanClientString(hint, maxCommentBytes)
	}
	t.UpdatedUnix = time.Now().Unix()
	s.markDirtyLocked()
	return nil, 0, 0
}

func (s *Server) handleUpdateMemberTeamProperty(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil || p.TeamID == 0 {
		return nil, 1, 1
	}
	t, ok := s.teams[p.TeamID]
	if !ok {
		return nil, 1, 1
	}
	if c := firstFieldBytes(fields, 24); c != nil {
		t.Comment = cleanClientString(c, maxCommentBytes)
	}
	if ps, ok := firstFieldVarint(fields, 8); ok {
		t.PlayStyle = uint32(ps)
	}
	if c1 := firstFieldBytes(fields, 11); len(c1) > 0 {
		t.ColorMain = packColorARGB32(c1)
	}
	if area, ok := firstFieldVarint(fields, 25); ok && area >= 1 && area <= 7 {
		t.AreaID = uint32(area)
	}
	t.UpdatedUnix = time.Now().Unix()
	s.markDirtyLocked()
	return nil, 0, 0
}

func (s *Server) handleUpdateMemberTeamInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	targetID, _ := firstFieldVarint(fields, 1)
	role, _ := firstFieldVarint(fields, 2)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil || p.TeamID == 0 {
		return nil, 1, 1
	}
	t, ok := s.teams[p.TeamID]
	if !ok || t.LeaderID != p.PlayerID {
		return nil, 1, 2
	}
	t.MemberRoles[uint32(targetID)] = uint32(role)
	t.UpdatedUnix = time.Now().Unix()
	s.markDirtyLocked()
	return nil, 0, 0
}

func (s *Server) handleUpdateTeamMemberComment(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	comment := cleanClientString(firstFieldBytes(fields, 1), maxCommentBytes)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p != nil {
		p.Comment = comment
		if p.TeamID != 0 {
			if t, ok := s.teams[p.TeamID]; ok {
				if t.Comments == nil {
					t.Comments = make(map[uint32]string)
				}
				t.Comments[p.PlayerID] = comment
			}
		}
		s.markDirtyLocked()
	}
	return nil, 0, 0
}

func (s *Server) handleGetTeamMemberCommentList(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil && p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			for _, pid := range t.Members {
				var cw worldcore.ProtoWriter
				cw.Varint(1, uint64(pid))
				cw.String(2, t.Comments[pid])
				w.Bytes(1, []byte(cw))
			}
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetComment(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	if !ok {
		pid = uint64(gs.playerID)
	}
	var comment string
	s.mu.Lock()
	if p := s.playersByID[uint32(pid)]; p != nil {
		comment = p.Comment
	}
	s.mu.Unlock()
	var cw worldcore.ProtoWriter
	cw.Varint(1, pid)
	cw.String(2, comment)
	var w worldcore.ProtoWriter
	w.Bytes(1, []byte(cw))
	return []byte(w), 0, 0
}

// --- Team Sessions (Co-op / Sortie Lobby Room Coordination + 0x0320 Pushes) ---

func (s *Server) handleCreateTeamSession(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	roomArchive := firstFieldBytes(fields, 1)
	state, _ := firstFieldVarint(fields, 2)

	s.mu.Lock()
	if gs.teamSessionID != 0 {
		s.leaveTeamSessionLocked(gs.playerID, gs.teamSessionID)
	}
	p := s.playersByID[gs.playerID]
	var teamID uint32
	if p != nil {
		teamID = p.TeamID
	}
	sid := s.nextSessID
	s.nextSessID++
	ts := &TeamSession{
		SessionID:   sid,
		TeamID:      teamID,
		HostID:      gs.playerID,
		HostOnline:  gs.onlineID,
		RoomArchive: append([]byte(nil), roomArchive...),
		State:       int32(state),
		Members:     map[uint32]string{gs.playerID: gs.onlineID},
		UpdatedAt:   time.Now(),
	}
	s.teamSessions[sid] = ts
	gs.teamSessionID = sid
	s.mu.Unlock()

	var w worldcore.ProtoWriter
	w.Varint(1, sid)
	w.Varint(2, 1)
	return []byte(w), 0, 0
}

func (s *Server) handleJoinTeamSession(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	sid, _ := firstFieldVarint(fields, 1)

	type pushTarget struct {
		pid uint32
	}
	var notify []pushTarget
	var members []SessionMemberInfo
	var joinerPilot string

	s.mu.Lock()
	ts, ok := s.teamSessions[sid]
	if !ok {
		s.mu.Unlock()
		return nil, 1, 1
	}
	if gs.teamSessionID != 0 && gs.teamSessionID != sid {
		s.leaveTeamSessionLocked(gs.playerID, gs.teamSessionID)
	}
	if p := s.playersByID[gs.playerID]; p != nil {
		joinerPilot = p.PilotName
	}
	for pid := range ts.Members {
		if pid != gs.playerID {
			notify = append(notify, pushTarget{pid: pid})
		}
	}
	ts.Members[gs.playerID] = gs.onlineID
	ts.UpdatedAt = time.Now()
	gs.teamSessionID = sid
	for pid, oid := range ts.Members {
		members = append(members, SessionMemberInfo{
			PlayerID: pid,
			OnlineID: nonNilStringBytes(oid),
			Role:     0,
			IsHost:   pid == ts.HostID,
		})
	}
	s.mu.Unlock()

	// Notify existing members via typed 0x0320 push (JoinSessionMember = 9 -> wire 8).
	var pw worldcore.ProtoWriter
	pw.Varint(1, sid)
	pw.Varint(2, uint64(gs.playerID))
	pw.String(3, gs.onlineID)
	pw.Varint(4, 0)
	pw.String(5, joinerPilot)
	pushBody := []byte(pw)
	for _, tgt := range notify {
		s.SendTypedPush(tgt.pid, PushSubtypeJoinSessionMember, pushBody)
	}

	var w worldcore.ProtoWriter
	for _, m := range members {
		w.Bytes(1, marshalPB(m))
	}
	return []byte(w), 0, 0
}

func (s *Server) leaveTeamSessionLocked(playerID uint32, sid uint64) {
	ts, ok := s.teamSessions[sid]
	if !ok {
		return
	}
	delete(ts.Members, playerID)
	if len(ts.Members) == 0 {
		delete(s.teamSessions, sid)
		return
	}
	var remaining []uint32
	for pid := range ts.Members {
		remaining = append(remaining, pid)
	}
	sort.Slice(remaining, func(i, j int) bool { return remaining[i] < remaining[j] })
	hostChanged := false
	if ts.HostID == playerID {
		ts.HostID = remaining[0]
		ts.HostOnline = ts.Members[ts.HostID]
		hostChanged = true
	}
	newHost := ts.HostID
	ts.UpdatedAt = time.Now()

	// Dispatch pushes asynchronously so we never re-enter s.mu while holding it.
	var lw worldcore.ProtoWriter
	lw.Varint(1, sid)
	lw.Varint(2, uint64(playerID))
	leaveBody := []byte(lw)

	var hw worldcore.ProtoWriter
	hw.Varint(1, sid)
	hw.Varint(2, uint64(newHost))
	hostBody := []byte(hw)

	go func() {
		for _, pid := range remaining {
			s.SendTypedPush(pid, PushSubtypeLeaveSessionMember, leaveBody)
			if hostChanged {
				s.SendTypedPush(pid, PushSubtypeChangeSessionHost, hostBody)
			}
		}
	}()
}

func (s *Server) handleLeaveTeamSession(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	sid, ok := firstFieldVarint(fields, 1)
	s.mu.Lock()
	if !ok || sid == 0 {
		sid = gs.teamSessionID
	}
	if sid != 0 {
		s.leaveTeamSessionLocked(gs.playerID, sid)
		if gs.teamSessionID == sid {
			gs.teamSessionID = 0
		}
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleKickTeamSessionMember(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	sid, _ := firstFieldVarint(fields, 1)
	targetID, _ := firstFieldVarint(fields, 2)
	if targetID == 0 {
		targetID, _ = firstFieldVarint(fields, 3)
	}

	s.mu.Lock()
	ts, ok := s.teamSessions[sid]
	if !ok || ts.HostID != gs.playerID {
		s.mu.Unlock()
		return nil, 1, 2
	}
	delete(ts.Members, uint32(targetID))
	if tgtSess := s.sessionsByID[uint32(targetID)]; tgtSess != nil && tgtSess.teamSessionID == sid {
		tgtSess.teamSessionID = 0
	}
	s.mu.Unlock()

	var kw worldcore.ProtoWriter
	kw.Varint(1, sid)
	kw.Varint(2, targetID)
	s.SendTypedPush(uint32(targetID), PushSubtypeKickOutFromSession, []byte(kw))
	return nil, 0, 0
}

func (s *Server) handleSearchTeamSession(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var myTeam uint32
	if p != nil {
		myTeam = p.TeamID
	}
	for _, ts := range s.teamSessions {
		if myTeam == 0 || ts.TeamID == myTeam {
			w.Bytes(1, marshalPB(TeamSessionInfo{
				SessionID:   ts.SessionID,
				TeamID:      ts.TeamID,
				HostID:      ts.HostID,
				RoomArchive: nonNilBytes(ts.RoomArchive),
				HostOnline:  nonNilStringBytes(ts.HostOnline),
				State:       ts.State,
				MemberCount: uint32(len(ts.Members)),
			}))
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleReportDisconnectedSessionMember(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	if ok && pid > 0 {
		s.mu.Lock()
		if gs.teamSessionID != 0 {
			s.leaveTeamSessionLocked(uint32(pid), gs.teamSessionID)
		}
		s.mu.Unlock()
	}
	return nil, 0, 0
}
