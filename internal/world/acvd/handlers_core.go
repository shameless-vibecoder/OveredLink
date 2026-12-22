// SPDX-License-Identifier: MIT
package acvd

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

const (
	maxWelcomePages      = 8
	maxWelcomeTitleUTF16 = 127
	maxWelcomeBodyUTF16  = 511
	maxNameBytes         = 128
	maxCommentBytes      = 512
)

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func nonNilStringBytes(s string) []byte {
	if s == "" {
		return []byte{}
	}
	return []byte(s)
}

func sanitizeWelcomeText(s string) string {
	// Dantelion2's DLTaggedTextProcessor treats '#' (and '<') as rich-text tag
	// prefixes and panics ("invalid char code") on unrecognized sequences such as "#1".
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "#", "")
	s = strings.ReplaceAll(s, "<", "(")
	s = strings.ReplaceAll(s, ">", ")")
	return s
}

func wrapWelcomeBody(s string, maxCols int) string {
	s = sanitizeWelcomeText(s)
	if maxCols <= 0 {
		return s
	}
	rawLines := strings.Split(s, "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := strings.TrimRight(line, " \t")
		if len([]rune(trimmed)) <= maxCols {
			out = append(out, trimmed)
			continue
		}
		words := strings.Fields(trimmed)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		curLen := 0
		for _, w := range words {
			wLen := len([]rune(w))
			if curLen == 0 {
				cur = w
				curLen = wLen
			} else if curLen+1+wLen <= maxCols {
				cur += " " + w
				curLen += 1 + wLen
			} else {
				out = append(out, cur)
				cur = w
				curLen = wLen
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return strings.Join(out, "\n")
}

func truncateUTF16Units(s string, maxUnits int) []byte {
	if maxUnits <= 0 || s == "" {
		return []byte{}
	}
	units := 0
	var out strings.Builder
	for _, r := range s {
		n := utf16.RuneLen(r)
		if n < 0 {
			n = 1
		}
		if units+n > maxUnits {
			break
		}
		out.WriteRune(r)
		units += n
	}
	return []byte(out.String())
}

func cleanClientString(raw []byte, maxBytes int) string {
	if len(raw) > maxBytes {
		raw = raw[:maxBytes]
	}
	s := strings.TrimRight(string(raw), "\x00")
	return strings.TrimSpace(s)
}

func firstFieldBytes(fields []worldcore.Field, num int) []byte {
	for _, f := range fields {
		if f.Number == num && f.Wire == 2 {
			return f.Bytes
		}
	}
	return nil
}

func firstFieldVarint(fields []worldcore.Field, num int) (uint64, bool) {
	for _, f := range fields {
		if f.Number == num && f.Wire == 0 {
			return f.Value, true
		}
	}
	return 0, false
}

func allFieldVarints(fields []worldcore.Field, num int) []uint64 {
	var out []uint64
	for _, f := range fields {
		if f.Number == num {
			if f.Wire == 0 {
				out = append(out, f.Value)
			} else if f.Wire == 2 {
				data := f.Bytes
				for len(data) > 0 {
					v, n := binary.Uvarint(data)
					if n <= 0 {
						break
					}
					out = append(out, v)
					data = data[n:]
				}
			}
		}
	}
	return out
}

func unpackColorARGB32(c uint32) ColorARGB32 {
	if c == 0 {
		return ColorARGB32{A: 255, R: 220, G: 220, B: 220}
	}
	return ColorARGB32{
		A: (c >> 24) & 0xFF,
		R: (c >> 16) & 0xFF,
		G: (c >> 8) & 0xFF,
		B: c & 0xFF,
	}
}

func packColorARGB32(b []byte) uint32 {
	var c ColorARGB32
	if err := worldcore.UnmarshalProto(b, &c); err != nil {
		return 0
	}
	return ((c.A & 0xFF) << 24) | ((c.R & 0xFF) << 16) | ((c.G & 0xFF) << 8) | (c.B & 0xFF)
}

// dispatchRPC routes every ACVD Game UDP RPC opcode to its domain handler.
// Returns (replyPayload, errResult, errDetail); errResult==0 encodes the retail
// UDP success header, while errResult>0 emits an error header with empty body.
func (s *Server) dispatchRPC(gs *gameSession, req GameMessage) ([]byte, uint32, uint32) {
	if s.cfg.Verbose && s.log != nil {
		s.log.Printf("rpc 0x%04x player=%d (%s) len=%d", req.MsgType, gs.playerID, gs.onlineID, len(req.Payload))
	}

	switch req.MsgType {
	// --- Core / Login / Profile / Regulation / Announcements ---
	case OpWaitForUserLogin:
		return s.handleWaitForUserLogin(gs, req.Payload)
	case OpGetLifeAndUniverseAndEverything:
		return s.handleGetLifeAndUniverse(gs, req.Payload)
	case OpGetServerDateTime:
		return s.handleGetServerDateTime(gs)
	case OpCheckValidPlayer:
		return s.handleCheckValidPlayer(gs)
	case OpGetMyUserInfo:
		return s.handleGetMyUserInfo(gs)
	case OpRegisterPlayer:
		return s.handleRegisterPlayer(gs, req.Payload)
	case OpUpdateUserProperty:
		return s.handleUpdateUserProperty(gs, req.Payload)
	case OpGetUserInfoByPlayerID:
		return s.handleGetUserInfoByPlayerID(req.Payload)
	case OpGetUserInfoListByPlayerID:
		return s.handleGetUserInfoListByPlayerID(req.Payload)
	case OpCheckRegulationData:
		return s.handleCheckRegulationData(req.Payload)
	case OpGetRegulationData:
		return s.handleGetRegulationData()
	case OpGetWelcomeMessageInfoList:
		return s.handleGetWelcomeMessageInfoList(gs)
	case OpGetWelcomeMessageImageList:
		return nil, 0, 0
	case OpGetPersonalAnnounce:
		return s.handleGetPersonalAnnounce(gs)
	case OpSetPersonalAnnounceAlreadyRead:
		s.mu.Lock()
		gs.welcomeRead = true
		s.mu.Unlock()
		return nil, 0, 0
	case OpGetNoticeList:
		return s.handleGetNoticeList(gs)
	case OpBanaIDAuthentication, OpDBGPrintServerLog, OpReportDisconnected, OpDBGRequestPush:
		return nil, 0, 0

	// --- Teams & Team Sessions ---
	case OpCreateTeam:
		return s.handleCreateTeam(gs, req.Payload)
	case OpGetTeamInfo:
		return s.handleGetTeamInfo(gs)
	case OpGetTeamInfoList:
		return s.handleGetTeamInfoList(req.Payload)
	case OpSearchTeamIDList:
		return s.handleSearchTeamIDList(req.Payload)
	case OpJoinTeamForAutoType:
		return s.handleJoinTeamAuto(gs, req.Payload)
	case OpJoinTeamForPasswordType:
		return s.handleJoinTeamPassword(gs, req.Payload)
	case OpJoinTeamForVoteType:
		return s.handleJoinTeamAuto(gs, req.Payload)
	case OpCancelJoinTeamForVoteType, OpMoveTeamForVoteType, OpAdmitTrialMember,
		OpVoteKickCancel, OpVoteKickTeamRequest, OpVoteKickTeamRequestByLeader,
		OpVoteJoinTeamRequest, OpVoteJoinTeamRequestByLeader:
		return nil, 0, 0
	case OpLeaveTeam:
		return s.handleLeaveTeam(gs)
	case OpSwitchTeamLeader:
		return s.handleSwitchTeamLeader(gs, req.Payload)
	case OpUpdateLeaderChangeableTeamInfo:
		return s.handleUpdateLeaderTeamInfo(gs, req.Payload)
	case OpUpdateMemberChangeableTeamProperty:
		return s.handleUpdateMemberTeamProperty(gs, req.Payload)
	case OpUpdateMemberTeamInfo:
		return s.handleUpdateMemberTeamInfo(gs, req.Payload)
	case OpUpdateTeamMemberComment:
		return s.handleUpdateTeamMemberComment(gs, req.Payload)
	case OpGetTeamMemberCommentList:
		return s.handleGetTeamMemberCommentList(gs)
	case OpGetComment:
		return s.handleGetComment(gs, req.Payload)
	case OpGetTrialMemberList, OpGetJoiningTeamStatus, OpGetOwnTeamVoteStatus:
		return nil, 0, 0
	case OpGetVoteKickMember:
		// RequestGetVoteKickMemberResponse (BLUS31194 0x01897264) requires F1 uint32.
		var w worldcore.ProtoWriter
		w.Varint(1, 0)
		return []byte(w), 0, 0
	case OpCreateTeamSession:
		return s.handleCreateTeamSession(gs, req.Payload)
	case OpJoinTeamSession:
		return s.handleJoinTeamSession(gs, req.Payload)
	case OpLeaveTeamSession:
		return s.handleLeaveTeamSession(gs, req.Payload)
	case OpKickOutMemberFromTeamSession:
		return s.handleKickTeamSessionMember(gs, req.Payload)
	case OpSearchTeamSession:
		return s.handleSearchTeamSession(gs)
	case OpReportDisconnectedTeamSessionMember:
		return s.handleReportDisconnectedSessionMember(gs, req.Payload)

	// --- Verdict War World, Factions, Matchmaking, Battle Results & Rankings ---
	case OpGetWorldBasicInfo:
		return s.handleGetWorldBasicInfo()
	case OpGetWorldCurrentInfo:
		return s.handleGetWorldCurrentInfo()
	case OpGetFactionSelection:
		return s.handleGetFactionSelection()
	case OpJoinFaction:
		return s.handleJoinFaction(gs, req.Payload)
	case OpGetFactionStruggleResult:
		return s.handleGetFactionStruggleResult()
	case OpGetTerritoryInfo:
		return s.handleGetTerritoryInfo(req.Payload)
	case OpGetTerritoryCannonLayout:
		return s.handleGetTerritoryCannonLayout(gs, req.Payload)
	case OpUpdateTerritoryCannonLayout:
		return s.handleUpdateTerritoryCannonLayout(gs, req.Payload)
	case OpRestoreTerritory:
		return s.handleRestoreTerritory(gs, req.Payload)
	case OpGetWorldLog:
		return s.handleGetWorldLog()
	case OpRegisterPrepare:
		return s.handleRegisterPrepare(gs, req.Payload)
	case OpCancelPrepare:
		return s.handleCancelPrepare(gs, req.Payload)
	case OpBattleStart:
		return s.handleBattleStart(gs, req.Payload)
	case OpNotifyMatchRoomInfo:
		return s.handleNotifyMatchRoomInfo(gs, req.Payload)
	case OpStartNegotiate:
		return s.handleStartNegotiate(gs, req.Payload)
	case OpCancelNegotiate:
		return s.handleCancelNegotiate(gs, req.Payload)
	case OpReportBriefingEnd:
		return s.handleReportBriefingEnd(gs, req.Payload)
	case OpReportBattleSessionDisconnect:
		return s.handleReportBattleSessionDisconnect(gs, req.Payload)
	case OpRegisterBattleResult:
		return s.handleRegisterBattleResult(gs, req.Payload)
	case OpRegisterNormalBattleResult:
		return s.handleRegisterNormalBattleResult(gs, req.Payload)
	case OpGetTeamRecord:
		return s.handleGetTeamRecord(gs)
	case OpGetBattleRecord:
		return s.handleGetBattleRecord(gs)
	case OpGetMyMedalInfo, OpGetPlayerBestMedalList:
		return nil, 0, 0
	case OpGetMyTeamMedalInfo:
		return s.handleGetMyTeamMedalInfo(gs)
	case OpGetPlayerRankingList:
		return s.handleGetPlayerRankingList()
	case OpGetMyPlayerRankingInfo:
		return s.handleGetMyPlayerRankingInfo(gs)
	case OpGetPlayerRankingDetail:
		return s.handleGetPlayerRankingDetail(gs, req.Payload)
	case OpGetTeamRankingInfoList:
		return s.handleGetTeamRankingInfoList()
	case OpGetMyTeamRankingInfo:
		return s.handleGetMyTeamRankingInfo(gs)
	case OpGetTeamRankingDetail:
		return s.handleGetTeamRankingDetail(gs, req.Payload)
	case OpGetDefeatRankingList:
		return s.handleGetDefeatRankingList(req.Payload)
	case OpGetMyDefeatRankingInfo:
		return s.handleGetMyDefeatRankingInfo(gs, req.Payload)
	case OpGetDefeatRankingInfo:
		return s.handleGetDefeatRankingInfo(gs, req.Payload)

	// --- Economy, Shop, Garage, Inventory & Offline Sync ---
	case OpSyncMoney:
		return s.handleSyncMoney(gs, req.Payload)
	case OpGetPartsInventorySize:
		return s.handleGetPartsInventorySize(gs)
	case OpGetMyItemSimpleInfoList:
		return s.handleGetMyItemSimpleInfoList(gs)
	case OpGetPlayerKeyItemList:
		return s.handleGetPlayerKeyItemList(gs)
	case OpGetGarageCustomInfo:
		return s.handleGetGarageCustomInfo(gs)
	case OpRegisterGarageCustomInfo:
		return s.handleRegisterGarageCustomInfo(gs, req.Payload)
	case OpGetGarageLineupInfo:
		return s.handleGetGarageLineupInfo()
	case OpGetPlayerShopLineupForParts:
		return s.handleGetPlayerShopLineupForParts(gs, req.Payload)
	case OpGetPlayerShopLineupForKeyItem:
		return s.handleGetPlayerShopLineupForKeyItem(gs, req.Payload)
	case OpBuyPlayerShopForParts:
		return s.handleBuyPlayerShopForParts(gs, req.Payload)
	case OpSellPartsItem:
		return s.handleSellPartsItem(gs, req.Payload)
	case OpBuyPlayerShopKeyItem:
		return s.handleBuyPlayerShopKeyItem(gs, req.Payload)
	case OpSynchronizeDLCPartsLineup:
		return s.handleSynchronizeDLCPartsLineup(req.Payload)
	case OpSyncOfflineData:
		return s.handleSyncOfflineData(gs, req.Payload)
	case OpVerifyOwnPartsList:
		return nil, 0, 0
	case OpGetTrashPartsList:
		var w worldcore.ProtoWriter
		w.Varint(2, 0)
		w.Varint(3, 0)
		return []byte(w), 0, 0
	case OpTradeMoney:
		return s.handleTradeMoney(gs, req.Payload)

	// --- AC Data, Emblems, UNAC Cloud, Missions, Mercenaries & Screenshots ---
	case OpRegisterACData:
		return s.handleRegisterACData(gs, req.Payload)
	case OpGetACData, OpGetACDesignFromACOP:
		return s.handleGetACData(gs, req.Payload)
	case OpRegisterEmblem:
		return s.handleRegisterEmblem(gs, req.Payload)
	case OpGetPlayerEmblem:
		return s.handleGetPlayerEmblem(gs, req.Payload)
	case OpGetTeamEmblem:
		return s.handleGetTeamEmblem(gs, req.Payload)
	case OpSetPlayerEmblemByUGCID:
		return s.handleSetPlayerEmblemByUGCID(gs, req.Payload)
	case OpSetTeamEmblemByUGCID:
		return s.handleSetTeamEmblemByUGCID(gs, req.Payload)
	case OpCheckValidUGCID:
		return s.handleCheckValidUGCID(req.Payload)
	case OpCheckValidUGCIDList:
		return s.handleCheckValidUGCIDList(req.Payload)
	case OpReportBadUGCForEmblem:
		return nil, 0, 0
	case OpGetOwnUnacList:
		return s.handleGetOwnUnacList(gs)
	case OpGetAiInfo:
		return s.handleGetAiInfo(gs, req.Payload)
	case OpUploadAiInfo:
		return s.handleUploadAiInfo(gs, req.Payload)
	case OpGetAiEmblem:
		return s.handleGetAiEmblem(gs, req.Payload)
	case OpGetAiExtend:
		return s.handleGetAiExtend(gs)
	case OpUpdateAiExtend:
		return s.handleUpdateAiExtend(gs, req.Payload)
	case OpGetMissionSavedata:
		return s.handleGetMissionSavedata(gs)
	case OpUploadMissionSavedata:
		return s.handleUploadMissionSavedata(gs, req.Payload)
	case OpRegisterMercenary:
		return s.handleRegisterMercenary(gs, req.Payload)
	case OpSearchMercenary:
		return s.handleSearchMercenary(req.Payload)
	case OpGetMercenaryData:
		return s.handleGetMercenaryData(gs, req.Payload)
	case OpGetMercenaryRank:
		return s.handleGetMercenaryRank(gs)
	case OpGetMercenaryRanking:
		return s.handleGetMercenaryRanking()
	case OpGetMercenarySelfRanking:
		return s.handleGetMercenarySelfRanking(gs)
	case OpGetMercenaryRankingInfo:
		return s.handleGetMercenaryRankingInfo(gs)
	case OpGetMercenaryMessageList:
		return nil, 0, 0
	case OpSendMercenaryMessage:
		return nil, 0, 0
	case OpUnregisterMercenary:
		return s.handleUnregisterMercenary(gs)
	case OpContinueMercenaryRegistration:
		return s.handleContinueMercenaryRegistration(gs)
	case OpGetWorldTopSS:
		return s.handleGetWorldTopSS(req.Payload)
	case OpApplyWorldTopScreenShot:
		return s.handleApplyWorldTopScreenShot(gs, req.Payload)
	case OpRegisterPlayerScreenShot:
		return s.handleRegisterPlayerScreenShot(gs, req.Payload)
	case OpGetWorldTopSSThumbnailList:
		return s.handleGetWorldTopSSThumbnailList()
	case OpGetWaitTimeForApplyWorldTopSS, OpGetWaitTimeForRegisterPlayerSS:
		var w worldcore.ProtoWriter
		w.Varint(1, 0)
		return []byte(w), 0, 0

	default:
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("unhandled ACVD rpc 0x%04x len=%d", req.MsgType, len(req.Payload))
		}
		return nil, 0, 0
	}
}

func (s *Server) handleWaitForUserLogin(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err == nil {
		if raw := firstFieldBytes(fields, 1); len(raw) > 0 && gs.onlineID == "" {
			if id := worldcore.CleanIdentity(raw); id != "" {
				s.mu.Lock()
				p := s.ensurePlayerLocked(id)
				gs.onlineID = p.OnlineID
				gs.playerID = p.PlayerID
				s.sessionsByID[p.PlayerID] = gs
				s.mu.Unlock()
			}
		}
	}
	return nil, 0, 0
}

func (s *Server) handleGetLifeAndUniverse(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	// Answer to Life, the Universe, and Everything (retail ACVD heartbeat/probe RPC 0x038C -> 42).
	var w worldcore.ProtoWriter
	w.Varint(1, 42)
	return []byte(w), 0, 0
}

func (s *Server) handleGetServerDateTime(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(DateTimeFromTime(time.Now().UTC())))
	return []byte(w), 0, 0
}

func (s *Server) handleCheckValidPlayer(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	valid := p != nil && p.PilotName != ""
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bool(1, valid)
	return []byte(w), 0, 0
}

func (s *Server) playerToUserInfoLocked(p *PlayerRecord) UserInfo {
	_, online := s.sessionsByID[p.PlayerID]
	return UserInfo{
		PlayerID:   p.PlayerID,
		OnlineID:   nonNilStringBytes(p.OnlineID),
		PilotName:  nonNilStringBytes(p.PilotName),
		Comment:    nonNilStringBytes(p.Comment),
		TeamID:     p.TeamID,
		Money:      p.Money,
		FactionID:  p.FactionID,
		PlayerRank: p.PlayerRank,
		TitleID:    p.TitleID,
		EmblemUGC:  p.EmblemUGC,
		RegionID:   p.RegionID,
		MercActive: p.MercActive,
		OnlineFlag: online,
	}
}

func (s *Server) handleGetMyUserInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	if p == nil {
		p = s.ensurePlayerLocked(gs.onlineID)
		gs.playerID = p.PlayerID
	}
	p.LastSeenUnix = time.Now().Unix()
	resp := MyUserInfoResp{
		PlayerID:   p.PlayerID,
		OnlineID:   nonNilStringBytes(p.OnlineID),
		PilotName:  nonNilStringBytes(p.PilotName),
		TeamID:     p.TeamID,
		Money:      p.Money,
		FactionID:  p.FactionID,
		PlayerRank: p.PlayerRank,
		TitleID:    p.TitleID,
		EmblemUGC:  p.EmblemUGC,
		Comment:    nonNilStringBytes(p.Comment),
		RegionID:   p.RegionID,
		MercActive: p.MercActive,
		OnlineFlag: true,
	}
	s.mu.Unlock()
	return marshalPB(resp), 0, 0
}

func (s *Server) handleRegisterPlayer(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	if p == nil {
		p = s.ensurePlayerLocked(gs.onlineID)
		gs.playerID = p.PlayerID
	}
	if name := cleanClientString(firstFieldBytes(fields, 1), maxNameBytes); name != "" {
		p.PilotName = name
	}
	if reg, ok := firstFieldVarint(fields, 4); ok && reg > 0 {
		p.RegionID = uint32(reg)
	}
	if title, ok := firstFieldVarint(fields, 5); ok {
		p.TitleID = uint32(title)
	}
	if money, ok := firstFieldVarint(fields, 7); ok && money <= maxPlayerMoney && !p.MoneySynced {
		if money > p.Money {
			p.Money = money
		}
		p.MoneySynced = true
	}
	p.LastSeenUnix = time.Now().Unix()
	s.markDirtyLocked()
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleUpdateUserProperty(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	if p != nil {
		if name := firstFieldBytes(fields, 2); name != nil {
			if cleaned := cleanClientString(name, maxNameBytes); cleaned != "" {
				p.PilotName = cleaned
			}
		}
		if title, ok := firstFieldVarint(fields, 5); ok {
			p.TitleID = uint32(title)
		}
		if rank, ok := firstFieldVarint(fields, 6); ok {
			p.PlayerRank = uint32(rank)
		}
		if reg, ok := firstFieldVarint(fields, 7); ok && reg > 0 {
			p.RegionID = uint32(reg)
		}
		p.LastSeenUnix = time.Now().Unix()
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleGetUserInfoByPlayerID(payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	pid, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	p := s.playersByID[uint32(pid)]
	var ui UserInfo
	if p != nil {
		ui = s.playerToUserInfoLocked(p)
	} else {
		ui = UserInfo{PlayerID: uint32(pid), OnlineID: []byte{}, PilotName: []byte{}, Comment: []byte{}}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(ui))
	return []byte(w), 0, 0
}

func (s *Server) handleGetUserInfoListByPlayerID(payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	ids := allFieldVarints(fields, 1)
	if len(ids) > 128 {
		ids = ids[:128]
	}
	var w worldcore.ProtoWriter
	s.mu.Lock()
	for _, id := range ids {
		if p := s.playersByID[uint32(id)]; p != nil {
			w.Bytes(1, marshalPB(s.playerToUserInfoLocked(p)))
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleCheckRegulationData(payload []byte) ([]byte, uint32, uint32) {
	if s.regulation == nil {
		return nil, 0, 0
	}
	snap, err := s.regulation.Load()
	if err != nil {
		return nil, 0, 0
	}
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 0, 0
	}
	clientHash := firstFieldBytes(fields, 1)
	clientVer, hasVer := firstFieldVarint(fields, 2)
	if len(clientHash) == sha1.Size {
		var h [sha1.Size]byte
		copy(h[:], clientHash)
		for _, want := range snap.DigestsSHA1 {
			if h == want && (!hasVer || uint32(clientVer) == snap.Version || clientVer == 0) {
				return nil, 0, 0
			}
		}
		// Return non-zero error code so client triggers fresh HTTP regulation CDN download.
		return nil, 1, snap.Version
	}
	if hasVer && clientVer != 0 && uint32(clientVer) != snap.Version {
		return nil, 1, snap.Version
	}
	return nil, 0, 0
}

func (s *Server) handleGetRegulationData() ([]byte, uint32, uint32) {
	if s.regulation == nil {
		var w worldcore.ProtoWriter
		w.Bytes(1, []byte{})
		return []byte(w), 0, 0
	}
	snap, err := s.regulation.Load()
	if err != nil {
		var w worldcore.ProtoWriter
		w.Bytes(1, []byte{})
		return []byte(w), 0, 0
	}
	var w worldcore.ProtoWriter
	w.Bytes(1, snap.RawBND)
	return []byte(w), 0, 0
}

func (s *Server) handleGetWelcomeMessageInfoList(gs *gameSession) ([]byte, uint32, uint32) {
	var pages []WelcomeMessageInfo
	if s.cfg.AnnouncementProvider != nil {
		if ann := s.cfg.AnnouncementProvider(); ann != nil && (ann.Title != "" || ann.Message != "") {
			title := ann.Title
			if title == "" {
				title = "OVEREDLINK NOTICE"
			}
			body := ann.Message
			if ann.URL != "" {
				body += "\n\n" + ann.URL
			}
			pages = append(pages, WelcomeMessageInfo{
				ID:    0, // text-only page; suppresses OpGetWelcomeMessageImageList
				Title: truncateUTF16Units(sanitizeWelcomeText(title), maxWelcomeTitleUTF16),
				Body:  truncateUTF16Units(wrapWelcomeBody(body, 76), maxWelcomeBodyUTF16),
			})
		}
	}

	s.mu.Lock()
	bosses := s.activeBossesLocked(time.Now().UTC())
	seasonNum := s.season.Number
	pilots := len(s.players)
	teams := len(s.teams)
	s.mu.Unlock()

	var bossNames []string
	for _, b := range bosses {
		bossNames = append(bossNames, fmt.Sprintf("%s (%s)", b.Name, b.AreaName))
	}
	bossLine := "None"
	if len(bossNames) > 0 {
		bossLine = strings.Join(bossNames, ", ")
	}
	statusBody := fmt.Sprintf(
		"OveredLink Verdict War Server (vd.overed.link)\nSeason %d - Pilots: %d, Teams: %d\nActive Special Sorties: %s",
		seasonNum, pilots, teams, bossLine,
	)
	pages = append(pages, WelcomeMessageInfo{
		ID:    0, // text-only page; suppresses OpGetWelcomeMessageImageList
		Title: truncateUTF16Units("VERDICT WAR STATUS", maxWelcomeTitleUTF16),
		Body:  truncateUTF16Units(wrapWelcomeBody(statusBody, 76), maxWelcomeBodyUTF16),
	})

	if len(pages) > maxWelcomePages {
		pages = pages[:maxWelcomePages]
	}
	var w worldcore.ProtoWriter
	for _, pg := range pages {
		w.Bytes(1, marshalPB(pg))
	}
	return []byte(w), 0, 0
}

func (s *Server) handleGetPersonalAnnounce(gs *gameSession) ([]byte, uint32, uint32) {
	// Global server MOTD is already served via OpGetWelcomeMessageInfoList (0x03E8).
	// Return an empty PersonalAnnounce list so the Welcome carousel does not show a
	// duplicate narrow-column image+text page.
	return nil, 0, 0
}

func (s *Server) handleGetNoticeList(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		for _, n := range p.Notices {
			w.Bytes(1, marshalPB(Notice{
				ID:       n.ID,
				Type:     n.Type,
				SenderID: n.SenderID,
				Body:     nonNilStringBytes(n.Body),
				Time:     DateTimeFromTime(time.Unix(n.TimeUnix, 0).UTC()),
			}))
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}
