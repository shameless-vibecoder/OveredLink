// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"sort"
	"strings"
	"time"
)

const (
	maxActiveMercenaries  = 256
	maxMercenaryMessages  = 32
	maxMercSearchResults  = 32
	maxMercRankResults    = 50
	maxMercenaryDataBytes = 2048 // ACV RequestRegisterMercenary.F5 sends 0x390 (912) bytes
	defaultMercenaryRank  = 7    // BLUS30516 wire enum: 1=S, 2=A, 3=B, 4=C, 5=D, 6=E, 7=F
	defaultMercenaryNAT   = 2    // Valid PS3 NAT type (1..3) for func_00EC33E0 compatibility matrix
	mercenaryTTL          = 2 * time.Minute
	mercMsgMinInterval    = 5 * time.Second
)

type mercMsgKey struct {
	senderID uint32
	targetID uint32
}

type mercenaryListing struct {
	playerID   uint32
	onlineID   string
	pilotName  string
	worldID    uint32
	acType0    uint32
	acType1    uint32
	mercData   []byte // exact 0x390-byte MercenaryData blob (includes 512B SceNpMatching2 room @ +0x188)
	registered time.Time
	lastSeen   time.Time
}

type mercenaryMessage struct {
	SenderID   uint32 `json:"sender_id"`
	Kind       uint32 `json:"kind"`
	SentUnix   int64  `json:"sent_unix"`
	SenderName string `json:"sender_name"`
	TeamName   string `json:"team_name,omitempty"`
	Body       string `json:"body,omitempty"`
	Extra      string `json:"extra,omitempty"`
}

type mercenaryProfile struct {
	Rank     int32              `json:"rank"`
	Sorties  uint32             `json:"sorties"`
	Fee      uint32             `json:"fee,omitempty"`
	Comment  string             `json:"comment,omitempty"`
	Messages []mercenaryMessage `json:"messages,omitempty"`
}

func cloneMercenaryProfile(src *mercenaryProfile) *mercenaryProfile {
	if src == nil {
		return nil
	}
	cp := &mercenaryProfile{
		Rank:    src.Rank,
		Sorties: src.Sorties,
		Fee:     src.Fee,
		Comment: src.Comment,
	}
	if len(src.Messages) > 0 {
		cp.Messages = append([]mercenaryMessage(nil), src.Messages...)
	}
	return cp
}

func (s *Server) ensureMercProfileLocked(playerID uint32) *mercenaryProfile {
	mp := s.mercProfiles[playerID]
	if mp == nil {
		mp = &mercenaryProfile{Rank: defaultMercenaryRank}
		s.mercProfiles[playerID] = mp
	}
	return mp
}

func (s *Server) sweepExpiredMercenariesLocked(now time.Time) {
	for pid, m := range s.mercenaries {
		if now.Sub(m.lastSeen) > mercenaryTTL {
			delete(s.mercenaries, pid)
		}
	}
}

func (s *Server) dispatchMercenary(ss *session, r RPC) ([]byte, bool, bool) {
	decode := func(m any) bool { return UnmarshalProto(r.Body, m) == nil }
	now := time.Now().UTC()

	switch r.ID {
	case 1133: // RequestRegisterMercenary
		var q RequestRegisterMercenary
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false, true
		}
		s.sweepExpiredMercenariesLocked(now)
		if _, exists := s.mercenaries[p.info.F1]; !exists && len(s.mercenaries) >= maxActiveMercenaries {
			return rpcError(), false, true
		}
		if len(q.F5) == 0 || len(q.F5) > maxMercenaryDataBytes {
			return rpcError(), false, true
		}
		// func_017478F8 sends: F1=callerID, F2=worldID, F3=acTypeByte0, F4=acTypeByte1,
		// F5=exact 0x390-byte binary MercenaryData blob (pilot/team/rank/comment + 512B
		// serialized NRSessionSearchResult waiting room @ +0x188..+0x387). Preserve F5 verbatim.
		blob := bytes.Clone(q.F5)
		s.mercenaries[p.info.F1] = &mercenaryListing{
			playerID:   p.info.F1,
			onlineID:   string(p.info.F2),
			pilotName:  string(p.info.F4),
			worldID:    q.F2,
			acType0:    q.F3,
			acType1:    q.F4,
			mercData:   blob,
			registered: now,
			lastSeen:   now,
		}
		prevProf := cloneMercenaryProfile(s.mercProfiles[p.info.F1])
		_ = s.ensureMercProfileLocked(p.info.F1)
		if err := s.persistStateWhileUnlocking(); err != nil {
			if prevProf != nil {
				s.mercProfiles[p.info.F1] = prevProf
			} else {
				delete(s.mercProfiles, p.info.F1)
			}
			delete(s.mercenaries, p.info.F1)
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1143: // RequestContinueMercenaryRegistrationTask
		var q RequestContinueMercenaryRegistrationTask
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		if m := s.mercenaries[p.info.F1]; m != nil {
			m.lastSeen = now
		}
		return OKResponse(nil), false, true

	case 1134: // RequestUnregisterMercenary
		var q RequestUnregisterMercenary
		if !decode(&q) {
			return rpcError(), false, true
		}
		if p := s.lookupPlayer(ss.identity); p != nil {
			delete(s.mercenaries, p.info.F1)
		}
		return OKResponse(nil), false, true

	case 1099: // RequestGetMercenaryData -> exact 0x390-byte MercenaryData blob (func_0188BAA0)
		var q RequestGetMercenaryData
		if !decode(&q) {
			return rpcError(), false, true
		}
		s.sweepExpiredMercenariesLocked(now)
		pid := q.F2
		if pid == 0 {
			pid = q.F1
		}
		m := s.mercenaries[pid]
		if m == nil || len(m.mercData) == 0 {
			return rpcError(), false, true
		}
		return marshalOK(MercenaryData{F1: nonNilBytes(m.mercData)}), false, true

	case 1135: // RequestSearchMercenary
		var q RequestSearchMercenary
		if !decode(&q) {
			return rpcError(), false, true
		}
		s.sweepExpiredMercenariesLocked(now)
		exclude := make(map[uint32]bool, len(q.F8))
		for _, exID := range q.F8 {
			exclude[exID] = true
		}
		needle := strings.ToLower(strings.TrimSpace(string(q.F3)))
		selfPID := uint32(0)
		if self := s.lookupPlayer(ss.identity); self != nil {
			selfPID = self.info.F1
		}
		list := make([]*mercenaryListing, 0, len(s.mercenaries))
		for _, m := range s.mercenaries {
			if m.playerID == selfPID || exclude[m.playerID] {
				continue
			}
			if needle != "" &&
				!strings.Contains(strings.ToLower(m.onlineID), needle) &&
				!strings.Contains(strings.ToLower(m.pilotName), needle) {
				continue
			}
			list = append(list, m)
		}
		sort.Slice(list, func(i, j int) bool {
			if !list[i].lastSeen.Equal(list[j].lastSeen) {
				return list[i].lastSeen.After(list[j].lastSeen)
			}
			return list[i].playerID < list[j].playerID
		})
		if len(list) > maxMercSearchResults {
			list = list[:maxMercSearchResults]
		}
		out := make([]SearchMercenaryResult, 0, len(list))
		for _, m := range list {
			var rank uint32 = defaultMercenaryRank
			if mp := s.mercProfiles[m.playerID]; mp != nil && mp.Rank >= 1 && mp.Rank <= defaultMercenaryRank {
				rank = uint32(mp.Rank)
			}
			// SearchMercenaryResult wire layout (func_018A3808 / func_0095E168):
			// F1=playerID, F2=pilotName, F3=onlineID, F4=secondaryID(unused PS3),
			// F5=mercRank(1=S..7=F), F6=acType0, F7=acType1, F8=statusFlag,
			// F9=registered DateTime, F10=NAT type(1..3).
			out = append(out, SearchMercenaryResult{
				F1:  m.playerID,
				F2:  nonNilBytes([]byte(m.pilotName)),
				F3:  nonNilBytes([]byte(m.onlineID)),
				F4:  []byte{},
				F5:  rank,
				F6:  m.acType0,
				F7:  m.acType1,
				F8:  0,
				F9:  dateTimeFrom(m.registered),
				F10: defaultMercenaryNAT,
			})
		}
		return marshalOK(SearchMercenaryResultList{F8: out}), false, true

	case 1115: // RequestSendMessageToMercenary (func_01749DCC: F1=caller, F2=callerTeam, F3[]={F1=recipientID, F2=msgKind})
		var q RequestSendMessageToMercenary
		if !decode(&q) {
			return rpcError(), false, true
		}
		sender := s.getOrCreatePlayer(ss.identity)
		if sender == nil || (q.F1 != 0 && q.F1 != sender.info.F1) {
			return rpcError(), false, true
		}
		if len(q.F3) == 0 || len(q.F3) > maxTeamMembers {
			return rpcError(), false, true
		}
		// Enforce per-(sender, target) cooldown to prevent inbox flood/eviction.
		if len(s.mercMsgCooldown) > 4096 {
			for k, ts := range s.mercMsgCooldown {
				if now.Sub(ts) >= mercMsgMinInterval {
					delete(s.mercMsgCooldown, k)
				}
			}
		}
		teamName := ""
		if sender.info.F3 != 0 {
			if tm, ok := s.teams[sender.info.F3]; ok {
				teamName = string(tm.F3)
			}
		}
		type undoEntry struct {
			targetID uint32
			prevProf *mercenaryProfile
			prevCD   time.Time
			hadCD    bool
		}
		seenTargets := make(map[uint32]bool, len(q.F3))
		undoes := make([]undoEntry, 0, len(q.F3))
		for _, item := range q.F3 {
			target := s.playersByID[item.F1]
			if target == nil || target.info.F1 == sender.info.F1 || seenTargets[target.info.F1] {
				return rpcError(), false, true
			}
			seenTargets[target.info.F1] = true
			mk := mercMsgKey{senderID: sender.info.F1, targetID: target.info.F1}
			if last, ok := s.mercMsgCooldown[mk]; ok && now.Sub(last) < mercMsgMinInterval {
				return rpcError(), false, true
			}
		}
		for _, item := range q.F3 {
			targetID := item.F1
			mk := mercMsgKey{senderID: sender.info.F1, targetID: targetID}
			prevCD, hadCD := s.mercMsgCooldown[mk]
			undoes = append(undoes, undoEntry{
				targetID: targetID,
				prevProf: cloneMercenaryProfile(s.mercProfiles[targetID]),
				prevCD:   prevCD,
				hadCD:    hadCD,
			})
			mp := s.ensureMercProfileLocked(targetID)
			kind := item.F2
			if kind == 0 {
				kind = 1
			}
			mp.Messages = append(mp.Messages, mercenaryMessage{
				SenderID:   sender.info.F1,
				Kind:       kind,
				SentUnix:   now.Unix(),
				SenderName: string(sender.info.F4),
				TeamName:   teamName,
				Body:       string(sender.info.F2),
			})
			if len(mp.Messages) > maxMercenaryMessages {
				mp.Messages = mp.Messages[len(mp.Messages)-maxMercenaryMessages:]
			}
			s.mercMsgCooldown[mk] = now
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			for _, u := range undoes {
				if u.prevProf != nil {
					s.mercProfiles[u.targetID] = u.prevProf
				} else {
					delete(s.mercProfiles, u.targetID)
				}
				mk := mercMsgKey{senderID: sender.info.F1, targetID: u.targetID}
				if u.hadCD {
					s.mercMsgCooldown[mk] = u.prevCD
				} else {
					delete(s.mercMsgCooldown, mk)
				}
			}
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1116: // RequestGetMercenaryMessageList
		var q RequestGetMercenaryMessageList
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil {
			return marshalOK(GetMercenaryMessageInfoList{}), false, true
		}
		mp := s.mercProfiles[p.info.F1]
		if mp == nil || len(mp.Messages) == 0 {
			return marshalOK(GetMercenaryMessageInfoList{}), false, true
		}
		out := make([]GetMercenaryMessageInfo, 0, len(mp.Messages))
		for _, m := range mp.Messages {
			out = append(out, GetMercenaryMessageInfo{
				F1: m.SenderID,
				F2: m.Kind,
				F3: dateTimeFrom(time.Unix(m.SentUnix, 0).UTC()),
				F4: nonNilBytes([]byte(m.SenderName)),
				F5: nonNilBytes([]byte(m.TeamName)),
				F6: nonNilBytes([]byte(m.Body)),
				F7: nonNilBytes([]byte(m.Extra)),
			})
		}
		return marshalOK(GetMercenaryMessageInfoList{F1: out}), false, true

	case 1108: // RequestGetMercenaryRank (func_0174B020: F1=callerPlayer, F2=world constant 13)
		var q RequestGetMercenaryRank
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false, true
		}
		rank := int32(defaultMercenaryRank)
		if mp := s.mercProfiles[p.info.F1]; mp != nil && mp.Rank >= 1 && mp.Rank <= defaultMercenaryRank {
			rank = mp.Rank
		}
		return marshalOK(MercenaryRankInfo{F1: rank}), false, true

	case 1121: // RequestGetMercenaryRankingInfoList
		var q RequestGetMercenaryRankingInfoList
		if !decode(&q) {
			return rpcError(), false, true
		}
		entries := s.buildMercenaryRankingsLocked()
		start := int(q.F2)
		if start < 0 || start >= len(entries) {
			return marshalOK(MercenaryRankingInfoList{}), false, true
		}
		count := int(q.F3)
		if count <= 0 || count > maxMercRankResults {
			count = maxMercRankResults
		}
		end := min(start+count, len(entries))
		return marshalOK(MercenaryRankingInfoList{F1: entries[start:end]}), false, true

	case 1122: // RequestGetSelfMercenaryRankingInfo
		var q RequestGetSelfMercenaryRankingInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false, true
		}
		mp := s.mercProfiles[p.info.F1]
		var rank int32 = defaultMercenaryRank
		var sorties uint32
		var comment []byte
		if mp != nil {
			if mp.Rank >= 1 && mp.Rank <= defaultMercenaryRank {
				rank = mp.Rank
			}
			sorties = mp.Sorties
			comment = []byte(mp.Comment)
		}
		return marshalOK(MercenaryRankingInfo{
			F1: p.info.F1,
			F2: nonNilBytes(p.info.F2),
			F3: nonNilBytes(p.info.F4),
			F4: rank,
			F6: sorties,
			F7: nonNilBytes(comment),
		}), false, true

	case 1161: // RequestGetUsableNpcMercenaryList -> UsableNpcMercenaryList (DLCAIParamset.bin 1..73)
		var q RequestGetUsableNpcMercenaryList
		if !decode(&q) {
			return rpcError(), false, true
		}
		var ids []uint32
		if s.shopCatalog != nil && len(s.shopCatalog.usableNPCMercs) > 0 {
			ids = append([]uint32(nil), s.shopCatalog.usableNPCMercs...)
		}
		return marshalOK(UsableNpcMercenaryList{F1: ids}), false, true
	}
	return nil, false, false
}

func (s *Server) buildMercenaryRankingsLocked() []MercenaryRankingInfo {
	out := make([]MercenaryRankingInfo, 0, len(s.mercProfiles))
	for pid, mp := range s.mercProfiles {
		p := s.playersByID[pid]
		if p == nil || mp == nil {
			continue
		}
		rank := mp.Rank
		if rank < 1 || rank > defaultMercenaryRank {
			rank = defaultMercenaryRank
		}
		out = append(out, MercenaryRankingInfo{
			F1: pid,
			F2: nonNilBytes(p.info.F2),
			F3: nonNilBytes(p.info.F4),
			F4: rank,
			F6: mp.Sorties,
			F7: nonNilBytes([]byte(mp.Comment)),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].F6 != out[j].F6 {
			return out[i].F6 > out[j].F6
		}
		// Lower wire rank value is higher rank (1=S .. 7=F).
		if out[i].F4 != out[j].F4 {
			return out[i].F4 < out[j].F4
		}
		return out[i].F1 < out[j].F1
	})
	return out
}
