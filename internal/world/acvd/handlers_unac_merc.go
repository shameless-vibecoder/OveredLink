// SPDX-License-Identifier: MIT
package acvd

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// --- AC Assembly Data ---

func (s *Server) handleRegisterACData(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	blob := firstFieldBytes(fields, 1)
	if len(blob) > maxBlobBytes {
		return nil, 1, 2
	}
	s.mu.Lock()
	s.queueWriteBlobLocked("acdata", fmt.Sprintf("%d.bin", gs.playerID), blob)
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleGetACData(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	if !ok || pid == 0 {
		pid = uint64(gs.playerID)
	}
	data, _ := s.readBlob("acdata", fmt.Sprintf("%d.bin", pid))
	var w worldcore.ProtoWriter
	w.Bytes(1, nonNilBytes(data))
	return []byte(w), 0, 0
}

// --- Emblems & UGC ---

func (s *Server) handleRegisterEmblem(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	data := firstFieldBytes(fields, 1)
	if len(data) == 0 {
		data = firstFieldBytes(fields, 2)
	}
	if len(data) == 0 || len(data) > maxBlobBytes {
		return nil, 1, 2
	}
	s.mu.Lock()
	ugcID := s.nextUGCID
	s.nextUGCID++
	s.ugcOwners[ugcID] = gs.playerID
	s.queueWriteBlobLocked("emblems", fmt.Sprintf("%d.bin", ugcID), data)
	s.markDirtyLocked()
	s.mu.Unlock()

	var w worldcore.ProtoWriter
	w.Varint(1, ugcID)
	return []byte(w), 0, 0
}

func (s *Server) handleGetPlayerEmblem(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	if !ok || pid == 0 {
		pid = uint64(gs.playerID)
	}
	s.mu.Lock()
	var ugcID uint64
	if p := s.playersByID[uint32(pid)]; p != nil {
		ugcID = p.EmblemUGC
	}
	s.mu.Unlock()

	var data []byte
	var valid bool
	if ugcID != 0 {
		data, valid = s.readBlob("emblems", fmt.Sprintf("%d.bin", ugcID))
	}
	// RequestGetPlayerEmblemResponse: [1:bytes(Data), 2:uint64(UGCID), 3:bool(Valid)]
	var w worldcore.ProtoWriter
	w.Bytes(1, nonNilBytes(data))
	w.Varint(2, ugcID)
	w.Bool(3, valid)
	return []byte(w), 0, 0
}

func (s *Server) handleGetTeamEmblem(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	tid, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	if tid == 0 {
		if p := s.playersByID[gs.playerID]; p != nil {
			tid = uint64(p.TeamID)
		}
	}
	var ugcID uint64
	if t, ok := s.teams[uint32(tid)]; ok {
		ugcID = t.EmblemUGC
	}
	s.mu.Unlock()

	var data []byte
	var valid bool
	if ugcID != 0 {
		if d, ok := s.readBlob("team_emblems", fmt.Sprintf("%d.bin", ugcID)); ok {
			data, valid = d, true
		} else if d, ok := s.readBlob("emblems", fmt.Sprintf("%d.bin", ugcID)); ok {
			data, valid = d, true
		}
	}
	// RequestGetTeamEmblemResponse: [1:bytes(Data), 2:uint64(UGCID), 3:bool(Valid)]
	var w worldcore.ProtoWriter
	w.Bytes(1, nonNilBytes(data))
	w.Varint(2, ugcID)
	w.Bool(3, valid)
	return []byte(w), 0, 0
}

func (s *Server) handleSetPlayerEmblemByUGCID(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	ugcID, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		p.EmblemUGC = ugcID
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleSetTeamEmblemByUGCID(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	ugcID, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil && p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			t.EmblemUGC = ugcID
			t.UpdatedUnix = time.Now().Unix()
			s.markDirtyLocked()
		}
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleCheckValidUGCID(payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	ugcID, _ := firstFieldVarint(fields, 1)
	s.mu.Lock()
	_, exists := s.ugcOwners[ugcID]
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bool(1, exists)
	return []byte(w), 0, 0
}

func (s *Server) handleCheckValidUGCIDList(payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	ids := allFieldVarints(fields, 1)
	if len(ids) > 128 {
		ids = ids[:128]
	}
	var w worldcore.ProtoWriter
	s.mu.Lock()
	for _, id := range ids {
		_, exists := s.ugcOwners[id]
		var rw worldcore.ProtoWriter
		rw.Varint(1, id)
		rw.Bool(2, exists)
		w.Bytes(1, []byte(rw))
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

// --- UNAC Cloud Slots ---

func (s *Server) handleGetOwnUnacList(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		for _, slot := range p.UnacSlots {
			w.Varint(1, uint64(slot))
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleUploadAiInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	slot, _ := firstFieldVarint(fields, 1)
	if slot > 32 {
		return nil, 1, 2
	}
	aiName := firstFieldBytes(fields, 2)
	emblemUGC, _ := firstFieldVarint(fields, 3)
	aiData := firstFieldBytes(fields, 4)
	if len(aiName) > maxNameBytes || len(aiData) > maxBlobBytes {
		return nil, 1, 2
	}
	// Persist packed RequestGetAiInfoResponse proto directly under unac/p<pid>_s<slot>.bin:
	//   1: uint32 slot, 2: string ai_name, 3: uint64 emblem_ugc_id, 4: bytes ai_data.
	var stored worldcore.ProtoWriter
	stored.Varint(1, slot)
	stored.Bytes(2, nonNilBytes(aiName))
	stored.Varint(3, emblemUGC)
	stored.Bytes(4, nonNilBytes(aiData))

	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		found := false
		for _, sID := range p.UnacSlots {
			if sID == uint32(slot) {
				found = true
				break
			}
		}
		if !found {
			p.UnacSlots = append(p.UnacSlots, uint32(slot))
			sort.Slice(p.UnacSlots, func(i, j int) bool { return p.UnacSlots[i] < p.UnacSlots[j] })
		}
	}
	s.queueWriteBlobLocked("unac", fmt.Sprintf("p%d_s%d.bin", gs.playerID, slot), []byte(stored))
	s.markDirtyLocked()
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleGetAiInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	if !ok || pid == 0 {
		pid = uint64(gs.playerID)
	}
	slot, _ := firstFieldVarint(fields, 2)
	if raw, found := s.readBlob("unac", fmt.Sprintf("p%d_s%d.bin", pid, slot)); found {
		return raw, 0, 0
	}
	var w worldcore.ProtoWriter
	w.Varint(1, slot)
	w.Bytes(2, []byte{})
	w.Varint(3, 0)
	w.Bytes(4, []byte{})
	return []byte(w), 0, 0
}

func (s *Server) handleGetAiEmblem(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	if !ok || pid == 0 {
		pid = uint64(gs.playerID)
	}
	slot, _ := firstFieldVarint(fields, 2)
	var ugcID uint64
	if raw, found := s.readBlob("unac", fmt.Sprintf("p%d_s%d.bin", pid, slot)); found {
		if sub, err := worldcore.ParseProto(raw); err == nil {
			ugcID, _ = firstFieldVarint(sub, 3)
		}
	}
	var data []byte
	var valid bool
	if ugcID != 0 {
		data, valid = s.readBlob("emblems", fmt.Sprintf("%d.bin", ugcID))
	}
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(EmblemInfo{UGCID: ugcID, Data: nonNilBytes(data), Valid: valid}))
	return []byte(w), 0, 0
}

func (s *Server) handleGetAiExtend(gs *gameSession) ([]byte, uint32, uint32) {
	data, _ := s.readBlob("unac", fmt.Sprintf("p%d_ext.bin", gs.playerID))
	var w worldcore.ProtoWriter
	w.Bytes(1, nonNilBytes(data))
	return []byte(w), 0, 0
}

func (s *Server) handleUpdateAiExtend(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	data := firstFieldBytes(fields, 2)
	if len(data) > maxBlobBytes {
		return nil, 1, 2
	}
	s.mu.Lock()
	s.queueWriteBlobLocked("unac", fmt.Sprintf("p%d_ext.bin", gs.playerID), data)
	s.mu.Unlock()
	return nil, 0, 0
}

// --- Mission Cloud Savedata ---

func (s *Server) handleUploadMissionSavedata(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	data := firstFieldBytes(fields, 1)
	if len(data) > maxBlobBytes {
		return nil, 1, 2
	}
	s.mu.Lock()
	s.queueWriteBlobLocked("missions", fmt.Sprintf("%d.bin", gs.playerID), data)
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleGetMissionSavedata(gs *gameSession) ([]byte, uint32, uint32) {
	data, _ := s.readBlob("missions", fmt.Sprintf("%d.bin", gs.playerID))
	var w worldcore.ProtoWriter
	w.Bytes(1, nonNilBytes(data))
	return []byte(w), 0, 0
}

// --- Mercenary Registry ---

func (s *Server) handleRegisterMercenary(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	fee, _ := firstFieldVarint(fields, 1)
	comment := cleanClientString(firstFieldBytes(fields, 3), maxCommentBytes)

	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		p.MercActive = true
		p.MercFee = uint32(fee)
		p.MercComment = comment
		p.MercRegUnix = time.Now().Unix()
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bool(1, true)
	return []byte(w), 0, 0
}

func (s *Server) handleUnregisterMercenary(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		p.MercActive = false
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleContinueMercenaryRegistration(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil && p.MercActive {
		p.MercRegUnix = time.Now().Unix()
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleSearchMercenary(payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	needle := strings.ToLower(cleanClientString(firstFieldBytes(fields, 1), maxNameBytes))

	var w worldcore.ProtoWriter
	s.mu.Lock()
	count := 0
	for _, p := range s.playersByID {
		if !p.MercActive {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(p.PilotName), needle) && !strings.Contains(strings.ToLower(p.OnlineID), needle) {
			continue
		}
		w.Bytes(1, marshalPB(MercenarySearchResultInfo{
			PlayerID:   p.PlayerID,
			OnlineID:   nonNilStringBytes(p.OnlineID),
			PilotName:  nonNilStringBytes(p.PilotName),
			Comment:    nonNilStringBytes(p.MercComment),
			Fee:        p.MercFee,
			Rank:       p.PlayerRank,
			Wins:       p.MercWins,
			Matches:    p.MercMatches,
			Registered: DateTimeFromTime(time.Unix(p.MercRegUnix, 0).UTC()),
			RegionID:   p.RegionID,
		}))
		count++
		if count >= 50 {
			break
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetMercenaryData(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	pid, ok := firstFieldVarint(fields, 1)
	if !ok || pid == 0 {
		pid = uint64(gs.playerID)
	}
	data, _ := s.readBlob("acdata", fmt.Sprintf("%d.bin", pid))
	var w worldcore.ProtoWriter
	w.Bytes(1, nonNilBytes(data))
	return []byte(w), 0, 0
}

func (s *Server) handleGetMercenaryRank(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	rank := uint32(1)
	if p := s.playersByID[gs.playerID]; p != nil && p.PlayerRank > 0 {
		rank = p.PlayerRank
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(rank))
	return []byte(w), 0, 0
}

func (s *Server) handleGetMercenaryRanking() ([]byte, uint32, uint32) {
	s.mu.Lock()
	var mercs []*PlayerRecord
	for _, p := range s.playersByID {
		if p.MercWins > 0 || p.MercActive {
			mercs = append(mercs, p)
		}
	}
	sort.Slice(mercs, func(i, j int) bool { return mercs[i].MercWins > mercs[j].MercWins })
	if len(mercs) > 50 {
		mercs = mercs[:50]
	}
	var w worldcore.ProtoWriter
	for i, p := range mercs {
		var mw worldcore.ProtoWriter
		mw.Varint(1, uint64(p.PlayerID))
		mw.String(2, p.OnlineID)
		mw.String(4, p.PilotName)
		mw.Int32(5, int32(i+1))
		mw.Varint(6, uint64(p.MercWins))
		w.Bytes(1, []byte(mw))
	}
	w.Varint(2, uint64(len(mercs)))
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetMercenarySelfRanking(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var mw worldcore.ProtoWriter
	if p := s.playersByID[gs.playerID]; p != nil {
		rank := int32(1)
		for _, other := range s.playersByID {
			if other.PlayerID == p.PlayerID {
				continue
			}
			if other.MercWins > p.MercWins || (other.MercWins == p.MercWins && other.PlayerID < p.PlayerID) {
				rank++
			}
		}
		mw.Varint(1, uint64(p.PlayerID))
		mw.Bytes(2, nonNilStringBytes(p.OnlineID))
		mw.Bytes(4, nonNilStringBytes(p.PilotName))
		mw.Int32(5, rank)
		mw.Varint(6, uint64(p.MercWins))
	} else {
		mw.Varint(1, 0)
		mw.Bytes(2, []byte{})
		mw.Bytes(4, []byte{})
		mw.Int32(5, 1)
		mw.Varint(6, 0)
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, []byte(mw))
	return []byte(w), 0, 0
}

func (s *Server) handleGetMercenaryRankingInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var wins uint32
	rank := int32(1)
	if p := s.playersByID[gs.playerID]; p != nil {
		wins = p.MercWins
		for _, other := range s.playersByID {
			if other.PlayerID == p.PlayerID {
				continue
			}
			if other.MercWins > p.MercWins || (other.MercWins == p.MercWins && other.PlayerID < p.PlayerID) {
				rank++
			}
		}
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(wins))
	w.Bytes(2, marshalPB(RankingBasicInfo{Rank: uint32(rank), Score: wins}))
	return []byte(w), 0, 0
}

// --- World Top Screenshots ---

func (s *Server) handleRegisterPlayerScreenShot(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	img := firstFieldBytes(fields, 1)
	if len(img) == 0 || len(img) > maxBlobBytes {
		return nil, 1, 2
	}
	s.mu.Lock()
	s.queueWriteBlobLocked("screenshots", fmt.Sprintf("p%d.jpg", gs.playerID), img)
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleApplyWorldTopScreenShot(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	img := firstFieldBytes(fields, 5)
	if len(img) > maxBlobBytes {
		return nil, 1, 2
	}
	s.mu.Lock()
	if len(img) > 0 {
		s.queueWriteBlobLocked("screenshots", fmt.Sprintf("top_%d.jpg", gs.playerID), img)
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleGetWorldTopSS(payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	id, _ := firstFieldVarint(fields, 1)
	img, _ := s.readBlob("screenshots", fmt.Sprintf("top_%d.jpg", id))
	var w worldcore.ProtoWriter
	w.Varint(1, id)
	w.Bytes(2, []byte{})
	w.Bytes(3, []byte{})
	w.Varint(4, 0)
	w.Varint(5, 0)
	w.Bytes(6, nonNilBytes(img))
	w.Bytes(7, []byte{})
	return []byte(w), 0, 0
}

func (s *Server) handleGetWorldTopSSThumbnailList() ([]byte, uint32, uint32) {
	return nil, 0, 0
}
