// SPDX-License-Identifier: MIT
package acvd

import (
	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

const (
	maxOwnedParts    = 2048
	maxOwnedKeyItems = 512
)

func (s *Server) handleSyncMoney(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	s.mu.Lock()
	p := s.playersByID[gs.playerID]
	var money uint64
	if p != nil {
		// Accept initial client save sync or higher offline earned balance cleanly (clamped to maxPlayerMoney).
		var reqMoney uint64
		for _, fn := range []int{1, 2, 4} {
			if v, ok := firstFieldVarint(fields, fn); ok && v > reqMoney {
				reqMoney = v
			}
		}
		if reqMoney > maxPlayerMoney {
			reqMoney = maxPlayerMoney
		}
		if !p.MoneySynced && reqMoney > 0 {
			p.Money = reqMoney
			p.MoneySynced = true
			s.markDirtyLocked()
		} else if reqMoney > p.Money && reqMoney-p.Money <= 50_000_000 {
			p.Money = reqMoney
			s.markDirtyLocked()
		}
		money = p.Money
	}
	s.mu.Unlock()

	var w worldcore.ProtoWriter
	w.Varint(1, money)
	return []byte(w), 0, 0
}

func (s *Server) handleGetPartsInventorySize(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	capSize := defaultInventoryCapacity
	if p := s.playersByID[gs.playerID]; p != nil && p.InventoryCap > 0 {
		capSize = p.InventoryCap
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(capSize))
	return []byte(w), 0, 0
}

func (s *Server) handleGetMyItemSimpleInfoList(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		for _, it := range p.OwnedParts {
			w.Bytes(1, marshalPB(ACVSmallItemInfo{
				ItemID:   it.ItemID,
				Category: it.Category,
				PartID:   it.PartID,
				TuneType: it.TuneType,
				Flag:     false,
				Count:    it.Count,
			}))
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetPlayerKeyItemList(gs *gameSession) ([]byte, uint32, uint32) {
	var w worldcore.ProtoWriter
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		for _, ki := range p.OwnedKeyItems {
			w.Bytes(1, marshalPB(KeyItem{
				Category: ki.Category,
				KeyID:    ki.KeyID,
				Serial:   ki.Serial,
			}))
		}
	}
	s.mu.Unlock()
	return []byte(w), 0, 0
}

func (s *Server) handleGetGarageCustomInfo(gs *gameSession) ([]byte, uint32, uint32) {
	s.mu.Lock()
	var info GarageCustomInfo
	if p := s.playersByID[gs.playerID]; p != nil {
		info.PropsMask = p.GaragePropsMask
		info.ThemeID = p.GarageThemeID
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	w.Bytes(1, marshalPB(info))
	return []byte(w), 0, 0
}

func (s *Server) handleRegisterGarageCustomInfo(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	raw := firstFieldBytes(fields, 1)
	if len(raw) == 0 {
		raw = payload
	}
	var info GarageCustomInfo
	if err := worldcore.UnmarshalProto(raw, &info); err != nil {
		return nil, 1, 1
	}
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		p.GaragePropsMask = info.PropsMask
		p.GarageThemeID = info.ThemeID
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	return nil, 0, 0
}

func (s *Server) handleGetGarageLineupInfo() ([]byte, uint32, uint32) {
	// Unlock standard garage themes/props (IDs 1..16).
	var w worldcore.ProtoWriter
	for i := uint64(1); i <= 16; i++ {
		w.Varint(1, i)
		w.Varint(2, i)
	}
	return []byte(w), 0, 0
}

func (s *Server) handleBuyPlayerShopForParts(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	category, _ := firstFieldVarint(fields, 2)
	partID, _ := firstFieldVarint(fields, 3)
	tuneType, _ := firstFieldVarint(fields, 4)
	price, _ := firstFieldVarint(fields, 5)
	count, _ := firstFieldVarint(fields, 7)
	if count == 0 {
		count = 1
	}
	if price > maxPlayerMoney {
		return nil, 1, 2
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil {
		return nil, 1, 1
	}
	if len(p.OwnedParts) >= maxOwnedParts {
		return nil, 1, 3
	}
	if price <= p.Money {
		p.Money -= price
	}
	itemID := s.nextItemID
	s.nextItemID++
	p.OwnedParts = append(p.OwnedParts, OwnedPartRecord{
		ItemID:   itemID,
		Category: uint32(category),
		PartID:   uint32(partID),
		TuneType: int32(tuneType),
		Count:    uint32(count),
	})
	s.markDirtyLocked()

	var w worldcore.ProtoWriter
	w.Varint(1, itemID)
	return []byte(w), 0, 0
}

func (s *Server) handleSellPartsItem(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	itemID, _ := firstFieldVarint(fields, 1)

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil {
		return nil, 1, 1
	}
	kept := p.OwnedParts[:0]
	for _, it := range p.OwnedParts {
		if it.ItemID != itemID {
			kept = append(kept, it)
		}
	}
	p.OwnedParts = kept
	s.markDirtyLocked()

	var w worldcore.ProtoWriter
	w.Varint(1, p.Money)
	return []byte(w), 0, 0
}

func (s *Server) handleBuyPlayerShopKeyItem(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	cat, _ := firstFieldVarint(fields, 1)
	keyID, _ := firstFieldVarint(fields, 2)
	price, _ := firstFieldVarint(fields, 4)

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil || len(p.OwnedKeyItems) >= maxOwnedKeyItems {
		return nil, 1, 1
	}
	if price <= p.Money {
		p.Money -= price
	}
	ser := s.nextKeySer
	s.nextKeySer++
	p.OwnedKeyItems = append(p.OwnedKeyItems, KeyItemRecord{
		Category: uint32(cat),
		KeyID:    uint32(keyID),
		Serial:   ser,
	})
	s.markDirtyLocked()
	return nil, 0, 0
}

func (s *Server) handleSynchronizeDLCPartsLineup(payload []byte) ([]byte, uint32, uint32) {
	// Acknowledge all client-installed DLC entries as valid/enabled.
	fields, _ := worldcore.ParseProto(payload)
	var w worldcore.ProtoWriter
	for _, f := range fields {
		if f.Number == 1 && f.Wire == 2 {
			sub, err := worldcore.ParseProto(f.Bytes)
			if err != nil {
				continue
			}
			dlcID, _ := firstFieldVarint(sub, 1)
			cat, _ := firstFieldVarint(sub, 2)
			var dw worldcore.ProtoWriter
			dw.Varint(1, dlcID)
			dw.Varint(2, cat)
			dw.Varint(3, 1) // enabled
			dw.Varint(4, 0)
			dw.Varint(5, 0)
			w.Bytes(1, []byte(dw))
		}
	}
	return []byte(w), 0, 0
}

func (s *Server) handleSyncOfflineData(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, _ := worldcore.ParseProto(payload)
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		if money, ok := firstFieldVarint(fields, 2); ok && money <= maxPlayerMoney && money > p.Money && !p.MoneySynced {
			p.Money = money
			p.MoneySynced = true
		}
		for _, f := range fields {
			if f.Number == 1 && f.Wire == 2 && len(p.OwnedParts) < maxOwnedParts {
				sub, err := worldcore.ParseProto(f.Bytes)
				if err != nil {
					continue
				}
				cat, _ := firstFieldVarint(sub, 1)
				partID, _ := firstFieldVarint(sub, 2)
				if partID == 0 {
					continue
				}
				dup := false
				for _, ex := range p.OwnedParts {
					if ex.Category == uint32(cat) && ex.PartID == uint32(partID) {
						dup = true
						break
					}
				}
				if !dup {
					itemID := s.nextItemID
					s.nextItemID++
					p.OwnedParts = append(p.OwnedParts, OwnedPartRecord{
						ItemID:   itemID,
						Category: uint32(cat),
						PartID:   uint32(partID),
						Count:    1,
					})
				}
			}
		}
		s.markDirtyLocked()
	}
	s.mu.Unlock()
	var w worldcore.ProtoWriter
	// Field 1 is is_parts_over_capacity (true triggers the "parts exceed workshop capacity"
	// deletion caution dialog in BLUS31194).
	w.Bool(1, false)
	return []byte(w), 0, 0
}

func (s *Server) handleTradeMoney(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	targetID, _ := firstFieldVarint(fields, 1)
	amount, _ := firstFieldVarint(fields, 2)
	if amount == 0 || amount > 10_000_000 {
		return nil, 1, 2
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.playersByID[gs.playerID]
	dst := s.playersByID[uint32(targetID)]
	if src == nil || dst == nil || src.PlayerID == dst.PlayerID || src.Money < amount {
		return nil, 1, 3
	}
	src.Money -= amount
	if dst.Money+amount > maxPlayerMoney {
		dst.Money = maxPlayerMoney
	} else {
		dst.Money += amount
	}
	s.markDirtyLocked()
	return nil, 0, 0
}
