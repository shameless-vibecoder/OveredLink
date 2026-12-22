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
				Serial:   ki.Serial,
				Category: ki.Category,
				KeyID:    ki.KeyID,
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
	// RequestGetGarageLineupInfoResponse (BLUS31194 0x018972F0) has 2 required scalar uint32 fields.
	var w worldcore.ProtoWriter
	w.Varint(1, 16)
	w.Varint(2, 16)
	return []byte(w), 0, 0
}

func (s *Server) handleGetPlayerShopLineupForParts(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	if s.shopCatalog == nil {
		return nil, 0, 0
	}
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	// RequestGetPlayerShopLineupForParts (0x018A3908):
	// F2 = repeated uint32 category filter, F3 = offset, F4 = limit.
	var cats []uint32
	seenCat := make(map[uint32]bool)
	for _, f := range fields {
		if f.Number == 2 && f.Wire == 0 {
			c := uint32(f.Value)
			if !seenCat[c] {
				seenCat[c] = true
				cats = append(cats, c)
			}
		}
	}
	offset, _ := firstFieldVarint(fields, 3)
	limit, _ := firstFieldVarint(fields, 4)
	if limit == 0 || limit > maxACVDShopPageLimit {
		limit = maxACVDShopPageLimit
	}

	var matched []*ShopPartEntry
	if len(cats) == 0 {
		matched = make([]*ShopPartEntry, 0, len(s.shopCatalog.Parts))
		for i := range s.shopCatalog.Parts {
			e := &s.shopCatalog.Parts[i]
			if e.LineupID != 0 && e.PartsID != 0 {
				matched = append(matched, e)
			}
		}
	} else {
		for _, c := range cats {
			matched = append(matched, s.shopCatalog.partsByCat[c]...)
		}
	}

	var w worldcore.ProtoWriter
	if int(offset) < len(matched) {
		end := int(offset) + int(limit)
		if end > len(matched) {
			end = len(matched)
		}
		for _, e := range matched[offset:end] {
			w.Bytes(1, marshalPB(PlayerShopLineupForParts{
				ShopID:   e.ShopID,
				LineupID: e.LineupID,
				Category: e.Category,
				PartID:   e.PartsID,
				Price:    e.Price,
			}))
		}
	}
	return []byte(w), 0, 0
}

func (s *Server) handleGetPlayerShopLineupForKeyItem(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	if s.shopCatalog == nil {
		return nil, 0, 0
	}
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	// RequestGetPlayerShopLineupForKeyItem (0x018A5338):
	// F2 = repeated uint32 prefixed category_id, F3 = offset, F4 = limit.
	var cats []uint32
	seenCat := make(map[uint32]bool)
	for _, f := range fields {
		if f.Number == 2 && f.Wire == 0 {
			c := uint32(f.Value)
			if !seenCat[c] {
				seenCat[c] = true
				cats = append(cats, c)
			}
		}
	}
	offset, _ := firstFieldVarint(fields, 3)
	limit, _ := firstFieldVarint(fields, 4)
	if limit == 0 || limit > maxACVDShopPageLimit {
		limit = maxACVDShopPageLimit
	}

	// Build owned set so already-purchased key items are excluded cleanly.
	owned := make(map[[2]uint32]bool)
	s.mu.Lock()
	if p := s.playersByID[gs.playerID]; p != nil {
		for _, ki := range p.OwnedKeyItems {
			owned[[2]uint32{ki.Category, ki.KeyID}] = true
		}
	}
	s.mu.Unlock()

	var matched []*ShopKeyItemEntry
	if len(cats) == 0 {
		for i := range s.shopCatalog.KeyItems {
			e := &s.shopCatalog.KeyItems[i]
			if !owned[[2]uint32{e.CategoryID, e.ParamRowID}] {
				matched = append(matched, e)
			}
		}
	} else {
		for _, c := range cats {
			for _, e := range s.shopCatalog.keyItemsByCat[c] {
				if !owned[[2]uint32{e.CategoryID, e.ParamRowID}] {
					matched = append(matched, e)
				}
			}
		}
	}

	var w worldcore.ProtoWriter
	if int(offset) < len(matched) {
		end := int(offset) + int(limit)
		if end > len(matched) {
			end = len(matched)
		}
		for _, e := range matched[offset:end] {
			w.Bytes(1, marshalPB(PlayerShopLineupForKeyItem{
				ShopKey1:   e.ShopKey1,
				CategoryID: e.CategoryID,
				ShopKey2:   e.ShopKey2,
				ParamRowID: e.ParamRowID,
				Price:      e.Price,
			}))
		}
	}
	return []byte(w), 0, 0
}

func (s *Server) handleBuyPlayerShopForParts(gs *gameSession, payload []byte) ([]byte, uint32, uint32) {
	fields, err := worldcore.ParseProto(payload)
	if err != nil {
		return nil, 1, 1
	}
	// RequestBuyPlayerShopForParts (BLUS31194 0x018C4948):
	// F2 = shopID, F3 = lineupID, F4 = category, F5 = price, F7 = tuneType.
	shopID, _ := firstFieldVarint(fields, 2)
	lineupID, _ := firstFieldVarint(fields, 3)
	reqCat, _ := firstFieldVarint(fields, 4)
	price, _ := firstFieldVarint(fields, 5)
	tuneType, _ := firstFieldVarint(fields, 7)

	category := uint32(reqCat)
	partID := uint32(lineupID)
	if s.shopCatalog != nil {
		if e := s.shopCatalog.partByLineup[shopPartKey{shopID: uint32(shopID), lineupID: uint32(lineupID)}]; e != nil {
			category = e.Category
			partID = e.PartsID
			price = uint64(e.Price)
		}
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
	if p.Money < price {
		return nil, 1, 4
	}
	p.Money -= price
	itemID := s.nextItemID
	s.nextItemID++
	p.OwnedParts = append(p.OwnedParts, OwnedPartRecord{
		ItemID:   itemID,
		Category: category,
		PartID:   partID,
		TuneType: int32(tuneType),
		Count:    1,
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
	var sold *OwnedPartRecord
	for _, it := range p.OwnedParts {
		if it.ItemID == itemID && sold == nil {
			cp := it
			sold = &cp
			continue
		}
		kept = append(kept, it)
	}
	p.OwnedParts = kept
	if sold != nil && s.shopCatalog != nil {
		if e := s.shopCatalog.partByCatID[partCatID{cat: sold.Category, partsID: sold.PartID}]; e != nil && e.Price > 0 {
			refund := uint64(e.Price) / 2
			if p.Money+refund <= maxPlayerMoney {
				p.Money += refund
			} else {
				p.Money = maxPlayerMoney
			}
		}
	}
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
	// RequestBuyPlayerShopKeyItem (BLUS31194 0x018B5010):
	// F2 = shopKey1, F3 = shopKey2, F4 = price.
	key1, _ := firstFieldVarint(fields, 2)
	key2, _ := firstFieldVarint(fields, 3)
	price, _ := firstFieldVarint(fields, 4)

	cat := uint32(key1)
	paramRowID := uint32(key2)
	if s.shopCatalog != nil {
		if e := s.shopCatalog.keyItemByKey[shopKeyItemKey{key1: uint32(key1), key2: uint32(key2)}]; e != nil {
			cat = e.CategoryID
			paramRowID = e.ParamRowID
			price = uint64(e.Price)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.playersByID[gs.playerID]
	if p == nil || len(p.OwnedKeyItems) >= maxOwnedKeyItems {
		return nil, 1, 1
	}
	for _, ex := range p.OwnedKeyItems {
		if ex.Category == cat && ex.KeyID == paramRowID {
			return nil, 0, 0
		}
	}
	if p.Money < price {
		return nil, 1, 4
	}
	p.Money -= price
	ser := s.nextKeySer
	s.nextKeySer++
	p.OwnedKeyItems = append(p.OwnedKeyItems, KeyItemRecord{
		Category: cat,
		KeyID:    paramRowID,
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
	// RequestTradeMoney (BLUS31194 0x018A52B8): F1 = target playerID, F3 = amount.
	targetID, _ := firstFieldVarint(fields, 1)
	amount, ok := firstFieldVarint(fields, 3)
	if !ok {
		amount, _ = firstFieldVarint(fields, 2)
	}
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
