// SPDX-License-Identifier: MIT
package world

import (
	"encoding/base64"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	minServerItemID        uint64 = 10000 // ACV PartKey::IsServerItem (func_0044330C): itemID > 0x270F
	maxCustomPartNameBytes int    = 63    // ACV UTF-16 buffer holds 31 chars
	maxJunkPoolEntries     int    = 64    // bounded global pool of player-sold Arm Units
	maxBatchDataQuery      int    = 64    // defensive cap on 1029 / 1154 / 1155 batch requests
	maxSyncPartsBatch      int    = 1024  // ACV chunks 1144 F2/F3 at 128/RPC; generous headroom
	maxSyncKeyItemsBatch   int    = 8192  // ACV sends all offline decals/themes unchunked in one 1144 RPC
	maxShopPageLimit       uint32 = 1024
	maxInventoryPageLimit  uint64 = 2048

	// Binary-verified RPC 1118 Team Trade Parts error codes (Job_1118+0x3c @ 0x01006EB0).
	rpcErrTradeInventoryFull uint32 = 37 // UI msg 33134: recipient inventory full
	rpcErrTradeCannotReceive uint32 = 38 // UI msg 33135: recipient cannot receive/duplicate
)

// OwnedPart represents one server-tracked part instance in a pilot's inventory.
// ItemID is always >= 10000 so ACV's PartKey::IsServerItem accepts it.
// Category is the server/param category (0..6, 10..13); SlotCategory is the
// normalized ACV client slot category (0x00..0x0E, e.g. 0x0A=R Arm, 0x0B=L Arm,
// 0x09=Recon, 0x0C=Overed, 0x0E=Shoulder) returned verbatim by RPC 1033.F4.
type OwnedPart struct {
	ItemID       uint64 `json:"item_id"`
	Category     uint32 `json:"category"`
	SlotCategory uint32 `json:"slot_category,omitempty"`
	PartsID      uint32 `json:"parts_id"`
	Price        uint32 `json:"price"`
	IsCustom     bool   `json:"is_custom,omitempty"`
	CustomName   string `json:"custom_name,omitempty"`
	GrowType     int32  `json:"grow_type,omitempty"`
	CurGrow      uint32 `json:"cur_grow,omitempty"`
	MaxGrow      uint32 `json:"max_grow,omitempty"`
	CreatorPSN   string `json:"creator_psn,omitempty"`
	CreatorName  string `json:"creator_name,omitempty"`
	RawParamB64  string `json:"raw_param_b64,omitempty"`
}

func (it OwnedPart) clientSlotCategory() uint32 {
	if it.SlotCategory != 0 {
		return normalizeClientSlotCategory(it.SlotCategory, it.Category)
	}
	return defaultClientSlotCategory(it.Category)
}

// JunkListing represents a player-sold Arm Unit available in the Used/Junk Shop
// ("Buy New Parts" / "Popular Parts", RPC 1126/1127/1155/1078).
type JunkListing struct {
	LineupID   uint32    `json:"lineup_id"`
	ListedUnix int64     `json:"listed_unix"`
	Part       OwnedPart `json:"part"`
}

// OwnedKeyItem represents an unlocked Emblem/Decal (0x20000|cat) or Workshop
// Theme/Prop (0x30000|cat) KeyItem owned by a pilot.
type OwnedKeyItem struct {
	Serial uint64 `json:"serial"`
	KeyID  uint32 `json:"key_id"` // includes prefix (0x20000|cat or 0x30000|cat)
	Value  uint32 `json:"value"`  // param row ID
}

func (p *player) effectiveBonusSlots() uint32 {
	if p == nil || p.bonusInventorySlots < defaultBonusInventorySlots {
		return defaultBonusInventorySlots
	}
	return p.bonusInventorySlots
}

func (p *player) maxInventorySlots() int {
	return int(approxBasePartsSlots + p.effectiveBonusSlots())
}

func (p *player) hasKeyItem(keyID, val uint32) bool {
	for _, k := range p.keyItems {
		if k.KeyID == keyID && k.Value == val {
			return true
		}
	}
	return false
}

func (p *player) hasPartCatID(cat, partsID uint32) bool {
	for _, it := range p.items {
		if it.Category == cat && it.PartsID == partsID {
			return true
		}
	}
	return false
}

func cloneOwnedParts(in []OwnedPart) []OwnedPart {
	if len(in) == 0 {
		return nil
	}
	out := make([]OwnedPart, len(in))
	copy(out, in)
	return out
}

func cloneOwnedKeyItems(in []OwnedKeyItem) []OwnedKeyItem {
	if len(in) == 0 {
		return nil
	}
	out := make([]OwnedKeyItem, len(in))
	copy(out, in)
	return out
}

func cloneJunkPool(in []JunkListing) []JunkListing {
	if len(in) == 0 {
		return nil
	}
	out := make([]JunkListing, len(in))
	copy(out, in)
	return out
}

// sanitizeUTF8Bytes enforces valid UTF-8 and byte length cap without slicing
// mid-rune (ACV's func_01865000 fails decoding on invalid UTF-8 in F9/F16).
func sanitizeUTF8Bytes(b []byte, maxBytes int) []byte {
	if len(b) == 0 {
		return []byte{}
	}
	s := strings.ToValidUTF8(string(b), "")
	// Strip NUL bytes which would truncate C strings on client.
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) <= maxBytes {
		return []byte(s)
	}
	// Truncate cleanly on a UTF-8 rune boundary.
	out := make([]byte, 0, maxBytes)
	for _, r := range s {
		rl := utf8.RuneLen(r)
		if rl < 0 || len(out)+rl > maxBytes {
			break
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

func (s *Server) allocItemIDLocked() uint64 {
	if s.nextItemID < minServerItemID-1 {
		s.nextItemID = minServerItemID - 1
	}
	s.nextItemID++
	return s.nextItemID
}

func (s *Server) allocKeyItemSerialLocked() uint64 {
	s.nextKeyItemSerial++
	return s.nextKeyItemSerial
}

func (s *Server) allocJunkLineupIDLocked() uint32 {
	s.nextJunkLineupID++
	if s.nextJunkLineupID == 0 {
		s.nextJunkLineupID = 1
	}
	return s.nextJunkLineupID
}

func (s *Server) lookupCatalogPartLocked(cat, partsID uint32) (*ShopPartEntry, []byte) {
	if s.shopCatalog == nil {
		return nil, nil
	}
	ck := partCatID{cat: cat, partsID: partsID}
	e := s.shopCatalog.partByCatID[ck]
	if e == nil {
		return nil, nil
	}
	if raw := s.shopCatalog.rawParamsByCatID[ck]; len(raw) > 0 {
		return e, raw
	}
	raw := s.shopCatalog.rawParams[shopPartKey{shopID: e.ShopID, lineupID: e.LineupID}]
	return e, raw
}

func (s *Server) buildWeaponExtrasLocked(cat uint32, raw []byte) (*BulletItem, uint32, *ExplodeData) {
	if s.shopCatalog == nil || len(raw) == 0 {
		return nil, 0, nil
	}
	bulID, expID := weaponBulletAndExplodeIDs(cat, raw)
	var bul *BulletItem
	var bulType uint32
	if bulID > 0 {
		if braw := s.shopCatalog.bulletsByID[bulID]; len(braw) > 0 {
			bul, bulType = buildBulletItem(braw)
		}
	}
	var exp *ExplodeData
	if expID > 0 {
		if eraw := s.shopCatalog.explodesByID[expID]; len(eraw) > 0 {
			exp = buildExplodeData(eraw)
		}
	}
	return bul, bulType, exp
}

func (s *Server) buildShopLineupDataLocked(e *ShopPartEntry) PlayerShopForPartsLineupData {
	raw := s.shopCatalog.rawParams[shopPartKey{shopID: e.ShopID, lineupID: e.LineupID}]
	bul, bulType, exp := s.buildWeaponExtrasLocked(e.Category, raw)
	return PlayerShopForPartsLineupData{
		F2:  e.Category,
		F3:  e.PartsID,
		F4:  false,
		F5:  buildPartsItem(e.Category, e.PartsID, e.ModelID, e.Price, e.Weight, e.ENDrain, raw),
		F6:  bul,
		F7:  exp,
		F10: bulType,
		F11: 0,
	}
}

func (s *Server) buildPartsItemForCatalogEntryLocked(e *ShopPartEntry) *PartsItem {
	raw := s.shopCatalog.rawParams[shopPartKey{shopID: e.ShopID, lineupID: e.LineupID}]
	return buildPartsItem(e.Category, e.PartsID, e.ModelID, e.Price, e.Weight, e.ENDrain, raw)
}

func (s *Server) resolveOwnedPartParamsLocked(it OwnedPart) (raw []byte, modelID, price, weight, enDrain uint32) {
	price = it.Price
	if it.RawParamB64 != "" {
		if dec, err := base64.StdEncoding.DecodeString(it.RawParamB64); err == nil && len(dec) == expectedPartRecordSize(it.Category) {
			raw = dec
		}
	}
	if len(raw) == 0 {
		if ce, craw := s.lookupCatalogPartLocked(it.Category, it.PartsID); ce != nil {
			raw = craw
			modelID = ce.ModelID
			weight = ce.Weight
			enDrain = ce.ENDrain
			if price == 0 {
				price = ce.Price
			}
		}
	}
	if modelID == 0 {
		modelID = it.PartsID
	}
	return raw, modelID, price, weight, enDrain
}

func (s *Server) buildPartsItemForOwnedLocked(it OwnedPart) *PartsItem {
	raw, modelID, price, weight, enDrain := s.resolveOwnedPartParamsLocked(it)
	return buildPartsItem(it.Category, it.PartsID, modelID, price, weight, enDrain, raw)
}

func (s *Server) buildACVItemDataLocked(it OwnedPart) ACVItemData {
	itemID := it.ItemID
	if itemID < minServerItemID {
		itemID = minServerItemID
	}
	var customName []byte
	if it.CustomName != "" {
		customName = sanitizeUTF8Bytes([]byte(it.CustomName), maxCustomPartNameBytes)
	}
	creatorPSN := nonNilBytes(sanitizeUTF8Bytes([]byte(it.CreatorPSN), maxPlayerFieldBytes))
	creatorName := nonNilBytes(sanitizeUTF8Bytes([]byte(it.CreatorName), maxPlayerFieldBytes))
	raw, modelID, price, weight, enDrain := s.resolveOwnedPartParamsLocked(it)
	bul, bulType, exp := s.buildWeaponExtrasLocked(it.Category, raw)
	return ACVItemData{
		F1:  itemID,
		F2:  it.Category,
		F3:  it.PartsID,
		F4:  it.IsCustom,
		F5:  buildPartsItem(it.Category, it.PartsID, modelID, price, weight, enDrain, raw),
		F6:  bul,
		F7:  exp,
		F9:  customName,
		F10: bulType,
		F11: 0,
		F12: it.GrowType,
		F13: 0,
		F14: 0,
		F15: creatorPSN,
		F16: creatorName,
		F17: []byte{},
		F18: it.CurGrow,
		F19: it.MaxGrow,
		F20: []byte{},
	}
}

func (s *Server) playerTeamLevelLocked(p *player) uint32 {
	if p == nil || p.info.F3 == 0 {
		return 0
	}
	if tm, ok := s.teams[p.info.F3]; ok {
		return tm.F22
	}
	return 0
}

func (s *Server) dispatchShop(ss *session, r RPC) ([]byte, bool, bool) {
	decode := func(m any) bool { return UnmarshalProto(r.Body, m) == nil }
	switch r.ID {
	case 1027: // RequestGetMyItemIDList -> ItemIDList
		var q RequestGetMyItemIDList
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return marshalOK(ItemIDList{}), false, true
		}
		limit := q.F2
		if limit == 0 || limit > maxInventoryPageLimit {
			limit = maxInventoryPageLimit
		}
		offset := q.F3
		var ids []uint64
		if offset < uint64(len(p.items)) {
			end := offset + limit
			if end > uint64(len(p.items)) {
				end = uint64(len(p.items))
			}
			ids = make([]uint64, 0, end-offset)
			for i := offset; i < end; i++ {
				ids = append(ids, p.items[i].ItemID)
			}
		}
		return marshalOK(ItemIDList{F1: ids}), false, true

	case 1033: // RequestGetMyItemIDList -> SmallItemInfoList
		var q RequestGetMyItemIDList
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return marshalOK(SmallItemInfoList{}), false, true
		}
		limit := q.F2
		if limit == 0 || limit > maxInventoryPageLimit {
			limit = maxInventoryPageLimit
		}
		offset := q.F3
		var out []ACVSmallItemInfo
		if offset < uint64(len(p.items)) {
			end := offset + limit
			if end > uint64(len(p.items)) {
				end = uint64(len(p.items))
			}
			out = make([]ACVSmallItemInfo, 0, end-offset)
			for i := offset; i < end; i++ {
				it := p.items[i]
				out = append(out, ACVSmallItemInfo{
					F1: it.ItemID,
					F2: 0,
					F3: it.PartsID,
					// BLUS30516 func_00400188 / func_00FF03C4 pass F4 raw into
					// func_00444748 as a client slot category (0x00..0x0E) without
					// translating from server category (0..13).
					F4: int32(it.clientSlotCategory()),
					// F5=true forces the item into the single-instance Normal table
					// (bit 0x40 in GPROG, skipping RPC 1029 custom/growth detail fetch).
					// Always send false so func_003FFD68 routes growable/custom parts
					// to the multi-instance table and non-growable parts to Normal.
					F5: false,
				})
			}
		}
		return marshalOK(SmallItemInfoList{F1: out}), false, true

	case 1029: // RequestGetItemDataList -> ItemDataList
		var q RequestGetItemDataList
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || len(q.F1) == 0 {
			return marshalOK(ItemDataList{}), false, true
		}
		want := q.F1
		if len(want) > maxBatchDataQuery {
			want = want[:maxBatchDataQuery]
		}
		byID := make(map[uint64]OwnedPart, len(p.items))
		for _, it := range p.items {
			byID[it.ItemID] = it
		}
		out := make([]ACVItemData, 0, len(want))
		for _, id := range want {
			if it, ok := byID[id]; ok {
				out = append(out, s.buildACVItemDataLocked(it))
			}
		}
		return marshalOK(ItemDataList{F1: out}), false, true

	case 1030: // RequestGrowItemList -> EMPTY (unused in BLUS30516 v01.03)
		var q RequestGrowItemList
		if !decode(&q) {
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1076: // RequestGetPlayerShopLineupForParts -> PlayerShopLineupForPartsList
		var q RequestGetPlayerShopLineupForParts
		if !decode(&q) {
			return rpcError(), false, true
		}
		if s.shopCatalog == nil || len(q.F2) == 0 {
			return marshalOK(PlayerShopLineupForPartsList{}), false, true
		}
		caller := s.lookupPlayer(ss.identity)
		teamLv := s.playerTeamLevelLocked(caller)
		seenCat := make(map[uint32]bool, len(q.F2))
		var matched []*ShopPartEntry
		for _, cat := range q.F2 {
			if seenCat[cat] {
				continue
			}
			seenCat[cat] = true
			for _, e := range s.shopCatalog.partsByCat[cat] {
				if e.UnlockTeamLevel <= teamLv {
					matched = append(matched, e)
				}
			}
		}
		limit := q.F4
		if limit == 0 || limit > maxShopPageLimit {
			limit = maxShopPageLimit
		}
		offset := q.F3
		var out []PlayerShopLineupForParts
		if int(offset) < len(matched) {
			end := int(offset) + int(limit)
			if end > len(matched) {
				end = len(matched)
			}
			out = make([]PlayerShopLineupForParts, 0, end-int(offset))
			for _, e := range matched[offset:end] {
				out = append(out, PlayerShopLineupForParts{
					F1: e.ShopID,
					F2: e.LineupID,
					F3: 0,
					F4: e.PartsID,
					F5: e.Price,
				})
			}
		}
		return marshalOK(PlayerShopLineupForPartsList{F1: out}), false, true

	case 1077: // RequestGetPlayerShopForPartsData -> PlayerShopForPartsLineupData
		var q RequestGetPlayerShopForPartsData
		if !decode(&q) {
			return rpcError(), false, true
		}
		if s.shopCatalog == nil {
			return rpcError(), false, true
		}
		e := s.shopCatalog.partByLineup[shopPartKey{shopID: q.F2, lineupID: q.F3}]
		if e == nil {
			return rpcError(), false, true
		}
		return marshalOK(s.buildShopLineupDataLocked(e)), false, true

	case 1154: // RequestGetPlayerShopForPartsDataList -> PlayerShopItemDataList
		var q RequestGetPlayerShopForPartsDataList
		if !decode(&q) {
			return rpcError(), false, true
		}
		if s.shopCatalog == nil || len(q.F2) == 0 {
			return marshalOK(PlayerShopItemDataList{}), false, true
		}
		keys := q.F2
		if len(keys) > maxBatchDataQuery {
			keys = keys[:maxBatchDataQuery]
		}
		out := make([]PlayerShopItemData, 0, len(keys))
		for _, k := range keys {
			e := s.shopCatalog.partByLineup[shopPartKey{shopID: k.F1, lineupID: k.F2}]
			if e == nil {
				continue
			}
			out = append(out, PlayerShopItemData{
				F1: k.F1,
				F2: k.F2,
				F3: s.buildShopLineupDataLocked(e),
			})
		}
		return marshalOK(PlayerShopItemDataList{F1: out}), false, true

	case 1078: // RequestBuyPlayerShopForParts -> ACVItemData
		var q RequestBuyPlayerShopForParts
		if !decode(&q) {
			s.cfg.Logger.Printf("RPC 1078 reject: decode failed (identity=%q)", ss.identity)
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			s.cfg.Logger.Printf("RPC 1078 reject: unknown/mismatched player (identity=%q req_pid=%d)", ss.identity, q.F1)
			return rpcError(), false, true
		}
		if len(p.items) >= p.maxInventorySlots() {
			s.cfg.Logger.Printf("RPC 1078 reject: inventory full (pid=%d items=%d cap=%d)", p.info.F1, len(p.items), p.maxInventorySlots())
			return rpcErrorCode(1, rpcErrTradeInventoryFull), false, true
		}
		// Reserve FSDP outbound queue room BEFORE mutating Au/inventory so a full
		// 1024-packet send queue can never charge Au and drop the ACVItemData reply.
		if ss != nil && ss.conn != nil && ss.conn.AvailableSendSlots() < 8 {
			s.cfg.Logger.Printf("RPC 1078 reject: FSDP outbound queue saturated (pid=%d)", p.info.F1)
			return rpcError(), false, true
		}

		prevMoney, prevF11 := p.money, p.info.F11
		prevItems := cloneOwnedParts(p.items)
		prevNextItem := s.nextItemID
		prevJunk := cloneJunkPool(s.junkPool)

		var owned OwnedPart
		if q.F2 == shopIDJunk {
			// Buying a player-sold Arm Unit from the Junk/Used Shop.
			idx := -1
			for i := range s.junkPool {
				if s.junkPool[i].LineupID == q.F3 {
					idx = i
					break
				}
			}
			if idx < 0 {
				s.cfg.Logger.Printf("RPC 1078 reject: junk lineup %d not found (pid=%d)", q.F3, p.info.F1)
				return rpcErrorCode(1, rpcErrNotFound), false, true
			}
			jl := s.junkPool[idx]
			if !shopCategoryMatches(q.F4, jl.Part.Category) {
				s.cfg.Logger.Printf("RPC 1078 reject: junk cat mismatch (pid=%d lineup=%d req_cat=%d item_cat=%d)",
					p.info.F1, q.F3, q.F4, jl.Part.Category)
				return rpcError(), false, true
			}
			price := uint64(jl.Part.Price)
			if p.money < price {
				s.cfg.Logger.Printf("RPC 1078 reject: insufficient Au for junk (pid=%d money=%d price=%d)", p.info.F1, p.money, price)
				return rpcError(), false, true
			}
			owned = jl.Part
			owned.ItemID = s.allocItemIDLocked()
			owned.SlotCategory = normalizeClientSlotCategory(q.F4, owned.Category)
			setPlayerMoneyLocked(p, p.money-price)
			p.items = append(p.items, owned)
			s.junkPool = append(s.junkPool[:idx], s.junkPool[idx+1:]...)
		} else {
			if s.shopCatalog == nil {
				s.cfg.Logger.Printf("RPC 1078 reject: shop catalog not loaded (pid=%d)", p.info.F1)
				return rpcError(), false, true
			}
			e := s.shopCatalog.partByLineup[shopPartKey{shopID: q.F2, lineupID: q.F3}]
			if e == nil || !shopCategoryMatches(q.F4, e.Category) {
				var cat uint32
				if e != nil {
					cat = e.Category
				}
				s.cfg.Logger.Printf("RPC 1078 reject: part/cat mismatch (pid=%d shop=%d lineup=%d req_cat=%d found=%v cat=%d)",
					p.info.F1, q.F2, q.F3, q.F4, e != nil, cat)
				return rpcError(), false, true
			}
			if teamLv := s.playerTeamLevelLocked(p); teamLv < e.UnlockTeamLevel {
				s.cfg.Logger.Printf("RPC 1078 reject: team level too low (pid=%d team_lv=%d req_lv=%d part=%d:%d)",
					p.info.F1, teamLv, e.UnlockTeamLevel, e.Category, e.PartsID)
				return rpcError(), false, true
			}
			price := uint64(e.Price)
			if p.money < price {
				s.cfg.Logger.Printf("RPC 1078 reject: insufficient Au (pid=%d money=%d price=%d part=%d:%d)",
					p.info.F1, p.money, price, e.Category, e.PartsID)
				return rpcError(), false, true
			}
			// Non-ArmUnit categories (Head/Core/Arms/Legs/FCS/Generator/Booster/Recon/
			// Overed/Shoulder) are single-instance in ACV inventory; reject duplicate buys
			// cleanly rather than charging Au for a second invisible entry.
			if e.Category != 10 {
				for _, existing := range p.items {
					if existing.Category == e.Category && existing.PartsID == e.PartsID {
						s.cfg.Logger.Printf("RPC 1078 reject: duplicate non-arm part (pid=%d cat=%d parts_id=%d)",
							p.info.F1, e.Category, e.PartsID)
						return rpcErrorCode(1, rpcErrTradeCannotReceive), false, true
					}
				}
			}
			growType := int32(0)
			var maxGrow uint32
			var customName string
			isCustom := false
			rawParam := s.shopCatalog.rawParams[shopPartKey{shopID: e.ShopID, lineupID: e.LineupID}]
			if e.Category == 10 {
				// Validate custom-name UTF-8 only for Arm Units where F6 is meaningful.
				if len(q.F6) > 0 && !utf8.Valid(q.F6) {
					s.cfg.Logger.Printf("RPC 1078 reject: invalid UTF-8 custom name (pid=%d)", p.info.F1)
					return rpcError(), false, true
				}
				if isPartGrowable(e.Category, rawParam) {
					if q.F7 >= 1 && q.F7 <= maxGrowTypeID {
						growType = int32(q.F7)
					}
					maxGrow = defaultArmUnitMaxGrow
				}
				if len(q.F6) > 0 {
					customName = string(sanitizeUTF8Bytes(q.F6, maxCustomPartNameBytes))
				}
				isCustom = customName != "" || growType > 0
			}
			owned = OwnedPart{
				ItemID:       s.allocItemIDLocked(),
				Category:     e.Category,
				SlotCategory: normalizeClientSlotCategory(q.F4, e.Category),
				PartsID:      e.PartsID,
				Price:        e.Price,
				IsCustom:     isCustom,
				CustomName:   customName,
				GrowType:     growType,
				CurGrow:      0,
				MaxGrow:      maxGrow,
				CreatorPSN:   string(sanitizeUTF8Bytes(p.info.F2, maxPlayerFieldBytes)),
				CreatorName:  string(sanitizeUTF8Bytes(p.info.F4, maxPlayerFieldBytes)),
			}
			setPlayerMoneyLocked(p, p.money-price)
			p.items = append(p.items, owned)
		}

		if err := s.persistStateWhileUnlocking(); err != nil {
			p.money, p.info.F11 = prevMoney, prevF11
			p.items = prevItems
			s.nextItemID = prevNextItem
			s.junkPool = prevJunk
			return rpcError(), false, true
		}
		return marshalOK(s.buildACVItemDataLocked(owned)), false, true

	case 1079: // RequestSellPartsAtPlayerShop -> EMPTY
		var q RequestSellPartsAtPlayerShop
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) || q.F2 < minServerItemID {
			return rpcError(), false, true
		}
		idx := -1
		for i := range p.items {
			if p.items[i].ItemID == q.F2 {
				idx = i
				break
			}
		}
		if idx < 0 {
			return rpcError(), false, true
		}
		it := p.items[idx]
		// ACV sells parts for 50% of base part price locally (func_0041B798 * 0.5f -> func_004257E0).
		basePrice := it.Price
		if ce, _ := s.lookupCatalogPartLocked(it.Category, it.PartsID); ce != nil && ce.Price > 0 {
			basePrice = ce.Price
		}
		salePrice := basePrice / 2

		prevMoney, prevF11 := p.money, p.info.F11
		prevItems := cloneOwnedParts(p.items)
		prevJunk := cloneJunkPool(s.junkPool)
		prevJunkID := s.nextJunkLineupID

		addPlayerMoneyLocked(p, int64(salePrice))
		p.items = append(p.items[:idx], p.items[idx+1:]...)
		// Sold Arm Units enter the shared Junk / Used Parts pool ("Buy New Parts").
		if it.Category == 10 {
			it.Price = basePrice
			s.junkPool = append(s.junkPool, JunkListing{
				LineupID:   s.allocJunkLineupIDLocked(),
				ListedUnix: time.Now().UTC().Unix(),
				Part:       it,
			})
			if len(s.junkPool) > maxJunkPoolEntries {
				s.junkPool = s.junkPool[len(s.junkPool)-maxJunkPoolEntries:]
			}
		}

		if err := s.persistStateWhileUnlocking(); err != nil {
			p.money, p.info.F11 = prevMoney, prevF11
			p.items = prevItems
			s.junkPool = prevJunk
			s.nextJunkLineupID = prevJunkID
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1126: // RequestGetPlayerShopLineupForJunkParts -> PlayerShopLineupForPartsList
		var q RequestGetPlayerShopLineupForJunkParts
		if !decode(&q) {
			return rpcError(), false, true
		}
		if q.F2 == 0 {
			return marshalOK(PlayerShopLineupForPartsList{}), false, true
		}
		// Client strictly validates mode 1 or 2 (func_01748478).
		if q.F2 != 1 && q.F2 != 2 {
			return rpcError(), false, true
		}
		if len(s.junkPool) == 0 {
			return marshalOK(PlayerShopLineupForPartsList{}), false, true
		}
		ordered := cloneJunkPool(s.junkPool)
		if q.F2 == 2 {
			// Mode 2: highest growth first, then newest.
			sort.Slice(ordered, func(i, j int) bool {
				if ordered[i].Part.CurGrow != ordered[j].Part.CurGrow {
					return ordered[i].Part.CurGrow > ordered[j].Part.CurGrow
				}
				return ordered[i].LineupID > ordered[j].LineupID
			})
		} else {
			// Mode 1: newest listings first.
			sort.Slice(ordered, func(i, j int) bool {
				return ordered[i].LineupID > ordered[j].LineupID
			})
		}
		out := make([]PlayerShopLineupForParts, 0, len(ordered))
		for _, jl := range ordered {
			out = append(out, PlayerShopLineupForParts{
				F1: shopIDJunk,
				F2: jl.LineupID,
				F3: 0,
				F4: jl.Part.PartsID,
				F5: jl.Part.Price,
			})
		}
		return marshalOK(PlayerShopLineupForPartsList{F1: out}), false, true

	case 1127: // RequestGetPlayerShopForJunkPartsData -> ACVItemData
		var q RequestGetPlayerShopForPartsData
		if !decode(&q) {
			return rpcError(), false, true
		}
		if q.F2 != shopIDJunk {
			return rpcError(), false, true
		}
		for _, jl := range s.junkPool {
			if jl.LineupID == q.F3 {
				return marshalOK(s.buildACVItemDataLocked(jl.Part)), false, true
			}
		}
		return rpcError(), false, true

	case 1155: // RequestGetPlayerShopForJunkPartsDataList -> PlayerShopForJunkPartsDataList
		var q RequestGetPlayerShopForPartsDataList
		if !decode(&q) {
			return rpcError(), false, true
		}
		if len(q.F2) == 0 || len(s.junkPool) == 0 {
			return marshalOK(PlayerShopForJunkPartsDataList{}), false, true
		}
		keys := q.F2
		if len(keys) > maxBatchDataQuery {
			keys = keys[:maxBatchDataQuery]
		}
		byLineup := make(map[uint32]JunkListing, len(s.junkPool))
		for _, jl := range s.junkPool {
			byLineup[jl.LineupID] = jl
		}
		out := make([]PlayerShopForJunkPartsData, 0, len(keys))
		for _, k := range keys {
			if k.F1 != shopIDJunk {
				continue
			}
			if jl, ok := byLineup[k.F2]; ok {
				out = append(out, PlayerShopForJunkPartsData{
					F1: k.F1,
					F2: k.F2,
					F3: s.buildACVItemDataLocked(jl.Part),
				})
			}
		}
		return marshalOK(PlayerShopForJunkPartsDataList{F1: out}), false, true

	case 1082: // RequestGetPlayerShopUsableCategoryListForKeyItem -> PlayerShopUsableCategoryListForKeyItem
		var q RequestGetPlayerShopUsableCategoryListForKeyItem
		if !decode(&q) {
			return rpcError(), false, true
		}
		if s.shopCatalog == nil || len(q.F3) == 0 {
			return marshalOK(PlayerShopUsableCategoryListForKeyItem{}), false, true
		}
		var out []uint32
		seen := make(map[uint32]bool, len(q.F3))
		for _, cat := range q.F3 {
			if (cat&keyItemPrefixMask) != keyItemPrefixDecal || seen[cat] {
				continue
			}
			if s.shopCatalog.decalCatSet[cat] {
				seen[cat] = true
				out = append(out, cat)
			}
		}
		return marshalOK(PlayerShopUsableCategoryListForKeyItem{F1: out}), false, true

	case 1080: // RequestGetPlayerShopLineupForKeyItem -> PlayerShopLineupForKeyItemList
		var q RequestGetPlayerShopLineupForKeyItem
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if s.shopCatalog == nil || len(q.F2) == 0 {
			return marshalOK(PlayerShopLineupForKeyItemList{}), false, true
		}
		seenCat := make(map[uint32]bool, len(q.F2))
		var matched []PlayerShopLineupForKeyItem
		for _, cat := range q.F2 {
			if seenCat[cat] {
				continue
			}
			seenCat[cat] = true
			if cat == keyItemPrefixExpansion {
				curBonus := defaultBonusInventorySlots
				if p != nil {
					curBonus = p.effectiveBonusSlots()
				}
				for _, t := range s.shopCatalog.expTiers {
					if t.BonusSlots <= curBonus {
						continue
					}
					matched = append(matched, PlayerShopLineupForKeyItem{
						F1: t.ShopKey1,
						F2: keyItemPrefixExpansion,
						F3: t.ShopKey2,
						F4: t.Tier,
						F5: t.Price,
					})
				}
				continue
			}
			for _, e := range s.shopCatalog.keyByCat[cat] {
				if p != nil && p.hasKeyItem(e.CategoryID, e.ParamRowID) {
					continue
				}
				matched = append(matched, PlayerShopLineupForKeyItem{
					F1: e.ShopKey1,
					F2: e.CategoryID,
					F3: e.ShopKey2,
					F4: e.ParamRowID,
					F5: e.Price,
				})
			}
		}
		limit := q.F4
		if limit == 0 || limit > maxShopPageLimit*2 {
			limit = maxShopPageLimit * 2
		}
		offset := q.F3
		var page []PlayerShopLineupForKeyItem
		if int(offset) < len(matched) {
			end := int(offset) + int(limit)
			if end > len(matched) {
				end = len(matched)
			}
			page = matched[offset:end]
		}
		return marshalOK(PlayerShopLineupForKeyItemList{F1: page}), false, true

	case 1112: // RequestGetGarageLineupInfo -> GarageLineupInfo
		var q RequestGetGarageLineupInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		if s.shopCatalog == nil {
			return rpcError(), false, true
		}
		t, ok := s.shopCatalog.expByShopKey[shopKeyItemKey{key1: q.F2, key2: q.F3}]
		if !ok {
			return rpcError(), false, true
		}
		return marshalOK(GarageLineupInfo{F1: t.Price, F2: t.BonusSlots}), false, true

	case 1081: // RequestBuyPlayerShopKeyItem -> KeyItem
		var q RequestBuyPlayerShopKeyItem
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) || s.shopCatalog == nil {
			return rpcError(), false, true
		}
		sk := shopKeyItemKey{key1: q.F2, key2: q.F3}

		// Case A: Exp. Workshop (0x60000) capacity expansion.
		if t, ok := s.shopCatalog.expByShopKey[sk]; ok {
			if t.BonusSlots <= p.effectiveBonusSlots() {
				return rpcError(), false, true
			}
			price := uint64(t.Price)
			if p.money < price {
				return rpcError(), false, true
			}
			prevMoney, prevF11 := p.money, p.info.F11
			prevBonus := p.bonusInventorySlots
			prevSerial := s.nextKeyItemSerial

			setPlayerMoneyLocked(p, p.money-price)
			p.bonusInventorySlots = t.BonusSlots
			serial := s.allocKeyItemSerialLocked()

			if err := s.persistStateWhileUnlocking(); err != nil {
				p.money, p.info.F11 = prevMoney, prevF11
				p.bonusInventorySlots = prevBonus
				s.nextKeyItemSerial = prevSerial
				return rpcError(), false, true
			}
			return marshalOK(KeyItem{F1: serial, F2: keyItemPrefixExpansion, F3: t.Tier}), false, true
		}

		// Case B: Decal (0x20000|*) or Buy Workshop Theme/Prop (0x30000|*).
		e := s.shopCatalog.keyByShopKey[sk]
		if e == nil {
			return rpcError(), false, true
		}
		if p.hasKeyItem(e.CategoryID, e.ParamRowID) {
			return rpcError(), false, true
		}
		price := uint64(e.Price)
		if p.money < price {
			return rpcError(), false, true
		}
		prevMoney, prevF11 := p.money, p.info.F11
		prevKeys := cloneOwnedKeyItems(p.keyItems)
		prevSerial := s.nextKeyItemSerial

		setPlayerMoneyLocked(p, p.money-price)
		serial := s.allocKeyItemSerialLocked()
		p.keyItems = append(p.keyItems, OwnedKeyItem{
			Serial: serial,
			KeyID:  e.CategoryID,
			Value:  e.ParamRowID,
		})
		if err := s.persistStateWhileUnlocking(); err != nil {
			p.money, p.info.F11 = prevMoney, prevF11
			p.keyItems = prevKeys
			s.nextKeyItemSerial = prevSerial
			return rpcError(), false, true
		}
		return marshalOK(KeyItem{F1: serial, F2: e.CategoryID, F3: e.ParamRowID}), false, true

	case 1097: // RequestGetPlayerKeyItemList -> KeyItemList
		var q RequestGetPlayerKeyItemList
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) || len(q.F2) == 0 {
			return marshalOK(KeyItemList{}), false, true
		}
		want := make(map[uint32]bool, len(q.F2))
		for _, id := range q.F2 {
			want[id] = true
		}
		var matched []KeyItem
		for _, ki := range p.keyItems {
			if want[ki.KeyID] {
				matched = append(matched, KeyItem{F1: ki.Serial, F2: ki.KeyID, F3: ki.Value})
			}
		}
		limit := uint64(q.F6)
		if limit == 0 || limit > maxInventoryPageLimit {
			limit = maxInventoryPageLimit
		}
		offset := q.F5
		var page []KeyItem
		if offset < uint64(len(matched)) {
			end := offset + limit
			if end > uint64(len(matched)) {
				end = uint64(len(matched))
			}
			page = matched[offset:end]
		}
		return marshalOK(KeyItemList{F1: page}), false, true

	case 1070: // RequestGetTeamKeyItemList -> KeyItemList
		var q RequestGetTeamKeyItemList
		if !decode(&q) {
			return rpcError(), false, true
		}
		// ACV seeds defaults 1 and 7 client-side (0x00FF8120) and appends any
		// additional 0x50000 team key items returned here.
		tid := q.F2
		if tid == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				tid = p.info.F3
			}
		}
		ex := s.teamExtras[tid]
		if ex == nil || len(ex.KeyItems) == 0 {
			return marshalOK(KeyItemList{}), false, true
		}
		want := make(map[uint32]bool, len(q.F3))
		for _, id := range q.F3 {
			want[id] = true
		}
		var matched []KeyItem
		for _, ki := range ex.KeyItems {
			if len(want) == 0 || want[ki.KeyID] {
				matched = append(matched, KeyItem{F1: ki.Serial, F2: ki.KeyID, F3: ki.Value})
			}
		}
		limit := uint64(q.F6)
		if limit == 0 || limit > maxInventoryPageLimit {
			limit = maxInventoryPageLimit
		}
		offset := q.F5
		var page []KeyItem
		if offset < uint64(len(matched)) {
			end := offset + limit
			if end > uint64(len(matched)) {
				end = uint64(len(matched))
			}
			page = matched[offset:end]
		}
		return marshalOK(KeyItemList{F1: page}), false, true

	case 1109: // RequestRegisterGarageCustomInfo -> EMPTY
		var q RequestRegisterGarageCustomInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false, true
		}
		prevTheme, prevMask := p.garageThemeID, p.garagePropsMask
		p.garageThemeID = q.F2
		p.garagePropsMask = q.F3
		if p.garageThemeID != prevTheme || p.garagePropsMask != prevMask {
			if err := s.persistStateWhileUnlocking(); err != nil {
				p.garageThemeID, p.garagePropsMask = prevTheme, prevMask
				return rpcError(), false, true
			}
		}
		return OKResponse(nil), false, true

	case 1110: // RequestGetGarageCustomInfo -> GarageCustomInfo
		var q RequestGetGarageCustomInfo
		if !decode(&q) {
			return rpcError(), false, true
		}
		target := s.playersByID[q.F2]
		if target == nil && q.F2 == 0 {
			target = s.lookupPlayer(ss.identity)
		}
		if target == nil {
			return marshalOK(GarageCustomInfo{}), false, true
		}
		return marshalOK(GarageCustomInfo{F1: target.garageThemeID, F2: target.garagePropsMask}), false, true

	case 1111: // RequestGetPartsInventorySize -> PartsInventorySize
		var q RequestGetPartsInventorySize
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if q.F1 != 0 {
			if byID := s.playersByID[q.F1]; byID != nil {
				p = byID
			}
		}
		return marshalOK(PartsInventorySize{F1: p.effectiveBonusSlots()}), false, true

	case 1144: // RequestSyncOfflineData -> EMPTY
		var q RequestSyncOfflineData
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false, true
		}
		if len(q.F2) > maxSyncPartsBatch || len(q.F3) > maxSyncPartsBatch || len(q.F4) > maxSyncKeyItemsBatch {
			s.cfg.Logger.Printf("RPC 1144 reject: batch too large (pid=%d f2=%d f3=%d f4=%d)",
				p.info.F1, len(q.F2), len(q.F3), len(q.F4))
			return rpcError(), false, true
		}

		prevItems := cloneOwnedParts(p.items)
		prevKeys := cloneOwnedKeyItems(p.keyItems)
		prevNextItem := s.nextItemID
		prevSerial := s.nextKeyItemSerial
		changed := false

		// 1. Delete online parts (itemID >= 10000) that were sold/discarded offline.
		if len(q.F3) > 0 {
			delSet := make(map[uint64]bool, len(q.F3))
			for _, id := range q.F3 {
				if id >= minServerItemID {
					delSet[id] = true
				}
			}
			if len(delSet) > 0 {
				kept := p.items[:0]
				for _, it := range p.items {
					if delSet[it.ItemID] {
						changed = true
						continue
					}
					kept = append(kept, it)
				}
				p.items = kept
			}
		}

		// 2. Register offline-acquired parts (FixedPartsInfo.F1 is server cat 0..13).
		for _, fp := range q.F2 {
			cat := fp.F1
			if !validPartCategory(cat) || fp.F2 == 0 {
				continue
			}
			if len(p.items) >= p.maxInventorySlots() {
				break
			}
			// Non-ArmUnit parts are unique by (cat, partsID); avoid duplicating on resync.
			if cat != 10 && p.hasPartCatID(cat, fp.F2) {
				continue
			}
			var price uint32
			var craw []byte
			if ce, raw := s.lookupCatalogPartLocked(cat, fp.F2); ce != nil {
				price = ce.Price
				craw = raw
			}
			var maxGrow uint32
			if isPartGrowable(cat, craw) {
				maxGrow = defaultArmUnitMaxGrow
			}
			p.items = append(p.items, OwnedPart{
				ItemID:       s.allocItemIDLocked(),
				Category:     cat,
				SlotCategory: normalizeClientSlotCategory(fp.F3, cat),
				PartsID:      fp.F2,
				Price:        price,
				MaxGrow:      maxGrow,
				CreatorPSN:   string(sanitizeUTF8Bytes(p.info.F2, maxPlayerFieldBytes)),
				CreatorName:  string(sanitizeUTF8Bytes(p.info.F4, maxPlayerFieldBytes)),
			})
			changed = true
		}

		// 3. Merge offline-unlocked Decals (0x20000|*) & Workshop Themes/Props (0x30000|*).
		for _, ki := range q.F4 {
			prefix := ki.F1 & keyItemPrefixMask
			if prefix != keyItemPrefixDecal && prefix != keyItemPrefixWorkshop {
				continue
			}
			if p.hasKeyItem(ki.F1, ki.F2) {
				continue
			}
			if len(p.keyItems) >= maxShopKeyItems {
				break
			}
			p.keyItems = append(p.keyItems, OwnedKeyItem{
				Serial: s.allocKeyItemSerialLocked(),
				KeyID:  ki.F1,
				Value:  ki.F2,
			})
			changed = true
		}

		if changed {
			if err := s.persistStateWhileUnlocking(); err != nil {
				p.items = prevItems
				p.keyItems = prevKeys
				s.nextItemID = prevNextItem
				s.nextKeyItemSerial = prevSerial
				return rpcError(), false, true
			}
		}
		return OKResponse(nil), false, true

	case 1117: // RequestTeamMemberTradeMoney -> EMPTY
		var q RequestTeamMemberTradeMoney
		if !decode(&q) {
			return rpcError(), false, true
		}
		src := s.lookupPlayer(ss.identity)
		if src == nil || (q.F1 != 0 && q.F1 != src.info.F1) {
			return rpcError(), false, true
		}
		if src.info.F3 == 0 || q.F2 == 0 || q.F2 == src.info.F1 || q.F3 == 0 {
			return rpcError(), false, true
		}
		dst := s.playersByID[q.F2]
		if dst == nil || dst.info.F3 != src.info.F3 {
			return rpcError(), false, true
		}
		amt := uint64(q.F3)
		if src.money < amt || dst.money+amt > maxPlayerMoney {
			return rpcError(), false, true
		}
		prevSrc, prevSrcF11 := src.money, src.info.F11
		prevDst, prevDstF11 := dst.money, dst.info.F11
		prevDstNotices := clonePlayerNotices(dst.notices)
		prevNoticeID := s.nextNoticeID

		setPlayerMoneyLocked(src, src.money-amt)
		setPlayerMoneyLocked(dst, dst.money+amt)
		s.pushPlayerNoticeLocked(dst, noticeTypeMoneyReceived, time.Now().UTC())

		if err := s.persistStateWhileUnlocking(); err != nil {
			src.money, src.info.F11 = prevSrc, prevSrcF11
			dst.money, dst.info.F11 = prevDst, prevDstF11
			dst.notices = prevDstNotices
			s.nextNoticeID = prevNoticeID
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1118: // RequestTeamMemberTradeParts -> EMPTY (err 37 = recipient full, 38 = duplicate/cannot receive)
		var q RequestTeamMemberTradeParts
		if !decode(&q) {
			return rpcError(), false, true
		}
		src := s.lookupPlayer(ss.identity)
		if src == nil || (q.F1 != 0 && q.F1 != src.info.F1) {
			return rpcError(), false, true
		}
		if src.info.F3 == 0 || q.F2 == 0 || q.F2 == src.info.F1 || q.F3 < minServerItemID {
			return rpcError(), false, true
		}
		dst := s.playersByID[q.F2]
		if dst == nil || dst.info.F3 != src.info.F3 {
			return rpcError(), false, true
		}
		idx := -1
		for i := range src.items {
			if src.items[i].ItemID == q.F3 {
				idx = i
				break
			}
		}
		if idx < 0 {
			return rpcError(), false, true
		}
		if len(dst.items) >= dst.maxInventorySlots() {
			return rpcErrorCode(1, rpcErrTradeInventoryFull), false, true
		}
		it := src.items[idx]
		if it.Category != 10 && dst.hasPartCatID(it.Category, it.PartsID) {
			return rpcErrorCode(1, rpcErrTradeCannotReceive), false, true
		}

		prevSrcItems := cloneOwnedParts(src.items)
		prevDstItems := cloneOwnedParts(dst.items)
		prevDstNotices := clonePlayerNotices(dst.notices)
		prevNoticeID := s.nextNoticeID

		src.items = append(src.items[:idx], src.items[idx+1:]...)
		dst.items = append(dst.items, it)
		s.pushPlayerNoticeLocked(dst, noticeTypePartsReceived, time.Now().UTC())

		if err := s.persistStateWhileUnlocking(); err != nil {
			src.items = prevSrcItems
			dst.items = prevDstItems
			dst.notices = prevDstNotices
			s.nextNoticeID = prevNoticeID
			return rpcError(), false, true
		}
		return OKResponse(nil), false, true

	case 1106: // RequestReportBadUGCForEmblem -> EMPTY
		var q RequestReportBadUGCForEmblem
		if !decode(&q) {
			return rpcError(), false, true
		}
		if p := s.lookupPlayer(ss.identity); p != nil {
			s.cfg.Logger.Printf("emblem UGC report from player %d for ugc_id=%d", p.info.F1, q.F2)
		}
		return OKResponse(nil), false, true

	default:
		return nil, false, false
	}
}
