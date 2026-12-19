// SPDX-License-Identifier: MIT
package world

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
)

const (
	shopCatalogVersion  = 1
	maxShopCatalogBytes = 16 << 20
	maxShopParts        = 4096
	maxRewardParts      = 256
	maxShopKeyItems     = 8192
	maxWorkshopTiers    = 32
	maxMetaAchievements = 64
	maxMissionRewards   = 512
	maxSubQuestRewards  = 2048
	maxUsableNPCMercs   = 80   // ACV SupportAiDoc cap (func_0099BC88)
	maxAvailableCannons = 255  // ACV AvailableCannonList cap (func_0187A434 rejects > 0xFF)
	maxShopBullets      = 4096 // regulation Bullet*.bin entries across all 11 types
	maxShopExplodes     = 2048 // regulation BulletArise.bin (ExplodeParam) entries

	expectedExplodeRecordSize = 36 // BulletArise.bin stride (0x24B)

	shopIDNormal uint32 = 1
	shopIDJunk   uint32 = 2

	keyItemPrefixDecal     uint32 = 0x00020000
	keyItemPrefixWorkshop  uint32 = 0x00030000
	keyItemPrefixTeam      uint32 = 0x00050000
	keyItemPrefixExpansion uint32 = 0x00060000
	keyItemPrefixMask      uint32 = 0xFFFF0000

	// Base starting bonus inventory slots returned on RPC 1111.
	// ACV's func_003FBCDC floors displayed Workshop capacity at 800 (0x320):
	// cap = max(bonusSlots + ownedNormalParts, 800). Starting at 800 ensures
	// Exp. Workshop dialogs always expand strictly upward (e.g. 856 -> 906)
	// rather than appearing to shrink from the 800 floor.
	defaultBonusInventorySlots uint32 = 800
	// Conservative base parts count matching ACV's count_normal_parts(0x003FC208).
	approxBasePartsSlots uint32 = 340
	// Default max growth steps for newly purchased Arm Units (Cat 10).
	defaultArmUnitMaxGrow uint32 = 9
)

// ShopCatalog is an operator-supplied, clean-room JSON catalog loaded from
// <data-dir>/world/shop_catalog.json (or -world-shop-catalog). Operators
// generate it locally from their own legal BLUS30516 game files using
// scripts/extract_acv_shop_catalog.py. No copyrighted game data is shipped in
// OveredLink.
type ShopCatalog struct {
	Version              int                       `json:"version"`
	Parts                []ShopPartEntry           `json:"parts"`
	RewardParts          []ShopPartEntry           `json:"reward_parts,omitempty"`
	KeyItems             []ShopKeyItemEntry        `json:"key_items,omitempty"`
	ExpansionTiers       []WorkshopExpansionTier   `json:"expansion_tiers,omitempty"`
	MetaAchievements     []MetaAchievementEntry    `json:"meta_achievements,omitempty"`
	MissionClearRewards  []MissionClearRewardEntry `json:"mission_clear_rewards,omitempty"`
	SubQuestRewards      []SubQuestRewardEntry     `json:"subquest_rewards,omitempty"`
	UsableNPCMercenaries []uint32                  `json:"usable_npc_mercenaries,omitempty"`
	AvailableCannons     []uint32                  `json:"available_cannons,omitempty"`
	TeamLevelExp         []uint64                  `json:"team_level_exp,omitempty"`
	MissionTeamPoints    map[uint32]uint32         `json:"mission_team_points,omitempty"`
	Bullets              map[uint32]string         `json:"bullets,omitempty"`
	Explodes             map[uint32]string         `json:"explodes,omitempty"`
}

// RewardGrantEntry describes one reward item granted by a mission clear,
// sub-quest, or cross-mission meta-achievement (RPC 1089 F15 / RPC 1137).
type RewardGrantEntry struct {
	Type       string `json:"type"` // "part", "key_item", "money", "team_points"
	Category   uint32 `json:"category,omitempty"`
	PartsID    uint32 `json:"parts_id,omitempty"`
	CategoryID uint32 `json:"category_id,omitempty"`
	ParamRowID uint32 `json:"param_row_id,omitempty"`
	Money      uint64 `json:"money,omitempty"`
	TeamPoints uint32 `json:"team_points,omitempty"`
}

// MetaAchievementEntry defines one RPC 1137 cross-mission meta-achievement (901..904).
type MetaAchievementEntry struct {
	MetaID  uint32             `json:"meta_id"`
	Rewards []RewardGrantEntry `json:"rewards"`
}

// MissionClearRewardEntry defines first-time rewards granted on clearing a Story/Order mission.
type MissionClearRewardEntry struct {
	MissionID uint32             `json:"mission_id"`
	Rewards   []RewardGrantEntry `json:"rewards"`
}

// SubQuestRewardEntry defines rewards granted for achieving a (mission_id, subquest_id) sub-quest.
type SubQuestRewardEntry struct {
	MissionID  uint32             `json:"mission_id"`
	SubQuestID uint32             `json:"subquest_id"`
	Rank       uint32             `json:"rank,omitempty"`
	Money      uint64             `json:"money,omitempty"`
	TeamPoints uint32             `json:"team_points,omitempty"`
	Rewards    []RewardGrantEntry `json:"rewards,omitempty"`
}

// ShopPartEntry defines one buyable part in the normal Parts Shop (RPC 1076/1077/1078).
type ShopPartEntry struct {
	ShopID          uint32 `json:"shop_id,omitempty"`
	LineupID        uint32 `json:"lineup_id"`
	Category        uint32 `json:"category"`
	PartsID         uint32 `json:"parts_id"`
	ModelID         uint32 `json:"model_id,omitempty"`
	Price           uint32 `json:"price"`
	Weight          uint32 `json:"weight,omitempty"`
	ENDrain         uint32 `json:"en_drain,omitempty"`
	UnlockTeamLevel uint32 `json:"unlock_team_level,omitempty"`
	RawParamB64     string `json:"raw_param_b64,omitempty"`
}

// ShopKeyItemEntry defines one buyable Emblem/Decal (0x20000|cat) or Workshop
// Theme/Prop (0x30000|cat) entry in RPC 1080/1081/1082.
type ShopKeyItemEntry struct {
	ShopKey1   uint32 `json:"shop_key1"`
	CategoryID uint32 `json:"category_id"` // includes prefix (0x20000|cat or 0x30000|cat)
	ShopKey2   uint32 `json:"shop_key2"`
	ParamRowID uint32 `json:"param_row_id"`
	Price      uint32 `json:"price"`
}

// WorkshopExpansionTier defines one progressive Exp. Workshop tier (0x60000).
// BonusSlots is cumulative bonus parts slots above base (returned on RPC 1111 & 1112.F2).
type WorkshopExpansionTier struct {
	Tier       uint32 `json:"tier"`        // 1-based ascending tier index (1080.F4)
	ShopKey1   uint32 `json:"shop_key1"`   // 1080.F1 / 1112.F2 / 1081.F2
	ShopKey2   uint32 `json:"shop_key2"`   // 1080.F3 / 1112.F3 / 1081.F3
	Price      uint32 `json:"price"`       // Au cost (1080.F5 / 1112.F1 / 1081.F4)
	BonusSlots uint32 `json:"bonus_slots"` // cumulative bonus slots above base
}

type shopPartKey struct {
	shopID   uint32
	lineupID uint32
}

type shopKeyItemKey struct {
	key1 uint32
	key2 uint32
}

type partCatID struct {
	cat     uint32
	partsID uint32
}

type subQuestKey struct {
	missionID  uint32
	subQuestID uint32
}

type compiledShopCatalog struct {
	partsByCat        map[uint32][]*ShopPartEntry
	partByLineup      map[shopPartKey]*ShopPartEntry
	partByCatID       map[partCatID]*ShopPartEntry
	rawParams         map[shopPartKey][]byte
	rawParamsByCatID  map[partCatID][]byte
	keyByCat          map[uint32][]*ShopKeyItemEntry
	keyByShopKey      map[shopKeyItemKey]*ShopKeyItemEntry
	decalCats         []uint32
	decalCatSet       map[uint32]bool
	expTiers          []WorkshopExpansionTier
	expByShopKey      map[shopKeyItemKey]WorkshopExpansionTier
	metaByID          map[uint32][]RewardGrantEntry
	missionClearRew   map[uint32][]RewardGrantEntry
	subQuestRew       map[subQuestKey]SubQuestRewardEntry
	usableNPCMercs    []uint32
	availableCannons  []uint32
	teamLevelExp      []uint64
	missionTeamPoints map[uint32]uint32
	bulletsByID       map[uint32][]byte
	explodesByID      map[uint32][]byte
	totalParts        int
	totalRewardParts  int
	totalKeyItems     int
}

func defaultExpansionTiers() []WorkshopExpansionTier {
	return []WorkshopExpansionTier{
		{Tier: 1, ShopKey1: 60000, ShopKey2: 1, Price: 50000, BonusSlots: 850},
		{Tier: 2, ShopKey1: 60000, ShopKey2: 2, Price: 100000, BonusSlots: 900},
		{Tier: 3, ShopKey1: 60000, ShopKey2: 3, Price: 150000, BonusSlots: 950},
		{Tier: 4, ShopKey1: 60000, ShopKey2: 4, Price: 200000, BonusSlots: 1000},
		{Tier: 5, ShopKey1: 60000, ShopKey2: 5, Price: 300000, BonusSlots: 1075},
		{Tier: 6, ShopKey1: 60000, ShopKey2: 6, Price: 500000, BonusSlots: 1150},
	}
}

func validPartCategory(cat uint32) bool {
	switch cat {
	case 0, 1, 2, 3, 4, 5, 6, 10, 11, 12, 13:
		return true
	default:
		return false
	}
}

// clientPartCatToServer translates ACV's client slot/category enum (PartKey+0x00)
// to server part category (0..6, 10..13), matching EBOOT table 0x01D134A0
// (func_00442C6C). RPC 1078 (RequestBuyPlayerShopForParts.F4) sends the raw
// client slot category (e.g. 9=Recon, 11/15/16=Left/Hanger Arm, 12/13=Overed,
// 14=Shoulder) without translating through 0x01D134A0.
func clientPartCatToServer(cat uint32) (uint32, bool) {
	switch cat {
	case 0, 1, 2, 3, 4, 5, 6:
		return cat, true
	case 9:
		return 13, true // Recon
	case 10, 11, 15, 16:
		return 10, true // ArmUnit (R/L/Hanger R/Hanger L)
	case 12, 13:
		return 11, true // Back / Overed Weapon
	case 14:
		return 12, true // Shoulder Unit
	default:
		return 0, false
	}
}

// shopCategoryMatches accepts either the server part category or any ACV client
// slot category that maps to serverCat via EBOOT table 0x01D134A0.
func shopCategoryMatches(reqCat, serverCat uint32) bool {
	if reqCat == serverCat {
		return true
	}
	mapped, ok := clientPartCatToServer(reqCat)
	return ok && mapped == serverCat
}

// defaultClientSlotCategory maps a server part category (0..6, 10..13) to its
// canonical ACV client slot category (PartKey+0x00, 0x00..0x0E) for legacy
// OwnedPart rows persisted before SlotCategory was recorded.
func defaultClientSlotCategory(serverCat uint32) uint32 {
	switch serverCat {
	case 0, 1, 2, 3, 4, 5, 6:
		return serverCat
	case 10:
		return 10 // Right Arm (0x0A)
	case 11:
		return 12 // Overed Weapon (0x0C)
	case 12:
		return 14 // Shoulder Unit (0x0E)
	case 13:
		return 9 // Recon Unit (0x09)
	default:
		return serverCat
	}
}

// normalizeClientSlotCategory normalizes an ACV client slot category (0x00..0x10)
// into the canonical owned-part slot category for serverCat, collapsing Right/Left
// Bay (0x0F->0x0A, 0x10->0x0B) per BLUS30516 func_00443AA4 / func_00444748.
// If rawSlot does not map to serverCat (e.g. a server category sent directly by
// a synthetic caller, or 0 for legacy records), returns defaultClientSlotCategory.
func normalizeClientSlotCategory(rawSlot, serverCat uint32) uint32 {
	if rawSlot == 0x0F {
		rawSlot = 0x0A
	} else if rawSlot == 0x10 {
		rawSlot = 0x0B
	}
	if mapped, ok := clientPartCatToServer(rawSlot); ok && mapped == serverCat {
		if rawSlot == 0x0D {
			return 0x0C // unused L Back slot -> Overed Weapon
		}
		return rawSlot
	}
	return defaultClientSlotCategory(serverCat)
}

func expectedPartRecordSize(cat uint32) int {
	switch cat {
	case 0:
		return 324 // Head
	case 1:
		return 324 // Core
	case 2:
		return 328 // Arms
	case 3:
		return 372 // Legs
	case 4:
		return 328 // FCS
	case 5:
		return 324 // Generator
	case 6:
		return 336 // Booster
	case 10:
		return 416 // ArmUnit
	case 11:
		return 428 // Back / Overed Weapon
	case 12:
		return 452 // Shoulder
	case 13:
		return 308 // Recon
	default:
		return 0
	}
}

func expectedBulletRecordSize(bulletType uint32) int {
	switch bulletType {
	case 1:
		return 56 // BulletRigid (0x38B)
	case 2:
		return 52 // BulletEnergy (0x34B)
	case 3:
		return 156 // BulletMissile (0x9CB)
	case 4:
		return 80 // BulletExplosion (0x50B)
	case 5:
		return 40 // BulletBlade (0x28B)
	case 6:
		return 96 // BulletLaunchEnemy (0x60B)
	case 7:
		return 40 // BulletEcm (0x28B)
	case 8:
		return 56 // BulletDecoy (0x38B)
	case 9:
		return 72 // BulletGlue (0x48B)
	case 10:
		return 84 // BulletStatusError (0x54B)
	case 11:
		return 68 // BulletRecon (0x44B)
	default:
		return 0
	}
}

// LoadShopCatalogFile reads and validates a JSON shop catalog from disk.
// Symlinks and oversized files are rejected.
func LoadShopCatalogFile(path string) (*ShopCatalog, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("shop catalog must be a regular non-symlink file: %s", path)
	}
	if info.Size() <= 0 || info.Size() > maxShopCatalogBytes {
		return nil, fmt.Errorf("shop catalog size %d out of bounds (1..%d)", info.Size(), maxShopCatalogBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cat ShopCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("invalid shop catalog JSON: %w", err)
	}
	if cat.Version != 0 && cat.Version != shopCatalogVersion {
		return nil, fmt.Errorf("unsupported shop catalog version %d", cat.Version)
	}
	return &cat, nil
}

func compileShopCatalog(cat *ShopCatalog) (*compiledShopCatalog, error) {
	cc := &compiledShopCatalog{
		partsByCat:       make(map[uint32][]*ShopPartEntry),
		partByLineup:     make(map[shopPartKey]*ShopPartEntry),
		partByCatID:      make(map[partCatID]*ShopPartEntry),
		rawParams:        make(map[shopPartKey][]byte),
		rawParamsByCatID: make(map[partCatID][]byte),
		keyByCat:         make(map[uint32][]*ShopKeyItemEntry),
		keyByShopKey:     make(map[shopKeyItemKey]*ShopKeyItemEntry),
		decalCatSet:      make(map[uint32]bool),
		expByShopKey:     make(map[shopKeyItemKey]WorkshopExpansionTier),
		metaByID:         make(map[uint32][]RewardGrantEntry),
		missionClearRew:  make(map[uint32][]RewardGrantEntry),
		subQuestRew:      make(map[subQuestKey]SubQuestRewardEntry),
		bulletsByID:      make(map[uint32][]byte),
		explodesByID:     make(map[uint32][]byte),
	}
	if cat == nil {
		cc.setExpansionTiers(defaultExpansionTiers())
		return cc, nil
	}
	if len(cat.Parts) > maxShopParts {
		return nil, fmt.Errorf("shop catalog parts count %d exceeds %d", len(cat.Parts), maxShopParts)
	}
	if len(cat.RewardParts) > maxRewardParts {
		return nil, fmt.Errorf("shop catalog reward_parts count %d exceeds %d", len(cat.RewardParts), maxRewardParts)
	}
	if len(cat.KeyItems) > maxShopKeyItems {
		return nil, fmt.Errorf("shop catalog key_items count %d exceeds %d", len(cat.KeyItems), maxShopKeyItems)
	}
	if len(cat.ExpansionTiers) > maxWorkshopTiers {
		return nil, fmt.Errorf("shop catalog expansion_tiers count %d exceeds %d", len(cat.ExpansionTiers), maxWorkshopTiers)
	}
	if len(cat.MetaAchievements) > maxMetaAchievements {
		return nil, fmt.Errorf("shop catalog meta_achievements count %d exceeds %d", len(cat.MetaAchievements), maxMetaAchievements)
	}
	if len(cat.MissionClearRewards) > maxMissionRewards {
		return nil, fmt.Errorf("shop catalog mission_clear_rewards count %d exceeds %d", len(cat.MissionClearRewards), maxMissionRewards)
	}
	if len(cat.SubQuestRewards) > maxSubQuestRewards {
		return nil, fmt.Errorf("shop catalog subquest_rewards count %d exceeds %d", len(cat.SubQuestRewards), maxSubQuestRewards)
	}
	if len(cat.UsableNPCMercenaries) > maxUsableNPCMercs {
		return nil, fmt.Errorf("shop catalog usable_npc_mercenaries count %d exceeds %d", len(cat.UsableNPCMercenaries), maxUsableNPCMercs)
	}
	if len(cat.AvailableCannons) > maxAvailableCannons {
		return nil, fmt.Errorf("shop catalog available_cannons count %d exceeds %d", len(cat.AvailableCannons), maxAvailableCannons)
	}
	if len(cat.Bullets) > maxShopBullets {
		return nil, fmt.Errorf("shop catalog bullets count %d exceeds %d", len(cat.Bullets), maxShopBullets)
	}
	if len(cat.Explodes) > maxShopExplodes {
		return nil, fmt.Errorf("shop catalog explodes count %d exceeds %d", len(cat.Explodes), maxShopExplodes)
	}

	for i := range cat.Parts {
		e := cat.Parts[i]
		if e.ShopID == 0 {
			e.ShopID = shopIDNormal
		}
		if e.ShopID == shopIDJunk {
			return nil, fmt.Errorf("shop catalog part %d uses reserved junk shop_id %d", i, shopIDJunk)
		}
		if e.LineupID == 0 || e.PartsID == 0 || !validPartCategory(e.Category) {
			return nil, fmt.Errorf("shop catalog part %d has invalid lineup/part/category (%d/%d/%d)", i, e.LineupID, e.PartsID, e.Category)
		}
		if e.ModelID == 0 {
			e.ModelID = e.PartsID
		}
		k := shopPartKey{shopID: e.ShopID, lineupID: e.LineupID}
		if _, dup := cc.partByLineup[k]; dup {
			return nil, fmt.Errorf("duplicate shop part key (%d,%d)", k.shopID, k.lineupID)
		}
		var rawBytes []byte
		if e.RawParamB64 != "" {
			dec, err := base64.StdEncoding.DecodeString(e.RawParamB64)
			if err != nil {
				return nil, fmt.Errorf("part (%d,%d) invalid raw_param_b64: %w", e.Category, e.PartsID, err)
			}
			want := expectedPartRecordSize(e.Category)
			if len(dec) != want {
				return nil, fmt.Errorf("part (%d,%d) raw_param_b64 length %d != expected %d", e.Category, e.PartsID, len(dec), want)
			}
			rawBytes = dec
		}
		cp := e
		cc.partByLineup[k] = &cp
		cc.partsByCat[e.Category] = append(cc.partsByCat[e.Category], &cp)
		if _, exists := cc.partByCatID[partCatID{cat: e.Category, partsID: e.PartsID}]; !exists {
			cc.partByCatID[partCatID{cat: e.Category, partsID: e.PartsID}] = &cp
		}
		if len(rawBytes) > 0 {
			cc.rawParams[k] = rawBytes
			if _, exists := cc.rawParamsByCatID[partCatID{cat: e.Category, partsID: e.PartsID}]; !exists {
				cc.rawParamsByCatID[partCatID{cat: e.Category, partsID: e.PartsID}] = rawBytes
			}
		}
		cc.totalParts++
	}

	// Non-shop reward-only parts (e.g. Overed Weapons cat=11, price==0): indexed for
	// RPC 1029 / 1137 stat decoding only, never exposed in the buyable Parts Shop.
	for i := range cat.RewardParts {
		e := cat.RewardParts[i]
		if e.PartsID == 0 || !validPartCategory(e.Category) {
			return nil, fmt.Errorf("shop catalog reward_part %d has invalid part/category (%d/%d)", i, e.PartsID, e.Category)
		}
		if e.ModelID == 0 {
			e.ModelID = e.PartsID
		}
		var rawBytes []byte
		if e.RawParamB64 != "" {
			dec, err := base64.StdEncoding.DecodeString(e.RawParamB64)
			if err != nil {
				return nil, fmt.Errorf("reward_part (%d,%d) invalid raw_param_b64: %w", e.Category, e.PartsID, err)
			}
			want := expectedPartRecordSize(e.Category)
			if len(dec) != want {
				return nil, fmt.Errorf("reward_part (%d,%d) raw_param_b64 length %d != expected %d", e.Category, e.PartsID, len(dec), want)
			}
			rawBytes = dec
		}
		cp := e
		ck := partCatID{cat: e.Category, partsID: e.PartsID}
		if _, exists := cc.partByCatID[ck]; !exists {
			cc.partByCatID[ck] = &cp
		}
		if len(rawBytes) > 0 {
			if _, exists := cc.rawParamsByCatID[ck]; !exists {
				cc.rawParamsByCatID[ck] = rawBytes
			}
		}
		cc.totalRewardParts++
	}

	for i := range cat.KeyItems {
		e := cat.KeyItems[i]
		prefix := e.CategoryID & keyItemPrefixMask
		if prefix != keyItemPrefixDecal && prefix != keyItemPrefixWorkshop {
			return nil, fmt.Errorf("shop key_item %d has unsupported prefix 0x%08x", i, prefix)
		}
		if e.ShopKey1 == 0 || e.ShopKey2 == 0 {
			return nil, fmt.Errorf("shop key_item %d has zero shop_key", i)
		}
		k := shopKeyItemKey{key1: e.ShopKey1, key2: e.ShopKey2}
		if _, dup := cc.keyByShopKey[k]; dup {
			return nil, fmt.Errorf("duplicate shop key_item key (%d,%d)", k.key1, k.key2)
		}
		cp := e
		cc.keyByShopKey[k] = &cp
		cc.keyByCat[e.CategoryID] = append(cc.keyByCat[e.CategoryID], &cp)
		if prefix == keyItemPrefixDecal && !cc.decalCatSet[e.CategoryID] {
			cc.decalCatSet[e.CategoryID] = true
			cc.decalCats = append(cc.decalCats, e.CategoryID)
		}
		cc.totalKeyItems++
	}
	sort.Slice(cc.decalCats, func(i, j int) bool { return cc.decalCats[i] < cc.decalCats[j] })

	tiers := cat.ExpansionTiers
	if len(tiers) == 0 {
		tiers = defaultExpansionTiers()
	}
	if err := cc.setExpansionTiers(tiers); err != nil {
		return nil, err
	}

	for _, ma := range cat.MetaAchievements {
		if ma.MetaID == 0 || len(ma.Rewards) == 0 {
			continue
		}
		cc.metaByID[ma.MetaID] = append([]RewardGrantEntry(nil), ma.Rewards...)
	}
	for _, mc := range cat.MissionClearRewards {
		if len(mc.Rewards) == 0 {
			continue
		}
		cc.missionClearRew[mc.MissionID] = append([]RewardGrantEntry(nil), mc.Rewards...)
	}
	for _, sq := range cat.SubQuestRewards {
		if sq.SubQuestID == 0 {
			continue
		}
		cp := sq
		if len(sq.Rewards) > 0 {
			cp.Rewards = append([]RewardGrantEntry(nil), sq.Rewards...)
		}
		cc.subQuestRew[subQuestKey{missionID: sq.MissionID, subQuestID: sq.SubQuestID}] = cp
	}
	seenMerc := make(map[uint32]bool, len(cat.UsableNPCMercenaries))
	for _, id := range cat.UsableNPCMercenaries {
		if id == 0 || seenMerc[id] {
			continue
		}
		seenMerc[id] = true
		cc.usableNPCMercs = append(cc.usableNPCMercs, id)
	}
	seenCannon := make(map[uint32]bool, len(cat.AvailableCannons))
	for _, id := range cat.AvailableCannons {
		if id == 0 || id > 0xFFFF || seenCannon[id] {
			continue
		}
		seenCannon[id] = true
		cc.availableCannons = append(cc.availableCannons, id)
	}
	if len(cat.TeamLevelExp) >= 2 && cat.TeamLevelExp[0] == 0 {
		validCurve := true
		for i := 1; i < len(cat.TeamLevelExp); i++ {
			if cat.TeamLevelExp[i] < cat.TeamLevelExp[i-1] {
				validCurve = false
				break
			}
		}
		if validCurve {
			cc.teamLevelExp = append([]uint64(nil), cat.TeamLevelExp...)
		}
	}
	if len(cat.MissionTeamPoints) > 0 {
		cc.missionTeamPoints = make(map[uint32]uint32, len(cat.MissionTeamPoints))
		for mid, pts := range cat.MissionTeamPoints {
			if pts > 0 && pts < 1000000 {
				cc.missionTeamPoints[mid] = pts
			}
		}
	}
	for bid, b64 := range cat.Bullets {
		if bid == 0 || b64 == "" {
			continue
		}
		dec, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("bullet %d invalid base64: %w", bid, err)
		}
		if len(dec) < 4 {
			return nil, fmt.Errorf("bullet %d truncated (%d bytes)", bid, len(dec))
		}
		btype := beU32(dec, 0)
		want := expectedBulletRecordSize(btype)
		if want == 0 {
			return nil, fmt.Errorf("bullet %d has unsupported bullet_type %d", bid, btype)
		}
		if len(dec) != want {
			return nil, fmt.Errorf("bullet %d (type %d) length %d != expected %d", bid, btype, len(dec), want)
		}
		cc.bulletsByID[bid] = dec
	}
	for eid, b64 := range cat.Explodes {
		if eid == 0 || b64 == "" {
			continue
		}
		dec, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("explode %d invalid base64: %w", eid, err)
		}
		if len(dec) != expectedExplodeRecordSize {
			return nil, fmt.Errorf("explode %d length %d != expected %d", eid, len(dec), expectedExplodeRecordSize)
		}
		cc.explodesByID[eid] = dec
	}
	return cc, nil
}

// defaultTeamLevelFloor returns the cumulative Team Points threshold for Team Level lv
// matching ACV's retail offlineexp2teamlv.bin curve when no catalog curve is loaded.
func defaultTeamLevelFloor(lv uint32) uint64 {
	if lv == 0 {
		return 0
	}
	var pts uint64
	for l := uint32(1); l <= lv && l <= 1000; l++ {
		switch {
		case l <= 15:
			pts += 200
		case l <= 30:
			pts += 400
		case l <= 39:
			pts += 800
		case l <= 45:
			pts += 1500
		case l <= 50:
			pts += 2000
		default:
			pts += 2500
		}
	}
	return pts
}

// defaultMissionBaseTeamPoints returns retail base mission Team Points (missionmenudataparam.bin col14)
// when an older shop_catalog.json does not yet carry mission_team_points.
func defaultMissionBaseTeamPoints(missionID uint32) uint32 {
	switch {
	case missionID <= 11:
		return 500 // Story Missions 00..09
	case missionID == 4006:
		return 10
	case missionID == 4048:
		return 50
	case missionID >= 4000 && missionID <= 4047:
		return 100 // Order Missions
	default:
		return 0
	}
}

func (s *Server) teamLevelThresholdLocked(lv uint32) uint64 {
	if s != nil && s.shopCatalog != nil && len(s.shopCatalog.teamLevelExp) >= 2 {
		curve := s.shopCatalog.teamLevelExp
		if int(lv) < len(curve) {
			return curve[lv]
		}
		return curve[len(curve)-1]
	}
	return defaultTeamLevelFloor(lv)
}

func (s *Server) teamLevelForPointsLocked(totalPts uint64) (level uint32, curFloor uint64, nextThresh uint64) {
	if s != nil && s.shopCatalog != nil && len(s.shopCatalog.teamLevelExp) >= 2 {
		curve := s.shopCatalog.teamLevelExp
		maxLv := len(curve) - 1
		// Highest index i where curve[i] <= totalPts.
		lv := sort.Search(len(curve), func(i int) bool { return curve[i] > totalPts }) - 1
		if lv < 0 {
			lv = 0
		}
		next := lv + 1
		if next > maxLv {
			next = maxLv
		}
		return uint32(lv), curve[lv], curve[next]
	}
	var lv uint32
	for lv < 1000 && defaultTeamLevelFloor(lv+1) <= totalPts {
		lv++
	}
	nextLv := lv + 1
	if nextLv > 1000 {
		nextLv = 1000
	}
	return lv, defaultTeamLevelFloor(lv), defaultTeamLevelFloor(nextLv)
}

func (s *Server) missionBaseTeamPointsLocked(missionID uint32) uint32 {
	if s != nil && s.shopCatalog != nil && len(s.shopCatalog.missionTeamPoints) > 0 {
		return s.shopCatalog.missionTeamPoints[missionID]
	}
	return defaultMissionBaseTeamPoints(missionID)
}

func (cc *compiledShopCatalog) setExpansionTiers(tiers []WorkshopExpansionTier) error {
	cp := append([]WorkshopExpansionTier(nil), tiers...)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Tier < cp[j].Tier })
	var prevTier, prevBonus uint32
	for _, t := range cp {
		if t.Tier == 0 || t.Tier <= prevTier || t.ShopKey1 == 0 || t.ShopKey2 == 0 || t.BonusSlots <= prevBonus {
			return errors.New("expansion tiers must have strictly ascending non-zero tier, keys, and cumulative bonus_slots")
		}
		k := shopKeyItemKey{key1: t.ShopKey1, key2: t.ShopKey2}
		if _, dup := cc.expByShopKey[k]; dup {
			return fmt.Errorf("duplicate expansion tier key (%d,%d)", k.key1, k.key2)
		}
		if _, dup := cc.keyByShopKey[k]; dup {
			return fmt.Errorf("expansion tier key (%d,%d) collides with key_item", k.key1, k.key2)
		}
		cc.expByShopKey[k] = t
		prevTier = t.Tier
		prevBonus = t.BonusSlots
	}
	cc.expTiers = cp
	return nil
}

// --- Big-endian acvparts.bin record -> PTSPRM_*_ST protobuf builders ---

func beU16(b []byte, off int) uint32 {
	return uint32(binary.BigEndian.Uint16(b[off : off+2]))
}
func beS16(b []byte, off int) int32 {
	return int32(int16(binary.BigEndian.Uint16(b[off : off+2])))
}
func beU32(b []byte, off int) uint32 {
	return binary.BigEndian.Uint32(b[off : off+4])
}
func beS32(b []byte, off int) int32 {
	return int32(binary.BigEndian.Uint32(b[off : off+4]))
}
func beF32(b []byte, off int) float32 {
	return math.Float32frombits(binary.BigEndian.Uint32(b[off : off+4]))
}

func zeroCustomST() PTSPRMACVCustomST {
	return PTSPRMACVCustomST{
		F1: make([]float32, 48),
		F2: make([]int32, 8),
		F3: make([]int32, 16),
		F4: make([]uint32, 32),
	}
}

func decodeBasicST(raw []byte, partsID, modelID, price, weight, enDrain uint32) PTSPRMBasicST {
	if len(raw) < 0x134 {
		if modelID == 0 {
			modelID = partsID
		}
		return PTSPRMBasicST{
			F1:  partsID,
			F2:  modelID,
			F3:  int32(price),
			F4:  weight,
			F5:  enDrain,
			F13: []uint32{0},
			F14: zeroCustomST(),
		}
	}
	cust := PTSPRMACVCustomST{
		F1: make([]float32, 48),
		F2: make([]int32, 8),
		F3: make([]int32, 16),
		F4: make([]uint32, 32),
	}
	for i := 0; i < 48; i++ {
		cust.F1[i] = beF32(raw, 0x14+i*4)
	}
	for i := 0; i < 8; i++ {
		cust.F2[i] = beS32(raw, 0xD4+i*4)
	}
	for i := 0; i < 16; i++ {
		cust.F3[i] = beS16(raw, 0xF4+i*2)
	}
	for i := 0; i < 32; i++ {
		cust.F4[i] = uint32(raw[0x114+i])
	}
	return PTSPRMBasicST{
		F1:  beU16(raw, 0x00),
		F2:  beU16(raw, 0x02),
		F3:  beS32(raw, 0x04),
		F4:  beU16(raw, 0x08),
		F5:  beU16(raw, 0x0A),
		F6:  int32(int8(raw[0x0C])),
		F7:  uint32(raw[0x0D]),
		F8:  uint32(raw[0x0E]),
		F9:  uint32(raw[0x0F]),
		F10: uint32(raw[0x10]),
		F11: uint32(raw[0x11]),
		F12: uint32(raw[0x12]),
		F13: []uint32{uint32(raw[0x13])},
		F14: cust,
	}
}

func decodeExteriorST(raw []byte, basic PTSPRMBasicST) PTSPRMExteriorST {
	ext := PTSPRMExteriorST{F1: basic}
	if len(raw) >= 0x13C {
		ext.F2 = PTSPRMDefenseST{F1: beU16(raw, 0x134), F2: beU16(raw, 0x136)}
		ext.F3 = beU16(raw, 0x138)
		ext.F4 = beU16(raw, 0x13A)
	}
	return ext
}

// decodeWeaponST decodes the 0x68-byte weapon block (func_018B6A10) starting at raw[off:].
func decodeWeaponST(raw []byte, off int) PTSPRMWeaponST {
	if len(raw) < off+0x68 {
		return PTSPRMWeaponST{
			F9: PTSPRMWeaponSTAttackDecay{F4: make([]uint32, 4)},
		}
	}
	w := raw[off : off+0x68]
	return PTSPRMWeaponST{
		F1: uint32(w[0x00]),
		F2: uint32(w[0x01]),
		F3: uint32(w[0x02]),
		F4: uint32(w[0x03]),
		F5: beU16(w, 0x04),
		F6: beU16(w, 0x06),
		F7: PTSPRMWeaponSTShoot{
			F1:  beS32(w, 0x08),
			F2:  beS32(w, 0x0C),
			F3:  beS32(w, 0x10),
			F4:  beF32(w, 0x14),
			F5:  beF32(w, 0x18),
			F6:  uint32(w[0x1C]),
			F7:  uint32(w[0x1D]),
			F8:  uint32(w[0x1E]),
			F9:  uint32(w[0x1F]),
			F10: int32(int8(w[0x20])),
			F11: int32(int8(w[0x21])),
			F12: beU16(w, 0x22),
			F13: beU16(w, 0x24),
			F14: beU16(w, 0x26),
			F15: beU16(w, 0x28),
			F16: uint32(w[0x2A]),
			F17: uint32(w[0x2B]),
			F18: beF32(w, 0x2C),
			F19: beF32(w, 0x30),
			F20: beF32(w, 0x34),
			F21: beF32(w, 0x38),
			F22: uint32(w[0x3C]),
			F23: uint32(w[0x3D]),
			F24: beU16(w, 0x3E),
		},
		F8: PTSPRMWeaponSTMagazine{
			F1: beU16(w, 0x40),
			F2: beU16(w, 0x42),
			F3: beU16(w, 0x44),
			F4: beU16(w, 0x46),
		},
		F9: PTSPRMWeaponSTAttackDecay{
			F1: beU16(w, 0x48),
			F2: uint32(w[0x4A]),
			F3: uint32(w[0x4B]),
			F4: []uint32{uint32(w[0x4C]), uint32(w[0x4D]), uint32(w[0x4E]), uint32(w[0x4F])},
		},
		F10: PTSPRMWeaponSTBlade{
			F1: beU16(w, 0x50),
			F2: beU16(w, 0x52),
		},
		F11: DamageProperty{
			F1: uint32(w[0x54]),
			F2: uint32(w[0x55]),
			F3: uint32(w[0x56]),
			F4: uint32(w[0x57]),
			F5: beF32(w, 0x58),
			F6: beF32(w, 0x5C),
			F7: beF32(w, 0x60),
			F8: beF32(w, 0x64),
		},
	}
}

// buildPartsItem constructs a complete, IsInitialized()-valid PartsItem for any
// ACV part category (0..6, 10..13), unpacking exact acvparts.bin bytes when
// available or synthesizing a structurally valid fallback otherwise.
func buildPartsItem(cat, partsID, modelID, price, weight, enDrain uint32, raw []byte) *PartsItem {
	basic := decodeBasicST(raw, partsID, modelID, price, weight, enDrain)
	switch cat {
	case 0: // Head (324B)
		st := &PTSPRMHeadST{F1: decodeExteriorST(raw, basic)}
		if len(raw) >= 324 {
			st.F2 = beU16(raw, 0x13C)
			st.F3 = beU16(raw, 0x13E)
			st.F4 = beU16(raw, 0x140)
			st.F5 = beU16(raw, 0x142)
		}
		return &PartsItem{F2: st}
	case 1: // Core (324B)
		st := &PTSPRMCoreST{F1: decodeExteriorST(raw, basic)}
		if len(raw) >= 324 {
			st.F2 = beU16(raw, 0x13C)
			st.F3 = beU16(raw, 0x13E)
			st.F4 = uint32(raw[0x140])
			st.F5 = uint32(raw[0x141])
			st.F6 = beU16(raw, 0x142)
		}
		return &PartsItem{F3: st}
	case 2: // Arms (328B)
		st := &PTSPRMArmsST{F1: decodeExteriorST(raw, basic)}
		if len(raw) >= 328 {
			st.F2 = uint32(raw[0x13C])
			st.F3 = uint32(raw[0x13D])
			st.F4 = beU16(raw, 0x13E)
			st.F5 = beU16(raw, 0x140)
			st.F6 = beU16(raw, 0x142)
			st.F7 = beU16(raw, 0x144)
			st.F8 = uint32(raw[0x146])
			st.F9 = uint32(raw[0x147])
		}
		return &PartsItem{F4: st}
	case 3: // Legs (372B)
		st := &PTSPRMLegsST{
			F1: decodeExteriorST(raw, basic),
			F4: []uint32{0, 0},
			F9: PTSPRMLegsPerfST{F6: make([]uint32, 8)},
		}
		if len(raw) >= 372 {
			st.F2 = uint32(raw[0x13C])
			st.F3 = uint32(raw[0x13D])
			st.F4 = []uint32{uint32(raw[0x13E]), uint32(raw[0x13F])}
			st.F5 = beU16(raw, 0x140)
			st.F6 = beU16(raw, 0x142)
			st.F7 = beU16(raw, 0x144)
			st.F8 = beS16(raw, 0x146)
			perf := PTSPRMLegsPerfST{
				F1: beS32(raw, 0x148),
				F2: beS32(raw, 0x14C),
				F3: beS32(raw, 0x150),
				F4: beS32(raw, 0x154),
				F5: beS32(raw, 0x158),
				F6: make([]uint32, 8),
			}
			for i := 0; i < 8; i++ {
				perf.F6[i] = uint32(raw[0x15C+i])
			}
			st.F9 = perf
			st.F10 = PTSPRMBoosterBasicST{F1: beU32(raw, 0x164), F2: beU32(raw, 0x168)}
			st.F11 = PTSPRMBoosterBasicST{F1: beU32(raw, 0x16C), F2: beU32(raw, 0x170)}
		}
		return &PartsItem{F5: st}
	case 4: // FCS (328B)
		st := &PTSPRMFCSST{F1: basic}
		if len(raw) >= 328 {
			st.F2 = uint32(raw[0x134])
			st.F3 = uint32(raw[0x135])
			st.F4 = beU16(raw, 0x136)
			st.F5 = beU16(raw, 0x138)
			st.F6 = beU16(raw, 0x13A)
			st.F7 = PTSPRMBasicLockST{
				F1: beU16(raw, 0x13C),
				F2: beS16(raw, 0x13E),
				F3: beS16(raw, 0x140),
				F4: beS16(raw, 0x142),
			}
			st.F8 = PTSPRMLockCursorST{
				F1: beS16(raw, 0x144),
				F2: beS16(raw, 0x146),
			}
		}
		return &PartsItem{F8: st}
	case 5: // Generator (324B)
		st := &PTSPRMGeneratorST{F1: basic}
		if len(raw) >= 324 {
			st.F2 = PTSPRMCondenserST{F1: beU32(raw, 0x134)}
			st.F3 = beU32(raw, 0x138)
			st.F4 = beU32(raw, 0x13C)
			st.F5 = beU16(raw, 0x140)
			st.F6 = beU16(raw, 0x142)
		}
		return &PartsItem{F7: st}
	case 6: // Booster (336B)
		st := &PTSPRMBoosterST{
			F1: basic,
			F4: PTSPRMQuickBoosterST{F5: []uint32{0}},
		}
		if len(raw) >= 336 {
			st.F2 = PTSPRMBoosterBasicST{F1: beU32(raw, 0x134), F2: beU32(raw, 0x138)}
			st.F3 = PTSPRMBoosterBasicST{F1: beU32(raw, 0x13C), F2: beU32(raw, 0x140)}
			st.F4 = PTSPRMQuickBoosterST{
				F1: beU32(raw, 0x144),
				F2: beU32(raw, 0x148),
				F3: beU16(raw, 0x14C),
				F4: uint32(raw[0x14E]),
				F5: []uint32{uint32(raw[0x14F])},
			}
		}
		return &PartsItem{F6: st}
	case 10: // ArmUnit (416B)
		st := &PTSPRMArmUnitST{
			F1: basic,
			F2: decodeWeaponST(raw, 0x134),
			F5: []uint32{0, 0},
		}
		if len(raw) >= 416 {
			st.F3 = uint32(raw[0x19C])
			st.F4 = uint32(raw[0x19D])
			st.F5 = []uint32{uint32(raw[0x19E]), uint32(raw[0x19F])}
		}
		return &PartsItem{F14: st}
	case 11: // Back / Overed Weapon (428B)
		st := &PTSPRMBackST{
			F1: basic,
			F2: decodeWeaponST(raw, 0x134),
			F4: []uint32{0, 0, 0},
		}
		if len(raw) >= 428 {
			st.F3 = beS32(raw, 0x19C)
			st.F4 = []uint32{uint32(raw[0x1A0]), uint32(raw[0x1A1]), uint32(raw[0x1A2])}
			st.F5 = uint32(raw[0x1A3])
			st.F6 = uint32(raw[0x1A4])
			st.F7 = uint32(raw[0x1A5])
			st.F8 = uint32(raw[0x1A6])
			st.F9 = uint32(raw[0x1A7])
			st.F10 = beU16(raw, 0x1A8)
			st.F11 = beU16(raw, 0x1AA)
		}
		return &PartsItem{F15: st}
	case 12: // Shoulder (452B)
		st := &PTSPRMShoulderST{
			F1: basic,
			F5: []uint32{0},
			F8: PTSPRMShoulderDeviceST{
				F1: make([]byte, 16),
				F6: []float32{0, 0},
			},
			F9: decodeWeaponST(raw, 0x15C),
		}
		if len(raw) >= 452 {
			st.F2 = uint32(raw[0x134])
			st.F3 = uint32(raw[0x135])
			st.F4 = uint32(raw[0x136])
			st.F5 = []uint32{uint32(raw[0x137])}
			st.F6 = beU16(raw, 0x138)
			st.F7 = beU16(raw, 0x13A)
			dev := make([]byte, 16)
			copy(dev, raw[0x13C:0x14C])
			st.F8 = PTSPRMShoulderDeviceST{
				F1: dev,
				F2: beS16(raw, 0x14C),
				F3: beS16(raw, 0x14E),
				F4: beS16(raw, 0x150),
				F5: beS16(raw, 0x152),
				F6: []float32{beF32(raw, 0x154), beF32(raw, 0x158)},
			}
		}
		return &PartsItem{F12: st}
	case 13: // Recon (308B)
		return &PartsItem{F13: &PTSPRMReconST{F1: basic}}
	default:
		return &PartsItem{}
	}
}

// --- Big-endian Bullet*.bin / BulletArise.bin -> BulletItem / ExplodeData builders ---

func beU8Slice(b []byte, off, n int) []uint32 {
	out := make([]uint32, n)
	for i := 0; i < n; i++ {
		out[i] = uint32(b[off+i])
	}
	return out
}

func trimCStringBytes(b []byte, off, maxLen int) []byte {
	if off >= len(b) || maxLen <= 0 {
		return []byte{}
	}
	end := off + maxLen
	if end > len(b) {
		end = len(b)
	}
	seg := b[off:end]
	n := len(seg)
	for i := 0; i < len(seg); i++ {
		if seg[i] == 0 {
			n = i
			break
		}
	}
	if n >= maxLen {
		n = maxLen - 1
	}
	if n <= 0 {
		return []byte{}
	}
	out := make([]byte, n)
	copy(out, seg[:n])
	return out
}

// weaponBulletAndExplodeIDs extracts positive (bulletID, explodeID) from a weapon
// part's raw acvparts.bin record (PTSPRM_WEAPON_ST.Shoot +0x08 / +0x10).
// ArmUnit (cat 10) and Back/OW (cat 11) embed PTSPRM_WEAPON_ST at +0x134;
// Shoulder (cat 12) embeds it at +0x15C.
func weaponBulletAndExplodeIDs(cat uint32, raw []byte) (uint32, uint32) {
	var woff int
	switch cat {
	case 10, 11:
		woff = 0x134
	case 12:
		woff = 0x15C
	default:
		return 0, 0
	}
	if len(raw) < woff+0x14 {
		return 0, 0
	}
	var bulID, expID uint32
	if v := beS32(raw, woff+0x08); v > 0 {
		bulID = uint32(v)
	}
	if v := beS32(raw, woff+0x10); v > 0 {
		expID = uint32(v)
	}
	return bulID, expID
}

// buildExplodeData decodes a 36-byte BulletArise.bin row into an IsInitialized()-valid
// ExplodeData message (ACVItemData.F7 -> ExplodeData.F10 -> func_018B60E8).
func buildExplodeData(raw []byte) *ExplodeData {
	if len(raw) != expectedExplodeRecordSize {
		return nil
	}
	return &ExplodeData{
		F10: &BulletAriseST{
			F1:  beU32(raw, 0x00),
			F2:  beS32(raw, 0x04),
			F3:  beU32(raw, 0x08),
			F4:  beS32(raw, 0x0C),
			F5:  uint32(raw[0x10]),
			F6:  uint32(raw[0x11]),
			F7:  uint32(raw[0x12]),
			F8:  uint32(raw[0x13]),
			F9:  beF32(raw, 0x14),
			F10: beF32(raw, 0x18),
			F11: beF32(raw, 0x1C),
			F12: beF32(raw, 0x20),
		},
	}
}

// buildBulletItem decodes a raw Bullet*.bin row into an IsInitialized()-valid
// BulletItem message and its ACVItemData.F10 bullet_type discriminator (1..11).
func buildBulletItem(raw []byte) (*BulletItem, uint32) {
	if len(raw) < 4 {
		return nil, 0
	}
	btype := beU32(raw, 0)
	if want := expectedBulletRecordSize(btype); want == 0 || len(raw) != want {
		return nil, 0
	}
	switch btype {
	case 1: // BulletRigidST (0x38B -> BulletItem.F8)
		return &BulletItem{
			F8: &BulletRigidST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: beF32(raw, 0x20),
				F13: beF32(raw, 0x24),
				F14: beF32(raw, 0x28),
				F15: beF32(raw, 0x2C),
				F16: beU16(raw, 0x30),
				F17: beU16(raw, 0x32),
				F18: beF32(raw, 0x34),
			},
		}, 1
	case 2: // BulletEnergyST (0x34B -> BulletItem.F2)
		return &BulletItem{
			F2: &BulletEnergyST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: beF32(raw, 0x20),
				F13: beF32(raw, 0x24),
				F14: beS32(raw, 0x28),
				F15: beU16(raw, 0x2C),
				F16: beU16(raw, 0x2E),
				F17: beF32(raw, 0x30),
			},
		}, 2
	case 3: // BulletMissileST (0x9CB -> BulletItem.F5)
		return &BulletItem{
			F5: &BulletMissileST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: uint32(raw[0x20]),
				F13: uint32(raw[0x21]),
				F14: beU8Slice(raw, 0x22, 2),
				F15: beF32(raw, 0x24),
				F16: beF32(raw, 0x28),
				F17: beF32(raw, 0x2C),
				F18: beS32(raw, 0x30),
				F19: beS32(raw, 0x34),
				F20: beS32(raw, 0x38),
				F21: beS32(raw, 0x3C),
				F22: uint32(raw[0x40]),
				F23: uint32(raw[0x41]),
				F24: beU8Slice(raw, 0x42, 2),
				F25: beF32(raw, 0x44),
				F26: beF32(raw, 0x48),
				F27: beF32(raw, 0x4C),
				F28: beF32(raw, 0x50),
				F29: beF32(raw, 0x54),
				F30: beF32(raw, 0x58),
				F31: uint32(raw[0x5C]),
				F32: uint32(raw[0x5D]),
				F33: beS16(raw, 0x5E),
				F34: beF32(raw, 0x60),
				F35: uint32(raw[0x64]),
				F36: uint32(raw[0x65]),
				F37: uint32(raw[0x66]),
				F38: uint32(raw[0x67]),
				F39: uint32(raw[0x68]),
				F40: uint32(raw[0x69]),
				F41: beU16(raw, 0x6A),
				F42: beS32(raw, 0x6C),
				F43: beF32(raw, 0x70),
				F44: beF32(raw, 0x74),
				F45: uint32(raw[0x78]),
				F46: uint32(raw[0x79]),
				F47: beU8Slice(raw, 0x7A, 2),
				F48: beU32(raw, 0x7C),
				F49: uint32(raw[0x80]),
				F50: uint32(raw[0x81]),
				F51: beU16(raw, 0x82),
				F52: beU16(raw, 0x84),
				F53: beU16(raw, 0x86),
				F54: beF32(raw, 0x88),
				F55: beF32(raw, 0x8C),
				F56: beU8Slice(raw, 0x90, 12),
			},
		}, 3
	case 4: // BulletExplosionST (0x50B -> BulletItem.F7)
		return &BulletItem{
			F7: &BulletExplosionST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: beF32(raw, 0x20),
				F13: beF32(raw, 0x24),
				F14: beF32(raw, 0x28),
				F15: beF32(raw, 0x2C),
				F16: beF32(raw, 0x30),
				F17: beF32(raw, 0x34),
				F18: beF32(raw, 0x38),
				F19: uint32(raw[0x3C]),
				F20: uint32(raw[0x3D]),
				F21: beU8Slice(raw, 0x3E, 18),
			},
		}, 4
	case 5: // BulletBladeST (0x28B -> BulletItem.F4)
		return &BulletItem{
			F4: &BulletBladeST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: uint32(raw[0x20]),
				F13: beU8Slice(raw, 0x21, 3),
				F14: beF32(raw, 0x24),
			},
		}, 5
	case 6: // BulletLaunchEnemyST (0x60B -> BulletItem.F9)
		return &BulletItem{
			F9: &BulletLaunchEnemyST{
				F1:  beU32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: trimCStringBytes(raw, 0x20, 16),
				F13: trimCStringBytes(raw, 0x30, 16),
				F14: trimCStringBytes(raw, 0x40, 32),
			},
		}, 6
	case 7: // BulletEcmST (0x28B -> BulletItem.F1)
		return &BulletItem{
			F1: &BulletEcmST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: beS16(raw, 0x20),
				F13: beS16(raw, 0x22),
				F14: beF32(raw, 0x24),
			},
		}, 7
	case 8: // BulletDecoyST (0x38B -> BulletItem.F3)
		return &BulletItem{
			F3: &BulletDecoyST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: beS16(raw, 0x20),
				F13: beS16(raw, 0x22),
				F14: beF32(raw, 0x24),
				F15: beU8Slice(raw, 0x28, 8),
				F16: beF32(raw, 0x30),
				F17: beF32(raw, 0x34),
			},
		}, 8
	case 9: // BulletGlueST (0x48B -> BulletItem.F6)
		return &BulletItem{
			F6: &BulletGlueST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: beU32(raw, 0x20),
				F13: beF32(raw, 0x24),
				F14: beF32(raw, 0x28),
				F15: beS32(raw, 0x2C),
				F16: beF32(raw, 0x30),
				F17: beF32(raw, 0x34),
				F18: beF32(raw, 0x38),
				F19: beU16(raw, 0x3C),
				F20: beU8Slice(raw, 0x3E, 2),
				F21: beU32(raw, 0x40),
				F22: uint32(raw[0x44]),
				F23: uint32(raw[0x45]),
				F24: beU16(raw, 0x46),
			},
		}, 9
	case 10: // BulletStatusErrorST (0x54B -> BulletItem.F12)
		return &BulletItem{
			F12: &BulletStatusErrorST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beF32(raw, 0x10),
				F9:  beF32(raw, 0x14),
				F10: beF32(raw, 0x18),
				F11: beF32(raw, 0x1C),
				F12: beU16(raw, 0x20),
				F13: beU16(raw, 0x22),
				F14: beS32(raw, 0x24),
				F15: beS16(raw, 0x28),
				F16: beS16(raw, 0x2A),
				F17: beS16(raw, 0x2C),
				F18: beS16(raw, 0x2E),
				F19: beS16(raw, 0x30),
				F20: beS16(raw, 0x32),
				F21: beS16(raw, 0x34),
				F22: uint32(raw[0x36]),
				F23: beU8Slice(raw, 0x37, 29),
			},
		}, 10
	case 11: // BulletReconST (0x44B -> BulletItem.F13)
		return &BulletItem{
			F13: &BulletReconST{
				F1:  beS32(raw, 0x00),
				F2:  uint32(raw[0x04]),
				F3:  uint32(raw[0x05]),
				F4:  uint32(raw[0x06]),
				F5:  uint32(raw[0x07]),
				F6:  beF32(raw, 0x08),
				F7:  beF32(raw, 0x0C),
				F8:  beU8Slice(raw, 0x10, 16),
				F9:  beS32(raw, 0x20),
				F10: beF32(raw, 0x24),
				F11: beF32(raw, 0x28),
				F12: beS16(raw, 0x2C),
				F13: beS16(raw, 0x2E),
				F14: beS16(raw, 0x30),
				F15: beS16(raw, 0x32),
				F16: beU8Slice(raw, 0x34, 16),
			},
		}, 11
	default:
		return nil, 0
	}
}
