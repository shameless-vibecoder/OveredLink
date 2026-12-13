// SPDX-License-Identifier: MIT
package world

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

// Weapon Performance Growth (0/9 -> 9/9) & Mission/Sub-Quest/Meta Achievement Rewards.
//
// Binary-verified against BLUS30516 v01.03:
//   - Shop GrowTypeDialog (func_0041C41C / 0x019396B0): sends F7 in 1..6 for growable
//     Arm Units (Cat 10 where PTSPRM_BASIC_ST+0x0D bGrowEnable != 0).
//   - Post-battle triggers: RPC 1089 (BattleNormalInfo.F12 []uint64) and RPC 1086/1090
//     (RequestRegisterArbitrationBattleResult.F16 []uint64). Client immediately follows
//     with RPC 1029 (RequestGetItemDataList) to reload updated stats & CurGrow (F18),
//     unlocking Trophy #8 upon reaching CurGrow == MaxGrow (9/9).
//   - GrowWeaponParam (func_004483BC): client applies 10 absolute fields from
//     PTSPRM_ARMUNIT_ST (raw+0x134), of which 6 correspond directly to the 6 Shop
//     tendency bars at 0x019396B0: Attack Power (w+0x58), Reload Time (w+0x24),
//     Firing Stability (w+0x06), Optimal Range (w+0x48), Shot Speed (w+0x14),
//     and Lock Time (w+0x3E), plus Impact Force (w+0x5C) scaled modestly with Power.

const (
	maxGrowTypeID           = 6
	maxClaimedRewardsPlayer = 2048
	maxBattleEquipGrowIDs   = 32
	maxRewardChecksPerRPC   = 32
)

type growStatBand struct {
	min, max float64
}

// growProfile mirrors EBOOT.elf .rodata @ 0x019396B0 (the 6 Shop tuning profiles).
// Values are 0..100 scale where 50 is baseline neutral:
//   - Power, OptRange, ShotSpeed: >50 boosts (up to +22% at 100), <50 trades off (down to -12% at 0).
//   - Reload, FiringPerf, LockTime: <50 improves/reduces (down to -22% at 0), >50 trades off (up to +12% at 100).
type growProfile struct {
	power      growStatBand
	reload     growStatBand
	firingPerf growStatBand
	optRange   growStatBand
	shotSpeed  growStatBand
	lockTime   growStatBand
}

var armUnitGrowProfiles = [maxGrowTypeID + 1]growProfile{
	// 0: None
	{},
	// 1: Power (UI idx 0)
	{
		power: growStatBand{70, 85}, reload: growStatBand{50, 85}, firingPerf: growStatBand{55, 85},
		optRange: growStatBand{60, 80}, shotSpeed: growStatBand{65, 85}, lockTime: growStatBand{50, 80},
	},
	// 2: Specialized for Power (UI idx 1)
	{
		power: growStatBand{65, 100}, reload: growStatBand{60, 100}, firingPerf: growStatBand{65, 90},
		optRange: growStatBand{55, 90}, shotSpeed: growStatBand{55, 90}, lockTime: growStatBand{70, 100},
	},
	// 3: Rapid-Fire (UI idx 2)
	{
		power: growStatBand{15, 45}, reload: growStatBand{10, 35}, firingPerf: growStatBand{65, 80},
		optRange: growStatBand{55, 65}, shotSpeed: growStatBand{55, 65}, lockTime: growStatBand{10, 35},
	},
	// 4: Specialized for Rapid-Fire (UI idx 3)
	{
		power: growStatBand{0, 40}, reload: growStatBand{0, 45}, firingPerf: growStatBand{70, 100},
		optRange: growStatBand{50, 70}, shotSpeed: growStatBand{50, 70}, lockTime: growStatBand{0, 45},
	},
	// 5: Accuracy (UI idx 4)
	{
		power: growStatBand{30, 45}, reload: growStatBand{50, 65}, firingPerf: growStatBand{15, 30},
		optRange: growStatBand{60, 85}, shotSpeed: growStatBand{60, 80}, lockTime: growStatBand{50, 65},
	},
	// 6: Specialized for Accuracy (UI idx 5)
	{
		power: growStatBand{25, 40}, reload: growStatBand{55, 70}, firingPerf: growStatBand{0, 40},
		optRange: growStatBand{75, 100}, shotSpeed: growStatBand{75, 100}, lockTime: growStatBand{55, 70},
	},
}

// isPartGrowable checks PTSPRM_BASIC_ST+0x0D (bGrowEnable) on Cat 10 Arm Units.
// If raw catalog bytes are absent (e.g. minimal synthetic catalog), Cat 10 defaults to growable.
func isPartGrowable(cat uint32, raw []byte) bool {
	if cat != 10 {
		return false
	}
	if len(raw) > 0x0D {
		return raw[0x0D] != 0
	}
	return true
}

// deterministicBandSample picks a reproducible score in [b.min, b.max] from (itemID, salt)
// so each weapon instance has authentic ACV tuning roll variation while advancing smoothly
// and monotonically across missions 1/9 -> 9/9 without cumulative rounding drift.
func deterministicBandSample(itemID uint64, salt uint64, b growStatBand) float64 {
	x := itemID ^ (salt * 0x9E3779B97F4A7C15)
	x ^= x >> 30
	x *= 0xBF58476D1CE4E5B9
	x ^= x >> 27
	x *= 0x94D049BB133111EB
	x ^= x >> 31
	u := float64(x&0xFFFFFF) / float64(0xFFFFFF)
	return b.min + u*(b.max-b.min)
}

func growMultiplierHigherBetter(score, frac float64) float64 {
	var maxDelta float64
	if score >= 50.0 {
		maxDelta = ((score - 50.0) / 50.0) * 0.22
	} else {
		maxDelta = -((50.0 - score) / 50.0) * 0.12
	}
	return 1.0 + maxDelta*frac
}

func growMultiplierLowerBetter(score, frac float64) float64 {
	var maxDelta float64
	if score <= 50.0 {
		maxDelta = -((50.0 - score) / 50.0) * 0.22
	} else {
		maxDelta = ((score - 50.0) / 50.0) * 0.12
	}
	return 1.0 + maxDelta*frac
}

func scaleU16Stat(base uint16, mult float64) uint16 {
	if base == 0 {
		return 0
	}
	v := math.Round(float64(base) * mult)
	if v < 1 {
		v = 1
	} else if v > 65535 {
		v = 65535
	}
	return uint16(v)
}

func scaleF32Stat(base float32, mult float64) float32 {
	if base <= 0 || math.IsNaN(float64(base)) || math.IsInf(float64(base), 0) {
		return base
	}
	v := math.Round(float64(base) * mult)
	if v < 1 {
		v = 1
	}
	return float32(v)
}

// computeGrownArmUnitRecord produces a mutated copy of a 416-byte Cat 10 acvparts.bin
// record for (itemID, growType, curGrow, maxGrow).
func computeGrownArmUnitRecord(baseRaw []byte, itemID uint64, growType int32, curGrow, maxGrow uint32) []byte {
	if len(baseRaw) != 416 || growType < 1 || growType > maxGrowTypeID || curGrow == 0 || maxGrow == 0 {
		return nil
	}
	if curGrow > maxGrow {
		curGrow = maxGrow
	}
	frac := float64(curGrow) / float64(maxGrow)
	prof := armUnitGrowProfiles[growType]

	out := append([]byte(nil), baseRaw...)
	w := out[0x134:] // PTSPRM_WEAPON_ST (0x68 bytes)

	sPower := deterministicBandSample(itemID, 1, prof.power)
	sReload := deterministicBandSample(itemID, 2, prof.reload)
	sFiring := deterministicBandSample(itemID, 3, prof.firingPerf)
	sRange := deterministicBandSample(itemID, 4, prof.optRange)
	sSpeed := deterministicBandSample(itemID, 5, prof.shotSpeed)
	sLock := deterministicBandSample(itemID, 6, prof.lockTime)

	// 1. Attack Power (w+0x58 f32) + Impact Force (w+0x5C f32, half the power delta).
	mPower := growMultiplierHigherBetter(sPower, frac)
	dmgBase := math.Float32frombits(binary.BigEndian.Uint32(w[0x58:0x5C]))
	dmgNew := scaleF32Stat(dmgBase, mPower)
	binary.BigEndian.PutUint32(w[0x58:0x5C], math.Float32bits(dmgNew))

	impBase := math.Float32frombits(binary.BigEndian.Uint32(w[0x5C:0x60]))
	mImpact := 1.0 + (mPower-1.0)*0.5
	impNew := scaleF32Stat(impBase, mImpact)
	binary.BigEndian.PutUint32(w[0x5C:0x60], math.Float32bits(impNew))

	// 2. Reload Time (w+0x24 u16, lower is faster).
	mReload := growMultiplierLowerBetter(sReload, frac)
	reloadBase := binary.BigEndian.Uint16(w[0x24:0x26])
	binary.BigEndian.PutUint16(w[0x24:0x26], scaleU16Stat(reloadBase, mReload))

	// 3. Firing Stability / Performance (w+0x06 u16, lower is tighter/more accurate).
	mFiring := growMultiplierLowerBetter(sFiring, frac)
	firingBase := binary.BigEndian.Uint16(w[0x06:0x08])
	binary.BigEndian.PutUint16(w[0x06:0x08], scaleU16Stat(firingBase, mFiring))

	// 4. Optimal Range / Attenuation Distance (w+0x48 u16, higher is better).
	mRange := growMultiplierHigherBetter(sRange, frac)
	rangeBase := binary.BigEndian.Uint16(w[0x48:0x4A])
	binary.BigEndian.PutUint16(w[0x48:0x4A], scaleU16Stat(rangeBase, mRange))

	// 5. Shot Speed / Muzzle Velocity (w+0x14 f32, higher is better).
	mSpeed := growMultiplierHigherBetter(sSpeed, frac)
	speedBase := math.Float32frombits(binary.BigEndian.Uint32(w[0x14:0x18]))
	binary.BigEndian.PutUint32(w[0x14:0x18], math.Float32bits(scaleF32Stat(speedBase, mSpeed)))

	// 6. Lock Time (w+0x3E u16, lower is faster, only if base > 0).
	mLock := growMultiplierLowerBetter(sLock, frac)
	lockBase := binary.BigEndian.Uint16(w[0x3E:0x40])
	binary.BigEndian.PutUint16(w[0x3E:0x40], scaleU16Stat(lockBase, mLock))

	return out
}

// growEquippedArmUnitsLocked advances CurGrow (+1 up to MaxGrow) and recomputes the
// grown 416-byte Cat 10 record for each deduplicated equipped server Arm Unit belonging
// to any eligible sortie participant. Returns true if any item changed.
func (s *Server) growEquippedArmUnitsLocked(participants []*player, itemIDs []uint64) bool {
	if len(participants) == 0 || len(itemIDs) == 0 {
		return false
	}
	limit := len(itemIDs)
	if limit > maxBattleEquipGrowIDs {
		limit = maxBattleEquipGrowIDs
	}
	want := make(map[uint64]bool, limit)
	for _, id := range itemIDs[:limit] {
		if id >= minServerItemID {
			want[id] = true
		}
	}
	if len(want) == 0 {
		return false
	}
	changed := false
	seenP := make(map[uint32]bool, len(participants))
	for _, p := range participants {
		if p == nil || seenP[p.info.F1] {
			continue
		}
		seenP[p.info.F1] = true
		for i := range p.items {
			it := &p.items[i]
			if !want[it.ItemID] {
				continue
			}
			delete(want, it.ItemID) // grow each itemID at most once per sortie
			if it.Category != 10 || it.MaxGrow == 0 || it.CurGrow >= it.MaxGrow {
				continue
			}
			if it.GrowType < 1 || it.GrowType > maxGrowTypeID {
				continue
			}
			// Always compute from clean base v01.03 catalog record when available to prevent drift.
			var baseRaw []byte
			if _, craw := s.lookupCatalogPartLocked(it.Category, it.PartsID); len(craw) == 416 {
				baseRaw = craw
			} else if it.RawParamB64 != "" {
				if dec, err := base64.StdEncoding.DecodeString(it.RawParamB64); err == nil && len(dec) == 416 {
					baseRaw = dec
				}
			}
			if len(baseRaw) == 416 && !isPartGrowable(it.Category, baseRaw) {
				it.MaxGrow = 0
				continue
			}
			it.CurGrow++
			it.IsCustom = true
			if len(baseRaw) == 416 {
				if grown := computeGrownArmUnitRecord(baseRaw, it.ItemID, it.GrowType, it.CurGrow, it.MaxGrow); len(grown) == 416 {
					it.RawParamB64 = base64.StdEncoding.EncodeToString(grown)
				}
			}
			changed = true
		}
	}
	return changed
}

// --- Mission Clear, Sub-Quest (RPC 1089 F15) & Meta-Achievement (RPC 1137) Rewards ---

func (p *player) hasClaimedReward(key string) bool {
	if p == nil || len(p.claimedRewards) == 0 {
		return false
	}
	return p.claimedRewards[key]
}

func (p *player) markClaimedReward(key string) {
	if p == nil || key == "" {
		return
	}
	if p.claimedRewards == nil {
		p.claimedRewards = make(map[string]bool)
	}
	if len(p.claimedRewards) < maxClaimedRewardsPlayer {
		p.claimedRewards[key] = true
	}
}

func cloneStringSet(src map[string]bool) map[string]bool {
	if len(src) == 0 {
		return nil
	}
	cp := make(map[string]bool, len(src))
	for k, v := range src {
		if v {
			cp[k] = true
		}
	}
	return cp
}

// applyRewardGrantLocked mints one RewardGrantEntry onto player p (and p's team for team_points),
// returning the wire RewardInfo plus whether state was mutated.
func (s *Server) applyRewardGrantLocked(p *player, g RewardGrantEntry, now time.Time) (RewardInfo, bool) {
	switch g.Type {
	case "money":
		if g.Money == 0 {
			return RewardInfo{}, false
		}
		addPlayerMoneyLocked(p, int64(g.Money))
		return RewardInfo{F3: 1, F4: g.Money}, true

	case "team_points":
		if g.TeamPoints == 0 {
			return RewardInfo{}, false
		}
		if p.info.F3 != 0 {
			if tm, ok := s.teams[p.info.F3]; ok {
				prevRank := tm.F15
				tm.F14 += g.TeamPoints
				// Simple level-up curve: 1 rank per 100 team points (capped at 500).
				newRank := uint32(1) + tm.F14/100
				if newRank > 500 {
					newRank = 500
				}
				if newRank > tm.F15 {
					tm.F15 = newRank
					s.teams[p.info.F3] = normalizeTeamInfo(tm)
					if prevRank > 0 {
						s.pushTeamNoticeLocked(p.info.F3, noticeTypeTeamRankUp, now)
					}
				} else {
					s.teams[p.info.F3] = normalizeTeamInfo(tm)
				}
			}
		}
		return RewardInfo{F3: 6, F5: g.TeamPoints}, true

	case "part":
		if !validPartCategory(g.Category) || g.PartsID == 0 {
			return RewardInfo{}, false
		}
		// Non-ArmUnit reward parts (e.g. Overed Weapons cat=11, Shoulders cat=12) are unique.
		if g.Category != 10 && p.hasPartCatID(g.Category, g.PartsID) {
			return RewardInfo{}, false
		}
		if len(p.items) >= p.maxInventorySlots() {
			return RewardInfo{}, false
		}
		var price uint32
		var rawB64 string
		var maxGrow uint32
		if ce, craw := s.lookupCatalogPartLocked(g.Category, g.PartsID); ce != nil {
			price = ce.Price
			if len(craw) > 0 {
				// Embed raw_param_b64 for non-shop reward parts (e.g. cat=11 Overed Weapons).
				if g.Category == 11 {
					rawB64 = base64.StdEncoding.EncodeToString(craw)
				}
				if isPartGrowable(g.Category, craw) {
					maxGrow = defaultArmUnitMaxGrow
				}
			} else if g.Category == 10 {
				maxGrow = defaultArmUnitMaxGrow
			}
		}
		itemID := s.allocItemIDLocked()
		p.items = append(p.items, OwnedPart{
			ItemID:      itemID,
			Category:    g.Category,
			PartsID:     g.PartsID,
			Price:       price,
			MaxGrow:     maxGrow,
			CreatorPSN:  string(sanitizeUTF8Bytes(p.info.F2, maxPlayerFieldBytes)),
			CreatorName: string(sanitizeUTF8Bytes(p.info.F4, maxPlayerFieldBytes)),
			RawParamB64: rawB64,
		})
		return RewardInfo{
			F3:  2,
			F6:  0,
			F7:  g.PartsID,
			F8:  g.Category,
			F12: itemID,
		}, true

	case "key_item":
		if g.CategoryID == 0 || g.ParamRowID == 0 {
			return RewardInfo{}, false
		}
		if p.hasKeyItem(g.CategoryID, g.ParamRowID) || len(p.keyItems) >= maxShopKeyItems {
			return RewardInfo{}, false
		}
		serial := s.allocKeyItemSerialLocked()
		p.keyItems = append(p.keyItems, OwnedKeyItem{
			Serial: serial,
			KeyID:  g.CategoryID,
			Value:  g.ParamRowID,
		})
		return RewardInfo{
			F3:  3,
			F9:  g.CategoryID,
			F10: g.ParamRowID,
		}, true
	}
	return RewardInfo{}, false
}

// grantMissionAndSubQuestRewardsLocked evaluates first-time single-mission clear and
// per-mission sub-quest rewards for one cleared sortie participant in RPC 1089.
func (s *Server) grantMissionAndSubQuestRewardsLocked(p *player, missionID uint32, checks []BattleNormalRewardCheckInfo, now time.Time) ([]IntegratedRewardInfo, bool) {
	if p == nil || s.shopCatalog == nil {
		return nil, false
	}
	var out []IntegratedRewardInfo
	mutated := false

	// 1. Single-mission clear rewards (condType == 100).
	if grants := s.shopCatalog.missionClearRew[missionID]; len(grants) > 0 {
		claimKey := fmt.Sprintf("mission:%d", missionID)
		if !p.hasClaimedReward(claimKey) {
			var rews []RewardInfo
			for _, g := range grants {
				if ri, ok := s.applyRewardGrantLocked(p, g, now); ok {
					rews = append(rews, ri)
					mutated = true
				}
			}
			p.markClaimedReward(claimKey)
			mutated = true
			if len(rews) > 0 {
				out = append(out, IntegratedRewardInfo{
					F1: BattleNormalRewardCheckInfo{F1: 100, F2: missionID, F3: 0, F4: 0},
					F2: rews,
				})
			}
		}
	}

	// 2. Per-mission Sub-Quest rewards (condType == 1000, F2 = missionID, F3 = subquestID).
	limit := len(checks)
	if limit > maxRewardChecksPerRPC {
		limit = maxRewardChecksPerRPC
	}
	seenSQ := make(map[subQuestKey]bool, limit)
	for _, chk := range checks[:limit] {
		if chk.F1 != 1000 || chk.F3 == 0 {
			continue
		}
		// Only accept checks matching the cleared missionID (prevents cross-mission spoofing).
		if chk.F2 != missionID {
			continue
		}
		sk := subQuestKey{missionID: chk.F2, subQuestID: chk.F3}
		if seenSQ[sk] {
			continue
		}
		seenSQ[sk] = true
		sq, ok := s.shopCatalog.subQuestRew[sk]
		if !ok {
			continue
		}
		claimKey := fmt.Sprintf("subq:%d:%d", sk.missionID, sk.subQuestID)
		if p.hasClaimedReward(claimKey) {
			continue
		}
		var rews []RewardInfo
		if sq.Money > 0 {
			if ri, ok := s.applyRewardGrantLocked(p, RewardGrantEntry{Type: "money", Money: sq.Money}, now); ok {
				rews = append(rews, ri)
				mutated = true
			}
		}
		if sq.TeamPoints > 0 {
			if ri, ok := s.applyRewardGrantLocked(p, RewardGrantEntry{Type: "team_points", TeamPoints: sq.TeamPoints}, now); ok {
				rews = append(rews, ri)
				mutated = true
			}
		}
		for _, g := range sq.Rewards {
			if ri, ok := s.applyRewardGrantLocked(p, g, now); ok {
				rews = append(rews, ri)
				mutated = true
			}
		}
		p.markClaimedReward(claimKey)
		mutated = true
		if len(rews) > 0 {
			out = append(out, IntegratedRewardInfo{
				F1: BattleNormalRewardCheckInfo{F1: 1000, F2: chk.F2, F3: chk.F3, F4: 0},
				F2: rews,
			})
		}
	}
	return out, mutated
}

// grantMetaAchievementRewardsLocked handles RPC 1137 (RequestRegisterAchievementSubQuest),
// settling cross-mission meta-achievements (F1=1000, F2=9999, F3=901..904 -> Overed Weapons & Emblems).
func (s *Server) grantMetaAchievementRewardsLocked(p *player, checks []BattleNormalRewardCheckInfo, now time.Time) ([]IntegratedRewardInfo, bool) {
	if p == nil || s.shopCatalog == nil || len(checks) == 0 {
		return nil, false
	}
	limit := len(checks)
	if limit > maxRewardChecksPerRPC {
		limit = maxRewardChecksPerRPC
	}
	var out []IntegratedRewardInfo
	mutated := false
	seen := make(map[uint32]bool, limit)
	for _, chk := range checks[:limit] {
		if chk.F1 != 1000 || chk.F2 != 9999 || chk.F3 == 0 || seen[chk.F3] {
			continue
		}
		seen[chk.F3] = true
		grants := s.shopCatalog.metaByID[chk.F3]
		if len(grants) == 0 {
			continue
		}
		claimKey := fmt.Sprintf("meta:%d", chk.F3)
		if p.hasClaimedReward(claimKey) {
			continue
		}
		var rews []RewardInfo
		for _, g := range grants {
			if ri, ok := s.applyRewardGrantLocked(p, g, now); ok {
				rews = append(rews, ri)
				mutated = true
			}
		}
		p.markClaimedReward(claimKey)
		mutated = true
		if len(rews) > 0 {
			out = append(out, IntegratedRewardInfo{
				F1: BattleNormalRewardCheckInfo{F1: 1000, F2: 9999, F3: chk.F3, F4: 0},
				F2: rews,
			})
		}
	}
	return out, mutated
}
