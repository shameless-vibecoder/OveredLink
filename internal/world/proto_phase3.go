// SPDX-License-Identifier: MIT
package world

// Phase 3 Conquest, Territory War, Defense Layout, Arbitration, Area Ranking,
// and Headline News Protobuf 2.3.0 messages. Every field number, wire type,
// and required-field bitmask was verified against BLUS30516 v01.03 IsInitialized
// and SerializeWithCachedSizes CFG analysis.

// ---- World / Area / District / Territory Menu ----

// OccupationInfo::IsInitialized (mask 0x3) requires F1..F2.
type OccupationInfo struct {
	F1      uint32  `pb:"1"` // Team ID (0 = NPC/unclaimed)
	F2      float32 `pb:"2"` // Control share (0.0..100.0)
	Unknown []Field
}

// DistrictInfo::IsInitialized (0x01806AB0, mask 0x7F) requires F1..F7.
// Verified against RPC 1088 adapter (0x018AB388) & func_00907398 (3 districts: 1..3):
//
//	F1 = WorldID (13), F2 = AreaID (1..8), F3 = DistrictID (1..3).
type DistrictInfo struct {
	F1      uint32 `pb:"1"` // worldID
	F2      uint32 `pb:"2"` // areaID (1..8)
	F3      uint32 `pb:"3"` // districtID (1..3)
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	Unknown []Field
}

// DistrictRankingInfo::IsInitialized (0x018041A8, mask 0xF) requires F1..F4.
// Verified against func_00FB2428 & func_0090F91C:
//
//	F1 = TeamID, F2 = UTF-8 team name, F3 = points/score, F4 = rank (1..3).
type DistrictRankingInfo struct {
	F1      uint32 `pb:"1"` // teamID
	F2      []byte `pb:"2"` // teamName (UTF-8)
	F3      uint64 `pb:"3"` // points/score
	F4      uint32 `pb:"4"` // rank
	Unknown []Field
}

type DistrictDataForAreaMenu struct {
	F1      DistrictInfo          `pb:"1"`
	F2      []DistrictRankingInfo `pb:"2"`
	Unknown []Field
}

// WorldDataTerritoryGrade::IsInitialized (mask 0x7F) requires F1..F7.
type WorldDataTerritoryGrade struct {
	F1      uint32  `pb:"1"`
	F2      float32 `pb:"2"`
	F3      float32 `pb:"3"`
	F4      uint32  `pb:"4"`
	F5      uint32  `pb:"5"`
	F6      uint32  `pb:"6"`
	F7      uint32  `pb:"7"`
	Unknown []Field
}

// ---- Territory Ownership & Custom Defense Layouts ----

// RPC 1087
type RequestGetTeamOwnBlockInfoList struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // teamID
	F3      uint32 `pb:"3"` // worldID
	F4      uint32 `pb:"4"` // areaID (0 = all)
	Unknown []Field
}

// OwnTeamBlockInfo::MergePartialFromCodedStream (0x01810F10) & adapter (0x018A0FA8):
//
//	F7 (+0x20, tag 0x3A) = UpdateDateInfo, F14 (+0x3C, tag 0x72) = DateTime.
type OwnTeamBlockInfo struct {
	F1      uint32         `pb:"1"`  // areaID
	F2      uint32         `pb:"2"`  // districtID
	F3      uint32         `pb:"3"`  // sectionID
	F4      uint32         `pb:"4"`  // blockID
	F5      uint32         `pb:"5"`  // durability
	F6      uint32         `pb:"6"`  // defensePoints
	F7      UpdateDateInfo `pb:"7"`  // lastUpdated
	F8      uint32         `pb:"8"`  // wins
	F9      uint32         `pb:"9"`  // losses
	F10     uint32         `pb:"10"` // status
	F11     uint32         `pb:"11"` // customFlags
	F12     uint32         `pb:"12"` // territoryGrade
	F13     uint32         `pb:"13"` // lockState
	F14     DateTime       `pb:"14"` // capturedAt
	Unknown []Field
}

type OwnTeamBlockInfoList struct {
	F1      []OwnTeamBlockInfo `pb:"1"`
	Unknown []Field
}

// BlockDynamicInfo (nested in AttackMissionBattleLotResult.F6).
type BlockDynamicInfo struct {
	F1      uint32   `pb:"1"`  // ownerTeamID
	F2      uint32   `pb:"2"`  // durability
	F3      uint32   `pb:"3"`  // defensePoints
	F4      DateTime `pb:"4"`  // capturedAt
	F6      DateTime `pb:"6"`  // updatedAt
	F7      uint32   `pb:"7"`  // wins
	F8      uint32   `pb:"8"`  // losses
	F9      uint32   `pb:"9"`  // status
	F10     bool     `pb:"10"` // locked
	F11     bool     `pb:"11"` // hasCustomDefense
	Unknown []Field
}

// RPC 1058
type RequestGetBlockLandData struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // worldID
	F3      uint32 `pb:"3"` // areaID
	F4      uint32 `pb:"4"` // districtID
	F5      uint32 `pb:"5"` // sectionID
	F6      uint32 `pb:"6"` // blockID
	Unknown []Field
}

type BlockLandData struct {
	F1      []byte `pb:"1"`
	Unknown []Field
}

// RPC 1059
type RequestUpdateBlockLandData struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // worldID
	F3      uint32 `pb:"3"` // areaID
	F4      uint32 `pb:"4"` // districtID
	F5      uint32 `pb:"5"` // sectionID
	F6      uint32 `pb:"6"` // blockID
	F7      []byte `pb:"7"` // defense layout blob
	F8      uint32 `pb:"8"` // defense points / cost
	Unknown []Field
}

// ---- Invasion / Decisive Battle Matchmaking Lots ----

// RPC 1096
type RequestGetAttackableNPCBlock struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // teamID
	F3      uint32 `pb:"3"` // worldID
	F4      uint32 `pb:"4"` // areaID
	F5      uint32 `pb:"5"` // districtID
	Unknown []Field
}

// AttackableNPCBlock::IsInitialized (mask 0x7F) requires F1..F7.
type AttackableNPCBlock struct {
	F1      bool   `pb:"1"` // found
	F2      uint32 `pb:"2"` // worldID
	F3      uint32 `pb:"3"` // areaID
	F4      uint32 `pb:"4"` // districtID
	F5      uint32 `pb:"5"` // sectionID
	F6      uint32 `pb:"6"` // blockID
	F7      uint32 `pb:"7"` // missionID / difficulty
	Unknown []Field
}

// RPC 1113
type RequestNpcDecisiveBattleLot struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // teamID
	F3      uint32 `pb:"3"` // areaID
	F5      int32  `pb:"5"` // mode
	Unknown []Field
}

// NpcDecisiveBattleLotResult::IsInitialized (mask 0x7F) requires F1..F6, F8.
type NpcDecisiveBattleLotResult struct {
	F1      uint32 `pb:"1"` // worldID
	F2      uint32 `pb:"2"` // areaID
	F3      uint32 `pb:"3"` // districtID
	F4      uint32 `pb:"4"` // sectionID
	F5      uint32 `pb:"5"` // blockID
	F6      uint32 `pb:"6"` // targetTeamID (0 = NPC)
	F8      bool   `pb:"8"` // ok
	Unknown []Field
}

// RPC 1114
type RequestUnlockNpcDecisiveBattle struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // worldID
	F3      uint32 `pb:"3"` // areaID
	F4      uint32 `pb:"4"` // districtID
	F5      uint32 `pb:"5"` // sectionID
	F6      uint32 `pb:"6"` // blockID
	Unknown []Field
}

// RPC 1138
type RequestDefenderDecisiveBattleLot struct {
	F1      uint32   `pb:"1"`
	F2      uint32   `pb:"2"`
	F3      uint32   `pb:"3"`
	F4      uint32   `pb:"4"`
	F5      uint32   `pb:"5"`
	F6      uint32   `pb:"6"`
	F7      uint32   `pb:"7"`
	F8      uint32   `pb:"8"`
	F9      []uint32 `pb:"9"`
	F10     []uint32 `pb:"10"`
	Unknown []Field
}

// DefenderDecisiveBattleLotResult::IsInitialized (mask 0x7D) requires F1, F3..F7.
type DefenderDecisiveBattleLotResult struct {
	F1      bool   `pb:"1"`
	F2      []byte `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	Unknown []Field
}

// RPC 1139
type RequestAttackMissionBattleLot struct {
	F1      uint32   `pb:"1"` // playerID
	F2      uint32   `pb:"2"` // teamID
	F3      []uint32 `pb:"3"` // candidate areas
	F4      uint32   `pb:"4"` // areaID
	F5      uint32   `pb:"5"` // districtID
	F6      uint32   `pb:"6"` // sectionID
	F7      uint32   `pb:"7"` // blockID
	F8      uint32   `pb:"8"` // attackType
	F9      bool     `pb:"9"` // allowNPC
	F10     []uint32 `pb:"10"`
	Unknown []Field
}

type AttackMissionBattleLotResult struct {
	F1      uint32           `pb:"1"` // areaID
	F2      uint32           `pb:"2"` // districtID
	F3      uint32           `pb:"3"` // sectionID
	F4      uint32           `pb:"4"` // blockID
	F5      uint32           `pb:"5"` // ownerTeamID
	F6      BlockDynamicInfo `pb:"6"` // live block state
	F7      []byte           `pb:"7"` // matching session token / land hash
	F8      uint32           `pb:"8"` // result code (0 = ok)
	Unknown []Field
}

// ---- Battle Arbitration & Results ----

// RPC 1083
type RequestRegisterArbitrationBattlePrepare struct {
	F1      uint32   `pb:"1"` // playerID
	F2      uint32   `pb:"2"` // teamID
	F3      uint32   `pb:"3"` // battleType
	F4      bool     `pb:"4"` // isAttacker
	F5      []uint32 `pb:"5"` // participant playerIDs
	F6      uint32   `pb:"6"` // areaID
	F7      uint32   `pb:"7"` // districtID
	F8      uint32   `pb:"8"` // blockID
	F9      uint64   `pb:"9"` // battleSessionID
	F10     uint32   `pb:"10"`
	F11     uint32   `pb:"11"`
	Unknown []Field
}

type ArbitrationBattleSessionKey struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

// RPC 1084
type RequestCancelArbitrationBattlePrepare struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint64 `pb:"3"` // sessionKey
	Unknown []Field
}

type PlayerInfoForArbitrationBattleStart struct {
	F1      uint32 `pb:"1"`
	F2      int32  `pb:"2"`
	Unknown []Field
}

// RPC 1085
type RequestArbitrationBattleStart struct {
	F1      uint32                                `pb:"1"`
	F2      uint64                                `pb:"2"` // sessionKey
	F3      uint64                                `pb:"3"`
	F4      []PlayerInfoForArbitrationBattleStart `pb:"4"`
	F5      []PlayerInfoForArbitrationBattleStart `pb:"5"`
	Unknown []Field
}

type BattleArbitrateInfoDestroyData struct {
	Unknown []Field
}

type BattleArbitrateInfoPerPlayer struct {
	F1      uint32                           `pb:"1"`
	F2      bool                             `pb:"2"`
	F3      uint32                           `pb:"3"`
	F4      int32                            `pb:"4"`
	F5      uint32                           `pb:"5"`
	F6      []BattleArbitrateInfoDestroyData `pb:"6"`
	Unknown []Field
}

// RPC 1086
type RequestRegisterArbitrationBattleResult struct {
	F1      uint32                         `pb:"1"`  // playerID
	F2      uint64                         `pb:"2"`  // sessionKey
	F3      uint32                         `pb:"3"`  // winFlag (1 = attacker/caller win)
	F4      uint32                         `pb:"4"`  // areaID
	F5      uint32                         `pb:"5"`  // districtID
	F6      uint32                         `pb:"6"`  // sectionID
	F7      uint32                         `pb:"7"`  // blockID
	F8      uint32                         `pb:"8"`  // attackerTeamID
	F9      uint32                         `pb:"9"`  // defenderTeamID
	F10     uint32                         `pb:"10"` // damageDealt
	F11     uint32                         `pb:"11"` // battleDurationSec
	F12     uint32                         `pb:"12"` // resultCode
	F13     uint64                         `pb:"13"` // score
	F14     uint64                         `pb:"14"` // moneyDelta
	F15     []BattleArbitrateInfoPerPlayer `pb:"15"`
	F16     []uint64                       `pb:"16"`
	F17     uint32                         `pb:"17"`
	F18     uint32                         `pb:"18"`
	F19     []uint32                       `pb:"19"`
	F20     []uint32                       `pb:"20"`
	Unknown []Field
}

// RPC 1090
type RequestCalcArbitrateBattleResult struct {
	F1      RequestRegisterArbitrationBattleResult `pb:"1"`
	Unknown []Field
}

type BattleNormalInfoPerPlayer struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint64 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	Unknown []Field
}

type BattleNormalRewardCheckInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

type BattleNormalInfo struct {
	F1      uint32                        `pb:"1"`
	F2      uint32                        `pb:"2"`
	F3      uint32                        `pb:"3"`
	F4      uint32                        `pb:"4"`
	F5      uint32                        `pb:"5"`
	F6      uint64                        `pb:"6"`
	F7      uint32                        `pb:"7"`
	F8      uint32                        `pb:"8"`
	F10     []BattleNormalInfoPerPlayer   `pb:"10"`
	F11     []BattleNormalRewardCheckInfo `pb:"11"`
	F12     []uint64                      `pb:"12"`
	Unknown []Field
}

// RPC 1089
type RegisterBattleNormalResult struct {
	F1      uint32           `pb:"1"`
	F2      BattleNormalInfo `pb:"2"`
	Unknown []Field
}

type RewardInfo struct {
	F3      uint32 `pb:"3"`
	F4      uint64 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	F8      uint32 `pb:"8"`
	F9      uint32 `pb:"9"`
	F10     uint32 `pb:"10"`
	F11     uint64 `pb:"11"`
	F12     uint64 `pb:"12"`
	Unknown []Field
}

// IntegratedRewardInfo (0x01B9A8D8, IsInitialized 0x017697E8 mask 0x1):
// F1 is the singular required check trigger; F2 is the repeated list of granted rewards.
type IntegratedRewardInfo struct {
	F1      BattleNormalRewardCheckInfo `pb:"1"`
	F2      []RewardInfo                `pb:"2"`
	Unknown []Field
}

type BattleRewardInfo struct {
	F1      uint32                 `pb:"1"`
	F2      uint32                 `pb:"2"`
	F3      uint32                 `pb:"3"`
	F4      uint32                 `pb:"4"`
	F5      uint64                 `pb:"5"`
	F6      int32                  `pb:"6"`
	F7      int32                  `pb:"7"`
	F8      uint32                 `pb:"8"`
	F9      uint32                 `pb:"9"`
	F10     uint32                 `pb:"10"`
	F11     uint64                 `pb:"11"`
	F12     uint32                 `pb:"12"`
	F13     uint64                 `pb:"13"`
	F14     uint32                 `pb:"14"`
	F15     []IntegratedRewardInfo `pb:"15"`
	F16     uint32                 `pb:"16"`
	F17     uint64                 `pb:"17"`
	F18     []uint64               `pb:"18"`
	F19     int32                  `pb:"19"`
	F20     int32                  `pb:"20"`
	F21     float32                `pb:"21"`
	F22     bool                   `pb:"22"`
	F23     bool                   `pb:"23"`
	Unknown []Field
}

type BattleNormalResult struct {
	F1      []BattleRewardInfo `pb:"1"`
	Unknown []Field
}

// RPC 1137
type RequestRegisterAchievementSubQuest struct {
	F1      uint32                        `pb:"1"`
	F2      []BattleNormalRewardCheckInfo `pb:"2"`
	Unknown []Field
}

type AchievementSubQuestReward struct {
	F1      []IntegratedRewardInfo `pb:"1"`
	Unknown []Field
}

// ---- Area Rankings, Headline News & Special Cannons ----

// RPC 1119 (client builder func_0174974C: F1=caller, F2=world/board 13,
// F3=area/ranking selector, F5=count, F6=offset).
type RequestGetAreaRanking struct {
	F1      uint32 `pb:"1"` // caller playerID
	F2      uint32 `pb:"2"` // world/board constant (13)
	F3      uint32 `pb:"3"` // areaID / ranking selector
	F5      uint32 `pb:"5"` // limit
	F6      uint32 `pb:"6"` // offset
	Unknown []Field
}

// AreaRankingSimpleInfo::IsInitialized (mask 0x1F) requires F1, F2, F3, F5, F6.
type AreaRankingSimpleInfo struct {
	F1      uint32 `pb:"1"` // rank
	F2      []byte `pb:"2"` // teamName
	F3      uint32 `pb:"3"` // teamID
	F5      uint32 `pb:"5"` // territoryCount
	F6      uint32 `pb:"6"` // points
	Unknown []Field
}

type AreaRankingSimpleInfoList struct {
	F1      []AreaRankingSimpleInfo `pb:"1"`
	Unknown []Field
}

// RPC 1120
type RequestGetTeamAreaRanking struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // teamID
	F3      uint32 `pb:"3"` // areaID
	F5      uint32 `pb:"5"` // districtID
	Unknown []Field
}

// AreaRankingInfo::IsInitialized (0x017587C4, mask 0xFF) requires F1..F5, F7..F9 (all scalars).
type AreaRankingInfo struct {
	F1      uint32 `pb:"1"` // rank
	F2      []byte `pb:"2"` // teamName
	F3      uint32 `pb:"3"` // teamID
	F4      uint32 `pb:"4"` // areaID
	F5      uint32 `pb:"5"` // territoryCount
	F7      uint64 `pb:"7"` // points
	F8      uint32 `pb:"8"` // wins
	F9      uint32 `pb:"9"` // scalar stat (tag 0x48, required bit 0x80)
	Unknown []Field
}

// RPC 1128
type RequestGetHeadlineNewsList struct {
	F1      uint32 `pb:"1"` // worldID
	F2      uint32 `pb:"2"` // category
	Unknown []Field
}

type HeadlineNewsList struct {
	F1      uint32   `pb:"1"` // total
	F2      []uint64 `pb:"2"` // articleIDs
	Unknown []Field
}

// RPC 1129
type RequestGetHeadlineNewsData struct {
	F1      uint32   `pb:"1"` // worldID
	F2      []uint64 `pb:"2"` // requested articleIDs
	Unknown []Field
}

type HeadlineNewsArticle struct {
	F1      uint32   `pb:"1"`
	F2      uint32   `pb:"2"`
	F3      uint32   `pb:"3"`
	F4      uint32   `pb:"4"`
	F5      uint32   `pb:"5"`
	F6      []byte   `pb:"6"`
	F7      uint32   `pb:"7"`
	F8      []byte   `pb:"8"`
	F9      []byte   `pb:"9"`
	F10     uint64   `pb:"10"`
	F11     uint32   `pb:"11"`
	F12     uint32   `pb:"12"`
	F13     []byte   `pb:"13"`
	F14     DateTime `pb:"14"`
	F15     []byte   `pb:"15"`
	Unknown []Field
}

type HeadlineNewsArticleList struct {
	F1      []HeadlineNewsArticle `pb:"1"`
	Unknown []Field
}

// RPC 1130
type RequestGetAvailableCannonList struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	Unknown []Field
}

type AvailableCannonList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}
