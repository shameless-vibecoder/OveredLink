// SPDX-License-Identifier: MIT
package acvd

import (
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// ACVD Game UDP RPC opcodes (verified directly from BLUS31194 v01.02 func_0181DA08 & func_0181D58C).
const (
	OpWaitForUserLogin                    uint32 = 0x0386
	OpGetLifeAndUniverseAndEverything     uint32 = 0x038C
	OpGetMyUserInfo                       uint32 = 0x038D
	OpRegisterPlayer                      uint32 = 0x038E
	OpGetComment                          uint32 = 0x038F
	OpCreateTeam                          uint32 = 0x0390
	OpGetTeamInfo                         uint32 = 0x0391
	OpGetPlayerEmblem                     uint32 = 0x0392
	OpGetTeamEmblem                       uint32 = 0x0393
	OpGetTeamMemberCommentList            uint32 = 0x0394
	OpGetUserInfoByPlayerID               uint32 = 0x0395
	OpJoinTeamForAutoType                 uint32 = 0x0396
	OpLeaveTeam                           uint32 = 0x0397
	OpSearchTeamIDList                    uint32 = 0x0398
	OpSetTeamEmblemByUGCID                uint32 = 0x0399
	OpTradeMoney                          uint32 = 0x039A
	OpUpdateUserProperty                  uint32 = 0x039C
	OpUpdateLeaderChangeableTeamInfo      uint32 = 0x039D
	OpUpdateMemberChangeableTeamProperty  uint32 = 0x039E
	OpJoinFaction                         uint32 = 0x039F
	OpGetTrialMemberList                  uint32 = 0x03A0
	OpAdmitTrialMember                    uint32 = 0x03A1
	OpGetWorldBasicInfo                   uint32 = 0x03A2
	OpGetFactionSelection                 uint32 = 0x03A3
	OpGetFactionStruggleResult            uint32 = 0x03A4
	OpGetWorldCurrentInfo                 uint32 = 0x03A5
	OpGetNoticeList                       uint32 = 0x03A6
	OpSwitchTeamLeader                    uint32 = 0x03A7
	OpUpdateMemberTeamInfo                uint32 = 0x03A8
	OpUpdateTeamMemberComment             uint32 = 0x03A9
	OpGetTeamInfoList                     uint32 = 0x03AA
	OpDBGPrintServerLog                   uint32 = 0x03AB
	OpGetUserInfoListByPlayerID           uint32 = 0x03AC
	OpJoinTeamForPasswordType             uint32 = 0x03AD
	OpGetVoteKickMember                   uint32 = 0x03AE
	OpVoteKickCancel                      uint32 = 0x03AF
	OpVoteKickTeamRequest                 uint32 = 0x03B0
	OpVoteKickTeamRequestByLeader         uint32 = 0x03B1
	OpJoinTeamForVoteType                 uint32 = 0x03B2
	OpCancelJoinTeamForVoteType           uint32 = 0x03B3
	OpMoveTeamForVoteType                 uint32 = 0x03B4
	OpGetJoiningTeamStatus                uint32 = 0x03B5
	OpGetOwnTeamVoteStatus                uint32 = 0x03B6
	OpVoteJoinTeamRequest                 uint32 = 0x03B7
	OpVoteJoinTeamRequestByLeader         uint32 = 0x03B8
	OpBattleStart                         uint32 = 0x03B9
	OpCancelPrepare                       uint32 = 0x03BA
	OpGetTerritoryCannonLayout            uint32 = 0x03BB
	OpNotifyMatchRoomInfo                 uint32 = 0x03BC
	OpRegisterPrepare                     uint32 = 0x03BD
	OpUpdateTerritoryCannonLayout         uint32 = 0x03BE
	OpRegisterBattleResult                uint32 = 0x03BF
	OpGetTeamRecord                       uint32 = 0x03C0
	OpGetBattleRecord                     uint32 = 0x03C1
	OpRegisterNormalBattleResult          uint32 = 0x03C2
	OpGetWorldLog                         uint32 = 0x03C3
	OpRegisterEmblem                      uint32 = 0x03C4
	OpRegisterACData                      uint32 = 0x03C5
	OpGetACData                           uint32 = 0x03C6
	OpSetPlayerEmblemByUGCID              uint32 = 0x03C7
	OpCheckValidUGCID                     uint32 = 0x03C8
	OpRestoreTerritory                    uint32 = 0x03C9
	OpGetTerritoryInfo                    uint32 = 0x03CA
	OpRegisterMercenary                   uint32 = 0x03CB
	OpSearchMercenary                     uint32 = 0x03CC
	OpGetMercenaryData                    uint32 = 0x03CD
	OpGetMercenaryMessageList             uint32 = 0x03CE
	OpGetMercenaryRank                    uint32 = 0x03CF
	OpGetMercenaryRanking                 uint32 = 0x03D0
	OpGetMercenarySelfRanking             uint32 = 0x03D1
	OpSendMercenaryMessage                uint32 = 0x03D2
	OpUnregisterMercenary                 uint32 = 0x03D3
	OpContinueMercenaryRegistration       uint32 = 0x03D4
	OpGetServerDateTime                   uint32 = 0x03D5
	OpSynchronizeDLCPartsLineup           uint32 = 0x03D6
	OpBuyPlayerShopKeyItem                uint32 = 0x03D7
	OpGetPlayerShopLineupForKeyItem       uint32 = 0x03D8
	OpSyncMoney                           uint32 = 0x03D9
	OpGetPartsInventorySize               uint32 = 0x03DA
	OpGetGarageCustomInfo                 uint32 = 0x03DB
	OpRegisterGarageCustomInfo            uint32 = 0x03DC
	OpBuyPlayerShopForParts               uint32 = 0x03DD
	OpSellPartsItem                       uint32 = 0x03DE
	OpGetPlayerShopLineupForParts         uint32 = 0x03DF
	OpGetPlayerKeyItemList                uint32 = 0x03E2
	OpGetGarageLineupInfo                 uint32 = 0x03E3
	OpGetMyItemSimpleInfoList             uint32 = 0x03E4
	OpReportBadUGCForEmblem               uint32 = 0x03E6
	OpGetRegulationData                   uint32 = 0x03E7
	OpGetWelcomeMessageInfoList           uint32 = 0x03E8
	OpGetWelcomeMessageImageList          uint32 = 0x03E9
	OpCheckValidPlayer                    uint32 = 0x03EB
	OpReportDisconnected                  uint32 = 0x03EE
	OpCreateTeamSession                   uint32 = 0x03EF
	OpJoinTeamSession                     uint32 = 0x03F1
	OpLeaveTeamSession                    uint32 = 0x03F2
	OpKickOutMemberFromTeamSession        uint32 = 0x03F3
	OpSearchTeamSession                   uint32 = 0x03F4
	OpGetWorldTopSS                       uint32 = 0x03F5
	OpApplyWorldTopScreenShot             uint32 = 0x03F6
	OpRegisterPlayerScreenShot            uint32 = 0x03F7
	OpGetWorldTopSSThumbnailList          uint32 = 0x03F8
	OpGetWaitTimeForApplyWorldTopSS       uint32 = 0x03F9
	OpGetWaitTimeForRegisterPlayerSS      uint32 = 0x03FA
	OpReportDisconnectedTeamSessionMember uint32 = 0x03FB
	OpGetMyMedalInfo                      uint32 = 0x03FC
	OpGetMyTeamMedalInfo                  uint32 = 0x03FD
	OpGetPlayerBestMedalList              uint32 = 0x03FE
	OpGetAiEmblem                         uint32 = 0x03FF
	OpGetAiInfo                           uint32 = 0x0400
	OpGetOwnUnacList                      uint32 = 0x0401
	OpUploadAiInfo                        uint32 = 0x0402
	OpGetPlayerRankingList                uint32 = 0x0403
	OpGetMyPlayerRankingInfo              uint32 = 0x0404
	OpGetPlayerRankingDetail              uint32 = 0x0405
	OpGetTeamRankingInfoList              uint32 = 0x0406
	OpGetMyTeamRankingInfo                uint32 = 0x0407
	OpGetDefeatRankingInfo                uint32 = 0x0408
	OpGetMercenaryRankingInfo             uint32 = 0x0409
	OpGetDefeatRankingList                uint32 = 0x040A
	OpGetMyDefeatRankingInfo              uint32 = 0x040B
	OpGetTeamRankingDetail                uint32 = 0x040C
	OpGetAiExtend                         uint32 = 0x040D
	OpUpdateAiExtend                      uint32 = 0x040E
	OpGetMissionSavedata                  uint32 = 0x040F
	OpUploadMissionSavedata               uint32 = 0x0410
	OpSyncOfflineData                     uint32 = 0x0411
	OpDBGRequestPush                      uint32 = 0x0414
	OpCheckRegulationData                 uint32 = 0x0415
	OpGetACDesignFromACOP                 uint32 = 0x0416
	OpGetPersonalAnnounce                 uint32 = 0x0417
	OpSetPersonalAnnounceAlreadyRead      uint32 = 0x0418
	OpStartNegotiate                      uint32 = 0x0419
	OpCancelNegotiate                     uint32 = 0x041A
	OpReportBattleSessionDisconnect       uint32 = 0x041B
	OpReportBriefingEnd                   uint32 = 0x041C
	OpVerifyOwnPartsList                  uint32 = 0x041D
	OpGetTrashPartsList                   uint32 = 0x041E
	OpBanaIDAuthentication                uint32 = 0x041F
	OpCheckValidUGCIDList                 uint32 = 0x0420
)

// Verdict War factions (retail BLUS31194 IDs: 1=Sirius, 2=Venide, 3=Evergreen Family).
const (
	FactionNone      uint32 = 0
	FactionSirius    uint32 = 1
	FactionVenide    uint32 = 2
	FactionEvergreen uint32 = 3
)

// Retail Verdict War world ID & 7 battlefield areas.
const (
	VerdictWarWorldID uint32 = 1
)

type AreaSpec struct {
	ID                uint32    `json:"id"`
	Code              string    `json:"code"`
	Name              string    `json:"name"`
	DefaultFaction    uint32    `json:"default_faction"`
	RegionType        uint32    `json:"region_type"`
	Cities            uint32    `json:"cities"`
	X                 float64   `json:"x"`
	Y                 float64   `json:"y"`
	FrontlineMissions [8]uint32 `json:"-"`
	CustomMission     uint32    `json:"-"`
	BossMission       uint32    `json:"-"`
	PreMission        uint32    `json:"-"`
	PostMission       uint32    `json:"-"`
}

// DefaultVerdictAreas enumerates the 7 retail ACVD Verdict War fronts
// (English names from menu.fmg [30100..30106]; mission IDs from worldareabattlemapparam.bin).
var DefaultVerdictAreas = []AreaSpec{
	{ID: 1, Code: "FRONT-01", Name: "North Frontier", DefaultFaction: FactionSirius, RegionType: 1, Cities: 8, X: 0.56, Y: 0.22,
		FrontlineMissions: [8]uint32{3700, 3710, 3711, 3720, 3721, 3730, 3740, 3750}, CustomMission: 3740, BossMission: 3790, PreMission: 3791, PostMission: 3792},
	{ID: 2, Code: "FRONT-02", Name: "Far East", DefaultFaction: FactionSirius, RegionType: 2, Cities: 8, X: 0.78, Y: 0.34,
		FrontlineMissions: [8]uint32{3600, 3601, 3602, 3603, 3610, 3620, 3621, 3630}, CustomMission: 3630, BossMission: 3690, PreMission: 3691, PostMission: 3692},
	{ID: 3, Code: "FRONT-03", Name: "Middle East", DefaultFaction: FactionVenide, RegionType: 3, Cities: 8, X: 0.66, Y: 0.58,
		FrontlineMissions: [8]uint32{3200, 3201, 3202, 3203, 3210, 3220, 3230, 3231}, CustomMission: 3230, BossMission: 3290, PreMission: 3291, PostMission: 3292},
	{ID: 4, Code: "FRONT-04", Name: "South Frontier", DefaultFaction: FactionVenide, RegionType: 4, Cities: 8, X: 0.32, Y: 0.62,
		FrontlineMissions: [8]uint32{3500, 3501, 3510, 3520, 3521, 3522, 3523, 3530}, CustomMission: 3530, BossMission: 3590, PreMission: 3591, PostMission: 3592},
	{ID: 5, Code: "FRONT-05", Name: "Mid-Continent", DefaultFaction: FactionEvergreen, RegionType: 5, Cities: 8, X: 0.44, Y: 0.46,
		FrontlineMissions: [8]uint32{3400, 3401, 3402, 3403, 3410, 3411, 3420, 3430}, CustomMission: 3420, BossMission: 3490, PreMission: 3491, PostMission: 3492},
	{ID: 6, Code: "FRONT-06", Name: "South Islands", DefaultFaction: FactionEvergreen, RegionType: 6, Cities: 8, X: 0.24, Y: 0.34,
		FrontlineMissions: [8]uint32{3300, 3301, 3302, 3303, 3310, 3311, 3320, 3330}, CustomMission: 3320, BossMission: 3390, PreMission: 3391, PostMission: 3392},
	{ID: 7, Code: "FRONT-07", Name: "New Frontier", DefaultFaction: FactionVenide, RegionType: 7, Cities: 8, X: 0.52, Y: 0.66,
		FrontlineMissions: [8]uint32{3100, 3101, 3103, 3104, 3120, 3121, 3110, 3130}, CustomMission: 3130, BossMission: 3190, PreMission: 3191, PostMission: 3192},
}

// BossSpec defines one retail ACVD Special Sortie World Boss.
type BossSpec struct {
	ID        uint32 `json:"id"`
	Name      string `json:"name"`
	AreaID    uint32 `json:"area_id"`
	AreaName  string `json:"area_name"`
	MissionID uint32 `json:"mission_id,omitempty"`
}

// DefaultSpecialBosses lists the retail Verdict Day Special Sortie bosses.
var DefaultSpecialBosses = []BossSpec{
	{ID: 1, Name: "To-605A / S / D", AreaID: 1, AreaName: "North Frontier", MissionID: 3790},
	{ID: 2, Name: "Spirit Class", AreaID: 2, AreaName: "Far East", MissionID: 3690},
	{ID: 3, Name: "Grey Lotus", AreaID: 3, AreaName: "Middle East", MissionID: 3290},
	{ID: 4, Name: "Scavenger", AreaID: 4, AreaName: "South Frontier", MissionID: 3590},
	{ID: 5, Name: "Hunter", AreaID: 5, AreaName: "Mid-Continent", MissionID: 3490},
	{ID: 6, Name: "Exusia", AreaID: 6, AreaName: "South Islands", MissionID: 3390},
	{ID: 7, Name: "LiV", AreaID: 7, AreaName: "New Frontier", MissionID: 3190},
	{ID: 8, Name: "N-WGIX/v", AreaID: 7, AreaName: "New Frontier", MissionID: 3190},
}

func FactionName(id uint32) string {
	switch id {
	case FactionSirius:
		return "Sirius Corporation"
	case FactionVenide:
		return "Venide"
	case FactionEvergreen:
		return "Evergreen Family"
	default:
		return "Unaligned"
	}
}

// --- Binary-verified SVFWRequestMessage protobuf structs ---

type DateTime struct {
	Year  uint32 `pb:"1"`
	Month uint32 `pb:"2"`
	Day   uint32 `pb:"3"`
	Hour  uint32 `pb:"4"`
	Min   uint32 `pb:"5"`
	Sec   uint32 `pb:"6"`
	Dow   uint32 `pb:"7"`
}

func DateTimeFromTime(t time.Time) DateTime {
	u := t.UTC()
	return DateTime{
		Year:  uint32(u.Year()),
		Month: uint32(u.Month()),
		Day:   uint32(u.Day()),
		Hour:  uint32(u.Hour()),
		Min:   uint32(u.Minute()),
		Sec:   uint32(u.Second()),
		Dow:   uint32(u.Weekday()),
	}
}

type ColorARGB32 struct {
	A uint32 `pb:"1"`
	R uint32 `pb:"2"`
	G uint32 `pb:"3"`
	B uint32 `pb:"4"`
}

type UpdateDateInfo struct {
	F1 uint32   `pb:"1"`
	F2 []byte   `pb:"2"`
	F3 []byte   `pb:"3"`
	F4 DateTime `pb:"4"`
	F5 []byte   `pb:"5"`
}

type EmblemInfo struct {
	UGCID uint64 `pb:"1"`
	Data  []byte `pb:"2"`
	Valid bool   `pb:"3"`
}

type UserInfo struct {
	PlayerID   uint32 `pb:"1"`
	OnlineID   []byte `pb:"2"`
	PilotName  []byte `pb:"3"`
	Comment    []byte `pb:"4"`
	TeamID     uint32 `pb:"6"`
	EmblemUGC  uint64 `pb:"7"`
	FactionID  uint32 `pb:"9"`
	PlayerRank uint32 `pb:"10"`
	TitleID    uint32 `pb:"11"`
	Money      uint64 `pb:"12"`
	RegionID   uint32 `pb:"13"`
	MercActive bool   `pb:"14"`
	OnlineFlag bool   `pb:"15"`
}

type MyUserInfoResp struct {
	PlayerID   uint32 `pb:"1"`
	OnlineID   []byte `pb:"2"`
	PilotName  []byte `pb:"3"`
	TeamID     uint32 `pb:"5"`
	EmblemUGC  uint64 `pb:"6"`
	FactionID  uint32 `pb:"8"`
	PlayerRank uint32 `pb:"9"`
	TitleID    uint32 `pb:"10"`
	Money      uint64 `pb:"11"`
	Comment    []byte `pb:"12"`
	RegionID   uint32 `pb:"13"`
	MercActive bool   `pb:"14"`
	OnlineFlag bool   `pb:"15"`
}

type CityBasicInfo struct {
	CityID uint32 `pb:"1"`
	Kind   uint32 `pb:"2"`
}

type AreaBasicInfo struct {
	AreaID         uint32          `pb:"1"`
	DefaultFaction uint32          `pb:"2"`
	RegionType     uint32          `pb:"3"`
	Cities         []CityBasicInfo `pb:"4"`
}

type SeasonInfo struct {
	SeasonID uint32   `pb:"1"`
	Status   uint32   `pb:"2"`
	WarCycle uint32   `pb:"3"`
	Start    DateTime `pb:"4"`
	End      DateTime `pb:"5"`
}

type WorldBasicInfo struct {
	WorldID     uint32          `pb:"1"`
	Season      SeasonInfo      `pb:"2"`
	SeasonNum   uint32          `pb:"3"`
	Areas       []AreaBasicInfo `pb:"4"`
	WorldStatus uint32          `pb:"5"`
	FactionIDs  []uint32        `pb:"6"`
	WorldStart  DateTime        `pb:"7"`
	Flags       uint32          `pb:"8"`
}

type AreaCurrentInfo struct {
	AreaID             uint32   `pb:"1"`
	ControllingFaction uint32   `pb:"2"`
	UpdatedAt          DateTime `pb:"3"`
	Power              int32    `pb:"4"`
}

type WorldWarEventInfo struct {
	EventID    uint64   `pb:"1"`
	BossID     uint32   `pb:"2"`
	AreaID     uint32   `pb:"3"`
	State      uint32   `pb:"4"`
	StartsAt   DateTime `pb:"5"`
	RemainingS uint32   `pb:"6"`
}

type HeadLineNews struct {
	F1   uint32   `pb:"1"`
	F2   uint32   `pb:"2"`
	F3   uint32   `pb:"3"`
	F4   uint32   `pb:"4"`
	F5   uint32   `pb:"5"`
	Time DateTime `pb:"6"`
}

type WorldCurrentInfo struct {
	WorldID   uint32              `pb:"1"`
	SeasonID  uint32              `pb:"2"`
	Phase     uint32              `pb:"3"`
	Areas     []AreaCurrentInfo   `pb:"4"`
	Status    uint32              `pb:"5"`
	ServerNow DateTime            `pb:"6"`
	Headlines []HeadLineNews      `pb:"7"`
	Events    []WorldWarEventInfo `pb:"8"`
}

type TeamMemberInfo struct {
	PlayerID uint32 `pb:"1"`
	Role     uint32 `pb:"2"`
	Rank     int32  `pb:"3"`
	Flags    uint32 `pb:"4"`
}

type TeamRankInfo struct {
	Rank   uint32 `pb:"1"`
	Points uint32 `pb:"2"`
	Wins   uint32 `pb:"3"`
	Losses uint32 `pb:"4"`
}

type TeamInfo struct {
	TeamID       uint32           `pb:"1"`
	LeaderID     uint32           `pb:"2"`
	Rank         int32            `pb:"3"`
	Name         []byte           `pb:"4"`
	Comment      []byte           `pb:"5"`
	JoinType     uint32           `pb:"6"`
	PlayStyle    uint32           `pb:"7"`
	RegionID     uint32           `pb:"8"`
	LanguageID   uint32           `pb:"9"`
	FactionID    uint32           `pb:"10"`
	TeamLevel    uint32           `pb:"11"`
	TeamPoints   uint32           `pb:"12"`
	MemberCount  uint32           `pb:"13"`
	PasswordHint []byte           `pb:"14"`
	EmblemUGC    uint64           `pb:"15"`
	CreatedAt    UpdateDateInfo   `pb:"16"`
	ColorMain    ColorARGB32      `pb:"19"`
	UpdatedAt    UpdateDateInfo   `pb:"20"`
	Recruiting   uint32           `pb:"21"`
	ExtraDate    UpdateDateInfo   `pb:"22"`
	AreaID       uint32           `pb:"25"`
	Tag          []byte           `pb:"26"`
	Flags        uint32           `pb:"27"`
	Members      []TeamMemberInfo `pb:"28"`
	TerrCount    uint32           `pb:"29"`
	RankInfo     TeamRankInfo     `pb:"30"`
	SeasonWins   uint32           `pb:"31"`
}

type TeamSessionInfo struct {
	SessionID   uint64 `pb:"1"`
	TeamID      uint32 `pb:"2"`
	HostID      uint32 `pb:"3"`
	RoomArchive []byte `pb:"4"`
	HostOnline  []byte `pb:"5"`
	State       int32  `pb:"6"`
	MemberCount uint32 `pb:"7"`
}

type SessionMemberInfo struct {
	PlayerID uint32 `pb:"1"`
	OnlineID []byte `pb:"2"`
	Role     uint32 `pb:"3"`
	IsHost   bool   `pb:"4"`
}

type ACVSmallItemInfo struct {
	ItemID   uint64 `pb:"1"`
	Category uint32 `pb:"2"`
	PartID   uint32 `pb:"3"`
	TuneType int32  `pb:"4"`
	Flag     bool   `pb:"5"`
	Count    uint32 `pb:"6"`
}

// KeyItem matches BLUS31194 KeyItem::SerializeWithCachedSizes (0x018B5690):
// 1=uint64 serial, 2=uint32 category_id (prefixed), 3=uint32 param_row_id.
type KeyItem struct {
	Serial   uint64 `pb:"1"`
	Category uint32 `pb:"2"`
	KeyID    uint32 `pb:"3"`
}

// PlayerShopLineupForParts matches BLUS31194 (0x018C3CA8, IsInit 0x1F: all 5 required).
type PlayerShopLineupForParts struct {
	ShopID   uint32 `pb:"1"`
	LineupID uint32 `pb:"2"`
	Category uint32 `pb:"3"`
	PartID   uint32 `pb:"4"`
	Price    uint32 `pb:"5"`
}

// PlayerShopLineupForKeyItem matches BLUS31194 (0x018C422C, IsInit 0x1F: all 5 required).
type PlayerShopLineupForKeyItem struct {
	ShopKey1   uint32 `pb:"1"`
	CategoryID uint32 `pb:"2"`
	ShopKey2   uint32 `pb:"3"`
	ParamRowID uint32 `pb:"4"`
	Price      uint32 `pb:"5"`
}

type GarageCustomInfo struct {
	ThemeID   uint32 `pb:"1"`
	PropsMask uint64 `pb:"2"`
}

type BattleRewardInfo struct {
	GrossReward uint64            `pb:"3"`
	Expenses    uint64            `pb:"4"`
	NetReward   uint64            `pb:"5"`
	NewMoney    uint64            `pb:"6"`
	TeamPoints  uint64            `pb:"7"`
	Quests      []QuestRewardInfo `pb:"8"`
	RankDelta   uint32            `pb:"9"`
}

// PushMatchingResult matches BLUS31194 PushRequestMatchingResult (0x018C6DF0 -> r4+0x690..0x6B8, IsInit 0x1FF: all 9 required).
//   - pb:4 (+0x6A4) MatchType indexes 0x01DF538C:
//       1..3 = Human PvP (table.second == 1 -> runs func_00F37200 30.0s opponent room-join wait)
//       4    = Special / World Boss PvE (table.second == 0 -> immediate solo/team room via func_00F34DA4)
//       5    = UNAC / AI Squad Interception PvE (table.second == 0)
//       6    = Normal Sortie Sub-Mission PvE fallback (table.second == 0, client also auto-resolves area PreMission via func_00899498)
//   - pb:5 (+0x6A8) AttackSide: 1 = Attacker, 2 = Defender
//   - pb:6 (+0x6AC) MissionID: worldareabattlemapparam.bin ID (3100..3792)
//   - pb:7 (+0x6B0) OpponentTeamID: opposing human TeamID (0 for Solo/PvE/Boss)
//   - pb:8 (+0x6B4) OpponentFaction: 1..3 for PvP; 5 (AI Force 0xFAB) or 6 (Boss Force 0xFAC) for Solo/PvE
//   - pb:9 (+0x6B8) HasHumanOpponent: true for PvP, false for Solo/PvE/Boss (selects loc_00F38A20 NPC briefing path)
type PushMatchingResult struct {
	MatchID           uint64 `pb:"1"`
	OpponentPrepareID uint64 `pb:"2"`
	IsHost            bool   `pb:"3"`
	MatchType         uint32 `pb:"4"`
	AttackSide        uint32 `pb:"5"`
	MissionID         uint32 `pb:"6"`
	OpponentTeamID    uint32 `pb:"7"`
	OpponentFaction   uint32 `pb:"8"`
	HasHumanOpponent  bool   `pb:"9"`
}

// PushBattleResultFixed matches BLUS31194 PushRequestBattleResultFixed (0x018C6988, IsInit 0x1F: all 5 required).
type PushBattleResultFixed struct {
	MatchID    uint64           `pb:"1"`
	AreaID     uint32           `pb:"2"`
	ResultCode uint32           `pb:"3"`
	TeamID     uint32           `pb:"4"`
	Reward     BattleRewardInfo `pb:"5"`
}

type QuestRewardInfo struct {
	F1 uint32 `pb:"1"`
	F2 uint32 `pb:"2"`
	F3 uint32 `pb:"3"`
	F5 uint32 `pb:"5"`
}

type WelcomeMessageInfo struct {
	ID    uint32 `pb:"1"`
	Body  []byte `pb:"2"`
	Title []byte `pb:"3"`
}

type PersonalAnnounce struct {
	ID    uint32   `pb:"1"`
	Title []byte   `pb:"2"`
	Body  []byte   `pb:"3"`
	Time  DateTime `pb:"4"`
	Read  bool     `pb:"5"`
}

type Notice struct {
	ID       uint32   `pb:"1"`
	Type     uint32   `pb:"2"`
	SenderID uint32   `pb:"3"`
	Body     []byte   `pb:"4"`
	Time     DateTime `pb:"5"`
}

type MercenarySearchResultInfo struct {
	PlayerID   uint32   `pb:"1"`
	OnlineID   []byte   `pb:"2"`
	PilotName  []byte   `pb:"3"`
	Comment    []byte   `pb:"4"`
	Fee        uint32   `pb:"5"`
	Rank       uint32   `pb:"6"`
	Wins       uint32   `pb:"7"`
	Matches    uint32   `pb:"8"`
	Registered DateTime `pb:"9"`
	RegionID   uint32   `pb:"10"`
}

type RankingBasicInfo struct {
	Rank  uint32 `pb:"1"`
	Score uint32 `pb:"2"`
	Extra uint32 `pb:"3"`
}

type PlayerRankingInfo struct {
	PlayerID  uint32 `pb:"1"`
	OnlineID  []byte `pb:"2"`
	PilotName []byte `pb:"3"`
	Rank      int32  `pb:"4"`
	Score     uint32 `pb:"5"`
}

type TeamRankingInfo struct {
	TeamID uint32 `pb:"1"`
	Name   []byte `pb:"2"`
	Rank   int32  `pb:"3"`
	Score  uint32 `pb:"4"`
}

type DefeatRankingInfo struct {
	Rank      uint32 `pb:"1"`
	PlayerID  uint32 `pb:"2"`
	OnlineID  []byte `pb:"3"`
	PilotName []byte `pb:"4"`
	BossID    uint32 `pb:"5"`
	Defeats   uint32 `pb:"6"`
}

// marshalPB marshals a pb-tagged struct using worldcore.MarshalProto.
func marshalPB(msg any) []byte {
	b, err := worldcore.MarshalProto(msg)
	if err != nil {
		return nil
	}
	return b
}
