// SPDX-License-Identifier: MIT
package world

// Phase 2 ACVRequestMessage Protobuf 2.3.0 definitions extracted directly from
// BLUS30516 v01.03 SerializeWithCachedSizes / MergePartialFromCodedStream /
// IsInitialized routines.

// ---- Batch User & Team Queries ----

type GetUserInfoList struct {
	F1      [][]byte `pb:"1"`
	Unknown []Field
}

type GetUserInfoListByPlayerID struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

type UserInfoList struct {
	F1      []UserInfo `pb:"1"`
	Unknown []Field
}

type GetTeamInfoList struct {
	F1      []uint32 `pb:"1"`
	F2      uint32   `pb:"2"`
	Unknown []Field
}

type TeamInfoList struct {
	F1      []TeamInfo `pb:"1"`
	Unknown []Field
}

type GetIDList struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type TeamIDList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

// ---- Team Management & Roster RPCs ----

type ModifyMemberChangableTeamInfo struct {
	F1      uint32       `pb:"1"`
	F5      uint32       `pb:"5"`
	F8      *uint32      `pb:"8"`
	F9      *uint32      `pb:"9"`
	F10     *uint32      `pb:"10"`
	F11     *ColorARGB32 `pb:"11"`
	F13     *uint32      `pb:"13"`
	F14     *uint32      `pb:"14"`
	F20     *uint32      `pb:"20"`
	F23     *uint32      `pb:"23"`
	F24     []byte       `pb:"24"`
	Unknown []Field
}

type ModifyLeaderChangableTeamInfo struct {
	F1      uint32 `pb:"1"`
	F5      uint32 `pb:"5"`
	F6      int32  `pb:"6"`
	F7      []byte `pb:"7"`
	F18     uint32 `pb:"18"`
	F22     []byte `pb:"22"`
	Unknown []Field
}

type AddTeamMember struct {
	F1      uint32   `pb:"1"`
	F2      []uint32 `pb:"2"`
	Unknown []Field
}

type RequestJoinTeam struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type RequestJoinTeamForAutoType struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type RequestJoinTeamForPasswordType struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      []byte `pb:"3"`
	Unknown []Field
}

type RequestMoveTeam struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type RequestLeaveTeam struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type CancelJoinTeam struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type SwitchTeamLeader struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      uint64 `pb:"3"`
	Unknown []Field
}

type RequestUpdateMemberTeamInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

type VoteJoinTeamRequest struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      int32  `pb:"4"`
	Unknown []Field
}

type GetOwnTeamVoteStatus struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      uint64 `pb:"3"`
	F4      int32  `pb:"4"`
	Unknown []Field
}

// OneVoteStatus (0x01B9C868, IsInitialized 0x0175864C mask 0x7):
// F1=applicantPlayerID, F2=callerVote (0=none,1=permit,2=reject), F3=overallResult (0=open,1=approved,2=rejected).
type OneVoteStatus struct {
	F1      uint32 `pb:"1"`
	F2      int32  `pb:"2"`
	F3      int32  `pb:"3"`
	Unknown []Field
}

// OwnTeamVoteStatus::IsInitialized (0x0175FE70) requires F2 (0=join, 1=kick); F1 is repeated entries.
type OwnTeamVoteStatus struct {
	F1      []OneVoteStatus `pb:"1"`
	F2      int32           `pb:"2"`
	Unknown []Field
}

type GetJoiningTeamStatus struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      uint64 `pb:"3"`
	Unknown []Field
}

// JoiningTeamStatus.TeamStatus (0x01B9C790, IsInitialized 0x017585EC mask 0x3):
// F1=teamID, F2=status (0=pending, 1=approved/joinable, 2=rejected).
type TeamStatus struct {
	F1      uint32 `pb:"1"`
	F2      int32  `pb:"2"`
	Unknown []Field
}

// JoiningTeamStatus::IsInitialized (0x0175BEA8) accepts an empty list.
type JoiningTeamStatus struct {
	F1      []TeamStatus `pb:"1"`
	Unknown []Field
}

type RequestVoteKickTeamRequest struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      int32  `pb:"4"`
	Unknown []Field
}

type RequestGetVoteKickMember struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

// VoteKickMember::IsInitialized (0x01758640) requires F1.
type VoteKickMember struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

type RequestGetTeamRecord struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

// TeamVersusRecord::IsInitialized (0x017585EC, mask 0x3) requires F1..F2.
type TeamVersusRecord struct {
	F1      bool   `pb:"1"`
	F2      []byte `pb:"2"`
	Unknown []Field
}

// TeamRecord::IsInitialized (0x0175BF64) requires F1..F3 + valid F4 elements.
type TeamRecord struct {
	F1      uint32             `pb:"1"`
	F2      uint32             `pb:"2"`
	F3      float32            `pb:"3"`
	F4      []TeamVersusRecord `pb:"4"`
	Unknown []Field
}

// ---- Team Comments & Welcome Bulletins ----

type RequestGetTeamMemberCommentList struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

// TeamMemberComment::IsInitialized (0x017585EC, mask 0x3) requires F1..F2.
type TeamMemberComment struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	Unknown []Field
}

type TeamMemberCommentList struct {
	F1      []TeamMemberComment `pb:"1"`
	Unknown []Field
}

type RequestGetTeamMemberCommentListForWelcomeMessage struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

type TeamMemberCommentForWelcomeMessage struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	Unknown []Field
}

type TeamMemberCommentListForWelcomeMessage struct {
	F1      []TeamMemberCommentForWelcomeMessage `pb:"1"`
	Unknown []Field
}

type RequestUpdateTeamMemberComment struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      []byte `pb:"3"`
	Unknown []Field
}

// ---- Player & Team Emblems / UGC ----

type RequestGetTeamEmblem struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

// TeamEmblem::IsInitialized (0x017587A8, mask 0x7) requires F1..F3.
type TeamEmblem struct {
	F1      []byte `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      bool   `pb:"3"`
	Unknown []Field
}

type RequestSetTeamEmblem struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      []byte `pb:"4"`
	Unknown []Field
}

// SetTeamEmblemResult::IsInitialized (0x017637A8) requires F1 and nested F2 (TeamInfo).
type SetTeamEmblemResult struct {
	F1      []byte   `pb:"1"`
	F2      TeamInfo `pb:"2"`
	Unknown []Field
}

type RequestSetTeamEmblemByUGCID struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint64 `pb:"3"`
	F4      []byte `pb:"4"`
	Unknown []Field
}

type RequestSetPlayerEmblem struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	Unknown []Field
}

type RequestSetPlayerEmblemByUGCID struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      []byte `pb:"3"`
	Unknown []Field
}

type RequestRegisterEmblem struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      uint64 `pb:"4"`
	Unknown []Field
}

// RegisterdEmblemUGCID::IsInitialized (0x017586F4) requires F1.
type RegisterdEmblemUGCID struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

type RequestCheckValidUGCID struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

// ---- Mercenary System ----

type RequestRegisterMercenary struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      []byte `pb:"5"`
	Unknown []Field
}

type RequestUnregisterMercenary struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

type RequestContinueMercenaryRegistrationTask struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

type RequestGetMercenaryData struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

// MercenaryData::IsInitialized (0x01758640) requires F1.
type MercenaryData struct {
	F1      []byte `pb:"1"`
	Unknown []Field
}

type RequestSearchMercenary struct {
	F1      uint32   `pb:"1"`
	F2      uint32   `pb:"2"`
	F3      []byte   `pb:"3"`
	F4      uint32   `pb:"4"`
	F5      uint32   `pb:"5"`
	F6      uint32   `pb:"6"`
	F7      uint32   `pb:"7"`
	F8      []uint32 `pb:"8"`
	F9      uint32   `pb:"9"`
	Unknown []Field
}

// SearchMercenaryResult::IsInitialized (0x01763640) requires F1..F10 including nested DateTime F9.
type SearchMercenaryResult struct {
	F1      uint32   `pb:"1"`
	F2      []byte   `pb:"2"`
	F3      []byte   `pb:"3"`
	F4      []byte   `pb:"4"`
	F5      uint32   `pb:"5"`
	F6      uint32   `pb:"6"`
	F7      uint32   `pb:"7"`
	F8      uint32   `pb:"8"`
	F9      DateTime `pb:"9"`
	F10     uint32   `pb:"10"`
	Unknown []Field
}

// SearchMercenaryResultList uses field tag 8 (verified in EBOOT.elf SerializeWithCachedSizes).
type SearchMercenaryResultList struct {
	F8      []SearchMercenaryResult `pb:"8"`
	Unknown []Field
}

type SendMercenaryMessageInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type RequestSendMessageToMercenary struct {
	F1      uint32                     `pb:"1"`
	F2      uint32                     `pb:"2"`
	F3      []SendMercenaryMessageInfo `pb:"3"`
	Unknown []Field
}

type RequestGetMercenaryMessageList struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

// GetMercenaryMessageInfo::IsInitialized (0x0176358C) requires F1..F7 including DateTime F3.
type GetMercenaryMessageInfo struct {
	F1      uint32   `pb:"1"`
	F2      uint32   `pb:"2"`
	F3      DateTime `pb:"3"`
	F4      []byte   `pb:"4"`
	F5      []byte   `pb:"5"`
	F6      []byte   `pb:"6"`
	F7      []byte   `pb:"7"`
	Unknown []Field
}

type GetMercenaryMessageInfoList struct {
	F1      []GetMercenaryMessageInfo `pb:"1"`
	Unknown []Field
}

type RequestGetMercenaryRank struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

// MercenaryRankInfo::IsInitialized (0x01758640) requires F1.
type MercenaryRankInfo struct {
	F1      int32 `pb:"1"`
	Unknown []Field
}

type RequestGetMercenaryRankingInfoList struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

// MercenaryRankingInfo::IsInitialized (0x01758690, mask 0x3F) requires F1..F4, F6, F7.
type MercenaryRankingInfo struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      int32  `pb:"4"`
	F6      uint32 `pb:"6"`
	F7      []byte `pb:"7"`
	Unknown []Field
}

type MercenaryRankingInfoList struct {
	F1      []MercenaryRankingInfo `pb:"1"`
	Unknown []Field
}

type RequestGetSelfMercenaryRankingInfo struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

type RequestGetUsableNpcMercenaryList struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type UsableNpcMercenaryList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

// ---- Co-op Rendezvous, Game Sessions & Mock Battle Sessions ----

type CreateGameSessionInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

type JoinGameSessionInfo struct {
	F1      uint64 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

// GameSessionInfo::IsInitialized (0x017585B4, mask 0xF) requires F1..F4.
type GameSessionInfo struct {
	F1      uint64 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

type CheckInGameSessionResult struct {
	F1      uint64 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	Unknown []Field
}

type RequestCreateBattleSession struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	Unknown []Field
}

type RequestLockBattleSession struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	Unknown []Field
}

// LockBattleSessionResult::IsInitialized (0x01758580, mask 0x3) requires F1..F2.
type LockBattleSessionResult struct {
	F1      bool   `pb:"1"`
	F2      uint64 `pb:"2"`
	Unknown []Field
}

type RequestUnlockBattleSession struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	Unknown []Field
}

type RequestRegisterMatchingSession struct {
	F1      uint32   `pb:"1"`
	F2      bool     `pb:"2"`
	F3      uint32   `pb:"3"`
	F4      uint64   `pb:"4"`
	F5      uint32   `pb:"5"`
	F6      uint32   `pb:"6"`
	F7      uint32   `pb:"7"`
	F8      uint32   `pb:"8"`
	F9      uint32   `pb:"9"`
	F10     uint32   `pb:"10"`
	F11     []byte   `pb:"11"`
	F12     uint32   `pb:"12"`
	F13     []uint32 `pb:"13"`
	F14     int32    `pb:"14"`
	F15     []uint32 `pb:"15"`
	Unknown []Field
}

type RequestContinueMatchingSessionRegistration struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

type RequestUnregisterMatchingSession struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      bool   `pb:"3"`
	Unknown []Field
}

type RequestGetAreaMatchingStatus struct {
	F1      uint32 `pb:"1"`
	F2      int32  `pb:"2"`
	Unknown []Field
}

// AreaMatchingStatus::IsInitialized (0x0175864C, mask 0x7) requires F1..F3.
type AreaMatchingStatus struct {
	F1      uint32 `pb:"1"`
	F2      int32  `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

type AreaMatchingStatusList struct {
	F1      []AreaMatchingStatus `pb:"1"`
	Unknown []Field
}
