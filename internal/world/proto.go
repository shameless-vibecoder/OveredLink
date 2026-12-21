// SPDX-License-Identifier: MIT
package world

import "github.com/shameless-vibecoder/OveredLink/internal/worldcore"

// Field keeps raw unknown values losslessly. Bytes is owned by the parsed message.
type Field = worldcore.Field
type ProtoWriter = worldcore.ProtoWriter

const maxProtoFields = worldcore.MaxProtoFields

func ZigZag64(v uint64) int64              { return worldcore.ZigZag64(v) }
func ZigZag32(v uint64) int32              { return worldcore.ZigZag32(v) }
func ParseProto(b []byte) ([]Field, error) { return worldcore.ParseProto(b) }
func DumpProto(b []byte) string            { return worldcore.DumpProto(b) }
func writeField(w *ProtoWriter, f Field)   { worldcore.WriteField(w, f) }
func MarshalProto(message any) ([]byte, error) {
	return worldcore.MarshalProto(message)
}
func UnmarshalProto(b []byte, message any) error {
	return worldcore.UnmarshalProto(b, message)
}

// Numeric field names are intentional: the supplied wire inventory does not
// establish semantic names or true cardinality for most fields. Unresolved
// field_None entries remain in Unknown rather than receiving guessed tags.

type GetServiceStatus struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      uint64 `pb:"4"`
	Unknown []Field
}

func (m GetServiceStatus) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetServiceStatus) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetServiceStatusResponse struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      bool   `pb:"3"`
	F4      int32  `pb:"4"`
	Unknown []Field
}

func (m GetServiceStatusResponse) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetServiceStatusResponse) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WaitForUserLogin struct {
	F1      []byte `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m WaitForUserLogin) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WaitForUserLogin) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type DateTime struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	Unknown []Field
}

func (m DateTime) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *DateTime) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetServerDateTime struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m GetServerDateTime) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetServerDateTime) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ServerTime struct {
	F1      DateTime `pb:"1"`
	Unknown []Field
}

func (m ServerTime) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ServerTime) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ServerPing struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

func (m ServerPing) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ServerPing) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestCheckValidPlayer struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestCheckValidPlayer) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestCheckValidPlayer) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestRegisterPlayer struct {
	F1      []byte `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	F8      uint64 `pb:"8"`
	Unknown []Field
}

func (m RequestRegisterPlayer) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestRegisterPlayer) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type CreateUserInfo struct {
	F1      []byte `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	Unknown []Field
}

func (m CreateUserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *CreateUserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetUserInfo struct {
	F1      []byte `pb:"1"`
	Unknown []Field
}

func (m GetUserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetUserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetUserInfoByPlayerID struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m GetUserInfoByPlayerID) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetUserInfoByPlayerID) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ModifyUserInfo struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	Unknown []Field
}

func (m ModifyUserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ModifyUserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestCheckRegulationData struct {
	F2      []byte `pb:"2"`
	Unknown []Field
}

func (m RequestCheckRegulationData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestCheckRegulationData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RegulationCheckResult struct {
	F1      bool   `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m RegulationCheckResult) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RegulationCheckResult) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type FixedPartsInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m FixedPartsInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *FixedPartsInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type SyncKeyItemInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m SyncKeyItemInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *SyncKeyItemInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// RequestSyncOfflineData (RPC 1144, func_017459A0):
// F1=playerID, F2=offline-acquired parts to add (unique_id <= 9999),
// F3=online part unique_ids (> 9999) sold/discarded offline to delete,
// F4=offline-unlocked KeyItems (0x20000|id decals, 0x30000|id workshop themes).
type RequestSyncOfflineData struct {
	F1      uint32            `pb:"1"`
	F2      []FixedPartsInfo  `pb:"2"`
	F3      []uint64          `pb:"3"`
	F4      []SyncKeyItemInfo `pb:"4"`
	Unknown []Field
}

func (m RequestSyncOfflineData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestSyncOfflineData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestSyncMoney struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      uint64 `pb:"3"`
	F4      uint64 `pb:"4"`
	Unknown []Field
}

func (m RequestSyncMoney) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestSyncMoney) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type SyncMoneyResult struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

func (m SyncMoneyResult) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *SyncMoneyResult) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type CreateTeam struct {
	F1      uint32 `pb:"1"`
	F3      []byte `pb:"3"`
	F4      []byte `pb:"4"`
	F7      int32  `pb:"7"`
	F8      []byte `pb:"8"`
	F9      uint32 `pb:"9"`
	F10     uint32 `pb:"10"`
	F11     uint32 `pb:"11"`
	F14     uint32 `pb:"14"`
	F15     uint32 `pb:"15"`
	F18     uint32 `pb:"18"`
	F20     uint32 `pb:"20"`
	F21     uint32 `pb:"21"`
	F22     uint32 `pb:"22"`
	Unknown []Field
}

func (m CreateTeam) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *CreateTeam) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// GetTeamInfo (RPC 1005, client builder func_016FB3C0): F1=teamID, F2=playerID.
type GetTeamInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m GetTeamInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetTeamInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type TeamMemberInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m TeamMemberInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *TeamMemberInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ColorARGB32 struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

func (m ColorARGB32) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ColorARGB32) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type UpdateDateInfo struct {
	F1      uint32   `pb:"1"`
	F2      []byte   `pb:"2"`
	F3      []byte   `pb:"3"`
	F4      DateTime `pb:"4"`
	F5      []byte   `pb:"5"`
	Unknown []Field
}

func (m UpdateDateInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *UpdateDateInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type TeamInfo struct {
	F1      uint32           `pb:"1"`
	F3      []byte           `pb:"3"`
	F4      []byte           `pb:"4"`
	F6      uint64           `pb:"6"`
	F7      []TeamMemberInfo `pb:"7"`
	F8      uint32           `pb:"8"`
	F9      uint32           `pb:"9"`
	F10     uint32           `pb:"10"`
	F11     uint32           `pb:"11"`
	F12     ColorARGB32      `pb:"12"`
	F14     uint32           `pb:"14"`
	F15     uint32           `pb:"15"`
	F16     int32            `pb:"16"`
	F17     []byte           `pb:"17"`
	F18     uint32           `pb:"18"`
	F20     uint32           `pb:"20"`
	F21     uint64           `pb:"21"`
	F22     uint32           `pb:"22"`
	F23     uint64           `pb:"23"`
	F24     uint32           `pb:"24"`
	F27     []byte           `pb:"27"`
	F30     uint64           `pb:"30"`
	F31     uint64           `pb:"31"`
	F32     uint64           `pb:"32"`
	F33     UpdateDateInfo   `pb:"33"`
	F34     UpdateDateInfo   `pb:"34"`
	F35     []byte           `pb:"35"`
	F36     uint32           `pb:"36"`
	F37     uint32           `pb:"37"`
	F38     UpdateDateInfo   `pb:"38"`
	Unknown []Field
}

func (m TeamInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *TeamInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type UserInfo struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      []byte `pb:"4"`
	F5      []byte `pb:"5"`
	F6      uint64 `pb:"6"`
	F7      uint32 `pb:"7"`
	F8      uint32 `pb:"8"`
	F9      uint32 `pb:"9"`
	F10     uint32 `pb:"10"`
	F11     uint64 `pb:"11"`
	F12     []byte `pb:"12"`
	F13     uint32 `pb:"13"`
	F14     bool   `pb:"14"`
	Unknown []Field
}

func (m UserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *UserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// TeamSearchItem (ACVRequestMessage.TeamSearchItem, MergePartialFromCodedStream
// 0x01800748) carries one filter predicate in RequestSearchTeamIDList.F3.
// Field 3 is unused in the compiled schema; F1 selects the predicate kind:
// 1=TeamName (F2), 3=Language (F4), 4=Nationality (F5), 5=Stance (F6),
// 6=Base (F7), 7=JoinType (F8, 0..3), 8=Activity (F9, 0/1).
type TeamSearchItem struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	F8      uint32 `pb:"8"`
	F9      uint32 `pb:"9"`
	Unknown []Field
}

func (m TeamSearchItem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *TeamSearchItem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// RequestSearchTeamIDList (0x0180A3C0): F1=maxCount (32), F2=offset (0),
// F3=repeated TeamSearchItem predicates, F4=sortOrder (0/1).
type RequestSearchTeamIDList struct {
	F1      uint64           `pb:"1"`
	F2      uint64           `pb:"2"`
	F3      []TeamSearchItem `pb:"3"`
	F4      uint32           `pb:"4"`
	Unknown []Field
}

func (m RequestSearchTeamIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestSearchTeamIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type SearchTeamIDList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

func (m SearchTeamIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *SearchTeamIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetWorldIDList struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestGetWorldIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetWorldIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WorldIDList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

func (m WorldIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WorldIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetAreaIDList struct {
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m RequestGetAreaIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetAreaIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type AreaIDList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

func (m AreaIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AreaIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetAvailableBossMissionList struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetAvailableBossMissionList) MarshalBinary() ([]byte, error) { return MarshalProto(m) }
func (m *RequestGetAvailableBossMissionList) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type AvailableBossMissionList struct {
	F1      []BossMissionInfo `pb:"1"`
	Unknown []Field
}

func (m AvailableBossMissionList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AvailableBossMissionList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type BossMissionInfo struct {
	F1      uint32   `pb:"1"`
	F2      DateTime `pb:"2"`
	F3      DateTime `pb:"3"`
	Unknown []Field
}

func (m BossMissionInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *BossMissionInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPlayerEmblem struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestGetPlayerEmblem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetPlayerEmblem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PlayerEmblem struct {
	F1      []byte `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      bool   `pb:"3"`
	Unknown []Field
}

func (m PlayerEmblem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerEmblem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetACData struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetACData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetACData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestRegisterACData struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	Unknown []Field
}

func (m RequestRegisterACData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestRegisterACData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ACData struct {
	F1      []byte `pb:"1"`
	Unknown []Field
}

func (m ACData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ACData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetDLCStatus struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetDLCStatus) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetDLCStatus) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type DLCStatus struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	Unknown []Field
}

func (m DLCStatus) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *DLCStatus) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetDLCAdditionalInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetDLCAdditionalInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetDLCAdditionalInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type DLCAdditionalInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

func (m DLCAdditionalInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *DLCAdditionalInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPartsInventorySize struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetPartsInventorySize) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetPartsInventorySize) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PartsInventorySize struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m PartsInventorySize) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PartsInventorySize) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetGarageCustomInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetGarageCustomInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetGarageCustomInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GarageCustomInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	Unknown []Field
}

func (m GarageCustomInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GarageCustomInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetWorldDataForAreaMenu struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	Unknown []Field
}

func (m RequestGetWorldDataForAreaMenu) MarshalBinary() ([]byte, error) { return MarshalProto(m) }
func (m *RequestGetWorldDataForAreaMenu) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

// AreaInfo::MergePartialFromCodedStream (0x0180AF60, mask 0x1FF except repeated F5)
// and RPC 1088 adapter (0x018AB388):
//
//	F1 = WorldID (13 on BLUS30516), F2 = AreaID (1..8 -> client 100..107 via +99),
//	F9 = scalar uint32 (NOT repeated).
type AreaInfo struct {
	F1      uint32           `pb:"1"`
	F2      uint32           `pb:"2"`
	F3      uint32           `pb:"3"`
	F4      []byte           `pb:"4"`
	F5      []OccupationInfo `pb:"5"`
	F6      uint32           `pb:"6"`
	F7      uint32           `pb:"7"`
	F8      uint32           `pb:"8"`
	F9      uint32           `pb:"9"`
	Unknown []Field
}

func (m AreaInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AreaInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type AreaDataForAreaMenu struct {
	F1      AreaInfo                  `pb:"1"`
	F2      []DistrictDataForAreaMenu `pb:"2"`
	Unknown []Field
}

func (m AreaDataForAreaMenu) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AreaDataForAreaMenu) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WorldDataForAreaMenu struct {
	F1      uint32                    `pb:"1"`
	F2      []AreaDataForAreaMenu     `pb:"2"`
	F3      []WorldDataTerritoryGrade `pb:"3"`
	Unknown []Field
}

func (m WorldDataForAreaMenu) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WorldDataForAreaMenu) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetWorldInfo struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestGetWorldInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetWorldInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WorldInfo struct {
	F1      uint32   `pb:"1"`
	F2      DateTime `pb:"2"`
	F3      DateTime `pb:"3"`
	F4      bool     `pb:"4"`
	F5      bool     `pb:"5"`
	F6      DateTime `pb:"6"`
	F7      bool     `pb:"7"`
	F8      uint32   `pb:"8"`
	Unknown []Field
}

func (m WorldInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WorldInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }
