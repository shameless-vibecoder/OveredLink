// SPDX-License-Identifier: MIT
package world

// Binary-verified protobuf wire messages for ACV (BLUS30516 v01.03)
// Parts Shop, Junk/Used Arm Unit Shop, Parts Inventory, KeyItem Shop &
// Inventory, Workshop Customization/Expansion, Team Trading, and Emblem Report.

// --- Parts Inventory (RPC 1027, 1029, 1030, 1033) ---

// RequestGetMyItemIDList is used by both RPC 1027 and RPC 1033.
// IsInitialized mask 0x7: F1=playerID, F2=limit, F3=offset.
type RequestGetMyItemIDList struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      uint64 `pb:"3"`
	Unknown []Field
}

func (m RequestGetMyItemIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetMyItemIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ItemIDList struct {
	F1      []uint64 `pb:"1"`
	Unknown []Field
}

func (m ItemIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ItemIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetItemDataList struct {
	F1      []uint64 `pb:"1"`
	Unknown []Field
}

func (m RequestGetItemDataList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetItemDataList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGrowItemList struct {
	F1      []uint64 `pb:"1"`
	Unknown []Field
}

func (m RequestGrowItemList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGrowItemList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// ACVSmallItemInfo (RPC 1033 element, IsInitialized mask 0x1F: ALL F1..F5 required).
type ACVSmallItemInfo struct {
	F1      uint64 `pb:"1"` // itemID (>= 10000)
	F2      uint32 `pb:"2"` // unread, required (0)
	F3      uint32 `pb:"3"` // partsID
	F4      int32  `pb:"4"` // category (0..13)
	F5      bool   `pb:"5"` // unavailable/locked flag (must be false for active garage parts so client runs RPC 1029)
	Unknown []Field
}

func (m ACVSmallItemInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ACVSmallItemInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type SmallItemInfoList struct {
	F1      []ACVSmallItemInfo `pb:"1"`
	Unknown []Field
}

func (m SmallItemInfoList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *SmallItemInfoList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// ACVItemData (RPC 1029, 1078, 1127, 1155, IsInitialized mask 0x7FC3F).
// F1..F4, F10..F20 required (no F8); F5, F6, F7, F9 optional (F5 mandatory in unpackers).
type ACVItemData struct {
	F1      uint64       `pb:"1"`  // itemID (>= 10000)
	F2      uint32       `pb:"2"`  // category (0..13)
	F3      uint32       `pb:"3"`  // partsID
	F4      bool         `pb:"4"`  // isCustom/tuned
	F5      *PartsItem   `pb:"5"`  // mandatory in client unpackers
	F6      *BulletItem  `pb:"6"`  // optional bullet override
	F7      *ExplodeData `pb:"7"`  // optional explode override
	F9      []byte       `pb:"9"`  // optional custom name (UTF-8)
	F10     uint32       `pb:"10"` // bullet_type (0 if F6 nil)
	F11     uint32       `pb:"11"` // explode_type (0)
	F12     int32        `pb:"12"` // growth/tuning specialization type
	F13     uint32       `pb:"13"` // origin metadata 1
	F14     uint32       `pb:"14"` // origin metadata 2
	F15     []byte       `pb:"15"` // creator PSN/online ID (non-nil UTF-8)
	F16     []byte       `pb:"16"` // creator pilot name (non-nil valid UTF-8)
	F17     []byte       `pb:"17"` // required empty bytes
	F18     uint32       `pb:"18"` // curGrowCount
	F19     uint32       `pb:"19"` // maxGrowCount
	F20     []byte       `pb:"20"` // secondary platform ID (non-nil)
	Unknown []Field
}

func (m ACVItemData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ACVItemData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ItemDataList struct {
	F1      []ACVItemData `pb:"1"`
	Unknown []Field
}

func (m ItemDataList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ItemDataList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// --- ACVRequestMessage.BulletItem / ExplodeData & ACVStructMessage.BULLET_*_ST ---
//
// Binary-verified against BLUS30516 v01.03:
//   - BulletItem::MergePartialFromCodedStream (0x017C34F0) & ACVItemData unpackers
//     (func_01705F48 / func_017030D8 / func_01704E28) dispatch on ACVItemData.F10 (1..11):
//       F10=1 -> F8 (BulletRigidST,       0x38B, func_018B604C)
//       F10=2 -> F2 (BulletEnergyST,      0x34B, func_018B5FB8)
//       F10=3 -> F5 (BulletMissileST,     0x9CB, func_018B6300)
//       F10=4 -> F7 (BulletExplosionST,   0x50B, func_018B66E8)
//       F10=5 -> F4 (BulletBladeST,       0x28B, func_018B6238)
//       F10=6 -> F9 (BulletLaunchEnemyST, 0x60B, func_018B6CA0)
//       F10=7 -> F1 (BulletEcmST,         0x28B, func_018B5F3C)
//       F10=8 -> F3 (BulletDecoyST,       0x38B, func_018B6158)
//       F10=9 -> F6 (BulletGlueST,        0x48B, func_018B65D0)
//       F10=10 -> F12 (BulletStatusErrorST, 0x54B, func_018B67E8)
//       F10=11 -> F13 (BulletReconST,     0x44B, func_018B68F8)
//   - ExplodeData::MergePartialFromCodedStream (0x017C3250) carries F10 (BulletAriseST,
//     0x24B, func_018B60E8).

type BulletItem struct {
	F1      *BulletEcmST         `pb:"1"`  // F10=7:  bulletecm.bin (40B)
	F2      *BulletEnergyST      `pb:"2"`  // F10=2:  bulletenergy.bin (52B)
	F3      *BulletDecoyST       `pb:"3"`  // F10=8:  bulletdecoy.bin (56B)
	F4      *BulletBladeST       `pb:"4"`  // F10=5:  bulletblade.bin (40B)
	F5      *BulletMissileST     `pb:"5"`  // F10=3:  bulletmissile.bin (156B)
	F6      *BulletGlueST        `pb:"6"`  // F10=9:  bulletglue.bin (72B)
	F7      *BulletExplosionST   `pb:"7"`  // F10=4:  bulletexplosion.bin (80B)
	F8      *BulletRigidST       `pb:"8"`  // F10=1:  bulletrigid.bin (56B)
	F9      *BulletLaunchEnemyST `pb:"9"`  // F10=6:  bulletlaunchenemy.bin (96B)
	F12     *BulletStatusErrorST `pb:"12"` // F10=10: bulletstatuserror.bin (84B)
	F13     *BulletReconST       `pb:"13"` // F10=11: bulletrecon.bin (68B)
	Unknown []Field
}

type ExplodeData struct {
	F10     *BulletAriseST `pb:"10"` // bulletarise.bin (36B)
	Unknown []Field
}

// BulletAriseST (ExplodeData.F10, 0x24B, IsInit 0xFFF, func_01843D90 / func_018B60E8).
type BulletAriseST struct {
	F1  uint32  `pb:"1"`
	F2  int32   `pb:"2"`
	F3  uint32  `pb:"3"`
	F4  int32   `pb:"4"`
	F5  uint32  `pb:"5"`
	F6  uint32  `pb:"6"`
	F7  uint32  `pb:"7"`
	F8  uint32  `pb:"8"`
	F9  float32 `pb:"9"`
	F10 float32 `pb:"10"`
	F11 float32 `pb:"11"`
	F12 float32 `pb:"12"`
}

// BulletRigidST (BulletItem.F8, F10=1, 0x38B, IsInit 0x3FFFF, func_018376B0 / func_018B604C).
type BulletRigidST struct {
	F1  int32   `pb:"1"`
	F2  uint32  `pb:"2"`
	F3  uint32  `pb:"3"`
	F4  uint32  `pb:"4"`
	F5  uint32  `pb:"5"`
	F6  float32 `pb:"6"`
	F7  float32 `pb:"7"`
	F8  float32 `pb:"8"`
	F9  float32 `pb:"9"`
	F10 float32 `pb:"10"`
	F11 float32 `pb:"11"`
	F12 float32 `pb:"12"`
	F13 float32 `pb:"13"`
	F14 float32 `pb:"14"`
	F15 float32 `pb:"15"`
	F16 uint32  `pb:"16"`
	F17 uint32  `pb:"17"`
	F18 float32 `pb:"18"`
}

// BulletEnergyST (BulletItem.F2, F10=2, 0x34B, IsInit 0x1FFFF, func_01834BE8 / func_018B5FB8).
type BulletEnergyST struct {
	F1  int32   `pb:"1"`
	F2  uint32  `pb:"2"`
	F3  uint32  `pb:"3"`
	F4  uint32  `pb:"4"`
	F5  uint32  `pb:"5"`
	F6  float32 `pb:"6"`
	F7  float32 `pb:"7"`
	F8  float32 `pb:"8"`
	F9  float32 `pb:"9"`
	F10 float32 `pb:"10"`
	F11 float32 `pb:"11"`
	F12 float32 `pb:"12"`
	F13 float32 `pb:"13"`
	F14 int32   `pb:"14"`
	F15 uint32  `pb:"15"`
	F16 uint32  `pb:"16"`
	F17 float32 `pb:"17"`
}

// BulletMissileST (BulletItem.F5, F10=3, 0x9CB, IsInit 0xFF7FDFFF/0x007FBFFF,
// func_0183F200 / func_018B6300; unpacker enforces len(F14)==2, len(F24)==2, len(F47)==2, len(F56)==12).
type BulletMissileST struct {
	F1  int32    `pb:"1"`
	F2  uint32   `pb:"2"`
	F3  uint32   `pb:"3"`
	F4  uint32   `pb:"4"`
	F5  uint32   `pb:"5"`
	F6  float32  `pb:"6"`
	F7  float32  `pb:"7"`
	F8  float32  `pb:"8"`
	F9  float32  `pb:"9"`
	F10 float32  `pb:"10"`
	F11 float32  `pb:"11"`
	F12 uint32   `pb:"12"`
	F13 uint32   `pb:"13"`
	F14 []uint32 `pb:"14"`
	F15 float32  `pb:"15"`
	F16 float32  `pb:"16"`
	F17 float32  `pb:"17"`
	F18 int32    `pb:"18"`
	F19 int32    `pb:"19"`
	F20 int32    `pb:"20"`
	F21 int32    `pb:"21"`
	F22 uint32   `pb:"22"`
	F23 uint32   `pb:"23"`
	F24 []uint32 `pb:"24"`
	F25 float32  `pb:"25"`
	F26 float32  `pb:"26"`
	F27 float32  `pb:"27"`
	F28 float32  `pb:"28"`
	F29 float32  `pb:"29"`
	F30 float32  `pb:"30"`
	F31 uint32   `pb:"31"`
	F32 uint32   `pb:"32"`
	F33 int32    `pb:"33"`
	F34 float32  `pb:"34"`
	F35 uint32   `pb:"35"`
	F36 uint32   `pb:"36"`
	F37 uint32   `pb:"37"`
	F38 uint32   `pb:"38"`
	F39 uint32   `pb:"39"`
	F40 uint32   `pb:"40"`
	F41 uint32   `pb:"41"`
	F42 int32    `pb:"42"`
	F43 float32  `pb:"43"`
	F44 float32  `pb:"44"`
	F45 uint32   `pb:"45"`
	F46 uint32   `pb:"46"`
	F47 []uint32 `pb:"47"`
	F48 uint32   `pb:"48"`
	F49 uint32   `pb:"49"`
	F50 uint32   `pb:"50"`
	F51 uint32   `pb:"51"`
	F52 uint32   `pb:"52"`
	F53 uint32   `pb:"53"`
	F54 float32  `pb:"54"`
	F55 float32  `pb:"55"`
	F56 []uint32 `pb:"56"`
}

// BulletExplosionST (BulletItem.F7, F10=4, 0x50B, IsInit 0xFFFFF,
// func_0183C860 / func_018B66E8; unpacker enforces len(F21)==18).
type BulletExplosionST struct {
	F1  int32    `pb:"1"`
	F2  uint32   `pb:"2"`
	F3  uint32   `pb:"3"`
	F4  uint32   `pb:"4"`
	F5  uint32   `pb:"5"`
	F6  float32  `pb:"6"`
	F7  float32  `pb:"7"`
	F8  float32  `pb:"8"`
	F9  float32  `pb:"9"`
	F10 float32  `pb:"10"`
	F11 float32  `pb:"11"`
	F12 float32  `pb:"12"`
	F13 float32  `pb:"13"`
	F14 float32  `pb:"14"`
	F15 float32  `pb:"15"`
	F16 float32  `pb:"16"`
	F17 float32  `pb:"17"`
	F18 float32  `pb:"18"`
	F19 uint32   `pb:"19"`
	F20 uint32   `pb:"20"`
	F21 []uint32 `pb:"21"`
}

// BulletBladeST (BulletItem.F4, F10=5, 0x28B, IsInit 0x2FFF,
// func_0183E7A8 / func_018B6238; unpacker enforces len(F13)==3).
type BulletBladeST struct {
	F1  int32    `pb:"1"`
	F2  uint32   `pb:"2"`
	F3  uint32   `pb:"3"`
	F4  uint32   `pb:"4"`
	F5  uint32   `pb:"5"`
	F6  float32  `pb:"6"`
	F7  float32  `pb:"7"`
	F8  float32  `pb:"8"`
	F9  float32  `pb:"9"`
	F10 float32  `pb:"10"`
	F11 float32  `pb:"11"`
	F12 uint32   `pb:"12"`
	F13 []uint32 `pb:"13"`
	F14 float32  `pb:"14"`
}

// BulletLaunchEnemyST (BulletItem.F9, F10=6, 0x60B, IsInit 0x3FFF,
// func_01846040 / func_018B6CA0; F12..F14 are non-nil NUL-trimmed ASCII strings).
type BulletLaunchEnemyST struct {
	F1  uint32  `pb:"1"`
	F2  uint32  `pb:"2"`
	F3  uint32  `pb:"3"`
	F4  uint32  `pb:"4"`
	F5  uint32  `pb:"5"`
	F6  float32 `pb:"6"`
	F7  float32 `pb:"7"`
	F8  float32 `pb:"8"`
	F9  float32 `pb:"9"`
	F10 float32 `pb:"10"`
	F11 float32 `pb:"11"`
	F12 []byte  `pb:"12"`
	F13 []byte  `pb:"13"`
	F14 []byte  `pb:"14"`
}

// BulletEcmST (BulletItem.F1, F10=7, 0x28B, IsInit 0x3FFF, func_01836D90 / func_018B5F3C).
type BulletEcmST struct {
	F1  int32   `pb:"1"`
	F2  uint32  `pb:"2"`
	F3  uint32  `pb:"3"`
	F4  uint32  `pb:"4"`
	F5  uint32  `pb:"5"`
	F6  float32 `pb:"6"`
	F7  float32 `pb:"7"`
	F8  float32 `pb:"8"`
	F9  float32 `pb:"9"`
	F10 float32 `pb:"10"`
	F11 float32 `pb:"11"`
	F12 int32   `pb:"12"`
	F13 int32   `pb:"13"`
	F14 float32 `pb:"14"`
}

// BulletDecoyST (BulletItem.F3, F10=8, 0x38B, IsInit 0x1BFFF,
// func_01842158 / func_018B6158; unpacker enforces len(F15)==8).
type BulletDecoyST struct {
	F1  int32    `pb:"1"`
	F2  uint32   `pb:"2"`
	F3  uint32   `pb:"3"`
	F4  uint32   `pb:"4"`
	F5  uint32   `pb:"5"`
	F6  float32  `pb:"6"`
	F7  float32  `pb:"7"`
	F8  float32  `pb:"8"`
	F9  float32  `pb:"9"`
	F10 float32  `pb:"10"`
	F11 float32  `pb:"11"`
	F12 int32    `pb:"12"`
	F13 int32    `pb:"13"`
	F14 float32  `pb:"14"`
	F15 []uint32 `pb:"15"`
	F16 float32  `pb:"16"`
	F17 float32  `pb:"17"`
}

// BulletGlueST (BulletItem.F6, F10=9, 0x48B, IsInit 0xF7FFFF,
// func_0183D6C0 / func_018B65D0; unpacker enforces len(F20)==2).
type BulletGlueST struct {
	F1  int32    `pb:"1"`
	F2  uint32   `pb:"2"`
	F3  uint32   `pb:"3"`
	F4  uint32   `pb:"4"`
	F5  uint32   `pb:"5"`
	F6  float32  `pb:"6"`
	F7  float32  `pb:"7"`
	F8  float32  `pb:"8"`
	F9  float32  `pb:"9"`
	F10 float32  `pb:"10"`
	F11 float32  `pb:"11"`
	F12 uint32   `pb:"12"`
	F13 float32  `pb:"13"`
	F14 float32  `pb:"14"`
	F15 int32    `pb:"15"`
	F16 float32  `pb:"16"`
	F17 float32  `pb:"17"`
	F18 float32  `pb:"18"`
	F19 uint32   `pb:"19"`
	F20 []uint32 `pb:"20"`
	F21 uint32   `pb:"21"`
	F22 uint32   `pb:"22"`
	F23 uint32   `pb:"23"`
	F24 uint32   `pb:"24"`
}

// BulletStatusErrorST (BulletItem.F12, F10=10, 0x54B, IsInit 0x3FFFFF,
// func_0184A130 / func_018B67E8; unpacker enforces len(F23)==29).
type BulletStatusErrorST struct {
	F1  int32    `pb:"1"`
	F2  uint32   `pb:"2"`
	F3  uint32   `pb:"3"`
	F4  uint32   `pb:"4"`
	F5  uint32   `pb:"5"`
	F6  float32  `pb:"6"`
	F7  float32  `pb:"7"`
	F8  float32  `pb:"8"`
	F9  float32  `pb:"9"`
	F10 float32  `pb:"10"`
	F11 float32  `pb:"11"`
	F12 uint32   `pb:"12"`
	F13 uint32   `pb:"13"`
	F14 int32    `pb:"14"`
	F15 int32    `pb:"15"`
	F16 int32    `pb:"16"`
	F17 int32    `pb:"17"`
	F18 int32    `pb:"18"`
	F19 int32    `pb:"19"`
	F20 int32    `pb:"20"`
	F21 int32    `pb:"21"`
	F22 uint32   `pb:"22"`
	F23 []uint32 `pb:"23"`
}

// BulletReconST (BulletItem.F13, F10=11, 0x44B, IsInit 0x7F7F,
// func_01844D10 / func_018B68F8; unpacker enforces len(F8)==16, len(F16)==16).
type BulletReconST struct {
	F1  int32    `pb:"1"`
	F2  uint32   `pb:"2"`
	F3  uint32   `pb:"3"`
	F4  uint32   `pb:"4"`
	F5  uint32   `pb:"5"`
	F6  float32  `pb:"6"`
	F7  float32  `pb:"7"`
	F8  []uint32 `pb:"8"`
	F9  int32    `pb:"9"`
	F10 float32  `pb:"10"`
	F11 float32  `pb:"11"`
	F12 int32    `pb:"12"`
	F13 int32    `pb:"13"`
	F14 int32    `pb:"14"`
	F15 int32    `pb:"15"`
	F16 []uint32 `pb:"16"`
}

// --- ACVStructMessage.PTSPRM_*_ST & PartsItem ---

// PartsItem (all fields optional; unpackers require matching category submsg).
type PartsItem struct {
	F2      *PTSPRMHeadST      `pb:"2"`  // cat 0: Head
	F3      *PTSPRMCoreST      `pb:"3"`  // cat 1: Core
	F4      *PTSPRMArmsST      `pb:"4"`  // cat 2: Arms
	F5      *PTSPRMLegsST      `pb:"5"`  // cat 3: Legs
	F6      *PTSPRMBoosterST   `pb:"6"`  // cat 6: Booster
	F7      *PTSPRMGeneratorST `pb:"7"`  // cat 5: Generator
	F8      *PTSPRMFCSST       `pb:"8"`  // cat 4: FCS
	F12     *PTSPRMShoulderST  `pb:"12"` // cat 12: Shoulder
	F13     *PTSPRMReconST     `pb:"13"` // cat 13: Recon
	F14     *PTSPRMArmUnitST   `pb:"14"` // cat 10: Arm Unit
	F15     *PTSPRMBackST      `pb:"15"` // cat 11: Back / Overed Weapon
	Unknown []Field
}

// PTSPRM_ACV_CUSTOM_ST (unpackers enforce exact lengths: F1=48, F2=8, F3=16, F4=32).
type PTSPRMACVCustomST struct {
	F1 []float32 `pb:"1"`
	F2 []int32   `pb:"2"`
	F3 []int32   `pb:"3"`
	F4 []uint32  `pb:"4"`
}

// PTSPRM_BASIC_ST (IsInit mask 0x2FFF: F1..F12 + F14 req; unpackers enforce len(F13)==1).
type PTSPRMBasicST struct {
	F1  uint32            `pb:"1"`  // partsID (u16)
	F2  uint32            `pb:"2"`  // modelID (u16)
	F3  int32             `pb:"3"`  // price (u32/s32)
	F4  uint32            `pb:"4"`  // weight (u16)
	F5  uint32            `pb:"5"`  // enDrain (u16)
	F6  int32             `pb:"6"`  // u8
	F7  uint32            `pb:"7"`  // u8
	F8  uint32            `pb:"8"`  // u8
	F9  uint32            `pb:"9"`  // u8
	F10 uint32            `pb:"10"` // u8
	F11 uint32            `pb:"11"` // u8
	F12 uint32            `pb:"12"` // u8
	F13 []uint32          `pb:"13"` // len == 1 (u8)
	F14 PTSPRMACVCustomST `pb:"14"`
}

type PTSPRMDefenseST struct {
	F1 uint32 `pb:"1"`
	F2 uint32 `pb:"2"`
}

type PTSPRMExteriorST struct {
	F1 PTSPRMBasicST   `pb:"1"`
	F2 PTSPRMDefenseST `pb:"2"`
	F3 uint32          `pb:"3"`
	F4 uint32          `pb:"4"`
}

type PTSPRMHeadST struct {
	F1 PTSPRMExteriorST `pb:"1"`
	F2 uint32           `pb:"2"`
	F3 uint32           `pb:"3"`
	F4 uint32           `pb:"4"`
	F5 uint32           `pb:"5"`
}

type PTSPRMCoreST struct {
	F1 PTSPRMExteriorST `pb:"1"`
	F2 uint32           `pb:"2"`
	F3 uint32           `pb:"3"`
	F4 uint32           `pb:"4"`
	F5 uint32           `pb:"5"`
	F6 uint32           `pb:"6"`
}

type PTSPRMArmsST struct {
	F1 PTSPRMExteriorST `pb:"1"`
	F2 uint32           `pb:"2"`
	F3 uint32           `pb:"3"`
	F4 uint32           `pb:"4"`
	F5 uint32           `pb:"5"`
	F6 uint32           `pb:"6"`
	F7 uint32           `pb:"7"`
	F8 uint32           `pb:"8"`
	F9 uint32           `pb:"9"`
}

// PTSPRM_LEGS_PERF_ST (unpacker enforces len(F6) == 8).
type PTSPRMLegsPerfST struct {
	F1 int32    `pb:"1"`
	F2 int32    `pb:"2"`
	F3 int32    `pb:"3"`
	F4 int32    `pb:"4"`
	F5 int32    `pb:"5"`
	F6 []uint32 `pb:"6"`
}

type PTSPRMBoosterBasicST struct {
	F1 uint32 `pb:"1"`
	F2 uint32 `pb:"2"`
}

// PTSPRM_LEGS_ST (IsInit mask 0x7F7; unpacker enforces len(F4) == 2).
type PTSPRMLegsST struct {
	F1  PTSPRMExteriorST     `pb:"1"`
	F2  uint32               `pb:"2"`
	F3  uint32               `pb:"3"`
	F4  []uint32             `pb:"4"`
	F5  uint32               `pb:"5"`
	F6  uint32               `pb:"6"`
	F7  uint32               `pb:"7"`
	F8  int32                `pb:"8"`
	F9  PTSPRMLegsPerfST     `pb:"9"`
	F10 PTSPRMBoosterBasicST `pb:"10"`
	F11 PTSPRMBoosterBasicST `pb:"11"`
}

type PTSPRMBasicLockST struct {
	F1 uint32 `pb:"1"`
	F2 int32  `pb:"2"`
	F3 int32  `pb:"3"`
	F4 int32  `pb:"4"`
}

type PTSPRMLockCursorST struct {
	F1 int32 `pb:"1"`
	F2 int32 `pb:"2"`
}

type PTSPRMFCSST struct {
	F1 PTSPRMBasicST      `pb:"1"`
	F2 uint32             `pb:"2"`
	F3 uint32             `pb:"3"`
	F4 uint32             `pb:"4"`
	F5 uint32             `pb:"5"`
	F6 uint32             `pb:"6"`
	F7 PTSPRMBasicLockST  `pb:"7"`
	F8 PTSPRMLockCursorST `pb:"8"`
}

type PTSPRMCondenserST struct {
	F1 uint32 `pb:"1"`
}

type PTSPRMGeneratorST struct {
	F1 PTSPRMBasicST     `pb:"1"`
	F2 PTSPRMCondenserST `pb:"2"`
	F3 uint32            `pb:"3"`
	F4 uint32            `pb:"4"`
	F5 uint32            `pb:"5"`
	F6 uint32            `pb:"6"`
}

// PTSPRM_QUICKBOOSTER_ST (unpacker enforces len(F5) == 1).
type PTSPRMQuickBoosterST struct {
	F1 uint32   `pb:"1"`
	F2 uint32   `pb:"2"`
	F3 uint32   `pb:"3"`
	F4 uint32   `pb:"4"`
	F5 []uint32 `pb:"5"`
}

type PTSPRMBoosterST struct {
	F1 PTSPRMBasicST        `pb:"1"`
	F2 PTSPRMBoosterBasicST `pb:"2"`
	F3 PTSPRMBoosterBasicST `pb:"3"`
	F4 PTSPRMQuickBoosterST `pb:"4"`
}

type PTSPRMWeaponSTShoot struct {
	F1  int32   `pb:"1"`
	F2  int32   `pb:"2"`
	F3  int32   `pb:"3"`
	F4  float32 `pb:"4"`
	F5  float32 `pb:"5"`
	F6  uint32  `pb:"6"`
	F7  uint32  `pb:"7"`
	F8  uint32  `pb:"8"`
	F9  uint32  `pb:"9"`
	F10 int32   `pb:"10"`
	F11 int32   `pb:"11"`
	F12 uint32  `pb:"12"`
	F13 uint32  `pb:"13"`
	F14 uint32  `pb:"14"`
	F15 uint32  `pb:"15"`
	F16 uint32  `pb:"16"`
	F17 uint32  `pb:"17"`
	F18 float32 `pb:"18"`
	F19 float32 `pb:"19"`
	F20 float32 `pb:"20"`
	F21 float32 `pb:"21"`
	F22 uint32  `pb:"22"`
	F23 uint32  `pb:"23"`
	F24 uint32  `pb:"24"`
}

type PTSPRMWeaponSTMagazine struct {
	F1 uint32 `pb:"1"`
	F2 uint32 `pb:"2"`
	F3 uint32 `pb:"3"`
	F4 uint32 `pb:"4"`
}

// PTSPRM_WEAPON_ST_ATTACK_DECAY (unpacker enforces len(F4) == 4).
type PTSPRMWeaponSTAttackDecay struct {
	F1 uint32   `pb:"1"`
	F2 uint32   `pb:"2"`
	F3 uint32   `pb:"3"`
	F4 []uint32 `pb:"4"`
}

type PTSPRMWeaponSTBlade struct {
	F1 uint32 `pb:"1"`
	F2 uint32 `pb:"2"`
}

type DamageProperty struct {
	F1 uint32  `pb:"1"`
	F2 uint32  `pb:"2"`
	F3 uint32  `pb:"3"`
	F4 uint32  `pb:"4"`
	F5 float32 `pb:"5"`
	F6 float32 `pb:"6"`
	F7 float32 `pb:"7"`
	F8 float32 `pb:"8"`
}

type PTSPRMWeaponST struct {
	F1  uint32                    `pb:"1"`
	F2  uint32                    `pb:"2"`
	F3  uint32                    `pb:"3"`
	F4  uint32                    `pb:"4"`
	F5  uint32                    `pb:"5"`
	F6  uint32                    `pb:"6"`
	F7  PTSPRMWeaponSTShoot       `pb:"7"`
	F8  PTSPRMWeaponSTMagazine    `pb:"8"`
	F9  PTSPRMWeaponSTAttackDecay `pb:"9"`
	F10 PTSPRMWeaponSTBlade       `pb:"10"`
	F11 DamageProperty            `pb:"11"`
}

// PTSPRM_ARMUNIT_ST (IsInit mask 0x0F; unpacker enforces len(F5) == 2).
type PTSPRMArmUnitST struct {
	F1 PTSPRMBasicST  `pb:"1"`
	F2 PTSPRMWeaponST `pb:"2"`
	F3 uint32         `pb:"3"`
	F4 uint32         `pb:"4"`
	F5 []uint32       `pb:"5"`
}

// PTSPRM_BACK_ST (IsInit mask 0x7F7; unpacker enforces len(F4) == 3).
type PTSPRMBackST struct {
	F1  PTSPRMBasicST  `pb:"1"`
	F2  PTSPRMWeaponST `pb:"2"`
	F3  int32          `pb:"3"`
	F4  []uint32       `pb:"4"`
	F5  uint32         `pb:"5"`
	F6  uint32         `pb:"6"`
	F7  uint32         `pb:"7"`
	F8  uint32         `pb:"8"`
	F9  uint32         `pb:"9"`
	F10 uint32         `pb:"10"`
	F11 uint32         `pb:"11"`
}

// PTSPRM_SHOULDER_DEVICE_ST (unpacker copies F1 up to 16B and enforces len(F6) == 2).
type PTSPRMShoulderDeviceST struct {
	F1 []byte    `pb:"1"`
	F2 int32     `pb:"2"`
	F3 int32     `pb:"3"`
	F4 int32     `pb:"4"`
	F5 int32     `pb:"5"`
	F6 []float32 `pb:"6"`
}

// PTSPRM_SHOULDER_ST (IsInit mask 0x1EF; unpacker enforces len(F5) == 1).
type PTSPRMShoulderST struct {
	F1 PTSPRMBasicST          `pb:"1"`
	F2 uint32                 `pb:"2"`
	F3 uint32                 `pb:"3"`
	F4 uint32                 `pb:"4"`
	F5 []uint32               `pb:"5"`
	F6 uint32                 `pb:"6"`
	F7 uint32                 `pb:"7"`
	F8 PTSPRMShoulderDeviceST `pb:"8"`
	F9 PTSPRMWeaponST         `pb:"9"`
}

type PTSPRMReconST struct {
	F1 PTSPRMBasicST `pb:"1"`
}

// --- Parts Shop & Junk Shop (RPC 1076, 1077, 1078, 1079, 1126, 1127, 1154, 1155) ---

type RequestGetPlayerShopLineupForParts struct {
	F1      uint32   `pb:"1"` // playerID
	F2      []uint32 `pb:"2"` // categories
	F3      uint32   `pb:"3"` // offset
	F4      uint32   `pb:"4"` // limit
	Unknown []Field
}

func (m RequestGetPlayerShopLineupForParts) MarshalBinary() ([]byte, error) { return MarshalProto(m) }
func (m *RequestGetPlayerShopLineupForParts) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type PlayerShopLineupForParts struct {
	F1      uint32 `pb:"1"` // shopID (1=normal, 2=junk)
	F2      uint32 `pb:"2"` // lineupID
	F3      uint32 `pb:"3"` // required (0)
	F4      uint32 `pb:"4"` // partsID
	F5      uint32 `pb:"5"` // price in Au
	Unknown []Field
}

func (m PlayerShopLineupForParts) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopLineupForParts) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PlayerShopLineupForPartsList struct {
	F1      []PlayerShopLineupForParts `pb:"1"`
	Unknown []Field
}

func (m PlayerShopLineupForPartsList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopLineupForPartsList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPlayerShopForPartsData struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // shopID
	F3      uint32 `pb:"3"` // lineupID
	Unknown []Field
}

func (m RequestGetPlayerShopForPartsData) MarshalBinary() ([]byte, error) { return MarshalProto(m) }
func (m *RequestGetPlayerShopForPartsData) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type PlayerShopForPartsLineupData struct {
	F2      uint32       `pb:"2"`  // category
	F3      uint32       `pb:"3"`  // partsID
	F4      bool         `pb:"4"`  // custom flag
	F5      *PartsItem   `pb:"5"`  // mandatory in unpacker
	F6      *BulletItem  `pb:"6"`  // optional
	F7      *ExplodeData `pb:"7"`  // optional
	F10     uint32       `pb:"10"` // bullet_type (0)
	F11     uint32       `pb:"11"` // explode_type (0)
	Unknown []Field
}

func (m PlayerShopForPartsLineupData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopForPartsLineupData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PlayerShopLineupData struct {
	F1      uint32 `pb:"1"` // shopID
	F2      uint32 `pb:"2"` // lineupID
	Unknown []Field
}

func (m PlayerShopLineupData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopLineupData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPlayerShopForPartsDataList struct {
	F1      uint32                 `pb:"1"`
	F2      []PlayerShopLineupData `pb:"2"`
	Unknown []Field
}

func (m RequestGetPlayerShopForPartsDataList) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *RequestGetPlayerShopForPartsDataList) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type PlayerShopItemData struct {
	F1      uint32                       `pb:"1"`
	F2      uint32                       `pb:"2"`
	F3      PlayerShopForPartsLineupData `pb:"3"`
	Unknown []Field
}

func (m PlayerShopItemData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopItemData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PlayerShopItemDataList struct {
	F1      []PlayerShopItemData `pb:"1"`
	Unknown []Field
}

func (m PlayerShopItemDataList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopItemDataList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestBuyPlayerShopForParts struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // shopID
	F3      uint32 `pb:"3"` // lineupID
	F4      uint32 `pb:"4"` // category
	F5      uint32 `pb:"5"` // price
	F6      []byte `pb:"6"` // custom weapon name (UTF-8)
	F7      uint32 `pb:"7"` // growType (0 for non-growable, 1..3 for ArmUnit)
	Unknown []Field
}

func (m RequestBuyPlayerShopForParts) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestBuyPlayerShopForParts) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestSellPartsAtPlayerShop struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint64 `pb:"2"` // itemID (>= 10000)
	Unknown []Field
}

func (m RequestSellPartsAtPlayerShop) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestSellPartsAtPlayerShop) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPlayerShopLineupForJunkParts struct {
	F1      uint32 `pb:"1"` // playerID
	F2      int32  `pb:"2"` // mode (1 or 2)
	Unknown []Field
}

func (m RequestGetPlayerShopLineupForJunkParts) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *RequestGetPlayerShopLineupForJunkParts) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type PlayerShopForJunkPartsData struct {
	F1      uint32      `pb:"1"`
	F2      uint32      `pb:"2"`
	F3      ACVItemData `pb:"3"`
	Unknown []Field
}

func (m PlayerShopForJunkPartsData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopForJunkPartsData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PlayerShopForJunkPartsDataList struct {
	F1      []PlayerShopForJunkPartsData `pb:"1"`
	Unknown []Field
}

func (m PlayerShopForJunkPartsDataList) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *PlayerShopForJunkPartsDataList) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

// --- KeyItem Shop & Inventory (RPC 1070, 1080, 1081, 1082, 1097) ---

type RequestGetPlayerShopUsableCategoryListForKeyItem struct {
	F1      uint32   `pb:"1"` // playerID
	F3      []uint32 `pb:"3"` // prefixed category IDs (0x20000|cat); NO F2!
	Unknown []Field
}

func (m RequestGetPlayerShopUsableCategoryListForKeyItem) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *RequestGetPlayerShopUsableCategoryListForKeyItem) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type PlayerShopUsableCategoryListForKeyItem struct {
	F1      []uint32 `pb:"1"` // prefixed category IDs (0x20000|cat)
	Unknown []Field
}

func (m PlayerShopUsableCategoryListForKeyItem) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *PlayerShopUsableCategoryListForKeyItem) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type RequestGetPlayerShopLineupForKeyItem struct {
	F1      uint32   `pb:"1"` // playerID
	F2      []uint32 `pb:"2"` // prefixed category IDs (0x20000|cat, 0x30000|cat, 0x60000)
	F3      uint32   `pb:"3"` // offset
	F4      uint32   `pb:"4"` // limit
	Unknown []Field
}

func (m RequestGetPlayerShopLineupForKeyItem) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *RequestGetPlayerShopLineupForKeyItem) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type PlayerShopLineupForKeyItem struct {
	F1      uint32 `pb:"1"` // shopKey1 (echoed in 1081.F2 / 1112.F2)
	F2      uint32 `pb:"2"` // prefixed category ID (0x20000|cat, 0x30000|cat, 0x60000)
	F3      uint32 `pb:"3"` // shopKey2 (echoed in 1081.F3 / 1112.F3)
	F4      uint32 `pb:"4"` // paramRowID (or expansion tier index for 0x60000)
	F5      uint32 `pb:"5"` // price in Au
	Unknown []Field
}

func (m PlayerShopLineupForKeyItem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerShopLineupForKeyItem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PlayerShopLineupForKeyItemList struct {
	F1      []PlayerShopLineupForKeyItem `pb:"1"`
	Unknown []Field
}

func (m PlayerShopLineupForKeyItemList) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *PlayerShopLineupForKeyItemList) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type RequestBuyPlayerShopKeyItem struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // shopKey1
	F3      uint32 `pb:"3"` // shopKey2
	F4      uint32 `pb:"4"` // price in Au
	Unknown []Field
}

func (m RequestBuyPlayerShopKeyItem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestBuyPlayerShopKeyItem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type KeyItem struct {
	F1      uint64 `pb:"1"` // unique serial ID
	F2      uint32 `pb:"2"` // prefixed KeyItem category/ID
	F3      uint32 `pb:"3"` // value / paramRowID
	Unknown []Field
}

func (m KeyItem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *KeyItem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type KeyItemList struct {
	F1      []KeyItem `pb:"1"`
	Unknown []Field
}

func (m KeyItemList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *KeyItemList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPlayerKeyItemList struct {
	F1      uint32   `pb:"1"` // playerID
	F2      []uint32 `pb:"2"` // prefixed KeyItem IDs
	F5      uint64   `pb:"5"` // offset (no F3/F4!)
	F6      uint32   `pb:"6"` // limit
	Unknown []Field
}

func (m RequestGetPlayerKeyItemList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetPlayerKeyItemList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetTeamKeyItemList struct {
	F1      uint32   `pb:"1"` // playerID
	F2      uint32   `pb:"2"` // teamID
	F3      []uint32 `pb:"3"` // [0x50000]
	F5      uint64   `pb:"5"` // offset (no F4!)
	F6      uint32   `pb:"6"` // limit
	Unknown []Field
}

func (m RequestGetTeamKeyItemList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetTeamKeyItemList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// --- Garage Customization & Expansion (RPC 1109, 1112) ---

type RequestRegisterGarageCustomInfo struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // themeID (Param #117, no 0x30000 prefix)
	F3      uint64 `pb:"3"` // equipped props bitmask (Param #118, bits 0..31)
	Unknown []Field
}

func (m RequestRegisterGarageCustomInfo) MarshalBinary() ([]byte, error) {
	return MarshalProto(m)
}
func (m *RequestRegisterGarageCustomInfo) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type RequestGetGarageLineupInfo struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // shopKey1
	F3      uint32 `pb:"3"` // shopKey2
	Unknown []Field
}

func (m RequestGetGarageLineupInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetGarageLineupInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GarageLineupInfo struct {
	F1      uint32 `pb:"1"` // expansion price in Au
	F2      uint32 `pb:"2"` // next cumulative bonus parts slots above base
	Unknown []Field
}

func (m GarageLineupInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GarageLineupInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// --- Team Trading (RPC 1117, 1118) ---

type RequestTeamMemberTradeMoney struct {
	F1      uint32 `pb:"1"` // sender playerID
	F2      uint32 `pb:"2"` // recipient playerID
	F3      uint32 `pb:"3"` // Au amount
	Unknown []Field
}

func (m RequestTeamMemberTradeMoney) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestTeamMemberTradeMoney) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestTeamMemberTradeParts struct {
	F1      uint32 `pb:"1"` // sender playerID
	F2      uint32 `pb:"2"` // recipient playerID
	F3      uint64 `pb:"3"` // part itemID (>= 10000)
	Unknown []Field
}

func (m RequestTeamMemberTradeParts) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestTeamMemberTradeParts) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// --- Emblem Abuse Report (RPC 1106) ---

type RequestReportBadUGCForEmblem struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	Unknown []Field
}

func (m RequestReportBadUGCForEmblem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestReportBadUGCForEmblem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }
