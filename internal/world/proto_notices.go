// SPDX-License-Identifier: MIT
package world

// Binary-verified BLUS30516 v01.03 Protobuf messages for System Message Notices
// (RPC 1064) and Welcome Screen Info & Banner Images (RPC 1093 / 1094).

// RPC 1064: RequestGetNoticeList (0x01B9B5F0, IsInitialized mask 0x7: F1..F3 required).
type RequestGetNoticeList struct {
	F1      uint32 `pb:"1"` // playerID
	F2      uint32 `pb:"2"` // maxCount (client sends 50)
	F3      uint32 `pb:"3"` // lastNoticeID (client stores highest seen)
	Unknown []Field
}

// Notice (0x01B9B5A8, IsInitialized mask 0x13: F1, F2, F5 required).
// F2 must be one of the 27 retail FMG event IDs (0x01955C58); F4 is ignored by client.
type Notice struct {
	F1      uint32   `pb:"1"` // monotonic noticeID
	F2      uint32   `pb:"2"` // noticeType (1000..1020, 1500, 2000..2004)
	F3      uint32   `pb:"3"` // optional param
	F4      []byte   `pb:"4"` // optional raw bytes (unused by client)
	F5      DateTime `pb:"5"` // UTC timestamp
	Unknown []Field
}

// NoticeList (0x01B9B560, IsInitialized 0x0175BEA8: empty body valid).
type NoticeList struct {
	F1      []Notice `pb:"1"`
	Unknown []Field
}

// RPC 1093: RequestGetWelcomeMessageInfoList (0x01B9B3B0, mask 0x1).
type RequestGetWelcomeMessageInfoList struct {
	F1      uint32 `pb:"1"` // client locale/group code
	Unknown []Field
}

// WelcomeMessageInfo (0x01B9B368, IsInitialized mask 0x7: F1..F3 required).
// F1 == 0 means text-only (suppresses RPC 1094); F1 > 0 triggers RPC 1094 for PNG banner.
// Binary-verified (func_018A80C0 -> func_00FF8A90) & visually confirmed in OveredV:
//   - F2 = entry+0x04 -> slot+0x11C: multiline BODY (max 511 UTF-16 code units = 0x200 - 1)
//   - F3 = entry+0x24 -> slot+0x10:  single-line TITLE header (max 127 UTF-16 code units = 0x80 - 1)
type WelcomeMessageInfo struct {
	F1      uint32 `pb:"1"` // messageID / imageID (0 = text-only)
	F2      []byte `pb:"2"` // UTF-8 body (big lower content box)
	F3      []byte `pb:"3"` // UTF-8 title (top blue header bar)
	Unknown []Field
}

// WelcomeMessageInfoList (0x01B9B320, IsInitialized 0x0175BEA8: empty body valid; client cap 8).
type WelcomeMessageInfoList struct {
	F1      []WelcomeMessageInfo `pb:"1"`
	Unknown []Field
}

// RPC 1094: RequestGetWelcomeMessageImageList (0x01B9B2D8, always initialized).
type RequestGetWelcomeMessageImageList struct {
	F1      []uint32 `pb:"1"` // requested messageIDs / imageIDs
	Unknown []Field
}

// WelcomeMessageImage (0x01B9B290, IsInitialized mask 0x3: F1 & F2 required).
type WelcomeMessageImage struct {
	F1      uint32 `pb:"1"` // messageID
	F2      []byte `pb:"2"` // standard PNG file bytes (decoded via cellPngDec)
	Unknown []Field
}

// WelcomeMessageImageList (0x01B9B248, IsInitialized 0x0175BEA8: empty body valid).
type WelcomeMessageImageList struct {
	F1      []WelcomeMessageImage `pb:"1"`
	Unknown []Field
}
