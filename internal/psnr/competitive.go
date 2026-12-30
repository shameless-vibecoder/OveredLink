// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// Competitive room wire protocol v1 (sceNpMatching2-compatible binary TLV extension):
//
//   - Room flag bit: CompetitiveRoomFlag (0x20000000) in room.flags
//   - Room attribute 0x4F56 ("OV", kind=1 blob, 28 bytes):
//       [0:4]   magic "OVCP" (0x4F, 0x56, 0x43, 0x50)
//       [4]     version = 1
//       [5]     allowed_fps_tiers bitmask (0x01=30, 0x02=60, 0x04=90; >90 rejected)
//       [6]     rule_flags bitmask (0x01=VanillaFOV, 0x02=VanillaScan, 0x04=ReticleOff,
//                                   0x08=RequireRegSHA1, 0x10=AllowStockRPCS3)
//       [7]     reserved (must be 0)
//       [8:28]  regulation_sha1 (20-byte SHA-1 of active regulation.bnd)
//
//   - Member attribute 0x4F57 (kind=1 blob, 28 bytes) in CreateRoom/JoinRoom/SetMemberData:
//       [0:4]   magic "OVCA" (0x4F, 0x56, 0x43, 0x41)
//       [4]     version = 1
//       [5]     active_fps (30, 60, or 90)
//       [6]     fov_offset_deg (int8; must be 0 when RuleLockVanillaFOV is set)
//       [7]     visual_flags (bits 0..3 = scan_tint 0..3; bit 4 = reticle_visible;
//                             bit 5 = modded_vfs_or_devtools)
//       [8:28]  regulation_sha1 (20-byte SHA-1 of client's loaded regulation)

const (
	CompetitiveRoomFlag uint32 = 0x20000000

	AttrCompetitiveRuleset uint16 = 0x4F56
	AttrCompetitiveAttest  uint16 = 0x4F57

	CompetitiveWireVersion byte = 1
	CompetitiveBlobLen          = 28

	FPSTier30        uint8 = 0x01
	FPSTier60        uint8 = 0x02
	FPSTier90        uint8 = 0x04
	FPSTierOnlineAll uint8 = FPSTier30 | FPSTier60 | FPSTier90

	RuleLockVanillaFOV  uint8 = 0x01
	RuleLockVanillaScan uint8 = 0x02
	RuleLockReticleOff  uint8 = 0x04
	RuleRequireRegHash  uint8 = 0x08
	RuleAllowStockRPCS3 uint8 = 0x10
	RuleKnownMask       uint8 = RuleLockVanillaFOV | RuleLockVanillaScan | RuleLockReticleOff | RuleRequireRegHash | RuleAllowStockRPCS3

	DefaultCompetitiveRuleFlags uint8 = RuleLockVanillaFOV | RuleLockVanillaScan | RuleLockReticleOff | RuleRequireRegHash

	VisualScanTintMask     uint8 = 0x0F
	VisualReticleVisible   uint8 = 0x10
	VisualModdedOrDevTools uint8 = 0x20
	VisualKnownMask        uint8 = VisualScanTintMask | VisualReticleVisible | VisualModdedOrDevTools
)

var (
	competitiveRulesetMagic = [4]byte{'O', 'V', 'C', 'P'}
	competitiveAttestMagic  = [4]byte{'O', 'V', 'C', 'A'}

	ErrCompetitiveMalformed        = errors.New("competitive: malformed ruleset or attestation")
	ErrCompetitiveInvalidFPSTier   = errors.New("competitive: unsupported or mismatched framerate tier")
	ErrCompetitiveNonVanillaFOV    = errors.New("competitive: non-vanilla FOV offset rejected")
	ErrCompetitiveNonVanillaScan   = errors.New("competitive: non-vanilla Scan Mode filter rejected")
	ErrCompetitiveReticleVisible   = errors.New("competitive: external mouse aim reticle rejected")
	ErrCompetitiveModdedClient     = errors.New("competitive: modded VFS or debug override rejected")
	ErrCompetitiveMissingRegHash   = errors.New("competitive: missing required signed regulation hash")
	ErrCompetitiveRegHashMismatch  = errors.New("competitive: regulation hash mismatch")
	ErrCompetitiveMissingAttest    = errors.New("competitive: missing client competitive attestation")
	ErrCompetitiveImmutableInLobby = errors.New("competitive: cannot weaken or mutate ruleset with peers present")
)

type CompetitiveRuleset struct {
	AllowedFPSTiers uint8
	RuleFlags       uint8
	RegulationSHA1  [20]byte
}

func (rs CompetitiveRuleset) Validate() error {
	if rs.AllowedFPSTiers == 0 || (rs.AllowedFPSTiers&^FPSTierOnlineAll) != 0 {
		return ErrCompetitiveInvalidFPSTier
	}
	if (rs.RuleFlags &^ RuleKnownMask) != 0 {
		return ErrCompetitiveMalformed
	}
	return nil
}

func (rs CompetitiveRuleset) HasNonZeroRegHash() bool {
	var zero [20]byte
	return rs.RegulationSHA1 != zero
}

func (rs CompetitiveRuleset) Encode() [CompetitiveBlobLen]byte {
	var out [CompetitiveBlobLen]byte
	copy(out[0:4], competitiveRulesetMagic[:])
	out[4] = CompetitiveWireVersion
	out[5] = rs.AllowedFPSTiers
	out[6] = rs.RuleFlags
	out[7] = 0
	copy(out[8:28], rs.RegulationSHA1[:])
	return out
}

func (rs CompetitiveRuleset) EncodeAttr() []byte {
	blob := rs.Encode()
	var e enc
	e.n16(AttrCompetitiveRuleset)
	e.b(1) // blob attribute kind
	e.blob(blob[:])
	return e
}

func (rs CompetitiveRuleset) FPSTierLabel() string {
	var parts []string
	if rs.AllowedFPSTiers&FPSTier30 != 0 {
		parts = append(parts, "30")
	}
	if rs.AllowedFPSTiers&FPSTier60 != 0 {
		parts = append(parts, "60")
	}
	if rs.AllowedFPSTiers&FPSTier90 != 0 {
		parts = append(parts, "90")
	}
	if len(parts) == 0 {
		return "invalid"
	}
	return strings.Join(parts, "/") + "fps"
}

func DecodeCompetitiveRuleset(b []byte) (CompetitiveRuleset, error) {
	if len(b) != CompetitiveBlobLen || !bytes.Equal(b[0:4], competitiveRulesetMagic[:]) || b[4] != CompetitiveWireVersion || b[7] != 0 {
		return CompetitiveRuleset{}, ErrCompetitiveMalformed
	}
	var rs CompetitiveRuleset
	rs.AllowedFPSTiers = b[5]
	rs.RuleFlags = b[6]
	copy(rs.RegulationSHA1[:], b[8:28])
	if err := rs.Validate(); err != nil {
		return CompetitiveRuleset{}, err
	}
	return rs, nil
}

type CompetitiveAttestation struct {
	ActiveFPS        uint8
	FOVOffset        int8
	ScanTint         uint8
	ReticleVisible   bool
	ModdedOrDevTools bool
	RegulationSHA1   [20]byte
}

func (ca CompetitiveAttestation) Encode() [CompetitiveBlobLen]byte {
	var out [CompetitiveBlobLen]byte
	copy(out[0:4], competitiveAttestMagic[:])
	out[4] = CompetitiveWireVersion
	out[5] = ca.ActiveFPS
	out[6] = byte(ca.FOVOffset)
	vf := ca.ScanTint & VisualScanTintMask
	if ca.ReticleVisible {
		vf |= VisualReticleVisible
	}
	if ca.ModdedOrDevTools {
		vf |= VisualModdedOrDevTools
	}
	out[7] = vf
	copy(out[8:28], ca.RegulationSHA1[:])
	return out
}

func (ca CompetitiveAttestation) EncodeAttr() []byte {
	blob := ca.Encode()
	var e enc
	e.n16(AttrCompetitiveAttest)
	e.b(1) // blob attribute kind
	e.blob(blob[:])
	return e
}

func DecodeCompetitiveAttestation(b []byte) (CompetitiveAttestation, error) {
	if len(b) != CompetitiveBlobLen || !bytes.Equal(b[0:4], competitiveAttestMagic[:]) || b[4] != CompetitiveWireVersion {
		return CompetitiveAttestation{}, ErrCompetitiveMalformed
	}
	vf := b[7]
	if (vf &^ VisualKnownMask) != 0 {
		return CompetitiveAttestation{}, ErrCompetitiveMalformed
	}
	scan := vf & VisualScanTintMask
	if scan > 3 {
		return CompetitiveAttestation{}, ErrCompetitiveMalformed
	}
	var ca CompetitiveAttestation
	ca.ActiveFPS = b[5]
	ca.FOVOffset = int8(b[6])
	ca.ScanTint = scan
	ca.ReticleVisible = (vf & VisualReticleVisible) != 0
	ca.ModdedOrDevTools = (vf & VisualModdedOrDevTools) != 0
	copy(ca.RegulationSHA1[:], b[8:28])
	return ca, nil
}

func fpsTierBit(fps uint8) (uint8, bool) {
	switch fps {
	case 30:
		return FPSTier30, true
	case 60:
		return FPSTier60, true
	case 90:
		return FPSTier90, true
	default:
		return 0, false
	}
}

func findBlobAttr(attrs []byte, wantID uint16) ([]byte, bool, error) {
	entries, ok := splitAttrEntries(attrs)
	if !ok {
		return nil, false, ErrCompetitiveMalformed
	}
	var found []byte
	count := 0
	for _, e := range entries {
		if e.id != wantID {
			continue
		}
		count++
		if count > 1 || len(e.raw) < 5 || e.raw[2] != 1 {
			return nil, false, ErrCompetitiveMalformed
		}
		blen := int(binary.BigEndian.Uint16(e.raw[3:5]))
		if 5+blen != len(e.raw) {
			return nil, false, ErrCompetitiveMalformed
		}
		found = e.raw[5:]
	}
	if count == 0 {
		return nil, false, nil
	}
	return found, true, nil
}

func upsertRawAttr(attrs []byte, id uint16, encodedAttr []byte) ([]byte, bool) {
	entries, ok := splitAttrEntries(attrs)
	if !ok {
		return nil, false
	}
	replaced := false
	for i := range entries {
		if entries[i].id == id {
			entries[i].raw = encodedAttr
			replaced = true
			break
		}
	}
	if !replaced {
		if len(entries) >= 64 {
			return nil, false
		}
		entries = append(entries, rawAttrEntry{id: id, raw: encodedAttr})
	}
	total := 0
	for _, e := range entries {
		total += len(e.raw)
	}
	out := make([]byte, 0, total)
	for _, e := range entries {
		out = append(out, e.raw...)
	}
	return out, true
}

func digestMatchesAny(d [20]byte, allowed [][20]byte) bool {
	for _, want := range allowed {
		if subtle.ConstantTimeCompare(d[:], want[:]) == 1 {
			return true
		}
	}
	return false
}

// ExtractAndNormalizeCompetitiveRoom inspects CreateRoom / SetRoomData flags and
// attributes. For non-competitive rooms it returns (nil, flags, ext, nil).
// For competitive rooms it validates the ruleset against serverPinnedDigests,
// sets CompetitiveRoomFlag, and ensures ext carries the canonical 0x4F56 blob.
func ExtractAndNormalizeCompetitiveRoom(flags uint32, ext, in []byte, serverPinnedDigests [][20]byte) (*CompetitiveRuleset, uint32, []byte, error) {
	extBlob, hasExt, err := findBlobAttr(ext, AttrCompetitiveRuleset)
	if err != nil {
		return nil, 0, nil, err
	}
	inBlob, hasIn, err := findBlobAttr(in, AttrCompetitiveRuleset)
	if err != nil {
		return nil, 0, nil, err
	}
	isComp := (flags&CompetitiveRoomFlag) != 0 || hasExt || hasIn
	if !isComp {
		return nil, flags, ext, nil
	}

	var rs CompetitiveRuleset
	switch {
	case hasExt && hasIn:
		if !bytes.Equal(extBlob, inBlob) {
			return nil, 0, nil, ErrCompetitiveMalformed
		}
		rs, err = DecodeCompetitiveRuleset(extBlob)
		if err != nil {
			return nil, 0, nil, err
		}
	case hasExt:
		rs, err = DecodeCompetitiveRuleset(extBlob)
		if err != nil {
			return nil, 0, nil, err
		}
	case hasIn:
		rs, err = DecodeCompetitiveRuleset(inBlob)
		if err != nil {
			return nil, 0, nil, err
		}
	default:
		// Flag-only competitive room preset: default to 30/60/90 dynamic-dt parity +
		// vanilla FOV + vanilla Scan Mode + aim reticle off (+ server-signed regulation if available).
		ruleFlags := RuleLockVanillaFOV | RuleLockVanillaScan | RuleLockReticleOff
		var regHash [20]byte
		if len(serverPinnedDigests) > 0 {
			ruleFlags |= RuleRequireRegHash
			regHash = serverPinnedDigests[0]
		}
		rs = CompetitiveRuleset{
			AllowedFPSTiers: FPSTierOnlineAll,
			RuleFlags:       ruleFlags,
			RegulationSHA1:  regHash,
		}
	}

	if rs.RuleFlags&RuleRequireRegHash != 0 {
		if !rs.HasNonZeroRegHash() {
			if len(serverPinnedDigests) == 0 {
				return nil, 0, nil, ErrCompetitiveMissingRegHash
			}
			rs.RegulationSHA1 = serverPinnedDigests[0]
		}
		if len(serverPinnedDigests) > 0 && !digestMatchesAny(rs.RegulationSHA1, serverPinnedDigests) {
			return nil, 0, nil, ErrCompetitiveRegHashMismatch
		}
	} else if len(serverPinnedDigests) > 0 && rs.HasNonZeroRegHash() {
		if !digestMatchesAny(rs.RegulationSHA1, serverPinnedDigests) {
			return nil, 0, nil, ErrCompetitiveRegHashMismatch
		}
	}

	normExt, ok := upsertRawAttr(ext, AttrCompetitiveRuleset, rs.EncodeAttr())
	if !ok {
		return nil, 0, nil, ErrCompetitiveMalformed
	}
	return &rs, flags | CompetitiveRoomFlag, normExt, nil
}

// ValidateMemberForCompetitiveRoom verifies a client's 0x4F57 attestation against
// the room's locked CompetitiveRuleset and any server-pinned signed regulation digests.
func ValidateMemberForCompetitiveRoom(rs CompetitiveRuleset, memberAttrs []byte, serverPinnedDigests [][20]byte) error {
	if err := rs.Validate(); err != nil {
		return err
	}
	attBlob, hasAtt, err := findBlobAttr(memberAttrs, AttrCompetitiveAttest)
	if err != nil {
		return err
	}
	if !hasAtt {
		// Unmodified stock RPCS3 compatibility: permitted ONLY when the room explicitly
		// opts into RuleAllowStockRPCS3, allows the 30 FPS tier, and does not require
		// in-band 0x4F57 regulation hash attestation.
		if (rs.RuleFlags&RuleAllowStockRPCS3) != 0 && (rs.AllowedFPSTiers&FPSTier30) != 0 && (rs.RuleFlags&RuleRequireRegHash) == 0 {
			return nil
		}
		return ErrCompetitiveMissingAttest
	}
	att, err := DecodeCompetitiveAttestation(attBlob)
	if err != nil {
		return err
	}
	if att.ModdedOrDevTools {
		return ErrCompetitiveModdedClient
	}
	tierBit, ok := fpsTierBit(att.ActiveFPS)
	if !ok || (rs.AllowedFPSTiers&tierBit) == 0 {
		return ErrCompetitiveInvalidFPSTier
	}
	if (rs.RuleFlags&RuleLockVanillaFOV) != 0 && att.FOVOffset != 0 {
		return ErrCompetitiveNonVanillaFOV
	}
	if (rs.RuleFlags&RuleLockVanillaScan) != 0 && att.ScanTint != 0 {
		return ErrCompetitiveNonVanillaScan
	}
	if (rs.RuleFlags&RuleLockReticleOff) != 0 && att.ReticleVisible {
		return ErrCompetitiveReticleVisible
	}
	if (rs.RuleFlags & RuleRequireRegHash) != 0 {
		if !rs.HasNonZeroRegHash() {
			return ErrCompetitiveMissingRegHash
		}
		if subtle.ConstantTimeCompare(att.RegulationSHA1[:], rs.RegulationSHA1[:]) != 1 {
			return ErrCompetitiveRegHashMismatch
		}
		if len(serverPinnedDigests) > 0 && !digestMatchesAny(att.RegulationSHA1, serverPinnedDigests) {
			return ErrCompetitiveRegHashMismatch
		}
	}
	return nil
}

func worldTitleForRoomTitle(roomTitle string) string {
	if isACVDTitleString(roomTitle) {
		return worldcore.TitleACVD
	}
	return worldcore.TitleACV
}

func (s *Server) serverPinnedRegulationDigests(roomOrWorldTitle string) (uint32, [][20]byte) {
	wt := worldTitleForRoomTitle(roomOrWorldTitle)
	hooks, ok := s.cfg.Worlds[wt]
	if !ok || hooks.RegulationDigestsFn == nil {
		return 0, nil
	}
	ver, digests := hooks.RegulationDigestsFn()
	return ver, digests
}

// CompetitivePolicySnapshot describes the server's active competitive ruleset
// specification and signed regulation digests for GET /api/competitive/ruleset.
type CompetitivePolicySnapshot struct {
	Enabled                 bool     `json:"enabled"`
	Title                   string   `json:"title"`
	WireVersion             uint8    `json:"wire_version"`
	CompetitiveRoomFlagHex  string   `json:"competitive_room_flag"`
	RulesetAttrIDHex        string   `json:"ruleset_attr_id"`
	AttestationAttrIDHex    string   `json:"attestation_attr_id"`
	AllowedOnlineFPS        []int    `json:"allowed_online_fps"`
	DisallowedFPS           []int    `json:"disallowed_fps"`
	DefaultEnforcedLocks    []string `json:"default_enforced_locks"`
	SignedRegulationPinned  bool     `json:"signed_regulation_pinned"`
	RegulationVersion       uint32   `json:"regulation_version,omitempty"`
	SignedRegulationSHA1Hex []string `json:"signed_regulation_sha1,omitempty"`
	TrustModelDoc           string   `json:"trust_model_doc"`
}

func (s *Server) competitivePolicySnapshotForTitle(title string) CompetitivePolicySnapshot {
	ver, digests := s.serverPinnedRegulationDigests(title)
	hexDigests := make([]string, 0, len(digests))
	for _, d := range digests {
		hexDigests = append(hexDigests, hex.EncodeToString(d[:]))
	}
	locks := []string{
		"agreed_fps_tier (30 / 60 / 90 Hz dynamic-dt parity; >90 Hz rejected)",
		"vanilla_fov (fov_offset == 0 deg)",
		"vanilla_scan_mode (scan_tint == 0)",
		"aim_reticle_hidden (reticle_visible == false)",
		"no_modded_vfs_or_devtools",
	}
	if len(hexDigests) > 0 {
		locks = append(locks, "server_signed_regulation_sha1")
	} else {
		locks = append(locks, "room_pinned_regulation_sha1")
	}
	return CompetitivePolicySnapshot{
		Enabled:                 true,
		Title:                   title,
		WireVersion:             CompetitiveWireVersion,
		CompetitiveRoomFlagHex:  "0x20000000",
		RulesetAttrIDHex:        "0x4f56",
		AttestationAttrIDHex:    "0x4f57",
		AllowedOnlineFPS:        []int{30, 60, 90},
		DisallowedFPS:           []int{120},
		DefaultEnforcedLocks:    locks,
		SignedRegulationPinned:  len(hexDigests) > 0,
		RegulationVersion:       ver,
		SignedRegulationSHA1Hex: hexDigests,
		TrustModelDoc:           "https://github.com/shameless-vibecoder/OveredLink/blob/main/TRUST_MODEL.md",
	}
}
