// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

func TestCompetitiveRulesetWireCodecs(t *testing.T) {
	reg := sha1.Sum([]byte("retail-acvd-01.02-regulation-v103"))
	rs := CompetitiveRuleset{
		AllowedFPSTiers: FPSTier60,
		RuleFlags:       DefaultCompetitiveRuleFlags,
		RegulationSHA1:  reg,
	}
	encRS := rs.Encode()
	decRS, err := DecodeCompetitiveRuleset(encRS[:])
	if err != nil || decRS != rs || decRS.FPSTierLabel() != "60fps" {
		t.Fatalf("ruleset round-trip mismatch: got=%+v err=%v", decRS, err)
	}

	// Reject 120 FPS bit (0x08) in competitive ruleset.
	badRS := encRS
	badRS[5] = 0x08
	if _, err := DecodeCompetitiveRuleset(badRS[:]); err == nil {
		t.Fatal("expected error for 120 FPS bit in CompetitiveRuleset")
	}

	att := CompetitiveAttestation{
		ActiveFPS:      60,
		FOVOffset:      0,
		ScanTint:       0,
		ReticleVisible: false,
		RegulationSHA1: reg,
	}
	encAtt := att.Encode()
	decAtt, err := DecodeCompetitiveAttestation(encAtt[:])
	if err != nil || decAtt != att {
		t.Fatalf("attestation round-trip mismatch: got=%+v err=%v", decAtt, err)
	}

	if err := ValidateMemberForCompetitiveRoom(rs, att.EncodeAttr(), [][20]byte{reg}); err != nil {
		t.Fatalf("compliant member rejected: %v", err)
	}

	// Stock RPCS3 without 0x4F57 is rejected unless RuleAllowStockRPCS3 is explicitly enabled on a 30Hz-inclusive room without in-band reg hash requirement.
	if err := ValidateMemberForCompetitiveRoom(rs, nil, nil); err != ErrCompetitiveMissingAttest {
		t.Fatalf("expected ErrCompetitiveMissingAttest, got %v", err)
	}
	crossRS := CompetitiveRuleset{
		AllowedFPSTiers: FPSTier30 | FPSTier60,
		RuleFlags:       RuleLockVanillaFOV | RuleLockVanillaScan | RuleLockReticleOff | RuleAllowStockRPCS3,
	}
	if err := ValidateMemberForCompetitiveRoom(crossRS, nil, nil); err != nil {
		t.Fatalf("expected stock RPCS3 peer allowed under RuleAllowStockRPCS3, got %v", err)
	}
}

func TestCompetitivePolicyEndpointAndServerSignedRegulation(t *testing.T) {
	acvdReg := sha1.Sum([]byte("signed-acvd-reg-103"))
	cfg := DefaultConfig()
	cfg.Worlds = map[string]WorldEndpointHooks{
		worldcore.TitleACVD: {
			Title: worldcore.TitleACVD,
			RegulationDigestsFn: func() (uint32, [][20]byte) {
				return 103, [][20]byte{acvdReg}
			},
		},
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	h := srv.Handler()
	req := httptest.NewRequest(http.MethodGet, "http://vd.overed.link/api/competitive/ruleset", nil)
	req.Host = "vd.overed.link"
	req.RemoteAddr = "127.0.0.1:48100"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/competitive/ruleset code=%d body=%s", rec.Code, rec.Body.String())
	}
	var snap CompetitivePolicySnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.Enabled || snap.Title != "acvd" || !snap.SignedRegulationPinned || snap.RegulationVersion != 103 {
		t.Fatalf("unexpected CompetitivePolicySnapshot: %+v", snap)
	}
	if len(snap.SignedRegulationSHA1Hex) != 1 || snap.SignedRegulationSHA1Hex[0] != hex.EncodeToString(acvdReg[:]) {
		t.Fatalf("unexpected signed regulation sha1 list: %+v", snap.SignedRegulationSHA1Hex)
	}
}

type compTestPeer struct {
	t    *testing.T
	conn net.Conn
	seq  uint32
}

func dialCompPeer(t *testing.T, addr, title, callsign string) *compTestPeer {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	p := &compTestPeer{t: t, conn: c}
	var hello enc
	hello.fixed(title, 12)
	hello.fixed(callsign, 16)
	hello.n16(3658)
	typ, body := p.rpc(Hello, hello)
	if typ != HelloAck || len(body) < 8 {
		t.Fatalf("Hello(%s) failed: typ=0x%02x len=%d", callsign, typ, len(body))
	}
	return p
}

func (p *compTestPeer) rpc(reqType byte, payload []byte) (byte, []byte) {
	p.t.Helper()
	p.seq++
	wantReq := p.seq
	f := frame(reqType, wantReq, payload)
	_ = p.conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := writeAll(p.conn, f); err != nil {
		p.t.Fatalf("write req 0x%02x: %v", reqType, err)
	}
	for {
		var hdr [3]byte
		if err := readExact(p.conn, hdr[:]); err != nil {
			p.t.Fatalf("read hdr for req 0x%02x: %v", reqType, err)
		}
		plen := int(u16(hdr[1:3]))
		buf := make([]byte, plen)
		if err := readExact(p.conn, buf); err != nil {
			p.t.Fatalf("read body for req 0x%02x: %v", reqType, err)
		}
		if hdr[0]&0xf0 == 0xa0 {
			// Skip async push frame while waiting for synchronous RPC response.
			continue
		}
		if len(buf) < 4 {
			p.t.Fatalf("short response frame 0x%02x len=%d", hdr[0], len(buf))
		}
		gotReq := u32(buf[0:4])
		if gotReq == wantReq {
			return hdr[0], buf[4:]
		}
	}
}

func readExact(c net.Conn, dst []byte) error {
	for len(dst) > 0 {
		n, err := c.Read(dst)
		if err != nil {
			return err
		}
		dst = dst[n:]
	}
	return nil
}

func buildEnvIDAttr(envID uint32) []byte {
	var e enc
	e.n16(0x004F)
	e.b(0)
	e.n32(envID)
	return e
}

func TestTwoClientCompetitiveRoomEnforcement(t *testing.T) {
	signedReg := sha1.Sum([]byte("official-signed-acvd-v103-regulation"))
	moddedReg := sha1.Sum([]byte("modded-infinite-en-regulation"))

	cfg := DefaultConfig()
	cfg.Worlds = map[string]WorldEndpointHooks{
		worldcore.TitleACVD: {
			Title: worldcore.TitleACVD,
			RegulationDigestsFn: func() (uint32, [][20]byte) {
				return 103, [][20]byte{signedReg}
			},
		},
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	if err := srv.startTransports(ln, uc); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	addr := srv.Addr().String()
	host := dialCompPeer(t, addr, "NPWR04749_00", "HostRaven")
	challenger := dialCompPeer(t, addr, "NPWR04749_00", "ChallengerLynx")

	locked60Ruleset := CompetitiveRuleset{
		AllowedFPSTiers: FPSTier60,
		RuleFlags:       DefaultCompetitiveRuleFlags,
		RegulationSHA1:  signedReg,
	}
	ext := append(buildEnvIDAttr(50011), locked60Ruleset.EncodeAttr()...)

	// 1. Host cannot create a Competitive room while running non-vanilla FOV (+15).
	badHostFOV := CompetitiveAttestation{
		ActiveFPS:      60,
		FOVOffset:      15,
		ScanTint:       0,
		ReticleVisible: false,
		RegulationSHA1: signedReg,
	}
	var createBad enc
	createBad.b(8)
	createBad.n32(CompetitiveRoomFlag)
	createBad.blob(ext)
	createBad.blob(nil)
	createBad.blob(badHostFOV.EncodeAttr())
	if typ, body := host.rpc(CreateRoom, createBad); typ != Error || u32(body) != ERefused {
		t.Fatalf("expected CreateRoom with FOV=+15 to fail with ERefused, got typ=0x%02x body=%x", typ, body)
	}

	// 2. Host cannot create a Competitive room advertising an unsigned/modded regulation hash.
	forgedRS := locked60Ruleset
	forgedRS.RegulationSHA1 = moddedReg
	forgedAtt := CompetitiveAttestation{ActiveFPS: 60, RegulationSHA1: moddedReg}
	var createForged enc
	createForged.b(8)
	createForged.n32(CompetitiveRoomFlag)
	createForged.blob(forgedRS.EncodeAttr())
	createForged.blob(nil)
	createForged.blob(forgedAtt.EncodeAttr())
	if typ, body := host.rpc(CreateRoom, createForged); typ != Error || u32(body) != ERefused {
		t.Fatalf("expected CreateRoom with unsigned regulation hash to fail with ERefused, got typ=0x%02x body=%x", typ, body)
	}

	// 3. Compliant Host creates the 60 FPS locked Competitive room.
	goodHostAtt := CompetitiveAttestation{
		ActiveFPS:      60,
		FOVOffset:      0,
		ScanTint:       0,
		ReticleVisible: false,
		RegulationSHA1: signedReg,
	}
	var createOK enc
	createOK.b(8)
	createOK.n32(CompetitiveRoomFlag)
	createOK.blob(ext)
	createOK.blob(nil)
	createOK.blob(goodHostAtt.EncodeAttr())
	typ, body := host.rpc(CreateRoom, createOK)
	if typ != RoomJoined || len(body) < 20 {
		t.Fatalf("expected compliant CreateRoom -> RoomJoined, got typ=0x%02x len=%d", typ, len(body))
	}
	roomID := u64(body[0:8])
	roomFlags := u32(body[13:17])
	if (roomFlags & CompetitiveRoomFlag) == 0 {
		t.Fatalf("expected CompetitiveRoomFlag set on RoomJoined, flags=0x%08x", roomFlags)
	}

	// Verify /api/stats marks the room competitive with "60fps" tier.
	st := srv.snapshotStatsForTitle(worldcore.TitleACVD)
	if len(st.Rooms) != 1 || !st.Rooms[0].Competitive || st.Rooms[0].CompetitiveTier != "60fps" {
		t.Fatalf("expected /api/stats room competitive=true tier=60fps, got %+v", st.Rooms)
	}

	// Verify SearchRooms exposes CompetitiveRoomFlag and 0x4F56 ruleset to Challenger.
	var searchReq enc
	searchReq.n16(0)
	searchReq.n16(10)
	styp, sbody := challenger.rpc(SearchRooms, searchReq)
	if styp != RoomList || !bytes.Contains(sbody, locked60Ruleset.EncodeAttr()) {
		t.Fatalf("SearchRooms missing 0x4F56 ruleset blob: typ=0x%02x len=%d", styp, len(sbody))
	}

	// 4. Challenger rejected for each of the 6 competitive rule violations:
	violations := []struct {
		name  string
		attrs []byte
	}{
		{"missing_attestation", nil},
		{"wrong_fps_90_in_60_room", CompetitiveAttestation{ActiveFPS: 90, RegulationSHA1: signedReg}.EncodeAttr()},
		{"offline_120fps", CompetitiveAttestation{ActiveFPS: 120, RegulationSHA1: signedReg}.EncodeAttr()},
		{"non_vanilla_fov", CompetitiveAttestation{ActiveFPS: 60, FOVOffset: 10, RegulationSHA1: signedReg}.EncodeAttr()},
		{"non_vanilla_scan_tint", CompetitiveAttestation{ActiveFPS: 60, ScanTint: 3, RegulationSHA1: signedReg}.EncodeAttr()},
		{"visible_aim_reticle", CompetitiveAttestation{ActiveFPS: 60, ReticleVisible: true, RegulationSHA1: signedReg}.EncodeAttr()},
		{"modded_vfs_flag", CompetitiveAttestation{ActiveFPS: 60, ModdedOrDevTools: true, RegulationSHA1: signedReg}.EncodeAttr()},
		{"modded_regulation_hash", CompetitiveAttestation{ActiveFPS: 60, RegulationSHA1: moddedReg}.EncodeAttr()},
	}
	for _, tc := range violations {
		var jreq enc
		jreq.n64(roomID)
		jreq.blob(tc.attrs)
		jtyp, jbody := challenger.rpc(JoinRoom, jreq)
		if jtyp != Error || u32(jbody) != ERefused {
			t.Fatalf("violation %s should be refused with ERefused, got typ=0x%02x body=%x", tc.name, jtyp, jbody)
		}
	}

	// 5. Challenger locks compliant 60 FPS + vanilla settings + signed regulation -> JoinRoom succeeds!
	goodChallengerAtt := CompetitiveAttestation{
		ActiveFPS:      60,
		FOVOffset:      0,
		ScanTint:       0,
		ReticleVisible: false,
		RegulationSHA1: signedReg,
	}
	var joinOK enc
	joinOK.n64(roomID)
	joinOK.blob(goodChallengerAtt.EncodeAttr())
	jtyp, _ := challenger.rpc(JoinRoom, joinOK)
	if jtyp != RoomJoined {
		t.Fatalf("expected compliant JoinRoom -> RoomJoined, got 0x%02x", jtyp)
	}

	// 6. Mid-lobby tamper check: Challenger cannot flip ReticleVisible=true via SetMemberData.
	tamperAtt := goodChallengerAtt
	tamperAtt.ReticleVisible = true
	var setMemTamper enc
	setMemTamper.n64(roomID)
	setMemTamper.blob(tamperAtt.EncodeAttr())
	if mtyp, mbody := challenger.rpc(SetMemberData, setMemTamper); mtyp != Error || u32(mbody) != ERefused {
		t.Fatalf("expected mid-lobby SetMemberData reticle tamper -> ERefused, got typ=0x%02x body=%x", mtyp, mbody)
	}
	// Updating unrelated retail member attribute (0x0058) while keeping compliant 0x4F57 intact succeeds.
	var retailAttr enc
	retailAttr.n16(0x0058)
	retailAttr.b(1)
	retailAttr.blob([]byte{0xDE, 0xAD, 0xBE, 0xEF})
	var setMemOK enc
	setMemOK.n64(roomID)
	setMemOK.blob(retailAttr)
	if mtyp, _ := challenger.rpc(SetMemberData, setMemOK); mtyp != OK {
		t.Fatalf("expected benign retail SetMemberData -> OK, got 0x%02x", mtyp)
	}

	// 7. Host bait-and-switch check: Host cannot strip CompetitiveRoomFlag or swap 0x4F56 while Challenger is in the room.
	var stripFlag enc
	stripFlag.n64(roomID)
	stripFlag.b(2) // which=2 (flags)
	var zeroFlags [4]byte
	stripFlag.blob(zeroFlags[:])
	if rtyp, rbody := host.rpc(SetRoomData, stripFlag); rtyp != Error || u32(rbody) != ERefused {
		t.Fatalf("expected stripping CompetitiveRoomFlag with peer in room -> ERefused, got typ=0x%02x body=%x", rtyp, rbody)
	}

	// Host CAN toggle MatchFlag (starting the match) as long as CompetitiveRoomFlag remains set.
	var startMatch enc
	startMatch.n64(roomID)
	startMatch.b(2)
	var matchFlags enc
	matchFlags.n32(cfg.MatchFlag | CompetitiveRoomFlag)
	startMatch.blob(matchFlags)
	if rtyp, _ := host.rpc(SetRoomData, startMatch); rtyp != OK {
		t.Fatalf("expected starting match with CompetitiveRoomFlag preserved -> OK, got 0x%02x", rtyp)
	}
}
