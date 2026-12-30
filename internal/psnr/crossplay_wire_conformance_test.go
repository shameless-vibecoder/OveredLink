// SPDX-License-Identifier: MIT
//
// Cross-repository OveredV <-> RPCS3 0.0.43+ <-> OveredLink wire-conformance suite (OveredV#53).
// Golden byte vectors in this file are locked identically in OveredV's C/C++ CI tests
// (port/tests/test_crossplay_wire_conformance.c & test_crossplay_world_conformance.cpp)
// so any accidental protocol drift breaks CI immediately on PR/push.
package psnr

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/world"
	"github.com/shameless-vibecoder/OveredLink/internal/world/acvd"
	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// Golden RPCS3 VPort-0 Subset-1 75-byte SIGN v3 packet builder/parser (mirrors RPCS3
// signaling_handler.cpp and OveredV ps3recomp/libs/network/rpcn/rpcn.c).
const (
	rpcs3SignPktLen     = 75
	rpcs3SigCmdPing     = 0
	rpcs3SigCmdPong     = 1
	rpcs3SigCmdConnect  = 2
	rpcs3SigCmdConnAck  = 3
	rpcs3SigCmdConfirm  = 4
	acvCrossplayEnvAttr = uint32(50011) // sceNpMatching2 int attr 0x004F (Network.EnvironmentID)
)

func buildRPCS3SignV3Packet(cmd uint32, tsSender, tsReceiver uint64, ip [4]byte, port uint16, npid string) [rpcs3SignPktLen]byte {
	var out [rpcs3SignPktLen]byte
	out[0], out[1], out[2] = 0x00, 0x00, 0x01 // VPort 0, Subset 1 (Signaling)
	copy(out[3:7], "SIGN")
	binary.LittleEndian.PutUint32(out[7:11], 3) // SIGN protocol v3
	binary.LittleEndian.PutUint64(out[11:19], tsSender)
	binary.LittleEndian.PutUint64(out[19:27], tsReceiver)
	binary.LittleEndian.PutUint32(out[27:31], cmd)
	copy(out[31:35], ip[:])
	binary.LittleEndian.PutUint16(out[35:37], port)
	var idBuf [16]byte
	copy(idBuf[:], npid)
	copy(out[37:53], idBuf[:])
	// Bytes [53..74] remain zero (RPCS3 sign_packet tail + align-to-8 padding).
	return out
}

func makeConformanceTLV(typ uint16, val []byte) []byte {
	b := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(val)))
	copy(b[4:], val)
	return b
}

func signConformanceRPCNTicket(t *testing.T, priv *ecdsa.PrivateKey, userID uint64, npid, serviceID string, now time.Time, cookie []byte) []byte {
	t.Helper()
	serial := make([]byte, 0x14)
	copy(serial, "77")
	var issuer, status [4]byte
	binary.BigEndian.PutUint32(issuer[:], 0x100)
	var iss, exp, uid [8]byte
	binary.BigEndian.PutUint64(iss[:], uint64(now.UTC().UnixMilli()))
	binary.BigEndian.PutUint64(exp[:], uint64(now.Add(15*time.Minute).UTC().UnixMilli()))
	binary.BigEndian.PutUint64(uid[:], userID)
	oid := make([]byte, 0x20)
	copy(oid, npid)
	svc := make([]byte, 0x18)
	copy(svc, serviceID)

	var inner []byte
	inner = append(inner, makeConformanceTLV(8, serial)...)
	inner = append(inner, makeConformanceTLV(1, issuer[:])...)
	inner = append(inner, makeConformanceTLV(7, iss[:])...)
	inner = append(inner, makeConformanceTLV(7, exp[:])...)
	inner = append(inner, makeConformanceTLV(2, uid[:])...)
	inner = append(inner, makeConformanceTLV(4, oid)...)
	inner = append(inner, makeConformanceTLV(8, []byte{'u', 's', 0, 0})...)
	inner = append(inner, makeConformanceTLV(4, []byte{'e', 'n', 0, 0})...)
	inner = append(inner, makeConformanceTLV(8, svc)...)
	inner = append(inner, makeConformanceTLV(1, status[:])...)
	if len(cookie) > 0 {
		inner = append(inner, makeConformanceTLV(8, cookie)...)
	}
	inner = append(inner, makeConformanceTLV(0, nil)...)
	inner = append(inner, makeConformanceTLV(0, nil)...)
	bodySec := makeConformanceTLV(0x3000, inner)

	digest := sha256.Sum256(bodySec)
	sigDER, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1: %v", err)
	}
	var footInner []byte
	footInner = append(footInner, makeConformanceTLV(8, []byte("RPCN"))...)
	footInner = append(footInner, makeConformanceTLV(8, sigDER)...)
	footer := makeConformanceTLV(0x3002, footInner)

	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], 0x21010000)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(bodySec)+len(footer)))
	out := make([]byte, 0, 8+len(bodySec)+len(footer))
	out = append(out, hdr[:]...)
	out = append(out, bodySec...)
	out = append(out, footer...)
	return out
}

func makeCleanRoomACVDRegulationBND(version uint32) []byte {
	name := []byte("serversystemparam.bin\x00")
	sysParam := make([]byte, 0x70)
	binary.BigEndian.PutUint32(sysParam[0x6C:0x70], version)
	nameOff := 0x20 + 20
	dataOff := ((nameOff + len(name) + 15) / 16) * 16
	buf := make([]byte, dataOff+len(sysParam))
	copy(buf[0:8], []byte("BND30.00"))
	buf[0x0C] = 0x24
	binary.BigEndian.PutUint32(buf[0x10:0x14], 1)
	binary.BigEndian.PutUint32(buf[0x14:0x18], uint32(dataOff))
	binary.BigEndian.PutUint32(buf[0x20:0x24], 0x02000000)
	binary.BigEndian.PutUint32(buf[0x24:0x28], uint32(len(sysParam)))
	binary.BigEndian.PutUint32(buf[0x28:0x2C], uint32(dataOff))
	binary.BigEndian.PutUint32(buf[0x2C:0x30], uint32(nameOff))
	binary.BigEndian.PutUint32(buf[0x30:0x34], uint32(len(sysParam)))
	copy(buf[nameOff:], name)
	copy(buf[dataOff:], sysParam)
	return buf
}

func TestCrossplayWireConformance_GoldenRPCNv34KDFSignV3AndServiceIDs(t *testing.T) {
	// 1. Unified RPCS3 / OveredV / OveredLink RPCN v34 PBKDF2-HMAC-SHA3-256 golden vectors.
	kdfCases := []struct {
		pass string
		want string
	}{
		{"password", "B09A048D27C3129F9AF3023CCECCB4C42ADAD43C10B50B22277DF68F83C9D9F7"},
		{"TestPass123!", "C7FDB24398678D24CB1662F3FB162DE1E0C570732D3053ED8823606F3C44CCA3"},
		{strings.Repeat("A", 64), "26076E00A0B59BD0417C964ABD62D50D5AA6BA0E08196EEE62D0F5FAF238606F"},
	}
	for _, tc := range kdfCases {
		if got := deriveRPCNPassword(tc.pass); got != tc.want {
			t.Fatalf("RPCN v34 KDF mismatch for %q: got %s want %s", tc.pass, got, tc.want)
		}
	}

	// 2. Golden 75-byte RPCS3 SIGN v3 direct P2P packet byte vector (locked identically in OveredV C suite).
	pkt := buildRPCS3SignV3Packet(
		rpcs3SigCmdConnect,
		0x1122334455667788,
		0x99AABBCCDDEEFF00,
		[4]byte{192, 0, 2, 42},
		3658,
		"EnkiduRaven",
	)
	const wantSignHex = "0000015349474e03000000887766554433221100ffeeddccbbaa9902000000c000022a4a0e456e6b696475526176656e000000000000000000000000000000000000000000000000000000"
	if gotHex := hex.EncodeToString(pkt[:]); gotHex != wantSignHex {
		t.Fatalf("RPCS3 SIGN v3 golden packet mismatch:\ngot  %s\nwant %s", gotHex, wantSignHex)
	}

	// 3. Service ID -> NP Communication ID mapping across all 9 ACV & ACVD disc + PSN digital SKUs.
	wantMapping := map[string]string{
		"UP0700-BLUS30516_00": "NPWR03050_00",
		"EP0700-BLES01440_00": "NPWR03050_00",
		"JP0506-BLJS10150_00": "NPWR03050_00",
		"UP0700-BLUS31194_00": "NPWR04749_00",
		"EP0700-BLES01898_00": "NPWR04749_00",
		"JP0506-BLJM61014_00": "NPWR04749_00",
		"UP0700-NPUB31245_00": "NPWR04749_00",
		"EP0700-NPEB01440_00": "NPWR04749_00",
		"JP0506-NPJB00370_00": "NPWR04749_00",
	}
	allIDs := world.DefaultOVRLServiceIDs()
	if len(allIDs) != len(wantMapping) {
		t.Fatalf("DefaultOVRLServiceIDs count = %d, want %d", len(allIDs), len(wantMapping))
	}
	for svc, wantCom := range wantMapping {
		gotCom, ok := world.ComIDForServiceID(svc)
		if !ok || gotCom != wantCom {
			t.Fatalf("ComIDForServiceID(%q) = (%q, %v), want (%q, true)", svc, gotCom, ok, wantCom)
		}
	}
}

func TestCrossplayWireConformance_RoomSearch0x4FJoinAndSetMemberData0xA9(t *testing.T) {
	s := launch(t, DefaultConfig())
	host := dial(t, s, "OveredHost")
	rpcs3Peer := dial(t, s, "RPCS3Peer")

	// Searchable room attributes: 0x004F = 50011 (Network.EnvironmentID) + external binattr 0x004C.
	var extAttrs enc
	extAttrs.n16(0x004F)
	extAttrs.b(0) // integer attribute
	extAttrs.n32(acvCrossplayEnvAttr)
	extAttrs.n16(0x004C)
	extAttrs.b(1) // binary attribute
	extAttrs.blob([]byte{0x01, 0x03, 0xAA, 0x55})

	// Internal room binattr 0x0057 + initial member internal binattr 0x0058.
	var intAttrs enc
	intAttrs.n16(0x0057)
	intAttrs.b(1)
	intAttrs.blob([]byte{0x10, 0x20, 0x30, 0x40})

	var memberInit enc
	memberInit.n16(0x0058)
	memberInit.b(1)
	memberInit.blob([]byte{0xDE, 0xAD, 0xBE, 0xEF})

	var createReq enc
	createReq.b(8) // 8-slot Free Battle / Conquest lobby
	createReq.n32(0)
	createReq.blob(extAttrs)
	createReq.blob(intAttrs)
	createReq.blob(memberInit)
	joined := host.call(CreateRoom, createReq, RoomJoined)
	rid := u64(joined[0:8])

	// SearchRooms (0x11 -> 0x91) takes start:u16 | max:u16 and must expose exact 0x004F = 50011 and 0x004C external binattr.
	var searchReq enc
	searchReq.n16(0)
	searchReq.n16(20)
	roomList := rpcs3Peer.call(SearchRooms, searchReq, RoomList)
	if !bytes.Contains(roomList, extAttrs) {
		t.Fatalf("SearchRooms (0x91) missing crossplay searchable/external attrs (0x004F=50011 + 0x004C): %x", roomList)
	}

	// JoinRoom (0x12 -> 0x90) + MemberJoined (0xA1).
	var joinReq enc
	joinReq.n64(rid)
	joinReq.blob(memberInit)
	joinReply := rpcs3Peer.call(JoinRoom, joinReq, RoomJoined)
	if !bytes.Contains(joinReply, intAttrs) || !bytes.Contains(joinReply, memberInit) {
		t.Fatalf("JoinRoom (0x90) missing internal room/member attrs")
	}
	_ = host.push(MemberJoined)

	// Tagged 0xFE SetMemberData (0x19 -> 0xA9 MemberData): update team=2, group=1, flags=0x000000A5, add 0x0059={0xCA,0xFE}.
	var attr59 enc
	attr59.n16(0x0059)
	attr59.b(1)
	attr59.blob([]byte{0xCA, 0xFE})

	var setMember enc
	setMember.n64(rid)
	setMember.b(0xFE)
	setMember.b(0x07)         // update team + group + flags
	setMember.b(2)            // team_id = 2
	setMember.b(1)            // group_id = 1
	setMember.n32(0xFFFFFFFF) // flag_filter
	setMember.n32(0x000000A5) // flag_attr
	setMember.blob(attr59)
	host.call(SetMemberData, setMember, OK)

	push := rpcs3Peer.push(MemberData)
	wantMerged := append(append([]byte(nil), memberInit...), attr59...)
	// Golden 23-byte 0xA9 header layout shared with OveredV np_rpcn.c & sceNpMatching2.c:
	// [0..8] room_id BE64 | [8..10] mid BE16 (1) | [10] team (2) | [11] prev_team (0) |
	// [12] group_id (1) | [13..17] flag_attr BE32 (0xA5) | [17..21] prev_flag_attr BE32 (0) |
	// [21..23] attrs_len BE16 | [23..] attrs_blob
	var wantA9 enc
	wantA9.n64(rid)
	wantA9.n16(1)
	wantA9.b(2)
	wantA9.b(0)
	wantA9.b(1)
	wantA9.n32(0x000000A5)
	wantA9.n32(0x00000000)
	wantA9.blob(wantMerged)
	if !bytes.Equal(push, wantA9) {
		t.Fatalf("0xA9 MemberData frame mismatch:\ngot  %x\nwant %x", push, []byte(wantA9))
	}
}

func TestCrossplayWireConformance_RealECDSATicketOVRLv1RelayAndDomainSeparation(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	tpub, err := world.ParseTicketPublicKey(pubPEM)
	if err != nil {
		t.Fatalf("ParseTicketPublicKey: %v", err)
	}

	now := time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC)
	ovrlVerifier, err := world.NewRPCNTicketVerifierWithService(tpub, world.TicketVerifierOptions{
		AllowedServiceIDs:   world.DefaultOVRLServiceIDs(),
		RequireCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
		MaxIssuedAge:        5 * time.Minute,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewRPCNTicketVerifierWithService: %v", err)
	}
	gateVerifier, err := world.NewRPCNTicketVerifier(tpub, world.TicketVerifierOptions{
		AllowedServiceIDs:  world.DefaultACVDServiceIDs(),
		RejectCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewRPCNTicketVerifier: %v", err)
	}

	var ovrlNonceA, ovrlNonceB, gateSessionKey [16]byte
	copy(ovrlNonceA[0:5], world.OVRLTicketCookiePrefix)
	copy(ovrlNonceA[5:16], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	copy(ovrlNonceB[0:5], world.OVRLTicketCookiePrefix)
	copy(ovrlNonceB[5:16], []byte{11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1})
	copy(gateSessionKey[:], "GATESESSKEY12345")

	// Cross-protocol replay defense: OVRL1 ticket MUST fail World Gate verifier,
	// and World Gate ticket MUST fail OVRL relay verifier.
	tktOVRLA := signConformanceRPCNTicket(t, priv, 101, "DiscPilotVD", "UP0700-BLUS31194_00", now, ovrlNonceA[:])
	tktOVRLB := signConformanceRPCNTicket(t, priv, 102, "PSNPilotVD", "UP0700-NPUB31245_00", now, ovrlNonceB[:])
	tktGate := signConformanceRPCNTicket(t, priv, 101, "DiscPilotVD", "UP0700-BLUS31194_00", now, gateSessionKey[:])

	if _, ok := gateVerifier(tktOVRLA, ovrlNonceA[:]); ok {
		t.Fatal("World Gate verifier accepted an OVRL1 relay ticket (cross-protocol replay)")
	}
	if _, _, ok := ovrlVerifier(tktGate, gateSessionKey[:]); ok {
		t.Fatal("OVRL relay verifier accepted a World Gate session ticket without OVRL1 prefix")
	}

	cfg := DefaultConfig()
	cfg.RPCNRelayVerifierWithTitle = func(ticket, nonce []byte) (string, string, bool) {
		oid, svc, ok := ovrlVerifier(ticket, nonce)
		if !ok {
			return "", "", false
		}
		comID, mapped := world.ComIDForServiceID(svc)
		return oid, comID, mapped
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srvAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: srv.Addr().(*net.TCPAddr).Port}

	cDisc := dialOVRLUDP(t, srvAddr)
	cPSN := dialOVRLUDP(t, srvAddr)

	// Disc BLUS31194 and PSN Digital NPUB31245 both map to NPWR04749_00 and relay cleanly in room 777.
	_, _ = cDisc.Write(buildOVRLReg(777, ovrlNonceA, tktOVRLA))
	ackA, ok := readUDP(t, cDisc, time.Second)
	if !ok || len(ackA) != ovrlRegAckLen || ackA[5] != ovrlTypeRegAck {
		t.Fatalf("DiscPilotVD OVRL REG_ACK failed: ok=%v len=%d", ok, len(ackA))
	}
	tokA := binary.BigEndian.Uint64(ackA[6:14])

	_, _ = cPSN.Write(buildOVRLReg(777, ovrlNonceB, tktOVRLB))
	ackB, ok := readUDP(t, cPSN, time.Second)
	if !ok || len(ackB) != ovrlRegAckLen || ackB[5] != ovrlTypeRegAck {
		t.Fatalf("PSNPilotVD OVRL REG_ACK failed: ok=%v len=%d", ok, len(ackB))
	}
	tokB := binary.BigEndian.Uint64(ackB[6:14])

	// Multi-room BIND (0x05 -> 0x06) to Sortie Room 888 while keeping Team Room 777 active.
	_, _ = cDisc.Write(buildOVRLBind(tokA, ovrlBindJoin, 888))
	if backA, ok := readUDP(t, cDisc, time.Second); !ok || len(backA) != ovrlBindLen || backA[5] != ovrlTypeBindAck {
		t.Fatalf("DiscPilotVD OVRL BIND_ACK failed")
	}
	_, _ = cPSN.Write(buildOVRLBind(tokB, ovrlBindJoin, 888))
	if backB, ok := readUDP(t, cPSN, time.Second); !ok || len(backB) != ovrlBindLen || backB[5] != ovrlTypeBindAck {
		t.Fatalf("PSNPilotVD OVRL BIND_ACK failed")
	}

	gameFrame := []byte("P2P-SORTIE-FRAME-90HZ")
	_, _ = cDisc.Write(buildOVRLData(tokA, 888, "PSNPilotVD", gameFrame))
	relayed, ok := readUDP(t, cPSN, time.Second)
	if !ok || len(relayed) != ovrlDataOutHdrLen+len(gameFrame) || string(relayed[:4]) != "OVRL" || relayed[4] != 1 || relayed[5] != ovrlTypeData {
		t.Fatalf("relayed DATA_OUT header mismatch: ok=%v len=%d", ok, len(relayed))
	}
	if gotRoom := binary.BigEndian.Uint64(relayed[6:14]); gotRoom != 888 {
		t.Fatalf("relayed DATA_OUT room=%d, want 888", gotRoom)
	}
	srcID := strings.TrimRight(string(relayed[14:30]), "\x00")
	if srcID != "DiscPilotVD" || !bytes.Equal(relayed[30:], gameFrame) {
		t.Fatalf("relayed DATA_OUT payload mismatch: src=%q body=%q", srcID, string(relayed[30:]))
	}
}

func TestCrossplayWireConformance_ACVAndACVDWorldGateFSDPAndRPCS3Patches(t *testing.T) {
	// Shared RPCN ECDSA ticket keypair for both ACV (:50017) and ACVD (:50011) World Gates.
	tktPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&tktPriv.PublicKey)
	tktPub, err := world.ParseTicketPublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// --- Part A: ACV World Server (Gate cmd 2->1->3 + ECDSA Ticket + AES-128-CWC FSDP v1 SYN/SYNACK) ---
	acvRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	acvVerifier, err := world.NewRPCNTicketVerifier(tktPub, world.TicketVerifierOptions{
		AllowedServiceIDs:  world.DefaultACVServiceIDs(),
		RejectCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
	})
	if err != nil {
		t.Fatal(err)
	}
	acvSrv, err := world.New(world.Config{
		GateAddr:                  "127.0.0.1:0",
		GameAddr:                  "127.0.0.1:0",
		AdvertiseIPv4:             "127.0.0.1",
		PrivateKey:                acvRSA,
		DataDir:                   filepath.Join(t.TempDir(), "world"),
		TicketVerifierWithSession: acvVerifier,
	})
	if err != nil {
		t.Fatalf("world.New: %v", err)
	}
	if err := acvSrv.Start(); err != nil {
		t.Fatalf("acvSrv.Start: %v", err)
	}
	t.Cleanup(func() { _ = acvSrv.Close() })

	// Verify ACV RPCS3 patch preserves 0x4F=50011 crossplay room pool (never emits a patch write to 0x0024ede8 / 0x019261d8).
	acvPatch, ok := BuildRPCS3WorldPatch("v.overed.link", 50017)
	if !ok || !strings.Contains(acvPatch, "PPU-0754b81a4ba2f4d0cc1ee0f9165284846ad445d3:") {
		t.Fatalf("invalid ACV RPCS3 World Mode patch")
	}
	for _, ln := range strings.Split(acvPatch, "\n") {
		tr := strings.TrimSpace(ln)
		if strings.HasPrefix(tr, "- [") && (strings.Contains(tr, "0x0024ede8") || strings.Contains(tr, "0x019261d8")) {
			t.Fatalf("ACV RPCS3 patch modified EnvironmentID=50011 address: %s", tr)
		}
	}

	gc, err := net.DialTimeout("tcp4", acvSrv.GateAddr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer gc.Close()
	_ = gc.SetDeadline(time.Now().Add(10 * time.Second))

	acvGateCall := func(cmd uint32, body []byte) []byte {
		req := world.GateRecord{Command: cmd, Correlation: 0x2000 + cmd, Parameter: 0x0102030405060708, Body: body}
		if err := world.WriteGateRecord(gc, req); err != nil {
			t.Fatalf("ACV Gate write cmd %d: %v", cmd, err)
		}
		rep, err := world.ReadGateRecord(gc)
		if err != nil {
			t.Fatalf("ACV Gate read cmd %d: %v", cmd, err)
		}
		if rep.Command != 0 || rep.Correlation != req.Correlation || len(rep.Body) < 16 {
			t.Fatalf("ACV Gate bad reply header cmd %d", cmd)
		}
		return rep.Body[16:]
	}
	acvOAEP := func(pt []byte) []byte {
		ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &acvRSA.PublicKey, pt, nil)
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}

	stBytes, _ := (world.GetServiceStatus{F1: 1, F4: 1}).MarshalBinary()
	stSig := acvGateCall(2, acvOAEP(stBytes))
	stPlain, err := world.RecoverX931(&acvRSA.PublicKey, stSig)
	if err != nil {
		t.Fatalf("ACV Gate cmd 2 X9.31 recover: %v", err)
	}
	var stResp world.GetServiceStatusResponse
	if err := stResp.UnmarshalBinary(stPlain); err != nil || stResp.F1 != 2 {
		t.Fatalf("ACV Gate GetServiceStatusResponse: %+v %v", stResp, err)
	}

	exch := make([]byte, 16)
	binary.BigEndian.PutUint32(exch[0:4], 1)
	_, _ = rand.Read(exch[8:16])
	keySig := acvGateCall(1, acvOAEP(exch))
	sessKey, err := world.RecoverX931(&acvRSA.PublicKey, keySig)
	if err != nil || len(sessKey) != 16 || !bytes.Equal(sessKey[:8], exch[8:16]) {
		t.Fatalf("ACV Gate cmd 1 session key mismatch: %v", err)
	}

	acvCookie := append(append([]byte(nil), sessKey...), make([]byte, 17)...)
	acvTicket := signConformanceRPCNTicket(t, tktPriv, 501, "RPCS3RavenEU", "EP0700-BLES01440_00", now, acvCookie)
	handoff := acvGateCall(3, acvTicket)
	if len(handoff) != 48 {
		t.Fatalf("ACV Gate cmd 3 handoff len=%d, want 48", len(handoff))
	}
	acvSessID := binary.BigEndian.Uint64(handoff[0:8])
	acvUDPPort := int(binary.BigEndian.Uint16(handoff[12:14]))

	uACV, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: acvUDPPort})
	if err != nil {
		t.Fatal(err)
	}
	defer uACV.Close()
	var acvNPID [16]byte
	copy(acvNPID[:], "RPCS3RavenEU")
	synPkt, err := (world.FSDPPacket{
		Seq:     1,
		Ack:     0,
		Type:    world.SYN,
		Window:  16,
		Payload: world.SYNPayload(16384),
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var acvIV [11]byte
	acvIV[0] = 0xC1
	acvIV[10] = 1
	acvDgram, err := world.SealClientPacket(sessKey, acvIV[:], acvSessID, 1, acvNPID[:], synPkt)
	if err != nil || len(acvDgram) != 67 {
		t.Fatalf("ACV SealClientPacket SYN len=%d err=%v (want 67)", len(acvDgram), err)
	}
	_, _ = uACV.Write(acvDgram)
	_ = uACV.SetReadDeadline(time.Now().Add(3 * time.Second))
	acvBuf := make([]byte, 2048)
	nACV, err := uACV.Read(acvBuf)
	if err != nil {
		t.Fatalf("ACV FSDP v1 SYNACK read: %v", err)
	}
	acvOpen, err := world.OpenServerPacket(sessKey, acvBuf[:nACV])
	if err != nil {
		t.Fatalf("ACV OpenServerPacket: %v", err)
	}
	acvFSDP, err := world.ParseFSDP(acvOpen)
	if err != nil || acvFSDP.Type != world.SYNACK {
		t.Fatalf("ACV FSDP expected SYNACK (0x32), got %+v err=%v", acvFSDP, err)
	}

	// --- Part B: ACVD Verdict War (TCP Login+Auth + ECDSA Ticket + 40-bit FSDP v2 + Signed Regulation CDN) ---
	acvdDir := filepath.Join(t.TempDir(), "world-acvd")
	if err := os.MkdirAll(acvdDir, 0700); err != nil {
		t.Fatal(err)
	}
	regBND := makeCleanRoomACVDRegulationBND(107)
	regPath := filepath.Join(acvdDir, "regulation.bnd")
	if err := os.WriteFile(regPath, regBND, 0600); err != nil {
		t.Fatal(err)
	}
	acvdRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	acvdVerifier, err := world.NewRPCNTicketVerifier(tktPub, world.TicketVerifierOptions{
		AllowedServiceIDs:  world.DefaultACVDServiceIDs(),
		RejectCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
	})
	if err != nil {
		t.Fatal(err)
	}
	acvdSrv, err := acvd.New(acvd.Config{
		GateAddr:                  "127.0.0.1:0",
		GameAddr:                  "127.0.0.1:0",
		AdvertiseIPv4:             "127.0.0.1",
		PrivateKey:                acvdRSA,
		DataDir:                   acvdDir,
		RegulationPath:            regPath,
		RegulationPublicBaseURL:   "http://vd.overed.link",
		TicketVerifierWithSession: acvdVerifier,
	})
	if err != nil {
		t.Fatalf("acvd.New: %v", err)
	}
	if err := acvdSrv.Start(); err != nil {
		t.Fatalf("acvdSrv.Start: %v", err)
	}
	t.Cleanup(func() { _ = acvdSrv.Close() })

	acvdPatch, ok := acvd.BuildRPCS3WorldPatch("vd.overed.link", 50011, "http://vd.overed.link"+acvd.RegulationManifestPath, acvdSrv.PublicKeyPEM())
	if !ok || !strings.Contains(acvdPatch, "PPU-546acba4dd056f495ece5908935cc84a5b1b17ae:") || !strings.Contains(acvdPatch, "http://vd.overed.link/regulation/contents_101.bin") {
		t.Fatalf("invalid ACVD RPCS3 World Mode patch")
	}

	// Verify signed plain-HTTP Regulation CDN manifest & payload containers decrypt cleanly under ACVD public key.
	regRec := httptest.NewRecorder()
	acvdSrv.RegulationHandler().ServeHTTP(regRec, httptest.NewRequest(http.MethodGet, acvd.RegulationManifestPath, nil))
	if regRec.Code != http.StatusOK {
		t.Fatalf("ACVD Regulation manifest HTTP %d", regRec.Code)
	}
	manPlain, err := acvd.OpenRegulationContainer(regRec.Body.Bytes(), &acvdRSA.PublicKey, true)
	if err != nil || !bytes.Contains(manPlain, []byte("Patch.List.File0.Path=http://vd.overed.link/regulation/regulation.bnd")) {
		t.Fatalf("ACVD Regulation manifest decrypt failed: %v %q", err, string(manPlain))
	}

	// Stage 1 Login TCP (msg 5) -> Stage 2 Auth TCP (msg 6->2->1->3) with PSN Digital NPUB31245 ECDSA ticket -> Stage 3 40-bit FSDP v2 UDP SYN/SYNACK.
	c1, err := net.DialTimeout("tcp4", acvdSrv.GateAddr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var qReq worldcore.ProtoWriter
	qReq.Varint(1, 0)
	qReq.Varint(2, 1)
	qReq.Varint(3, 102)
	qEnc, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &acvdRSA.PublicKey, []byte(qReq), nil)
	f1, _ := acvd.EncodeTCPPacket(acvd.TCPPacket{
		SendCounter: 1,
		Payload:     acvd.EncodeTCPMessage(acvd.TCPMessage{MsgType: acvd.TCPMsgQueryLoginServer, MsgIndex: 1, Payload: qEnc}),
	})
	_, _ = c1.Write(f1)
	rp1, err := acvd.ReadTCPPacket(c1, acvd.MaxTCPPacketSize)
	_ = c1.Close()
	if err != nil {
		t.Fatalf("ACVD Login read: %v", err)
	}
	rm1, _ := acvd.DecodeTCPMessage(rp1.Payload)
	plain1, err := worldcore.RecoverX931(&acvdRSA.PublicKey, rm1.Payload)
	if err != nil {
		t.Fatalf("ACVD Login X9.31 recover: %v", err)
	}
	flds1, _ := worldcore.ParseProto(plain1)
	var authPort uint64
	for _, fld := range flds1 {
		if fld.Number == 1 {
			authPort = fld.Value
		}
	}

	c2, err := net.DialTimeout("tcp4", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(authPort)}).String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	authKey := make([]byte, 16)
	_, _ = rand.Read(authKey)
	var hs worldcore.ProtoWriter
	hs.Bytes(1, authKey)
	hsEnc, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &acvdRSA.PublicKey, []byte(hs), nil)
	var sendCnt uint16 = 1
	acvdTCP := func(msgType, idx uint32, pay []byte, enc bool) acvd.TCPMessage {
		wire := pay
		if enc {
			var iv [11]byte
			_, _ = rand.Read(iv[:])
			wire, err = worldcore.SealServerPacket(authKey, iv[:], pay)
			if err != nil {
				t.Fatal(err)
			}
		}
		pkt, _ := acvd.EncodeTCPPacket(acvd.TCPPacket{
			SendCounter: sendCnt,
			Payload:     acvd.EncodeTCPMessage(acvd.TCPMessage{MsgType: msgType, MsgIndex: idx, Payload: wire}),
		})
		sendCnt++
		_, _ = c2.Write(pkt)
		rp, err := acvd.ReadTCPPacket(c2, acvd.MaxTCPPacketSize)
		if err != nil {
			t.Fatalf("ACVD Auth read msg %d: %v", msgType, err)
		}
		rm, err := acvd.DecodeTCPMessage(rp.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if enc && len(rm.Payload) > 0 {
			rm.Payload, err = worldcore.OpenServerPacket(authKey, rm.Payload)
			if err != nil {
				t.Fatalf("ACVD Auth decrypt msg %d: %v", msgType, err)
			}
		}
		return rm
	}

	acvdTCP(acvd.TCPMsgHandshake, 1, hsEnc, false)
	if st := acvdTCP(acvd.TCPMsgServiceStatus, 2, []byte{}, true); len(st.Payload) == 0 {
		t.Fatal("empty ACVD GetServiceStatusResponse")
	}
	chall := make([]byte, 16)
	_, _ = rand.Read(chall)
	keyRep := acvdTCP(acvd.TCPMsgKeyExchange, 3, chall, true)
	if len(keyRep.Payload) != 16 || !bytes.Equal(keyRep.Payload[:8], chall[8:16]) {
		t.Fatalf("ACVD challenge reply mismatch")
	}
	acvdGameKey := keyRep.Payload

	acvdCookie := append(append([]byte(nil), acvdGameKey...), make([]byte, 17)...)
	acvdTicket := signConformanceRPCNTicket(t, tktPriv, 602, "RPCS3DigitalVD", "UP0700-NPUB31245_00", now, acvdCookie)
	tktRep := acvdTCP(acvd.TCPMsgTicketAuth, 4, acvdTicket, true)
	if len(tktRep.Payload) != acvd.GameServerInfoLen {
		t.Fatalf("ACVD GameServerInfo len=%d want %d", len(tktRep.Payload), acvd.GameServerInfoLen)
	}
	var acvdTok [8]byte
	copy(acvdTok[:], tktRep.Payload[0:8])
	acvdUDPPort := int(binary.BigEndian.Uint16(tktRep.Payload[12:14]))

	uVD, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: acvdUDPPort})
	if err != nil {
		t.Fatal(err)
	}
	defer uVD.Close()
	vdSYN, err := acvd.EncodeReliablePacket(acvd.ReliablePacket{
		LocalSeq:      1,
		RemoteSeq:     0,
		Opcode:        acvd.OpSYN,
		Window:        0xFF,
		InitialPrefix: make([]byte, acvd.UDPInitialPrefixSize),
		Payload:       []byte{0x12, 0x10, 0x03, 0x01, 0, 0, 0x3F, 0xFF},
	})
	if err != nil {
		t.Fatal(err)
	}
	var vdIV [11]byte
	vdIV[10] = 1
	vdWire, err := acvd.SealClientUDPDatagram(acvdGameKey, vdIV[:], acvdTok, 1, vdSYN)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = uVD.Write(vdWire)
	_ = uVD.SetReadDeadline(time.Now().Add(3 * time.Second))
	vdBuf := make([]byte, 2048)
	nVD, err := uVD.Read(vdBuf)
	if err != nil {
		t.Fatalf("ACVD 40-bit FSDP v2 SYNACK read: %v", err)
	}
	vdPlain, err := worldcore.OpenServerPacket(acvdGameKey, vdBuf[:nVD])
	if err != nil {
		t.Fatalf("ACVD OpenServerPacket: %v", err)
	}
	vdRel, err := acvd.DecodeReliablePacket(vdPlain)
	if err != nil || vdRel.Opcode != acvd.OpSYNACK {
		t.Fatalf("ACVD expected OpSYNACK, got %+v err=%v", vdRel, err)
	}
}
