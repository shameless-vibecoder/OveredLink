// SPDX-License-Identifier: MIT
package acvd

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// makeFakeNPTicket builds a minimal v2.1 Sony NP ticket TLV carrying onlineID
// at section 0x3000 item index 5 (for loopback/unit tests).
func makeFakeNPTicket(onlineID string) []byte {
	var sec []byte
	for i := 0; i < 6; i++ {
		if i == 5 {
			var idBuf [32]byte
			copy(idBuf[:], onlineID)
			sec = append(sec, 0x00, 0x04, 0x00, 0x20)
			sec = append(sec, idBuf[:]...)
		} else {
			sec = append(sec, 0x00, 0x01, 0x00, 0x04, 0, 0, 0, byte(i+1))
		}
	}
	var out []byte
	out = append(out, 0x21, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	var sh [4]byte
	binary.BigEndian.PutUint16(sh[0:2], 0x3000)
	binary.BigEndian.PutUint16(sh[2:4], uint16(len(sec)))
	binary.BigEndian.PutUint32(out[4:8], uint32(len(sh)+len(sec)))
	out = append(out, sh[:]...)
	out = append(out, sec...)
	return out
}

type testClient struct {
	t           *testing.T
	pub         *rsa.PublicKey
	gameKey     []byte
	token       [8]byte
	udpConn     *net.UDPConn
	localSeq    uint16
	remoteSeq   uint16
	fragCounter uint16
	msgIdx      uint32
	nonceSeq    uint64
	reassembler *Reassembler
}

func dialTestClient(t *testing.T, gateAddr string, pub *rsa.PublicKey, onlineID string) *testClient {
	t.Helper()

	// Stage 1: Login TCP (msg_type=5 -> RSA-X9.31 Auth IP+port)
	c1, err := net.DialTimeout("tcp", gateAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial login: %v", err)
	}
	var qReq worldcore.ProtoWriter
	qReq.Varint(1, 0)
	qReq.Varint(2, 1)
	qReq.Varint(3, 102)
	qEnc, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, []byte(qReq), nil)
	if err != nil {
		t.Fatalf("oaep login: %v", err)
	}
	f1, _ := EncodeTCPPacket(TCPPacket{
		SendCounter: 1,
		Payload:     EncodeTCPMessage(TCPMessage{MsgType: TCPMsgQueryLoginServer, MsgIndex: 1, Payload: qEnc}),
	})
	if _, err := c1.Write(f1); err != nil {
		t.Fatalf("write login: %v", err)
	}
	rp1, err := ReadTCPPacket(c1, MaxTCPPacketSize)
	_ = c1.Close()
	if err != nil {
		t.Fatalf("read login reply: %v", err)
	}
	rm1, err := DecodeTCPMessage(rp1.Payload)
	if err != nil {
		t.Fatalf("decode login reply: %v", err)
	}
	plain1, err := worldcore.RecoverX931(pub, rm1.Payload)
	if err != nil {
		t.Fatalf("x931 login recover: %v", err)
	}
	flds1, err := worldcore.ParseProto(plain1)
	if err != nil {
		t.Fatalf("parse login proto: %v", err)
	}
	authPort, _ := firstFieldVarint(flds1, 1)
	authIPNum, _ := firstFieldVarint(flds1, 2)
	authIP := net.IPv4(byte(authIPNum>>24), byte(authIPNum>>16), byte(authIPNum>>8), byte(authIPNum))
	if !authIP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("unexpected advertised auth IP %v (raw=0x%08x)", authIP, authIPNum)
	}
	authTCP := &net.TCPAddr{IP: authIP, Port: int(authPort)}

	// Stage 2: Auth TCP (6 -> 2 -> 1 -> 3)
	c2, err := net.DialTCP("tcp", nil, authTCP)
	if err != nil {
		t.Fatalf("dial auth %v: %v", authTCP, err)
	}
	defer c2.Close()

	authKey := make([]byte, 16)
	_, _ = rand.Read(authKey)
	var hs worldcore.ProtoWriter
	hs.Bytes(1, authKey)
	hsEnc, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, []byte(hs), nil)
	sendCounter := uint16(1)
	writeTCP := func(msgType, idx uint32, pay []byte, encrypt bool) TCPMessage {
		wire := pay
		if encrypt {
			var iv [11]byte
			_, _ = rand.Read(iv[:])
			var err error
			wire, err = worldcore.SealServerPacket(authKey, iv[:], pay)
			if err != nil {
				t.Fatalf("seal tcp: %v", err)
			}
		}
		pkt, _ := EncodeTCPPacket(TCPPacket{
			SendCounter: sendCounter,
			Payload:     EncodeTCPMessage(TCPMessage{MsgType: msgType, MsgIndex: idx, Payload: wire}),
		})
		sendCounter++
		if _, err := c2.Write(pkt); err != nil {
			t.Fatalf("write auth msg %d: %v", msgType, err)
		}
		rp, err := ReadTCPPacket(c2, MaxTCPPacketSize)
		if err != nil {
			t.Fatalf("read auth reply %d: %v", msgType, err)
		}
		rm, err := DecodeTCPMessage(rp.Payload)
		if err != nil {
			t.Fatalf("decode auth reply %d: %v", msgType, err)
		}
		if encrypt && len(rm.Payload) > 0 {
			pt, err := worldcore.OpenServerPacket(authKey, rm.Payload)
			if err != nil {
				t.Fatalf("open auth reply %d: %v", msgType, err)
			}
			rm.Payload = pt
		}
		return rm
	}

	writeTCP(TCPMsgHandshake, 1, hsEnc, false)
	stResp := writeTCP(TCPMsgServiceStatus, 2, []byte{}, true)
	if len(stResp.Payload) == 0 {
		t.Fatal("empty GetServiceStatusResponse")
	}
	clientRand := make([]byte, 16)
	_, _ = rand.Read(clientRand)
	keyResp := writeTCP(TCPMsgKeyExchange, 3, clientRand, true)
	if len(keyResp.Payload) != 16 || !bytes.Equal(keyResp.Payload[0:8], clientRand[8:16]) {
		t.Fatalf("challenge reply mismatch: len=%d", len(keyResp.Payload))
	}
	// Retail BLUS31194 (loc_019C366C -> 0x019C3710) uses self+0x60 (msg_type=1 challenge) for Game UDP CWC.
	gameKey := keyResp.Payload

	tktResp := writeTCP(TCPMsgTicketAuth, 4, makeFakeNPTicket(onlineID), true)
	if len(tktResp.Payload) != GameServerInfoLen {
		t.Fatalf("gameServerInfo len=%d want %d", len(tktResp.Payload), GameServerInfoLen)
	}
	var token [8]byte
	copy(token[:], tktResp.Payload[0:8])
	udpIP := net.IP(tktResp.Payload[8:12])
	udpPort := int(binary.BigEndian.Uint16(tktResp.Payload[12:14]))

	// Stage 3: Game UDP SYN -> SYN_ACK
	uconn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: udpIP, Port: udpPort})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	tc := &testClient{
		t:           t,
		pub:         pub,
		gameKey:     gameKey,
		token:       token,
		udpConn:     uconn,
		localSeq:    1,
		reassembler: NewReassembler(),
	}
	syn, _ := EncodeReliablePacket(ReliablePacket{
		LocalSeq:      tc.localSeq,
		RemoteSeq:     0,
		Opcode:        OpSYN,
		Window:        0xFF,
		InitialPrefix: make([]byte, UDPInitialPrefixSize),
		Payload:       []byte{0x12, 0x10, 0x03, 0x01, 0, 0, 0x3F, 0xFF},
	})
	tc.sendRawUDP(syn)
	ack := tc.recvReliable(2 * time.Second)
	if ack.Opcode != OpSYNACK {
		t.Fatalf("expected SYN_ACK, got 0x%02x", ack.Opcode)
	}
	tc.remoteSeq = ack.LocalSeq
	return tc
}

func (tc *testClient) sendRawUDP(pt []byte) {
	tc.t.Helper()
	tc.nonceSeq++
	var iv [11]byte
	binary.BigEndian.PutUint64(iv[3:11], tc.nonceSeq)
	dg, err := SealClientUDPDatagram(tc.gameKey, iv[:], tc.token, 1, pt)
	if err != nil {
		tc.t.Fatalf("seal udp: %v", err)
	}
	if _, err := tc.udpConn.Write(dg); err != nil {
		tc.t.Fatalf("write udp: %v", err)
	}
}

func (tc *testClient) recvReliable(timeout time.Duration) ReliablePacket {
	tc.t.Helper()
	_ = tc.udpConn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, UDPMaxDatagramSize)
	n, err := tc.udpConn.Read(buf)
	if err != nil {
		tc.t.Fatalf("read udp: %v", err)
	}
	pt, err := worldcore.OpenServerPacket(tc.gameKey, buf[:n])
	if err != nil {
		tc.t.Fatalf("open server udp: %v", err)
	}
	pkt, err := DecodeReliablePacket(pt)
	if err != nil {
		tc.t.Fatalf("decode reliable: %v", err)
	}
	return pkt
}

func (tc *testClient) callRPC(op uint32, reqPayload []byte) (replyBody []byte, errCode uint32) {
	tc.t.Helper()
	tc.msgIdx++
	tc.fragCounter++
	var idx [4]byte
	binary.LittleEndian.PutUint32(idx[:], tc.msgIdx)
	frags, err := EncodeGameRequestFragments(GameMessage{
		MsgType:       op,
		MsgIndex:      idx,
		Payload:       reqPayload,
		PacketCounter: tc.fragCounter,
	}, UDPMaxReqFragBody)
	if err != nil {
		tc.t.Fatalf("encode req: %v", err)
	}
	for _, f := range frags {
		tc.localSeq = (tc.localSeq + 1) & 4095
		raw, _ := EncodeReliablePacket(ReliablePacket{
			LocalSeq:  tc.localSeq,
			RemoteSeq: tc.remoteSeq,
			Opcode:    OpDATACK,
			Window:    0xFF,
			Payload:   f,
		})
		tc.sendRawUDP(raw)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pkt := tc.recvReliable(time.Until(deadline))
		if pkt.Opcode == OpACK || pkt.Opcode == OpHBT {
			continue
		}
		if pkt.Opcode == OpDAT || pkt.Opcode == OpDATACK {
			tc.remoteSeq = pkt.LocalSeq
			// ACK back so server does not retransmit.
			ackRaw, _ := EncodeReliablePacket(ReliablePacket{
				LocalSeq:  tc.localSeq,
				RemoteSeq: tc.remoteSeq,
				Opcode:    OpACK,
				Window:    0xFF,
			})
			tc.sendRawUDP(ackRaw)
			m, err := tc.reassembler.Add(pkt.Payload, time.Now())
			if err != nil {
				tc.t.Fatalf("reassemble reply: %v", err)
			}
			if m == nil {
				continue
			}
			if m.MsgType == OpServerPush {
				continue
			}
			if len(m.Payload) < ResponseHdrSize {
				tc.t.Fatalf("reply shorter than 16B response header")
			}
			errRes := binary.BigEndian.Uint32(m.Payload[0:4])
			return m.Payload[ResponseHdrSize:], errRes
		}
	}
	tc.t.Fatalf("timeout waiting for RPC 0x%04x reply", op)
	return nil, 0
}

func (tc *testClient) waitForPush(timeout time.Duration) (wireSubtype uint32, body []byte) {
	tc.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		pkt := tc.recvReliable(time.Until(deadline))
		if pkt.Opcode == OpDAT || pkt.Opcode == OpDATACK {
			tc.remoteSeq = pkt.LocalSeq
			m, err := tc.reassembler.Add(pkt.Payload, time.Now())
			if err == nil && m != nil && m.MsgType == OpServerPush && len(m.Payload) >= 4 {
				return binary.BigEndian.Uint32(m.Payload[0:4]), m.Payload[4:]
			}
		}
	}
	tc.t.Fatalf("timeout waiting for 0x0320 push")
	return 0, nil
}

func (tc *testClient) close() {
	_ = tc.udpConn.Close()
}

func TestEndToEndVerdictWarAndPersistence(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	dir := t.TempDir()
	regPath := filepath.Join(dir, "regulation.bnd")
	bnd := makeSyntheticRegulationBND(103)
	if err := os.WriteFile(regPath, bnd, 0600); err != nil {
		t.Fatalf("write regulation: %v", err)
	}

	srv, err := New(Config{
		GateAddr:                "127.0.0.1:0",
		GameAddr:                "127.0.0.1:0",
		AdvertiseIPv4:           "127.0.0.1",
		PrivateKey:              priv,
		DataDir:                 dir,
		RegulationPath:          regPath,
		RegulationPublicBaseURL: "http://vd.overed.link",
		AnnouncementProvider: func() *AnnouncementBanner {
			return &AnnouncementBanner{ID: "motd1", Title: "TEST MOTD", Message: "Verdict War Live"}
		},
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	c1 := dialTestClient(t, srv.GateAddr().String(), &priv.PublicKey, "RavenOne")
	defer c1.close()

	// 1. Login + Life/Universe(42) + RegisterPlayer + GetMyUserInfo
	if _, ec := c1.callRPC(OpWaitForUserLogin, nil); ec != 0 {
		t.Fatalf("WaitForUserLogin err=%d", ec)
	}
	lifeBody, ec := c1.callRPC(OpGetLifeAndUniverseAndEverything, nil)
	if ec != 0 {
		t.Fatalf("LifeAndUniverse err=%d", ec)
	}
	lifeFields, _ := worldcore.ParseProto(lifeBody)
	if v, _ := firstFieldVarint(lifeFields, 1); v != 42 {
		t.Fatalf("LifeAndUniverse=%d want 42", v)
	}

	var regReq worldcore.ProtoWriter
	regReq.String(1, "Maggy")
	regReq.Varint(4, 1)
	regReq.Varint(7, 250000)
	if _, ec := c1.callRPC(OpRegisterPlayer, []byte(regReq)); ec != 0 {
		t.Fatalf("RegisterPlayer err=%d", ec)
	}
	myBody, ec := c1.callRPC(OpGetMyUserInfo, nil)
	if ec != 0 {
		t.Fatalf("GetMyUserInfo err=%d", ec)
	}
	var myInfo MyUserInfoResp
	if err := worldcore.UnmarshalProto(myBody, &myInfo); err != nil {
		t.Fatalf("unmarshal MyUserInfo: %v", err)
	}
	if string(myInfo.PilotName) != "Maggy" || myInfo.Money != 250000 {
		t.Fatalf("unexpected MyUserInfo: pilot=%q money=%d", string(myInfo.PilotName), myInfo.Money)
	}

	// 2. Regulation check (mismatch -> error 1, match -> 0)
	var badReg worldcore.ProtoWriter
	badReg.Bytes(1, make([]byte, 20))
	badReg.Varint(2, 100)
	if _, ec := c1.callRPC(OpCheckRegulationData, []byte(badReg)); ec == 0 {
		t.Fatal("expected mismatch error for wrong regulation SHA-1")
	}
	goodHash := sha1.Sum(bnd)
	var okReg worldcore.ProtoWriter
	okReg.Bytes(1, goodHash[:])
	okReg.Varint(2, 103)
	if _, ec := c1.callRPC(OpCheckRegulationData, []byte(okReg)); ec != 0 {
		t.Fatalf("expected match for valid regulation SHA-1, got ec=%d", ec)
	}

	// 3. Verdict War World Basic + Current + Join Faction + Create Team
	wbBody, ec := c1.callRPC(OpGetWorldBasicInfo, nil)
	if ec != 0 || len(wbBody) == 0 {
		t.Fatalf("GetWorldBasicInfo ec=%d len=%d", ec, len(wbBody))
	}
	wcBody, ec := c1.callRPC(OpGetWorldCurrentInfo, nil)
	if ec != 0 || len(wcBody) == 0 {
		t.Fatalf("GetWorldCurrentInfo ec=%d len=%d", ec, len(wcBody))
	}
	var jf worldcore.ProtoWriter
	jf.Varint(1, uint64(FactionVenide))
	if _, ec := c1.callRPC(OpJoinFaction, []byte(jf)); ec != 0 {
		t.Fatalf("JoinFaction ec=%d", ec)
	}
	var ct worldcore.ProtoWriter
	ct.String(3, "Reaper Squad")
	ct.Varint(7, 0)
	if _, ec := c1.callRPC(OpCreateTeam, []byte(ct)); ec != 0 {
		t.Fatalf("CreateTeam ec=%d", ec)
	}
	teamBody, ec := c1.callRPC(OpGetTeamInfo, nil)
	if ec != 0 || !bytes.Contains(teamBody, []byte("Reaper Squad")) {
		t.Fatalf("GetTeamInfo ec=%d missing team name", ec)
	}

	// 4. Team Session + Second Client Join + Typed 0x0320 Push verification
	var cs worldcore.ProtoWriter
	cs.Bytes(1, []byte("room-archive"))
	cs.Int32(2, 1)
	csResp, ec := c1.callRPC(OpCreateTeamSession, []byte(cs))
	if ec != 0 {
		t.Fatalf("CreateTeamSession ec=%d", ec)
	}
	csFields, _ := worldcore.ParseProto(csResp)
	sessID, _ := firstFieldVarint(csFields, 1)

	c2 := dialTestClient(t, srv.GateAddr().String(), &priv.PublicKey, "WingmanTwo")
	defer c2.close()
	c2.callRPC(OpWaitForUserLogin, nil)

	var js worldcore.ProtoWriter
	js.Varint(1, sessID)
	if _, ec := c2.callRPC(OpJoinTeamSession, []byte(js)); ec != 0 {
		t.Fatalf("JoinTeamSession ec=%d", ec)
	}
	wireSub, pushBody := c1.waitForPush(2 * time.Second)
	if wireSub != PushSubtypeJoinSessionMember-1 || !bytes.Contains(pushBody, []byte("WingmanTwo")) {
		t.Fatalf("unexpected push subtype=%d body=%q", wireSub, string(pushBody))
	}

	// 5. UNAC Upload + Emblem + Battle Result + Welcome Messages
	var upAI worldcore.ProtoWriter
	upAI.Varint(1, 2)
	upAI.Bytes(2, []byte("UNAC-BRAIN-DATA"))
	upAI.Varint(3, 0)
	upAI.String(4, "Fatman-AI")
	if _, ec := c1.callRPC(OpUploadAiInfo, []byte(upAI)); ec != 0 {
		t.Fatalf("UploadAiInfo ec=%d", ec)
	}
	var regEmb worldcore.ProtoWriter
	regEmb.Bytes(1, []byte{0x89, 'P', 'N', 'G', 1, 2, 3, 4})
	embResp, ec := c1.callRPC(OpRegisterEmblem, []byte(regEmb))
	if ec != 0 {
		t.Fatalf("RegisterEmblem ec=%d", ec)
	}
	embFields, _ := worldcore.ParseProto(embResp)
	ugcID, _ := firstFieldVarint(embFields, 1)
	var setEmb worldcore.ProtoWriter
	setEmb.Varint(1, ugcID)
	c1.callRPC(OpSetPlayerEmblemByUGCID, []byte(setEmb))

	var br worldcore.ProtoWriter
	br.Varint(2, 1) // Area 1 (Far East)
	br.Varint(3, 1) // Victory
	br.Varint(4, 50000)
	br.Varint(5, 5000)
	br.Bool(6, true) // Boss kill
	if _, ec := c1.callRPC(OpRegisterBattleResult, []byte(br)); ec != 0 {
		t.Fatalf("RegisterBattleResult ec=%d", ec)
	}
	wmBody, ec := c1.callRPC(OpGetWelcomeMessageInfoList, nil)
	if ec != 0 || !bytes.Contains(wmBody, []byte("TEST MOTD")) {
		t.Fatalf("WelcomeMessage missing MOTD: ec=%d", ec)
	}

	// 6. QuiesceStore + Close + Reload persistence check
	if err := srv.QuiesceStore(func() error { return nil }); err != nil {
		t.Fatalf("QuiesceStore: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	srv2, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             priv,
		DataDir:                dir,
		RegulationPath:         regPath,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	if err := srv2.Start(); err != nil {
		t.Fatalf("reload Start: %v", err)
	}
	defer srv2.Close()

	st := srv2.StatusSnapshot()
	if st.RegisteredPilots != 2 || st.RegisteredTeams != 1 || st.RegulationVersion != 103 {
		t.Fatalf("unexpected reloaded status: %+v", st)
	}
	card := srv2.LookupPilotCard("RavenOne")
	if card == nil {
		t.Fatal("expected RavenOne pilot card after reload")
	}
	c3 := dialTestClient(t, srv2.GateAddr().String(), &priv.PublicKey, "RavenOne")
	defer c3.close()
	c3.callRPC(OpWaitForUserLogin, nil)
	var getAI worldcore.ProtoWriter
	getAI.Varint(1, uint64(myInfo.PlayerID))
	getAI.Varint(2, 2)
	aiBody, ec := c3.callRPC(OpGetAiInfo, []byte(getAI))
	if ec != 0 || !bytes.Contains(aiBody, []byte("UNAC-BRAIN-DATA")) {
		t.Fatalf("reloaded UNAC data missing: ec=%d", ec)
	}
	if _, err := srv2.ResetPlayerForUpload("RavenOne"); err != nil {
		t.Fatalf("ResetPlayerForUpload: %v", err)
	}
}

func TestSecurityFailClosedAndRPCS3Patch(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa: %v", err)
	}
	// Non-loopback bind without TicketVerifier must be refused.
	if _, err := New(Config{
		GateAddr:   "0.0.0.0:50011",
		GameAddr:   "0.0.0.0:50012",
		PrivateKey: priv,
	}); err == nil {
		t.Fatal("expected non-loopback bind without TicketVerifier to fail")
	}

	// Corrupt state.json must fail-closed.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "state.json"), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		PrivateKey:             priv,
		DataDir:                badDir,
		AllowUnverifiedTickets: true,
	}); err == nil {
		t.Fatal("expected corrupt state.json to fail-closed")
	}

	// RPCS3 patch builder validation.
	pemBytes := worldcore.PublicKeyPEM(&priv.PublicKey)
	patch, ok := BuildRPCS3WorldPatch("vd.overed.link", 50011, "", pemBytes)
	if !ok {
		t.Fatal("BuildRPCS3WorldPatch failed for vd.overed.link")
	}
	for _, want := range []string{
		RPCS3PatchPPUHash,
		"BLUS31194: [ 01.02 ]",
		"0x002ad110, 0x60000000",
		"0x002ad48c, 0x8082b870",
		"0x002ad55c, 0x60000000",
		"http://vd.overed.link/regulation/contents_101.bin",
	} {
		if !strings.Contains(patch, want) {
			t.Fatalf("patch missing %q", want)
		}
	}
	if _, ok := BuildRPCS3WorldPatch("this-hostname-is-way-too-long-for-the-slot.example.com", 50011, "", pemBytes); ok {
		t.Fatal("expected >27 char hostname to be rejected")
	}
}

func TestReusedTCPGateToAuthAndNPv3Ticket(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		DataDir:                t.TempDir(),
		PrivateKey:             priv,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	// Single TCP connection doing LoginQuery (msg_type=5) followed immediately by
	// Auth key exchange (6), version check (2), challenge (1), and NP v3.0 ticket (3),
	// matching real BLUS31194 Frpg2Login behavior when Gate and Auth share :50011.
	conn, err := net.DialTimeout("tcp", srv.GateAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial gate: %v", err)
	}
	defer conn.Close()

	authKey := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	sendSeq := uint16(0)
	sendAndRecv := func(msgType, msgIdx uint32, pay []byte, encrypt bool) TCPMessage {
		t.Helper()
		wire := pay
		if encrypt {
			var iv [11]byte
			_, _ = rand.Read(iv[:])
			var err error
			wire, err = worldcore.SealServerPacket(authKey, iv[:], pay)
			if err != nil {
				t.Fatalf("seal tcp: %v", err)
			}
		}
		sendSeq++
		f, err := EncodeTCPPacket(TCPPacket{
			SendCounter: sendSeq,
			Payload:     EncodeTCPMessage(TCPMessage{MsgType: msgType, MsgIndex: msgIdx, Payload: wire}),
		})
		if err != nil {
			t.Fatalf("EncodeTCPPacket: %v", err)
		}
		if _, err := conn.Write(f); err != nil {
			t.Fatalf("write tcp msg %d: %v", msgType, err)
		}
		rp, err := ReadTCPPacket(conn, MaxTCPPacketSize)
		if err != nil {
			t.Fatalf("read tcp reply %d: %v", msgType, err)
		}
		rm, err := DecodeTCPMessage(rp.Payload)
		if err != nil {
			t.Fatalf("decode tcp reply %d: %v", msgType, err)
		}
		if encrypt && len(rm.Payload) > 0 {
			pt, err := worldcore.OpenServerPacket(authKey, rm.Payload)
			if err != nil {
				t.Fatalf("open tcp reply %d: %v", msgType, err)
			}
			rm.Payload = pt
		}
		return rm
	}

	// Step 1: LoginQuery (msg_type=5)
	var lq worldcore.ProtoWriter
	lq.Varint(1, 0)
	lq.Varint(2, 1)
	lq.Varint(3, 102)
	encLQ, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, []byte(lq), nil)
	if err != nil {
		t.Fatal(err)
	}
	r5 := sendAndRecv(TCPMsgQueryLoginServer, 2<<24, encLQ, false)
	if len(r5.Payload) == 0 {
		t.Fatal("empty login query reply")
	}

	// Step 2: Reused-conn Auth key exchange (msg_type=6)
	var hs worldcore.ProtoWriter
	hs.Bytes(1, authKey)
	encKey, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, []byte(hs), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = sendAndRecv(TCPMsgHandshake, 3<<24, encKey, false)

	// Step 3: Challenge (msg_type=1) verifies client prefix || server random
	clientNonce := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17}
	req1 := append(make([]byte, 8), clientNonce...)
	r1 := sendAndRecv(TCPMsgKeyExchange, 5<<24, req1, true)
	if len(r1.Payload) != 16 || !bytes.Equal(r1.Payload[:8], clientNonce) {
		t.Fatalf("challenge prefix mismatch: pt=%x", r1.Payload)
	}

	// Step 4: NP v3.0 ticket header (0x30 0x00) in msg_type=3
	ticket := makeFakeNPTicket("V3Pilot")
	ticket[0] = 0x30
	r3 := sendAndRecv(TCPMsgTicketAuth, 6<<24, ticket, true)
	if len(r3.Payload) != GameServerInfoLen {
		t.Fatalf("np v3 ticket handoff len=%d want %d", len(r3.Payload), GameServerInfoLen)
	}
}

func TestBinaryVerifiedResponseSchemas(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		DataDir:                t.TempDir(),
		PrivateKey:             priv,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	srv.mu.Lock()
	p := srv.ensurePlayerLocked("SchemaPilot")
	srv.mu.Unlock()
	gs := &gameSession{
		playerID: p.PlayerID,
		onlineID: p.OnlineID,
	}

	// OpGetTrashPartsList (0x041E) must populate required fields 2 and 3.
	raw, ec, sub := srv.dispatchRPC(gs, GameMessage{MsgType: OpGetTrashPartsList})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetTrashPartsList err=%d/%d", ec, sub)
	}
	fields, err := worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse trash parts resp: %v", err)
	}
	if _, ok := firstFieldVarint(fields, 2); !ok {
		t.Fatal("OpGetTrashPartsListResponse missing required field 2")
	}
	if _, ok := firstFieldVarint(fields, 3); !ok {
		t.Fatal("OpGetTrashPartsListResponse missing required field 3")
	}

	// OpSyncOfflineData (0x0411) field 1 is is_parts_over_capacity and must be false.
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpSyncOfflineData})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpSyncOfflineData err=%d/%d", ec, sub)
	}
	fields, err = worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse sync offline resp: %v", err)
	}
	v, ok := firstFieldVarint(fields, 1)
	if !ok || v != 0 {
		t.Fatalf("OpSyncOfflineDataResponse field 1 (is_parts_over_capacity) = %d (ok=%v), want 0 (false)", v, ok)
	}

	// OpGetWorldLog (0x03C3) must include required fields 1, 2, 6, 7 (DateTime at 6 & 7).
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetWorldLog})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetWorldLog err=%d/%d", ec, sub)
	}
	fields, err = worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse world log resp: %v", err)
	}
	if _, ok := firstFieldVarint(fields, 1); !ok {
		t.Fatal("OpGetWorldLogResponse missing required field 1")
	}
	if _, ok := firstFieldVarint(fields, 2); !ok {
		t.Fatal("OpGetWorldLogResponse missing required field 2")
	}
	if len(firstFieldBytes(fields, 6)) == 0 {
		t.Fatal("OpGetWorldLogResponse missing required DateTime field 6")
	}
	if len(firstFieldBytes(fields, 7)) == 0 {
		t.Fatal("OpGetWorldLogResponse missing required DateTime field 7")
	}
}
