// SPDX-License-Identifier: MIT
package acvd

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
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
	// Retail RequestUploadAiInfo (0x0402) / RequestGetAiInfoResponse (0x0400):
	//   1: uint32 slot, 2: string ai_name, 3: uint64 emblem_ugc_id, 4: bytes ai_data.
	unacBrain := append([]byte("UNAC-BRAIN-DATA:"), bytes.Repeat([]byte{0xA5, 0x5A}, 256)...)
	var badAI worldcore.ProtoWriter
	badAI.Varint(1, 2)
	badAI.Bytes(2, unacBrain) // oversized name in field 2 must be rejected
	badAI.Varint(3, 0)
	badAI.String(4, "Fatman-AI")
	if _, ec := c1.callRPC(OpUploadAiInfo, []byte(badAI)); ec == 0 {
		t.Fatal("expected UploadAiInfo with oversized field-2 name to fail")
	}

	var upAI worldcore.ProtoWriter
	upAI.Varint(1, 2)
	upAI.String(2, "Fatman-AI")
	upAI.Varint(3, 0)
	upAI.Bytes(4, unacBrain)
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
	if bytes.ContainsAny(wmBody, "#<>") {
		t.Fatalf("WelcomeMessage contains Dantelion2 tag chars (#/<>) that panic DLTaggedTextProcessor")
	}
	wmFields, _ := worldcore.ParseProto(wmBody)
	for _, f := range wmFields {
		if f.Number == 1 && f.Wire == 2 {
			var pg WelcomeMessageInfo
			if err := worldcore.UnmarshalProto(f.Bytes, &pg); err != nil {
				t.Fatalf("unmarshal WelcomeMessageInfo: %v", err)
			}
			if pg.ID != 0 {
				t.Fatalf("text-only WelcomeMessageInfo must have ID=0 (got %d)", pg.ID)
			}
		}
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
	if ec != 0 {
		t.Fatalf("GetAiInfo ec=%d", ec)
	}
	aiFields, err := worldcore.ParseProto(aiBody)
	if err != nil {
		t.Fatalf("ParseProto(GetAiInfo): %v", err)
	}
	if gotSlot, _ := firstFieldVarint(aiFields, 1); gotSlot != 2 {
		t.Fatalf("GetAiInfo slot=%d, want 2", gotSlot)
	}
	if gotName := string(firstFieldBytes(aiFields, 2)); gotName != "Fatman-AI" {
		t.Fatalf("GetAiInfo field 2 (name)=%q, want Fatman-AI", gotName)
	}
	if gotData := firstFieldBytes(aiFields, 4); !bytes.Equal(gotData, unacBrain) {
		t.Fatalf("GetAiInfo field 4 (data) mismatch: len=%d want=%d", len(gotData), len(unacBrain))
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

	// OpGetWorldBasicInfo (0x03A2): WorldBasicInfo has SeasonInfo at field 2 and DateTime at field 7.
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetWorldBasicInfo})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetWorldBasicInfo err=%d/%d", ec, sub)
	}
	fields, err = worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse world basic resp: %v", err)
	}
	wbFields, err := worldcore.ParseProto(firstFieldBytes(fields, 1))
	if err != nil {
		t.Fatalf("parse WorldBasicInfo: %v", err)
	}
	seasonFields, err := worldcore.ParseProto(firstFieldBytes(wbFields, 2))
	if err != nil || len(firstFieldBytes(seasonFields, 4)) == 0 || len(firstFieldBytes(seasonFields, 5)) == 0 {
		t.Fatalf("WorldBasicInfo field 2 must be SeasonInfo (with DateTime at 4 & 5), err=%v", err)
	}
	dtFields, err := worldcore.ParseProto(firstFieldBytes(wbFields, 7))
	if err != nil {
		t.Fatalf("WorldBasicInfo field 7 parse: %v", err)
	}
	if _, ok := firstFieldVarint(dtFields, 7); !ok {
		t.Fatal("WorldBasicInfo field 7 must be DateTime (with varint field 7 Dow)")
	}

	// OpGetWorldCurrentInfo (0x03A5): WorldCurrentInfo has HeadLineNews at field 7 and WorldWarEventInfo at field 8.
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetWorldCurrentInfo})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetWorldCurrentInfo err=%d/%d", ec, sub)
	}
	fields, err = worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse world current resp: %v", err)
	}
	wcFields, err := worldcore.ParseProto(firstFieldBytes(fields, 1))
	if err != nil {
		t.Fatalf("parse WorldCurrentInfo: %v", err)
	}
	if evBytes := firstFieldBytes(wcFields, 8); len(evBytes) > 0 {
		evFields, err := worldcore.ParseProto(evBytes)
		if err != nil || len(firstFieldBytes(evFields, 5)) == 0 {
			t.Fatalf("WorldCurrentInfo field 8 must be WorldWarEventInfo (with DateTime at 5), err=%v", err)
		}
	}

	// OpGetTeamRecord (0x03C0): required field 3 must be float32 (wire type 5).
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetTeamRecord})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetTeamRecord err=%d/%d", ec, sub)
	}
	fields, err = worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse team record resp: %v", err)
	}
	hasF3Float := false
	for _, f := range fields {
		if f.Number == 3 && f.Wire == 5 {
			hasF3Float = true
			break
		}
	}
	if !hasF3Float {
		t.Fatal("OpGetTeamRecordResponse missing required field 3 (float32, wire type 5)")
	}

	// OpGetTeamInfo (0x0391): TeamInfo has UpdateDateInfo at 16/20/22, ColorARGB32 at 19, TeamMemberInfo at 28, TeamRankInfo at 30.
	var ct worldcore.ProtoWriter
	ct.String(3, "SchemaTeam")
	if _, ec, _ := srv.dispatchRPC(gs, GameMessage{MsgType: OpCreateTeam, Payload: []byte(ct)}); ec != 0 {
		t.Fatalf("CreateTeam err=%d", ec)
	}
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetTeamInfo})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetTeamInfo err=%d/%d", ec, sub)
	}
	fields, err = worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse team info resp: %v", err)
	}
	tiFields, err := worldcore.ParseProto(firstFieldBytes(fields, 1))
	if err != nil {
		t.Fatalf("parse TeamInfo: %v", err)
	}
	for _, fnum := range []int{16, 20, 22} {
		udFields, err := worldcore.ParseProto(firstFieldBytes(tiFields, fnum))
		if err != nil || len(firstFieldBytes(udFields, 4)) == 0 {
			t.Fatalf("TeamInfo field %d must be UpdateDateInfo (with DateTime at 4), err=%v", fnum, err)
		}
	}
	if len(firstFieldBytes(tiFields, 19)) == 0 {
		t.Fatal("TeamInfo missing ColorARGB32 at field 19")
	}
	if len(firstFieldBytes(tiFields, 28)) == 0 {
		t.Fatal("TeamInfo missing TeamMemberInfo at field 28")
	}
	if len(firstFieldBytes(tiFields, 30)) == 0 {
		t.Fatal("TeamInfo missing TeamRankInfo at field 30")
	}
}

func TestShopCatalogLineupBuySell(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	dir := t.TempDir()
	catalogJSON := `{
  "version": 1,
  "parts": [
    {"shop_id": 1, "lineup_id": 1, "category": 0, "parts_id": 210, "price": 54000, "unlock_level": 0},
    {"shop_id": 1, "lineup_id": 2, "category": 10, "parts_id": 110, "price": 30000, "unlock_level": 1}
  ],
  "key_items": [
    {"shop_key1": 20001, "category_id": 131073, "shop_key2": 1, "param_row_id": 5, "price": 5000}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "shop_catalog.json"), []byte(catalogJSON), 0600); err != nil {
		t.Fatalf("write catalog: %v", err)
	}
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		DataDir:                dir,
		PrivateKey:             priv,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	srv.mu.Lock()
	p := srv.ensurePlayerLocked("ShopPilot")
	p.Money = 100000
	p.EmblemUGC = 1000
	srv.mu.Unlock()
	gs := &gameSession{playerID: p.PlayerID, onlineID: p.OnlineID}

	// 0. Verify OpGetMyUserInfo encodes EmblemUGC at field 6 and Money at field 11.
	raw, ec, sub := srv.dispatchRPC(gs, GameMessage{MsgType: OpGetMyUserInfo})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetMyUserInfo err=%d/%d", ec, sub)
	}
	uiFields, _ := worldcore.ParseProto(raw)
	if v, _ := firstFieldVarint(uiFields, 6); v != 1000 {
		t.Fatalf("MyUserInfoResp field 6 (EmblemUGC) = %d, want 1000", v)
	}
	if v, _ := firstFieldVarint(uiFields, 11); v != 100000 {
		t.Fatalf("MyUserInfoResp field 11 (Money) = %d, want 100000", v)
	}

	// 1. Query Parts lineup for category 0.
	var qParts worldcore.ProtoWriter
	qParts.Varint(2, 0)
	qParts.Varint(3, 0)
	qParts.Varint(4, 50)
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetPlayerShopLineupForParts, Payload: []byte(qParts)})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetPlayerShopLineupForParts err=%d/%d", ec, sub)
	}
	fields, err := worldcore.ParseProto(raw)
	if err != nil {
		t.Fatalf("parse parts lineup: %v", err)
	}
	if len(fields) != 1 || fields[0].Number != 1 {
		t.Fatalf("expected 1 part entry, got %d fields", len(fields))
	}
	var entry PlayerShopLineupForParts
	if err := worldcore.UnmarshalProto(fields[0].Bytes, &entry); err != nil {
		t.Fatalf("unmarshal part entry: %v", err)
	}
	if entry.ShopID != 1 || entry.LineupID != 1 || entry.Category != 0 || entry.PartID != 210 || entry.Price != 54000 {
		t.Fatalf("unexpected part entry: %+v", entry)
	}

	// 2. Buy part (F2=shopID, F3=lineupID, F4=category, F5=price, F7=tuneType).
	var buyReq worldcore.ProtoWriter
	buyReq.Varint(2, 1)
	buyReq.Varint(3, 1)
	buyReq.Varint(4, 0)
	buyReq.Varint(5, 54000)
	buyReq.Varint(7, 0)
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpBuyPlayerShopForParts, Payload: []byte(buyReq)})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpBuyPlayerShopForParts err=%d/%d", ec, sub)
	}
	buyFields, _ := worldcore.ParseProto(raw)
	itemID, ok := firstFieldVarint(buyFields, 1)
	if !ok || itemID < 10000 {
		t.Fatalf("expected itemID >= 10000, got %d (ok=%v)", itemID, ok)
	}
	srv.mu.Lock()
	if p.Money != 46000 || len(p.OwnedParts) != 1 || p.OwnedParts[0].PartID != 210 {
		srv.mu.Unlock()
		t.Fatalf("unexpected post-buy state: money=%d parts=%+v", p.Money, p.OwnedParts)
	}
	srv.mu.Unlock()

	// 3. Sell part (F1=itemID) -> 50% refund (+27000 => 73000).
	var sellReq worldcore.ProtoWriter
	sellReq.Varint(1, itemID)
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpSellPartsItem, Payload: []byte(sellReq)})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpSellPartsItem err=%d/%d", ec, sub)
	}
	sellFields, _ := worldcore.ParseProto(raw)
	moneyAfterSell, _ := firstFieldVarint(sellFields, 1)
	if moneyAfterSell != 73000 {
		t.Fatalf("money after sell = %d, want 73000", moneyAfterSell)
	}

	// 4. Query KeyItem lineup for 0x20001 (131073), buy it, verify KeyItem wire order (1=serial, 2=cat, 3=rowID).
	var qKey worldcore.ProtoWriter
	qKey.Varint(2, 131073)
	qKey.Varint(3, 0)
	qKey.Varint(4, 50)
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetPlayerShopLineupForKeyItem, Payload: []byte(qKey)})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetPlayerShopLineupForKeyItem err=%d/%d", ec, sub)
	}
	kFields, _ := worldcore.ParseProto(raw)
	if len(kFields) != 1 {
		t.Fatalf("expected 1 key item entry, got %d", len(kFields))
	}
	var buyKey worldcore.ProtoWriter
	buyKey.Varint(2, 20001)
	buyKey.Varint(3, 1)
	buyKey.Varint(4, 5000)
	if _, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpBuyPlayerShopKeyItem, Payload: []byte(buyKey)}); ec != 0 || sub != 0 {
		t.Fatalf("OpBuyPlayerShopKeyItem err=%d/%d", ec, sub)
	}
	// Owned key item must no longer appear in lineup.
	raw, _, _ = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetPlayerShopLineupForKeyItem, Payload: []byte(qKey)})
	if len(raw) != 0 {
		t.Fatalf("expected purchased key item excluded from lineup, got %d bytes", len(raw))
	}
	// KeyItem inventory list must encode Serial at F1, Category at F2, ParamRowID at F3.
	raw, ec, sub = srv.dispatchRPC(gs, GameMessage{MsgType: OpGetPlayerKeyItemList})
	if ec != 0 || sub != 0 {
		t.Fatalf("OpGetPlayerKeyItemList err=%d/%d", ec, sub)
	}
	invFields, _ := worldcore.ParseProto(raw)
	if len(invFields) != 1 {
		t.Fatalf("expected 1 owned key item, got %d", len(invFields))
	}
	var ki KeyItem
	if err := worldcore.UnmarshalProto(invFields[0].Bytes, &ki); err != nil {
		t.Fatalf("unmarshal KeyItem: %v", err)
	}
	if ki.Serial == 0 || ki.Category != 131073 || ki.KeyID != 5 {
		t.Fatalf("unexpected KeyItem wire fields: %+v", ki)
	}
}

func TestVerdictWarMatchmakerTerritorySeasonAndSchemaFixes(t *testing.T) {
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
		AutoResetTerritories:   true,
		MatchFallbackSeconds:   5,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	srv.mu.Lock()
	p1 := srv.ensurePlayerLocked("PilotA")
	p2 := srv.ensurePlayerLocked("PilotB")
	p1.Money = 100000
	p2.Money = 50000
	p1.FactionID = FactionSirius
	p2.FactionID = FactionVenide
	srv.mu.Unlock()

	gs1 := &gameSession{playerID: p1.PlayerID, onlineID: p1.OnlineID}
	gs2 := &gameSession{playerID: p2.PlayerID, onlineID: p2.OnlineID}

	// 1. P0 schema fixes: OpGetVoteKickMember requires F1 uint32.
	raw, ec, _ := srv.dispatchRPC(gs1, GameMessage{MsgType: OpGetVoteKickMember})
	if ec != 0 {
		t.Fatalf("OpGetVoteKickMember err=%d", ec)
	}
	vkFields, _ := worldcore.ParseProto(raw)
	if _, ok := firstFieldVarint(vkFields, 1); !ok {
		t.Fatal("OpGetVoteKickMemberResponse missing required field 1")
	}

	// 2. P0 schema fix: OpGetMyTeamRankingInfo must emit F2 Name even when not in a team.
	raw, ec, _ = srv.dispatchRPC(gs1, GameMessage{MsgType: OpGetMyTeamRankingInfo})
	if ec != 0 {
		t.Fatalf("OpGetMyTeamRankingInfo err=%d", ec)
	}
	trResp, _ := worldcore.ParseProto(raw)
	trFields, _ := worldcore.ParseProto(firstFieldBytes(trResp, 1))
	hasF2 := false
	for _, f := range trFields {
		if f.Number == 2 && f.Wire == 2 {
			hasF2 = true
		}
	}
	if !hasF2 {
		t.Fatal("OpGetMyTeamRankingInfo missing required F2 Name when player has no team")
	}

	// 3. P0 schema fix: OpTradeMoney reads F3 (amount).
	var trade worldcore.ProtoWriter
	trade.Varint(1, uint64(p2.PlayerID))
	trade.Varint(3, 15000)
	if _, ec, _ := srv.dispatchRPC(gs1, GameMessage{MsgType: OpTradeMoney, Payload: []byte(trade)}); ec != 0 {
		t.Fatalf("OpTradeMoney err=%d", ec)
	}
	srv.mu.Lock()
	if p1.Money != 85000 || p2.Money != 65000 {
		srv.mu.Unlock()
		t.Fatalf("OpTradeMoney balances = %d/%d, want 85000/65000", p1.Money, p2.Money)
	}
	srv.mu.Unlock()

	// 4. Matchmaker PvP pairing + PvE/Boss fallback (both compact & full 14-field retail BLUS31194 OpRegisterPrepare).
	var prep1 worldcore.ProtoWriter
	prep1.Varint(1, 1) // SeasonNum = 1
	prep1.Varint(2, 1) // SeasonPhase = 1 (Normal) — must NOT be mistaken for MissionID=1!
	prep1.Varint(3, 2) // SortieKind = 2 (Special Sortie in retail BLUS31194)
	prep1.Varint(4, 1) // TeamMode = 1
	prep1.Varint(5, 3) // BossID = 3 (Grey Lotus -> Area 3, Mission 3290)
	prep1.Varint(8, 3) // Area 3 (Middle East)
	if _, ec, _ := srv.dispatchRPC(gs1, GameMessage{MsgType: OpRegisterPrepare, Payload: []byte(prep1)}); ec != 0 {
		t.Fatalf("RegisterPrepare p1 err=%d", ec)
	}
	// After 6 seconds with no opponent, PvE/Boss fallback triggers PushMatchingResult.
	srv.mu.Lock()
	pushes := srv.matchmakePreparesLocked(time.Now().Add(6 * time.Second))
	srv.mu.Unlock()
	if len(pushes) != 1 || pushes[0].playerID != p1.PlayerID {
		t.Fatalf("expected 1 PvE fallback push for p1, got %d", len(pushes))
	}
	var pm PushMatchingResult
	if err := worldcore.UnmarshalProto(pushes[0].body, &pm); err != nil {
		t.Fatalf("unmarshal PushMatchingResult: %v", err)
	}
	if pm.HasHumanOpponent || pm.MatchType != 4 || pm.AttackSide != 1 || pm.MissionID != 3290 || pm.OpponentFaction != 6 {
		t.Fatalf("unexpected PvE Boss fallback: %+v", pm)
	}

	// 4a-2. Retail Normal Sortie PvE fallback (F1=1, F2=1, F3=1 Normal, F4=1, F5=0, F8=2 Far East -> MatchType=6, PreMission=3691, HasHumanOpponent=false).
	var prepNorm worldcore.ProtoWriter
	prepNorm.Varint(1, 1)
	prepNorm.Varint(2, 1)
	prepNorm.Varint(3, 1) // SortieKind = 1 (Normal Sortie)
	prepNorm.Varint(4, 1)
	prepNorm.Varint(5, 0)
	prepNorm.Varint(8, 2) // Area 2 (Far East)
	if _, ec, _ := srv.dispatchRPC(gs1, GameMessage{MsgType: OpRegisterPrepare, Payload: []byte(prepNorm)}); ec != 0 {
		t.Fatalf("RegisterPrepare normal p1 err=%d", ec)
	}
	srv.mu.Lock()
	normPushes := srv.matchmakePreparesLocked(time.Now().Add(6 * time.Second))
	srv.mu.Unlock()
	if len(normPushes) != 1 {
		t.Fatalf("expected 1 Normal PvE fallback push, got %d", len(normPushes))
	}
	var pmNorm PushMatchingResult
	if err := worldcore.UnmarshalProto(normPushes[0].body, &pmNorm); err != nil {
		t.Fatalf("unmarshal Normal PushMatchingResult: %v", err)
	}
	if pmNorm.HasHumanOpponent || pmNorm.MatchType != 6 || pmNorm.AttackSide != 1 || pmNorm.MissionID != 3691 || pmNorm.OpponentFaction != 5 {
		t.Fatalf("unexpected Normal PvE fallback: %+v", pmNorm)
	}

	// 4b. PvP pairing between gs1 and gs2 on Area 1.
	var pvp1, pvp2 worldcore.ProtoWriter
	pvp1.Varint(1, 1)
	pvp1.Varint(2, 1)
	pvp1.Varint(3, 1)
	pvp1.Varint(4, 1)
	pvp1.Varint(8, 1)
	pvp2.Varint(1, 1)
	pvp2.Varint(2, 1)
	pvp2.Varint(3, 1)
	pvp2.Varint(4, 1)
	pvp2.Varint(8, 1)
	_, _, _ = srv.dispatchRPC(gs1, GameMessage{MsgType: OpRegisterPrepare, Payload: []byte(pvp1)})
	_, _, _ = srv.dispatchRPC(gs2, GameMessage{MsgType: OpRegisterPrepare, Payload: []byte(pvp2)})
	srv.mu.Lock()
	pvpPushes := srv.matchmakePreparesLocked(time.Now())
	srv.mu.Unlock()
	if len(pvpPushes) != 2 {
		t.Fatalf("expected 2 PvP match pushes, got %d", len(pvpPushes))
	}
	var pmPvP0, pmPvP1 PushMatchingResult
	if err := worldcore.UnmarshalProto(pvpPushes[0].body, &pmPvP0); err != nil {
		t.Fatalf("unmarshal PvP[0]: %v", err)
	}
	if err := worldcore.UnmarshalProto(pvpPushes[1].body, &pmPvP1); err != nil {
		t.Fatalf("unmarshal PvP[1]: %v", err)
	}
	if !pmPvP0.HasHumanOpponent || !pmPvP1.HasHumanOpponent || pmPvP0.MatchType != 1 || pmPvP1.MatchType != 1 ||
		pmPvP0.AttackSide != 1 || pmPvP1.AttackSide != 2 || pmPvP0.MissionID != 3700 {
		t.Fatalf("unexpected PvP pushes: %+v / %+v", pmPvP0, pmPvP1)
	}

	// 5. RegisterBattleResult defeat vs victory + 8-base territory progression & headlines.
	var lossReq worldcore.ProtoWriter
	lossReq.Varint(2, 3)
	lossReq.Varint(3, 0) // defeat
	if _, ec, _ := srv.dispatchRPC(gs1, GameMessage{MsgType: OpRegisterBattleResult, Payload: []byte(lossReq)}); ec != 0 {
		t.Fatalf("RegisterBattleResult loss err=%d", ec)
	}
	srv.mu.Lock()
	if p1.Losses != 1 || p1.Wins != 0 {
		srv.mu.Unlock()
		t.Fatalf("expected 1 loss / 0 wins, got %d/%d", p1.Losses, p1.Wins)
	}
	srv.mu.Unlock()

	var winReq worldcore.ProtoWriter
	winReq.Varint(2, 3)
	winReq.Varint(3, 1) // victory
	winReq.Varint(6, 1) // bossKill
	winReq.Varint(7, 3) // bossID 3
	if _, ec, _ := srv.dispatchRPC(gs1, GameMessage{MsgType: OpRegisterBattleResult, Payload: []byte(winReq)}); ec != 0 {
		t.Fatalf("RegisterBattleResult win err=%d", ec)
	}
	srv.mu.Lock()
	if p1.Wins != 1 || p1.BossDefeats != 1 || p1.BossDefeatsByID[3] != 1 || p1.PlayerRank < 2 {
		srv.mu.Unlock()
		t.Fatalf("unexpected post-win pilot state: wins=%d boss=%d byID=%v rank=%d exp=%d", p1.Wins, p1.BossDefeats, p1.BossDefeatsByID, p1.PlayerRank, p1.PlayerExp)
	}
	// Verify season Phase 1 -> Phase 2 grace period -> Season 2 rollover.
	srv.season.EndUnix = time.Now().Add(-time.Hour).Unix()
	srv.checkSeasonRolloverLocked(time.Now())
	if srv.season.Phase != 2 || len(srv.hallOfFame) != 1 {
		srv.mu.Unlock()
		t.Fatalf("expected Phase 2 grace period + 1 HallOfFame entry, got phase=%d hof=%d", srv.season.Phase, len(srv.hallOfFame))
	}
	srv.checkSeasonRolloverLocked(time.Now().Add(25 * time.Hour))
	if srv.season.Number != 2 || srv.season.Phase != 1 || p1.Wins != 0 {
		srv.mu.Unlock()
		t.Fatalf("expected Season 2 Phase 1 with reset seasonal wins, got season=%+v wins=%d", srv.season, p1.Wins)
	}
	srv.mu.Unlock()
}

func TestVerdictWarSeasonArchiveSpecialSortieRotationAndPrivacy(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             priv,
		DataDir:                dir,
		SeasonDays:             60,
		BossRotateHours:        168,
		AllBossesWeekend:       true,
		AutoResetTerritories:   true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	start := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC) // Monday 00:00Z
	end := start.AddDate(0, 0, 60)                         // 2027-02-12 00:00Z

	srv.mu.Lock()
	srv.season = SeasonState{
		Number:    1,
		StartUnix: start.Unix(),
		EndUnix:   end.Unix(),
		Phase:     1,
	}
	// Seed teams & pilots across factions before rollover.
	srv.teams[1] = &TeamRecord{
		TeamID:     1,
		Name:       "Evergreen Vanguard",
		Tag:        "EGV",
		FactionID:  FactionEvergreen,
		TeamPoints: 4200,
		Wins:       14,
		Members:    []uint32{1, 2},
	}
	srv.teams[2] = &TeamRecord{
		TeamID:     2,
		Name:       "Sirius Lancers",
		Tag:        "SRL",
		FactionID:  FactionSirius,
		TeamPoints: 2900,
		Wins:       9,
		Members:    []uint32{3},
	}
	srv.players["j_reaper"] = &PlayerRecord{
		PlayerID:    1,
		OnlineID:    "J_Reaper",
		PilotName:   "J",
		TeamID:      1,
		FactionID:   FactionEvergreen,
		PlayerRank:  15,
		Score:       9800,
		Wins:        12,
		BossDefeats: 4,
		MercWins:    3,
	}
	srv.playersByID[1] = srv.players["j_reaper"]
	srv.players["magnolia"] = &PlayerRecord{
		PlayerID:    3,
		OnlineID:    "Magnolia",
		PilotName:   "Magnolia",
		TeamID:      2,
		FactionID:   FactionSirius,
		PlayerRank:  11,
		Score:       6400,
		Wins:        8,
		BossDefeats: 2,
	}
	srv.playersByID[3] = srv.players["magnolia"]

	// Give Evergreen 4 fronts, Sirius 2 fronts, Venide 1 front.
	for id, a := range srv.areas {
		a.BattlesWon = 3
		switch {
		case id <= 4:
			a.ControllingFaction = FactionEvergreen
		case id <= 6:
			a.ControllingFaction = FactionSirius
		default:
			a.ControllingFaction = FactionVenide
		}
	}

	// 1. Monday-Friday rotation: single featured Special Sortie + Monday upcoming preview.
	wed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	actWed, upWed, modeWed := srv.specialBossScheduleLocked(wed)
	if modeWed != "weekly" || len(actWed) != 1 || len(upWed) != 1 {
		srv.mu.Unlock()
		t.Fatalf("expected weekly 1 active + 1 upcoming on Wednesday, got mode=%q act=%d up=%d", modeWed, len(actWed), len(upWed))
	}

	// 2. Weekend surge: all 8 Special Sorties active + Monday preview.
	sat := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	actSat, upSat, modeSat := srv.specialBossScheduleLocked(sat)
	if modeSat != "weekend_surge" || len(actSat) != len(DefaultSpecialBosses) || len(upSat) != 1 {
		srv.mu.Unlock()
		t.Fatalf("expected weekend_surge %d active + 1 upcoming, got mode=%q act=%d up=%d", len(DefaultSpecialBosses), modeSat, len(actSat), len(upSat))
	}

	// 3. Final 4 days Finale: all 8 Special Sorties active even mid-week.
	tueFinale := time.Date(2027, 2, 9, 12, 0, 0, 0, time.UTC)
	actFin, _, modeFin := srv.specialBossScheduleLocked(tueFinale)
	if modeFin != "finale" || len(actFin) != len(DefaultSpecialBosses) {
		srv.mu.Unlock()
		t.Fatalf("expected finale all %d bosses active, got mode=%q act=%d", len(DefaultSpecialBosses), modeFin, len(actFin))
	}

	// 4. Phase 1 -> Phase 2 rollover archives winner faction, fronts, teams, and pilots.
	rollTime := end.Add(10 * time.Second)
	srv.checkSeasonRolloverLocked(rollTime)
	if srv.season.Phase != 2 || len(srv.hallOfFame) != 1 {
		srv.mu.Unlock()
		t.Fatalf("expected Phase 2 + 1 archive, got phase=%d hof=%d", srv.season.Phase, len(srv.hallOfFame))
	}
	actGrace, _, modeGrace := srv.specialBossScheduleLocked(rollTime.Add(time.Hour))
	if modeGrace != "post_season_grace" || len(actGrace) != len(DefaultSpecialBosses) {
		srv.mu.Unlock()
		t.Fatalf("expected post_season_grace all %d bosses active, got mode=%q act=%d", len(DefaultSpecialBosses), modeGrace, len(actGrace))
	}

	// 5. Advance past 24h grace period into Season 2 Phase 1 (resets live seasonal stats, preserves archive).
	srv.checkSeasonRolloverLocked(rollTime.Add(25 * time.Hour))
	srv.lastPersistErr = "open /var/lib/overedv/world-acvd/state.json: permission denied"
	srv.mu.Unlock()

	st := srv.StatusSnapshot()
	rawSt, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawSt), "/var/lib/overedv") || strings.Contains(string(rawSt), "last_persist_err") {
		t.Fatalf("StatusSnapshot leaked internal filesystem error string: %s", string(rawSt))
	}
	if !st.PersistDegraded {
		t.Fatalf("expected PersistDegraded=true when lastPersistErr is non-empty")
	}

	portal := srv.SeasonsSnapshot()
	if !portal.Enabled || portal.Title != worldcore.TitleACVD || portal.Season.Number != 2 {
		t.Fatalf("unexpected ACVD SeasonsSnapshot header: %+v", portal)
	}
	if len(portal.Archives) != 1 {
		t.Fatalf("expected 1 archived Verdict War season, got %+v", portal.Archives)
	}
	arc := portal.Archives[0]
	if arc.WinnerFaction != FactionEvergreen || arc.WinnerFactionName != "Evergreen Family" {
		t.Fatalf("expected Evergreen Family victory, got %+v", arc)
	}
	if arc.TotalAreas != 7 || arc.EvergreenAreas != 4 || arc.SiriusAreas != 2 || arc.VenideAreas != 1 || arc.BattlesFought != 21 {
		t.Fatalf("unexpected archived front totals: %+v", arc)
	}
	if arc.TopTeam != "Evergreen Vanguard" || arc.TopTeamTag != "EGV" || len(arc.TopTeams) != 2 || arc.TopTeams[0].Points != 4200 {
		t.Fatalf("archived TopTeams lost pre-reset points: %+v", arc.TopTeams)
	}
	if len(arc.TopPilots) != 2 || arc.TopPilots[0].Pilot != "J" || arc.TopPilots[0].Score != 9800 || arc.TopPilots[0].Wins != 12 || arc.TopPilots[0].BossDefeats != 4 {
		t.Fatalf("archived TopPilots lost pre-reset seasonal stats: %+v", arc.TopPilots)
	}
}

func TestStaleFrontNameCanonicalizationAndPilotCardContract(t *testing.T) {
	dir := t.TempDir()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}

	srv, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             priv,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Inject legacy pre-retail front names simulating an older state.json snapshot.
	srv.mu.Lock()
	legacyNames := map[uint32]string{
		1: "Frost",
		3: "Sand",
		5: "Contaminated",
		6: "Tundra",
		7: "Border",
	}
	for id, bad := range legacyNames {
		if a, ok := srv.areas[id]; ok {
			a.Code = "OLD-" + bad
			a.Name = bad
		}
	}
	srv.teams[42] = &TeamRecord{TeamID: 42, Name: "TestSquad", Tag: "TSQ", FactionID: FactionSirius}
	srv.players["acepilot"] = &PlayerRecord{
		PlayerID:     7,
		OnlineID:     "AcePilot",
		PilotName:    "MAGNOLIA",
		FactionID:    FactionSirius,
		TeamID:       42,
		Wins:         9,
		BossDefeats:  3,
		LastSeenUnix: 1700000000,
	}
	srv.markDirtyLocked()
	srv.mu.Unlock()
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	srv2, err := New(Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             priv,
		DataDir:                dir,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	defer srv2.Close()

	terr := srv2.TerritoriesSnapshot()
	if len(terr.Areas) != len(DefaultVerdictAreas) {
		t.Fatalf("areas len = %d, want %d", len(terr.Areas), len(DefaultVerdictAreas))
	}
	for i, spec := range DefaultVerdictAreas {
		got := terr.Areas[i]
		if got.Code != spec.Code || got.Name != spec.Name {
			t.Fatalf("area %d not canonicalized: got (%q, %q), want (%q, %q)",
				spec.ID, got.Code, got.Name, spec.Code, spec.Name)
		}
	}

	foundCard, ok := srv2.LookupPilotCard("AcePilot").(map[string]any)
	if !ok || foundCard["found"] != true || foundCard["team_name"] != "TestSquad" || foundCard["team_tag"] != "TSQ" || foundCard["online"] != false {
		t.Fatalf("unexpected found pilot card: %#v", foundCard)
	}
	missingCard, ok := srv2.LookupPilotCard("UnknownRaven").(map[string]any)
	if !ok || missingCard["found"] != false || missingCard["title"] != worldcore.TitleACVD || missingCard["pilot"] != "UnknownRaven" {
		t.Fatalf("unexpected missing pilot card: %#v", missingCard)
	}
}
