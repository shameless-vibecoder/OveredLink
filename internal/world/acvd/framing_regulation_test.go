// SPDX-License-Identifier: MIT
package acvd

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTCPFramingAndMessageRoundTrip(t *testing.T) {
	msg := TCPMessage{
		MsgType:  TCPMsgServiceStatus,
		MsgIndex: 0x11223344,
		Payload:  []byte("hello-acvd"),
	}
	encMsg := EncodeTCPMessage(msg)
	decMsg, err := DecodeTCPMessage(encMsg)
	if err != nil {
		t.Fatalf("DecodeTCPMessage: %v", err)
	}
	if decMsg.MsgType != msg.MsgType || decMsg.MsgIndex != msg.MsgIndex || !bytes.Equal(decMsg.Payload, msg.Payload) {
		t.Fatalf("message mismatch: got %+v want %+v", decMsg, msg)
	}

	pktBytes, err := EncodeTCPPacket(TCPPacket{SendCounter: 7, Payload: encMsg})
	if err != nil {
		t.Fatalf("EncodeTCPPacket: %v", err)
	}
	gotPkt, err := ReadTCPPacket(bytes.NewReader(pktBytes), MaxTCPPacketSize)
	if err != nil {
		t.Fatalf("ReadTCPPacket: %v", err)
	}
	if gotPkt.SendCounter != 7 || !bytes.Equal(gotPkt.Payload, encMsg) {
		t.Fatalf("packet mismatch: counter=%d len=%d", gotPkt.SendCounter, len(gotPkt.Payload))
	}
}

func TestUDP40BitLargeReassemblyOver256Fragments(t *testing.T) {
	// Simulate a 270 KiB screenshot/inventory upload (> 65535 bytes AND > 256 fragments at 1012B/frag).
	payload := make([]byte, 270_000)
	for i := range payload {
		payload[i] = byte((i * 31) ^ (i >> 8))
	}
	req := GameMessage{
		MsgType:       0x0411, // RequestSyncOfflineData
		MsgIndex:      [4]byte{1, 2, 3, 4},
		Payload:       payload,
		PacketCounter: 42,
	}
	frags, err := EncodeGameRequestFragments(req, 1012)
	if err != nil {
		t.Fatalf("EncodeGameRequestFragments: %v", err)
	}
	if len(frags) <= 256 {
		t.Fatalf("expected > 256 fragments, got %d", len(frags))
	}
	r := NewReassembler()
	now := time.Now()
	var got *GameMessage
	// Deliver out of order (reverse) to verify indexed assembly.
	for i := len(frags) - 1; i >= 0; i-- {
		m, err := r.Add(frags[i], now)
		if err != nil {
			t.Fatalf("Add frag %d: %v", i, err)
		}
		if i > 0 && m != nil {
			t.Fatalf("premature completion at frag %d", i)
		}
		if i == 0 {
			got = m
		}
	}
	if got == nil {
		t.Fatalf("expected completed message")
	}
	if got.MsgType != req.MsgType || got.MsgIndex != req.MsgIndex || !bytes.Equal(got.Payload, req.Payload) {
		t.Fatalf("reassembled payload mismatch (got len=%d want len=%d)", len(got.Payload), len(req.Payload))
	}
}

func TestUDPDatagramCWCAndTypedPush(t *testing.T) {
	key := make([]byte, 16)
	iv := make([]byte, 11)
	var tok [8]byte
	_, _ = rand.Read(key)
	_, _ = rand.Read(iv)
	_, _ = rand.Read(tok[:])

	initPfx := bytes.Repeat([]byte{0xAB}, UDPInitialPrefixSize)
	syn, err := EncodeReliablePacket(ReliablePacket{
		LocalSeq:      10,
		RemoteSeq:     0,
		Opcode:        OpSYN,
		Window:        0xFF,
		Payload:       []byte{0x12, 0x10, 0x03, 0x01, 0, 0, 0x3F, 0xFF},
		InitialPrefix: initPfx,
	})
	if err != nil {
		t.Fatalf("EncodeReliablePacket: %v", err)
	}
	wire, err := SealClientUDPDatagram(key, iv, tok, 1, syn)
	if err != nil {
		t.Fatalf("SealClientUDPDatagram: %v", err)
	}
	gotTok, gotIV, pktType, pt, err := OpenClientUDPDatagram(key, wire)
	if err != nil {
		t.Fatalf("OpenClientUDPDatagram: %v", err)
	}
	if gotTok != tok || !bytes.Equal(gotIV[:], iv) || pktType != 1 {
		t.Fatalf("datagram metadata mismatch")
	}
	rel, err := DecodeReliablePacket(pt)
	if err != nil {
		t.Fatalf("DecodeReliablePacket: %v", err)
	}
	if rel.Opcode != OpSYN || rel.LocalSeq != 10 || len(rel.InitialPrefix) != UDPInitialPrefixSize {
		t.Fatalf("reliable packet mismatch: %+v", rel)
	}

	// Verify typed push wire ID is (subtype - 1): JoinSessionMember(9) -> wire 8.
	pushFrags, err := EncodeTypedPushFragments(5, PushSubtypeJoinSessionMember, []byte{0x08, 0x01}, 900)
	if err != nil || len(pushFrags) != 1 {
		t.Fatalf("EncodeTypedPushFragments: %v len=%d", err, len(pushFrags))
	}
	r := NewReassembler()
	pm, err := r.Add(pushFrags[0], time.Now())
	if err != nil || pm == nil {
		t.Fatalf("reassemble push: %v", err)
	}
	if pm.MsgType != OpServerPush || pm.MsgIndex != [4]byte{0xFF, 0xFF, 0xFF, 0xFF} {
		t.Fatalf("push envelope mismatch: %+v", pm)
	}
	if gotWireSub := binary.BigEndian.Uint32(pm.Payload[:4]); gotWireSub != 8 {
		t.Fatalf("push subtype wire ID = %d, want 8", gotWireSub)
	}
}

func makeSyntheticRegulationBND(version uint32) []byte {
	// Minimal clean-room BND30.00 archive with 1 uncompressed serversystemparam.bin entry (0x70 bytes).
	name := []byte("serversystemparam.bin\x00")
	sysParam := make([]byte, 0x70)
	binary.BigEndian.PutUint32(sysParam[0x6C:0x70], version)
	nameOff := 0x20 + 20
	dataOff := ((nameOff + len(name) + 15) / 16) * 16
	buf := make([]byte, dataOff+len(sysParam))
	copy(buf[0:8], []byte("BND30.00"))
	buf[0x0C] = 0x24 // flags: big-endian, 20-byte entries
	binary.BigEndian.PutUint32(buf[0x10:0x14], 1)
	binary.BigEndian.PutUint32(buf[0x14:0x18], uint32(dataOff))
	// Entry 0 (20 bytes): flags(4), size(4), offset(4), nameOff(4), uncompSize(4)
	binary.BigEndian.PutUint32(buf[0x20:0x24], 0x02000000)
	binary.BigEndian.PutUint32(buf[0x24:0x28], uint32(len(sysParam)))
	binary.BigEndian.PutUint32(buf[0x28:0x2C], uint32(dataOff))
	binary.BigEndian.PutUint32(buf[0x2C:0x30], uint32(nameOff))
	binary.BigEndian.PutUint32(buf[0x30:0x34], uint32(len(sysParam)))
	copy(buf[nameOff:], name)
	copy(buf[dataOff:], sysParam)
	return buf
}

func TestRegulationContainerAndHTTPCDN(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	bnd := makeSyntheticRegulationBND(107)
	ct, err := BuildRegulationContainer(bnd, priv, true)
	if err != nil {
		t.Fatalf("BuildRegulationContainer: %v", err)
	}
	pt, err := OpenRegulationContainer(ct, &priv.PublicKey, true)
	if err != nil {
		t.Fatalf("OpenRegulationContainer: %v", err)
	}
	if !bytes.Equal(pt, bnd) {
		t.Fatalf("regulation roundtrip mismatch")
	}

	tmp := t.TempDir()
	regPath := filepath.Join(tmp, "regulation.bnd")
	if err := os.WriteFile(regPath, bnd, 0600); err != nil {
		t.Fatalf("write regulation.bnd: %v", err)
	}
	svc := NewRegulationService(regPath, priv, "https://vd.overed.link")
	snap, err := svc.Load()
	if err != nil {
		t.Fatalf("RegulationService.Load: %v", err)
	}
	if snap.Version != 107 {
		t.Fatalf("regulation version = %d, want 107", snap.Version)
	}

	// Serve manifest & verify decrypted text.
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RegulationManifestPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("manifest HTTP %d, want 200", rec.Code)
	}
	manifestPlain, err := OpenRegulationContainer(rec.Body.Bytes(), &priv.PublicKey, true)
	if err != nil {
		t.Fatalf("verify manifest container: %v", err)
	}
	if !bytes.Contains(manifestPlain, []byte("Patch.List.File0.Path=https://vd.overed.link/regulation/regulation.bnd")) {
		t.Fatalf("unexpected manifest content: %q", string(manifestPlain))
	}

	// Serve payload & verify decrypted BND3.
	rec2 := httptest.NewRecorder()
	svc.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, RegulationPayloadPath, nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("payload HTTP %d, want 200", rec2.Code)
	}
	payPlain, err := OpenRegulationContainer(rec2.Body.Bytes(), &priv.PublicKey, true)
	if err != nil || !bytes.Equal(payPlain, bnd) {
		t.Fatalf("payload container verify failed: %v", err)
	}
}
