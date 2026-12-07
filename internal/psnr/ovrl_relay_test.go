// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func buildOVRLReg(roomID uint64, nonce [16]byte, ticket []byte) []byte {
	b := make([]byte, ovrlRegHeaderLen+len(ticket))
	copy(b[0:4], "OVRL")
	b[4] = ovrlVersion
	b[5] = ovrlTypeReg
	binary.BigEndian.PutUint64(b[6:14], roomID)
	copy(b[14:30], nonce[:])
	binary.BigEndian.PutUint16(b[30:32], uint16(len(ticket)))
	copy(b[32:], ticket)
	return b
}

func buildOVRLBind(token uint64, op byte, roomID uint64) []byte {
	var b [ovrlBindLen]byte
	copy(b[0:4], "OVRL")
	b[4] = ovrlVersion
	b[5] = ovrlTypeBind
	binary.BigEndian.PutUint64(b[6:14], token)
	b[14] = op
	binary.BigEndian.PutUint64(b[15:23], roomID)
	return b[:]
}

func buildOVRLData(token, roomID uint64, dstNPID string, payload []byte) []byte {
	b := make([]byte, ovrlDataInHdrLen+len(payload))
	copy(b[0:4], "OVRL")
	b[4] = ovrlVersion
	b[5] = ovrlTypeData
	binary.BigEndian.PutUint64(b[6:14], token)
	binary.BigEndian.PutUint64(b[14:22], roomID)
	copy(b[22:38], dstNPID)
	copy(b[38:], payload)
	return b
}

func startOVRLTestServer(t *testing.T, verifier func(ticket, nonce []byte) (string, bool)) (*Server, *net.UDPAddr) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.RPCNRelayVerifier = verifier
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("psnr.New: %v", err)
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ta := srv.Addr().(*net.TCPAddr)
	return srv, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: ta.Port}
}

func dialOVRLUDP(t *testing.T, srvAddr *net.UDPAddr) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, srvAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func readUDP(t *testing.T, c *net.UDPConn, timeout time.Duration) ([]byte, bool) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return nil, false
	}
	return buf[:n], true
}

func TestOVRLRelayAuthRoomIsolationMultiRoomAndRoaming(t *testing.T) {
	// Mock verifier: ticket is "TKT:" + npid + ":" + 16-byte nonce.
	verifier := func(ticket, nonce []byte) (string, bool) {
		if len(ticket) < 4+1+16 || !bytes.Equal(ticket[:4], []byte("TKT:")) {
			return "", false
		}
		if !bytes.Equal(ticket[len(ticket)-16:], nonce) {
			return "", false
		}
		id := string(ticket[4 : len(ticket)-17])
		if ticket[len(ticket)-17] != ':' || id == "" {
			return "", false
		}
		return id, true
	}
	makeTicket := func(npid string, nonce [16]byte) []byte {
		var b []byte
		b = append(b, []byte("TKT:"+npid+":")...)
		b = append(b, nonce[:]...)
		return b
	}

	_, srvAddr := startOVRLTestServer(t, verifier)

	alice := dialOVRLUDP(t, srvAddr)
	bob := dialOVRLUDP(t, srvAddr)
	eve := dialOVRLUDP(t, srvAddr)

	// 1. Reject bad ticket & zero nonce silently (zero amplification).
	var zeroNonce [16]byte
	_, _ = eve.Write(buildOVRLReg(100, zeroNonce, makeTicket("Eve", zeroNonce)))
	nonceBad := [16]byte{9, 9, 9, 9}
	_, _ = eve.Write(buildOVRLReg(100, nonceBad, []byte("forged-ticket-payload")))
	if got, ok := readUDP(t, eve, 120*time.Millisecond); ok {
		t.Fatalf("expected silent drop for invalid REG, got %d bytes", len(got))
	}

	// 2. Register Alice and Bob in Team Room 100.
	nonceA := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	nonceB := [16]byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	nonceE := [16]byte{7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}

	_, _ = alice.Write(buildOVRLReg(100, nonceA, makeTicket("Gilgamesh", nonceA)))
	ackA, ok := readUDP(t, alice, time.Second)
	if !ok || len(ackA) != ovrlRegAckLen || string(ackA[:4]) != "OVRL" || ackA[5] != ovrlTypeRegAck {
		t.Fatalf("bad Alice REG_ACK: ok=%v len=%d", ok, len(ackA))
	}
	if !bytes.Equal(ackA[14:30], nonceA[:]) {
		t.Fatalf("Alice REG_ACK nonce mismatch")
	}
	tokA := binary.BigEndian.Uint64(ackA[6:14])
	if tokA == 0 {
		t.Fatal("Alice got zero token")
	}

	_, _ = bob.Write(buildOVRLReg(100, nonceB, makeTicket("Enkidu", nonceB)))
	ackB, ok := readUDP(t, bob, time.Second)
	if !ok || len(ackB) != ovrlRegAckLen || ackB[5] != ovrlTypeRegAck {
		t.Fatalf("bad Bob REG_ACK: ok=%v len=%d", ok, len(ackB))
	}
	tokB := binary.BigEndian.Uint64(ackB[6:14])

	// Register Eve in a DIFFERENT room (room 999).
	_, _ = eve.Write(buildOVRLReg(999, nonceE, makeTicket("Eve", nonceE)))
	ackE, ok := readUDP(t, eve, time.Second)
	if !ok || len(ackE) != ovrlRegAckLen {
		t.Fatalf("bad Eve REG_ACK")
	}
	tokE := binary.BigEndian.Uint64(ackE[6:14])

	// 3. Alice -> Bob in shared room 100 succeeds (case-insensitive dst lookup, token stripped).
	payload := []byte("HELLO_ACV_P2P_SIGN_V3")
	_, _ = alice.Write(buildOVRLData(tokA, 100, "enkidu", payload))
	gotB, ok := readUDP(t, bob, time.Second)
	if !ok {
		t.Fatal("Bob did not receive relayed packet from Alice")
	}
	if len(gotB) != ovrlDataOutHdrLen+len(payload) || string(gotB[:4]) != "OVRL" || gotB[5] != ovrlTypeData {
		t.Fatalf("unexpected relayed frame len=%d hdr=%x", len(gotB), gotB[:min(len(gotB), 16)])
	}
	if binary.BigEndian.Uint64(gotB[6:14]) != 100 {
		t.Fatalf("wrong room_id in relayed frame")
	}
	if src := cleanOVRLNPID(gotB[14:30]); !strings.EqualFold(src, "Gilgamesh") {
		t.Fatalf("wrong src_npid %q", src)
	}
	if !bytes.Equal(gotB[30:], payload) {
		t.Fatalf("payload mismatch")
	}

	// 4. Cross-room isolation: Eve in room 999 cannot send to Bob in room 100 or 999.
	_, _ = eve.Write(buildOVRLData(tokE, 100, "Enkidu", []byte("evil1")))
	_, _ = eve.Write(buildOVRLData(tokE, 999, "Enkidu", []byte("evil2")))
	if stray, ok := readUDP(t, bob, 120*time.Millisecond); ok {
		t.Fatalf("cross-room leak! got %d bytes", len(stray))
	}

	// 5. Multi-room (Team Room 100 + Sortie Room 200 simultaneously) + Leave Sortie Room keeps Team Room alive!
	_, _ = alice.Write(buildOVRLBind(tokA, ovrlBindJoin, 200))
	if bindAck, ok := readUDP(t, alice, time.Second); !ok || len(bindAck) != ovrlBindLen || bindAck[5] != ovrlTypeBindAck {
		t.Fatalf("bad Alice BIND_ACK for room 200")
	}
	_, _ = bob.Write(buildOVRLBind(tokB, ovrlBindJoin, 200))
	if bindAck, ok := readUDP(t, bob, time.Second); !ok || len(bindAck) != ovrlBindLen || bindAck[5] != ovrlTypeBindAck {
		t.Fatalf("bad Bob BIND_ACK for room 200")
	}

	// Both rooms work simultaneously.
	_, _ = alice.Write(buildOVRLData(tokA, 200, "Enkidu", []byte("sortie-pkt")))
	if got, ok := readUDP(t, bob, time.Second); !ok || !bytes.Equal(got[30:], []byte("sortie-pkt")) {
		t.Fatalf("sortie room relay failed")
	}
	// Leave room 200 on Bob.
	_, _ = bob.Write(buildOVRLBind(tokB, ovrlBindLeave, 200))
	if _, ok := readUDP(t, bob, time.Second); !ok {
		t.Fatal("missing BIND_ACK for leave 200")
	}
	// Room 200 must stop relaying, but Team Room 100 must STILL work!
	_, _ = alice.Write(buildOVRLData(tokA, 200, "Enkidu", []byte("stale-sortie")))
	if stray, ok := readUDP(t, bob, 120*time.Millisecond); ok {
		t.Fatalf("received packet for left room 200: %d bytes", len(stray))
	}
	_, _ = alice.Write(buildOVRLData(tokA, 100, "Enkidu", []byte("team-still-alive")))
	if got, ok := readUDP(t, bob, time.Second); !ok || !bytes.Equal(got[30:], []byte("team-still-alive")) {
		t.Fatalf("team room 100 stopped working after leaving sortie room 200")
	}

	// 6. NAT port roaming: Bob switches to a brand-new UDP socket (new source port),
	// sends one packet with his valid tokB -> Alice's reply reaches Bob's NEW socket!
	bobRoamed := dialOVRLUDP(t, srvAddr)
	_, _ = bobRoamed.Write(buildOVRLData(tokB, 100, "Gilgamesh", []byte("from-new-nat-port")))
	if got, ok := readUDP(t, alice, time.Second); !ok || !bytes.Equal(got[30:], []byte("from-new-nat-port")) {
		t.Fatalf("roamed packet from Bob failed")
	}
	_, _ = alice.Write(buildOVRLData(tokA, 100, "Enkidu", []byte("back-to-new-nat-port")))
	if got, ok := readUDP(t, bobRoamed, time.Second); !ok || !bytes.Equal(got[30:], []byte("back-to-new-nat-port")) {
		t.Fatalf("Alice reply did not follow Bob's roamed NAT port")
	}
}

func TestOVRLRelayDisabledWithoutVerifier(t *testing.T) {
	_, srvAddr := startOVRLTestServer(t, nil)
	c := dialOVRLUDP(t, srvAddr)
	nonce := [16]byte{1, 2, 3}
	_, _ = c.Write(buildOVRLReg(100, nonce, []byte("TKT:Gilgamesh:1234567890123456")))
	if got, ok := readUDP(t, c, 120*time.Millisecond); ok {
		t.Fatalf("expected silent drop when RPCNRelayVerifier is nil, got %d bytes", len(got))
	}
}
