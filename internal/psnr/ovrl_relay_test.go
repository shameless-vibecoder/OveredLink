// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

func TestOVRLRelayMultiTitleRoomIsolation(t *testing.T) {
	// Ticket format: "TKT:" + comID(12) + ":" + npid + ":" + nonce(16)
	verifier := func(ticket, nonce []byte) (string, string, bool) {
		if len(ticket) < 4+12+1+1+1+16 || !bytes.Equal(ticket[:4], []byte("TKT:")) {
			return "", "", false
		}
		if !bytes.Equal(ticket[len(ticket)-16:], nonce) {
			return "", "", false
		}
		body := string(ticket[4 : len(ticket)-17])
		parts := strings.Split(body, ":")
		if len(parts) != 2 || len(parts[0]) != 12 || parts[1] == "" {
			return "", "", false
		}
		return parts[1], parts[0], true
	}
	makeTicket := func(comID, npid string, nonce [16]byte) []byte {
		var b []byte
		b = append(b, []byte("TKT:"+comID+":"+npid+":")...)
		b = append(b, nonce[:]...)
		return b
	}

	var mu sync.Mutex
	var seenQueries []string
	cfg := DefaultConfig()
	cfg.RPCNRelayVerifierWithTitle = verifier
	cfg.RPCNRoomMemberVerifierWithTitle = func(_ context.Context, comID string, roomID uint64, npid string) bool {
		mu.Lock()
		seenQueries = append(seenQueries, comID+":"+npid)
		mu.Unlock()
		return roomID == 777
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("psnr.New: %v", err)
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ta := srv.Addr().(*net.TCPAddr)
	srvAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: ta.Port}

	reg := func(c *net.UDPConn, comID, npid string, seed byte) uint64 {
		t.Helper()
		var n [16]byte
		copy(n[:5], "OVRL1")
		n[5] = seed
		_, _ = c.Write(buildOVRLReg(777, n, makeTicket(comID, npid, n)))
		ack, ok := readUDP(t, c, time.Second)
		if !ok || len(ack) != ovrlRegAckLen || ack[5] != ovrlTypeRegAck {
			t.Fatalf("REG failed for %s/%s", comID, npid)
		}
		return binary.BigEndian.Uint64(ack[6:14])
	}

	acvAlice := dialOVRLUDP(t, srvAddr)
	acvBob := dialOVRLUDP(t, srvAddr)
	vdAlice := dialOVRLUDP(t, srvAddr)
	vdCharlie := dialOVRLUDP(t, srvAddr)

	tokAcvA := reg(acvAlice, "NPWR03050_00", "Raven", 1)
	tokAcvB := reg(acvBob, "NPWR03050_00", "Enkidu", 2)
	tokVdA := reg(vdAlice, "NPWR04749_00", "Raven", 3)
	tokVdC := reg(vdCharlie, "NPWR04749_00", "Reaper", 4)

	// Same numeric room 777: ACV Alice <-> ACV Bob works (and reaches acvAlice, never vdAlice).
	_, _ = acvAlice.Write(buildOVRLData(tokAcvA, 777, "Enkidu", []byte("acv-msg")))
	if got, ok := readUDP(t, acvBob, time.Second); !ok || !bytes.Equal(got[30:], []byte("acv-msg")) {
		t.Fatalf("ACV relay failed")
	}
	_, _ = acvBob.Write(buildOVRLData(tokAcvB, 777, "Raven", []byte("acv-reply")))
	if got, ok := readUDP(t, acvAlice, time.Second); !ok || !bytes.Equal(got[30:], []byte("acv-reply")) {
		t.Fatalf("ACV reply did not reach acvAlice")
	}
	if stray, ok := readUDP(t, vdAlice, 120*time.Millisecond); ok {
		t.Fatalf("ACV reply leaked into ACVD Raven socket! %d bytes", len(stray))
	}
	// Same numeric room 777: ACVD Alice <-> ACVD Charlie works (independent of ACV Alice!).
	_, _ = vdAlice.Write(buildOVRLData(tokVdA, 777, "Reaper", []byte("acvd-msg")))
	if got, ok := readUDP(t, vdCharlie, time.Second); !ok || !bytes.Equal(got[30:], []byte("acvd-msg")) {
		t.Fatalf("ACVD relay failed")
	}
	// Cross-title leak check: ACV Alice -> ACVD Charlie MUST drop, and ACVD Charlie -> ACV Bob MUST drop.
	_, _ = acvAlice.Write(buildOVRLData(tokAcvA, 777, "Reaper", []byte("cross-leak-1")))
	_, _ = vdCharlie.Write(buildOVRLData(tokVdC, 777, "Enkidu", []byte("cross-leak-2")))
	if stray, ok := readUDP(t, vdCharlie, 120*time.Millisecond); ok {
		t.Fatalf("cross-title ACV->ACVD relay leak! %d bytes", len(stray))
	}
	if stray, ok := readUDP(t, acvBob, 120*time.Millisecond); ok {
		t.Fatalf("cross-title ACVD->ACV relay leak! %d bytes", len(stray))
	}
	// ACVD Charlie sending to "Raven" MUST reach vdAlice, NEVER acvAlice!
	_, _ = vdCharlie.Write(buildOVRLData(tokVdC, 777, "Raven", []byte("to-vd-raven")))
	if got, ok := readUDP(t, vdAlice, time.Second); !ok || !bytes.Equal(got[30:], []byte("to-vd-raven")) {
		t.Fatalf("ACVD reply did not reach vdAlice")
	}
	if stray, ok := readUDP(t, acvAlice, 120*time.Millisecond); ok {
		t.Fatalf("ACVD packet leaked into ACV Raven socket! %d bytes", len(stray))
	}

	mu.Lock()
	joined := strings.Join(seenQueries, ",")
	mu.Unlock()
	if !strings.Contains(joined, "NPWR03050_00:Raven") || !strings.Contains(joined, "NPWR04749_00:Reaper") {
		t.Fatalf("room verifier did not receive per-title comIDs: %s", joined)
	}
}

func TestMultiTitleLeaderboardsEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Unranked = false
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv.scores["NPWR03050_00:1"] = &board{Entries: map[string]score{
		"acv_ace": {Name: "ACVAce", Value: 1500, When: 100},
	}}
	srv.scores["NPWR04749_00:1"] = &board{Entries: map[string]score{
		"vd_total": {Name: "VDTotal", Value: 4200, When: 200},
	}}
	srv.scores["NPWR04749_00:2"] = &board{Entries: map[string]score{
		"vd_hc": {Name: "VDHardcore", Value: 9900, When: 300},
	}}

	h := srv.Handler()
	fetch := func(path string) leaderboardSnapshot {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, rec.Code)
		}
		var snap leaderboardSnapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return snap
	}

	if s := fetch("/api/leaderboards"); s.Board != "NPWR03050_00:1" || len(s.Entries) != 1 || s.Entries[0].Pilot != "ACVAce" {
		t.Fatalf("default board mismatch: %+v", s)
	}
	if s := fetch("/api/leaderboards?title=acvd"); s.Board != "NPWR04749_00:2" || len(s.Entries) != 1 || s.Entries[0].Pilot != "VDHardcore" {
		t.Fatalf("acvd default board mismatch: %+v", s)
	}
	if s := fetch("/api/leaderboards?title=acvd&board=1"); s.Board != "NPWR04749_00:1" || len(s.Entries) != 1 || s.Entries[0].Pilot != "VDTotal" {
		t.Fatalf("acvd board 1 mismatch: %+v", s)
	}
}

func TestOVRL10Player120HzMeshBurstAndKeepaliveExemption(t *testing.T) {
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

	srv, srvAddr := startOVRLTestServer(t, verifier)

	const (
		numPeers  = 10 // 4v4 + 2 Operators
		numFrames = 120
		roomID    = uint64(42120)
		wantPerRx = (numPeers - 1) * numFrames
		wantTotal = numPeers * wantPerRx // 10,800 relayed packets
	)

	names := [numPeers]string{
		"AlphaOne", "AlphaTwo", "AlphaThree", "AlphaFour", "AlphaOper",
		"BravoOne", "BravoTwo", "BravoThree", "BravoFour", "BravoOper",
	}
	conns := make([]*net.UDPConn, numPeers)
	tokens := make([]uint64, numPeers)

	for i := 0; i < numPeers; i++ {
		c := dialOVRLUDP(t, srvAddr)
		_ = c.SetReadBuffer(4 << 20)
		_ = c.SetWriteBuffer(4 << 20)
		conns[i] = c

		var nonce [16]byte
		copy(nonce[:5], "OVRL1")
		nonce[5] = byte(i + 1)
		if _, err := c.Write(buildOVRLReg(roomID, nonce, makeTicket(names[i], nonce))); err != nil {
			t.Fatalf("REG write peer %d: %v", i, err)
		}
		ack, ok := readUDP(t, c, 2*time.Second)
		if !ok || len(ack) != ovrlRegAckLen || ack[5] != ovrlTypeRegAck {
			t.Fatalf("REG_ACK failed for peer %d (%s)", i, names[i])
		}
		tokens[i] = binary.BigEndian.Uint64(ack[6:14])
	}

	rxDataCounts := make([]int, numPeers)
	bindAckChs := make([]chan []byte, numPeers)
	var rxWG sync.WaitGroup
	rxWG.Add(numPeers)

	for i := 0; i < numPeers; i++ {
		bindAckChs[i] = make(chan []byte, 16)
		go func(idx int, c *net.UDPConn, bindCh chan<- []byte) {
			defer rxWG.Done()
			buf := make([]byte, 2048)
			for rxDataCounts[idx] < wantPerRx {
				_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				if n >= 6 && string(buf[:4]) == "OVRL" {
					switch buf[5] {
					case ovrlTypeData:
						rxDataCounts[idx]++
					case ovrlTypeBindAck:
						cp := append([]byte(nil), buf[:n]...)
						select {
						case bindCh <- cp:
						default:
						}
					}
				}
			}
		}(i, conns[i], bindAckChs[i])
	}

	burstStart := time.Now()
	var txWG sync.WaitGroup
	txWG.Add(numPeers)
	for i := 0; i < numPeers; i++ {
		go func(src int) {
			defer txWG.Done()
			var payload [48]byte
			copy(payload[:8], "ACV120HZ")
			payload[8] = byte(src)
			for frameIdx := 0; frameIdx < numFrames; frameIdx++ {
				binary.BigEndian.PutUint32(payload[12:16], uint32(frameIdx))
				for dst := 0; dst < numPeers; dst++ {
					if dst == src {
						continue
					}
					pkt := buildOVRLData(tokens[src], roomID, names[dst], payload[:])
					if _, err := conns[src].Write(pkt); err != nil {
						t.Errorf("peer %d write frame %d -> %d: %v", src, frameIdx, dst, err)
						return
					}
				}
				if frameIdx == numFrames/2 {
					// Mid-burst OVRL BIND(KEEPALIVE) must succeed without being dropped.
					_, _ = conns[src].Write(buildOVRLBind(tokens[src], ovrlBindKeepalive, 0))
				}
				// Pace 120 frames at ~3ms/frame (~360ms total, well inside a single 1s rate window)
				// so instantaneous 10-peer frame bursts stay below Linux net.core.rmem_max (208 KiB) under -race.
				time.Sleep(3 * time.Millisecond)
			}
		}(i)
	}

	txWG.Wait()
	rxWG.Wait()
	burstElapsed := time.Since(burstStart)

	totalReceived := 0
	for i, got := range rxDataCounts {
		totalReceived += got
		if got != wantPerRx {
			t.Errorf("peer %d (%s) received %d/%d packets", i, names[i], got, wantPerRx)
		}
	}
	if totalReceived != wantTotal {
		t.Fatalf("10-player 120 Hz mesh received %d/%d packets (elapsed %v)", totalReceived, wantTotal, burstElapsed)
	}

	// Verify all 10 mid-burst BIND(KEEPALIVE) ACKs arrived.
	for i := 0; i < numPeers; i++ {
		select {
		case ack := <-bindAckChs[i]:
			if len(ack) != ovrlBindLen || ack[14] != ovrlBindKeepalive {
				t.Fatalf("peer %d bad mid-burst BIND_ACK: %x", i, ack)
			}
		default:
			if ack, ok := readUDP(t, conns[i], time.Second); !ok || len(ack) != ovrlBindLen || ack[5] != ovrlTypeBindAck {
				t.Fatalf("peer %d missing mid-burst BIND(KEEPALIVE) ACK (ok=%v len=%d)", i, ok, len(ack))
			}
		}
	}

	// Check /api/stats telemetry counters after the 10,800-packet burst.
	h := srv.Handler()
	recStats := httptest.NewRecorder()
	reqStats := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	reqStats.RemoteAddr = "127.0.0.1:12345"
	h.ServeHTTP(recStats, reqStats)
	if recStats.Code != http.StatusOK {
		t.Fatalf("GET /api/stats status=%d", recStats.Code)
	}
	var st stats
	if err := json.Unmarshal(recStats.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode /api/stats: %v", err)
	}
	if st.OVRLPacketsRelayed != wantTotal || st.OVRLRateDrops != 0 {
		t.Fatalf("/api/stats OVRL telemetry = relayed:%d drops:%d, want relayed:%d drops:0",
			st.OVRLPacketsRelayed, st.OVRLRateDrops, wantTotal)
	}

	// Now intentionally saturate peer 0's DATA traffic limiter past ovrlMaxPktsPerSecSes (3000 pps)
	// and prove OVRL BIND(KEEPALIVE) and BIND(JOIN) STILL succeed under 100% data limiter saturation!
	satPayload := []byte("saturate-data-limiter")
	for k := 0; k < ovrlMaxPktsPerSecSes+50; k++ {
		_, _ = conns[0].Write(buildOVRLData(tokens[0], roomID, names[1], satPayload))
	}
	// Drain any relayed packets on peer 1 briefly; verify ovrl_rate_drops incremented.
	deadline := time.Now().Add(80 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, ok := readUDP(t, conns[1], 10*time.Millisecond); !ok {
			break
		}
	}
	if srv.ovrlRateDrops.Load() == 0 {
		t.Fatal("expected ovrl_rate_drops > 0 after exceeding ovrlMaxPktsPerSecSes")
	}

	// Send BIND(KEEPALIVE) + BIND(JOIN) on the saturated peer 0 session -> MUST succeed immediately!
	_, _ = conns[0].Write(buildOVRLBind(tokens[0], ovrlBindKeepalive, 0))
	kaAck, ok := readUDP(t, conns[0], time.Second)
	if !ok || len(kaAck) != ovrlBindLen || kaAck[5] != ovrlTypeBindAck || kaAck[14] != ovrlBindKeepalive {
		t.Fatalf("OVRL BIND(KEEPALIVE) dropped under data traffic saturation: ok=%v ack=%x", ok, kaAck)
	}
	_, _ = conns[0].Write(buildOVRLBind(tokens[0], ovrlBindJoin, roomID+1))
	joinAck, ok := readUDP(t, conns[0], time.Second)
	if !ok || len(joinAck) != ovrlBindLen || joinAck[5] != ovrlTypeBindAck || joinAck[14] != ovrlBindJoin {
		t.Fatalf("OVRL BIND(JOIN) dropped under data traffic saturation: ok=%v ack=%x", ok, joinAck)
	}
}
