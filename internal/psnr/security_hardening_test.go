// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOVRLRegReplayBlockedAndRetryIdempotent(t *testing.T) {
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
	attacker := dialOVRLUDP(t, srvAddr)

	nonceA := [16]byte{10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160}
	regPkt := buildOVRLReg(100, nonceA, makeTicket("Gilgamesh", nonceA))

	// 1. Initial REG succeeds.
	_, _ = alice.Write(regPkt)
	ack1, ok := readUDP(t, alice, time.Second)
	if !ok || len(ack1) != ovrlRegAckLen || ack1[5] != ovrlTypeRegAck {
		t.Fatalf("initial REG_ACK failed: ok=%v len=%d", ok, len(ack1))
	}
	tok1 := binary.BigEndian.Uint64(ack1[6:14])

	// 2. Same-endpoint REG retransmission is idempotent and returns the EXACT same token!
	_, _ = alice.Write(regPkt)
	ack2, ok := readUDP(t, alice, time.Second)
	if !ok || len(ack2) != ovrlRegAckLen || ack2[5] != ovrlTypeRegAck {
		t.Fatalf("idempotent retry REG_ACK failed: ok=%v len=%d", ok, len(ack2))
	}
	tok2 := binary.BigEndian.Uint64(ack2[6:14])
	if tok2 != tok1 {
		t.Fatalf("idempotent REG retry rotated token: got %x want %x", tok2, tok1)
	}

	// 3. Replaying captured REG from a different UDP socket MUST be silently dropped
	// and MUST NOT evict Alice's session!
	_, _ = attacker.Write(regPkt)
	if stolen, ok := readUDP(t, attacker, 150*time.Millisecond); ok {
		t.Fatalf("replayed REG from attacker succeeded! got %d bytes", len(stolen))
	}
	// Alice's session must still be alive (BIND_ACK works).
	_, _ = alice.Write(buildOVRLBind(tok1, ovrlBindKeepalive, 100))
	if back, ok := readUDP(t, alice, time.Second); !ok || back[5] != ovrlTypeBindAck {
		t.Fatalf("Alice session was disrupted by attacker replay")
	}

	// 4. Alice restarts legitimately with a NEW nonce; replaying the OLD nonce still fails.
	nonceA2 := [16]byte{1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4}
	_, _ = alice.Write(buildOVRLReg(100, nonceA2, makeTicket("Gilgamesh", nonceA2)))
	ack3, ok := readUDP(t, alice, time.Second)
	if !ok || len(ack3) != ovrlRegAckLen {
		t.Fatalf("fresh REG failed")
	}
	tok3 := binary.BigEndian.Uint64(ack3[6:14])
	if tok3 == tok1 {
		t.Fatalf("fresh nonce unexpectedly reused old token")
	}
	_, _ = attacker.Write(regPkt)
	if stolen, ok := readUDP(t, attacker, 150*time.Millisecond); ok {
		t.Fatalf("consumed old REG nonce was accepted after rotation! got %d bytes", len(stolen))
	}
}

func TestOVRLWorkerPoolDoesNotStallUDPLoop(t *testing.T) {
	gate := make(chan struct{})
	defer close(gate)
	verifier := func(ticket, nonce []byte) (string, bool) {
		if bytes.HasPrefix(ticket, []byte("SLOW:")) {
			<-gate
			return "", false
		}
		if bytes.HasPrefix(ticket, []byte("FAST:")) && len(ticket) > 5 {
			return string(ticket[5:]), true
		}
		return "", false
	}

	_, srvAddr := startOVRLTestServer(t, verifier)
	alice := dialOVRLUDP(t, srvAddr)
	bob := dialOVRLUDP(t, srvAddr)
	flood := dialOVRLUDP(t, srvAddr)

	nA := [16]byte{1, 2, 3, 4}
	nB := [16]byte{5, 6, 7, 8}
	_, _ = alice.Write(buildOVRLReg(50, nA, []byte("FAST:AlicePilot01")))
	ackA, ok := readUDP(t, alice, time.Second)
	if !ok {
		t.Fatal("Alice REG failed")
	}
	tokA := binary.BigEndian.Uint64(ackA[6:14])
	_, _ = bob.Write(buildOVRLReg(50, nB, []byte("FAST:BobPilot0002")))
	if _, ok := readUDP(t, bob, time.Second); !ok {
		t.Fatal("Bob REG failed")
	}

	// Saturate all REG workers with blocked slow verifications.
	for i := 0; i < ovrlRegWorkers+4; i++ {
		nSlow := [16]byte{byte(i + 1), 9, 9, 9}
		_, _ = flood.Write(buildOVRLReg(50, nSlow, []byte("SLOW:1234567890123456")))
	}
	time.Sleep(20 * time.Millisecond)

	// OVRL DATA on udpLoop must still relay promptly while REG workers are completely blocked!
	start := time.Now()
	_, _ = alice.Write(buildOVRLData(tokA, 50, "BobPilot0002", []byte("fast-relay-check")))
	got, ok := readUDP(t, bob, 250*time.Millisecond)
	if !ok || !bytes.Equal(got[30:], []byte("fast-relay-check")) {
		t.Fatalf("udpLoop stalled behind blocked REG workers (ok=%v elapsed=%v)", ok, time.Since(start))
	}
}

func TestSpoofedUDPDoesNotExhaustTCPAcceptOrHTTP(t *testing.T) {
	s := launch(t, DefaultConfig())
	// Inject 4096 inactive fake buckets into s.limits and s.httpLimits to test eviction (no fail-closed).
	s.mu.Lock()
	old := time.Now().Add(-10 * time.Second)
	for i := 0; i < 4096; i++ {
		var k [32]byte
		binary.BigEndian.PutUint32(k[:4], uint32(i+1))
		s.limits[k] = &bucket{at: old.Add(time.Duration(i) * time.Microsecond)}
	}
	s.mu.Unlock()

	// New legitimate TCP client must still connect (evicting oldest inactive bucket).
	p := dial(t, s, "FreshPilot")
	if p.id == 0 {
		t.Fatal("new TCP client blocked when limits table was at 4096")
	}

	// Same for httpLimits: filling 4096 entries must evict oldest, not 429 all real visitors.
	s.httpMu.Lock()
	for i := 0; i < 4096; i++ {
		var k [32]byte
		binary.BigEndian.PutUint32(k[:4], uint32(i+10000))
		s.httpLimits[k] = &bucket{at: old.Add(time.Duration(i) * time.Microsecond)}
	}
	s.httpMu.Unlock()
	freshKey := s.key(net.IPv4(203, 0, 113, 77))
	if !s.allowHTTP(freshKey) {
		t.Fatal("allowHTTP failed closed at 4096 entries instead of evicting oldest")
	}
}

func TestXRealIPIgnoredBehindXFFAndLoginFailureOnly(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TrustedProxyCIDRs = "127.0.0.1/32"
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Client behind Caddy sending spoofed rotating X-Real-IP while X-Forwarded-For holds true peer IP.
	req := httptest.NewRequest(http.MethodPost, "/api/rpcn/login", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header.Set("X-Real-IP", "198.51.100.99")
	req.Header.Set("X-Forwarded-For", "192.0.2.1, 203.0.113.55")
	got := s.clientIPForRateLimit(req)
	if got == nil || got.String() != "203.0.113.55" {
		t.Fatalf("clientIPForRateLimit = %v, want 203.0.113.55 (must ignore spoofed X-Real-IP when XFF present)", got)
	}

	// Fallback to X-Real-IP still works if X-Forwarded-For is absent.
	req2 := httptest.NewRequest(http.MethodPost, "/api/rpcn/login", nil)
	req2.RemoteAddr = "127.0.0.1:43210"
	req2.Header.Set("X-Real-IP", "198.51.100.77")
	got2 := s.clientIPForRateLimit(req2)
	if got2 == nil || got2.String() != "198.51.100.77" {
		t.Fatalf("X-Real-IP fallback = %v, want 198.51.100.77", got2)
	}

	// Failure-only login tracking: 12 failures do not lock out (threshold 15 > 12/min IP cap),
	// and clearUserFailures resets immediately on success.
	for i := 0; i < 12; i++ {
		s.rpcnWeb.recordUserFailure("Gilgamesh")
	}
	if s.rpcnWeb.isUserLocked("Gilgamesh") {
		t.Fatal("12 failures locked out callsign before 15-failure threshold")
	}
	for i := 0; i < 3; i++ {
		s.rpcnWeb.recordUserFailure("Gilgamesh")
	}
	if !s.rpcnWeb.isUserLocked("Gilgamesh") {
		t.Fatal("expected lockout at 15 failures")
	}
	s.rpcnWeb.clearUserFailures("Gilgamesh")
	if s.rpcnWeb.isUserLocked("Gilgamesh") {
		t.Fatal("clearUserFailures did not clear lockout")
	}
}

func TestOVRLRoomMembershipVerificationAndCrossIPRoam(t *testing.T) {
	// Mock loopback RPCN StatServer implementing Patch 0005 /room_member.
	roomSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rpcn_stats/room_member" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		rid := r.URL.Query().Get("room_id")
		npid := strings.ToLower(r.URL.Query().Get("npid"))
		comID := r.URL.Query().Get("com_id")
		allowed := rid == "100" && comID == ovrlDefaultComID && (npid == "gilgamesh" || npid == "enkidu")
		w.Header().Set("Content-Type", "application/json")
		if allowed {
			_, _ = w.Write([]byte(`{"member":true}`))
		} else {
			_, _ = w.Write([]byte(`{"member":false}`))
		}
	}))
	defer roomSrv.Close()

	verifier := func(ticket, nonce []byte) (string, bool) {
		if len(ticket) < 5+1+16 || !bytes.Equal(ticket[:4], []byte("TKT:")) {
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

	cfg := DefaultConfig()
	cfg.RPCNRelayVerifier = verifier
	cfg.RPCNPortalURL = roomSrv.URL + "/rpcn_stats/web"
	cfg.OVRLRequireRoomVerify = true
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ta := srv.Addr().(*net.TCPAddr)
	srvAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: ta.Port}

	alice := dialOVRLUDP(t, srvAddr)
	bob := dialOVRLUDP(t, srvAddr)
	intruder := dialOVRLUDP(t, srvAddr)

	nA := [16]byte{'O', 'V', 'R', 'L', '1', 1, 2, 3}
	nB := [16]byte{'O', 'V', 'R', 'L', '1', 4, 5, 6}
	nI := [16]byte{'O', 'V', 'R', 'L', '1', 7, 8, 9}

	// Authorized room 100 members register and bind cleanly.
	_, _ = alice.Write(buildOVRLReg(100, nA, makeTicket("Gilgamesh", nA)))
	ackA, ok := readUDP(t, alice, time.Second)
	if !ok || ackA[5] != ovrlTypeRegAck {
		t.Fatal("Gilgamesh REG failed")
	}
	tokA := binary.BigEndian.Uint64(ackA[6:14])

	_, _ = bob.Write(buildOVRLReg(0, nB, makeTicket("Enkidu", nB)))
	ackB, ok := readUDP(t, bob, time.Second)
	if !ok || ackB[5] != ovrlTypeRegAck {
		t.Fatal("Enkidu REG failed")
	}
	tokB := binary.BigEndian.Uint64(ackB[6:14])

	_, _ = bob.Write(buildOVRLBind(tokB, ovrlBindJoin, 100))
	if back, ok := readUDP(t, bob, time.Second); !ok || back[5] != ovrlTypeBindAck {
		t.Fatal("Enkidu authorized BIND(JOIN, 100) failed")
	}

	// Authorized Alice -> Bob relay succeeds.
	_, _ = alice.Write(buildOVRLData(tokA, 100, "Enkidu", []byte("verified-member-pkt")))
	if got, ok := readUDP(t, bob, time.Second); !ok || !bytes.Equal(got[30:], []byte("verified-member-pkt")) {
		t.Fatal("authorized member relay failed")
	}

	// Intruder registers with room=100 (should register token, NOT join room 100)
	// and explicitly tries BIND(JOIN, 100) (MUST be rejected!).
	_, _ = intruder.Write(buildOVRLReg(100, nI, makeTicket("Intruder", nI)))
	ackI, ok := readUDP(t, intruder, time.Second)
	if !ok || ackI[5] != ovrlTypeRegAck {
		t.Fatal("Intruder REG failed")
	}
	tokI := binary.BigEndian.Uint64(ackI[6:14])

	_, _ = intruder.Write(buildOVRLBind(tokI, ovrlBindJoin, 100))
	if back, ok := readUDP(t, intruder, 150*time.Millisecond); ok {
		t.Fatalf("unauthorized Intruder BIND(JOIN, 100) succeeded! got %dB", len(back))
	}
	// Intruder DATA to Enkidu in room 100 MUST be dropped!
	_, _ = intruder.Write(buildOVRLData(tokI, 100, "Enkidu", []byte("laundered-flood")))
	if stray, ok := readUDP(t, bob, 150*time.Millisecond); ok {
		t.Fatalf("unauthorized Intruder laundered DATA into room 100: %dB", len(stray))
	}

	// Roam guard on ovrlSession: same-IP port rebind allowed immediately, cross-IP always rejected
	// (client changing WAN IP must re-register with a fresh REG ticket).
	now := time.Now()
	ses := &ovrlSession{
		udp:      &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 3658},
		lastSeen: now,
	}
	if !ses.allowRoam(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 49999}, now) {
		t.Fatal("same-IP port rebind rejected")
	}
	if ses.allowRoam(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 3658}, now.Add(10*time.Second)) {
		t.Fatal("cross-IP bearer-token roam should be rejected even after idle")
	}
}

func TestPSNRRoomMessageBroadcastDropsSlowReceiverWithoutKick(t *testing.T) {
	s := launch(t, DefaultConfig())
	sender := dial(t, s, "Flooder")
	slow := dial(t, s, "SlowPeer")
	rid := create(sender, 4)
	join(slow, rid)

	// Simulate slow receiver with a full 128 KB send queue.
	s.mu.Lock()
	slowClient := s.users[slow.id]
	slowClient.queued.Store(128 << 10)
	s.mu.Unlock()

	var msg enc
	msg.n64(rid)
	msg.n16(0) // broadcast
	msg.blob(bytes.Repeat([]byte("A"), 1024))
	sender.call(RoomMessage, msg, OK)

	// Release simulated congestion and verify slow peer was NOT disconnected!
	s.mu.Lock()
	slowClient.queued.Store(0)
	s.mu.Unlock()
	slow.call(Heartbeat, nil, OK)

	// Exceed per-sender 256 KB/s broadcast byte budget -> sender gets ELimit.
	var bigMsg enc
	bigMsg.n64(rid)
	bigMsg.n16(0)
	bigMsg.blob(bytes.Repeat([]byte("B"), 64000))
	hitLimit := false
	for i := 0; i < 6; i++ {
		if err := writeAll(sender.c, frame(RoomMessage, uint32(100+i), bigMsg)); err != nil {
			t.Fatal(err)
		}
		for {
			typ, req, body := sender.read()
			if req != uint32(100+i) {
				continue
			}
			if typ == Error && u32(body) == ELimit {
				hitLimit = true
			}
			break
		}
		if hitLimit {
			break
		}
	}
	if !hitLimit {
		t.Fatal("expected ELimit when exceeding per-sender RoomMessage 256 KB/s budget")
	}
}

func TestOVRLLeaveGenLeaseExpiryAndNonceCapNoEvict(t *testing.T) {
	gate := make(chan struct{})
	roomSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rpcn_stats/room_member" {
			if r.URL.Query().Get("room_id") == "200" {
				<-gate // hold JOIN verify until LEAVE runs
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"member":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer roomSrv.Close()

	verifier := func(ticket, nonce []byte) (string, bool) {
		if len(ticket) < 22 || !bytes.Equal(ticket[:4], []byte("TKT:")) || !bytes.Equal(ticket[len(ticket)-16:], nonce) {
			return "", false
		}
		return string(ticket[4 : len(ticket)-17]), true
	}
	makeTicket := func(npid string, nonce [16]byte) []byte {
		return append([]byte("TKT:"+npid+":"), nonce[:]...)
	}

	cfg := DefaultConfig()
	cfg.RPCNRelayVerifier = verifier
	cfg.RPCNPortalURL = roomSrv.URL + "/rpcn_stats/web"
	cfg.OVRLRequireRoomVerify = true
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ta := srv.Addr().(*net.TCPAddr)
	srvAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: ta.Port}

	alice := dialOVRLUDP(t, srvAddr)
	bob := dialOVRLUDP(t, srvAddr)
	nA := [16]byte{'O', 'V', 'R', 'L', '1', 10, 11, 12}
	nB := [16]byte{'O', 'V', 'R', 'L', '1', 13, 14, 15}

	_, _ = alice.Write(buildOVRLReg(0, nA, makeTicket("GenAlice", nA)))
	ackA, ok := readUDP(t, alice, time.Second)
	if !ok || ackA[5] != ovrlTypeRegAck {
		t.Fatal("GenAlice REG failed")
	}
	tokA := binary.BigEndian.Uint64(ackA[6:14])

	_, _ = bob.Write(buildOVRLReg(0, nB, makeTicket("GenBob", nB)))
	ackB, ok := readUDP(t, bob, time.Second)
	if !ok || ackB[5] != ovrlTypeRegAck {
		t.Fatal("GenBob REG failed")
	}
	tokB := binary.BigEndian.Uint64(ackB[6:14])

	// 1. Async JOIN room 200 blocks on gate, then LEAVE room 200 arrives BEFORE JOIN finishes.
	_, _ = alice.Write(buildOVRLBind(tokA, ovrlBindJoin, 200))
	time.Sleep(50 * time.Millisecond)
	_, _ = alice.Write(buildOVRLBind(tokA, ovrlBindLeave, 200))
	if lack, ok := readUDP(t, alice, time.Second); !ok || lack[5] != ovrlTypeBindAck {
		t.Fatal("GenAlice LEAVE ACK missing")
	}
	// Release the blocked JOIN verify — stale generation MUST NOT resurrect room 200!
	close(gate)
	time.Sleep(100 * time.Millisecond)
	srv.ovrl.mu.Lock()
	sesA := srv.ovrl.sessions[tokA]
	_, resurrected := sesA.rooms[200]
	srv.ovrl.mu.Unlock()
	if resurrected {
		t.Fatal("stale async JOIN resurrected room 200 after LEAVE")
	}

	// 2. Expired room lease MUST block DATA forwarding until re-verified.
	_, _ = alice.Write(buildOVRLBind(tokA, ovrlBindJoin, 201))
	if _, ok := readUDP(t, alice, time.Second); !ok {
		t.Fatal("GenAlice JOIN 201 failed")
	}
	_, _ = bob.Write(buildOVRLBind(tokB, ovrlBindJoin, 201))
	if _, ok := readUDP(t, bob, time.Second); !ok {
		t.Fatal("GenBob JOIN 201 failed")
	}
	srv.ovrl.mu.Lock()
	sesA.rooms[201] = time.Now().Add(-(ovrlRoomLeaseTTL + time.Second))
	srv.ovrl.mu.Unlock()
	_, _ = alice.Write(buildOVRLData(tokA, 201, "GenBob", []byte("expired-lease-data")))
	if stray, ok := readUDP(t, bob, 150*time.Millisecond); ok {
		t.Fatalf("DATA forwarded on expired room lease (%dB)", len(stray))
	}

	// 3. usedRegNonces full of live nonces MUST NOT evict unexpired entries.
	live := time.Now().Add(3 * time.Minute)
	var pinnedDigest [32]byte
	pinnedDigest[0] = 0xAA
	srv.ovrl.mu.Lock()
	srv.ovrl.usedRegNonces[pinnedDigest] = live
	for i := 1; len(srv.ovrl.usedRegNonces) < ovrlUsedNonceMax; i++ {
		var d [32]byte
		binary.BigEndian.PutUint32(d[:4], uint32(i))
		srv.ovrl.usedRegNonces[d] = live
	}
	srv.ovrl.mu.Unlock()

	nNew := [16]byte{'O', 'V', 'R', 'L', '1', 99, 98, 97}
	extra := dialOVRLUDP(t, srvAddr)
	_, _ = extra.Write(buildOVRLReg(0, nNew, makeTicket("OverflowPilot", nNew)))
	if ack, ok := readUDP(t, extra, 150*time.Millisecond); ok {
		t.Fatalf("REG succeeded when usedRegNonces was full of live entries (%dB)", len(ack))
	}
	srv.ovrl.mu.Lock()
	_, stillPinned := srv.ovrl.usedRegNonces[pinnedDigest]
	srv.ovrl.mu.Unlock()
	if !stillPinned {
		t.Fatal("live entry in usedRegNonces was evicted before expiry!")
	}
}
