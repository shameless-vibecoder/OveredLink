// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConquestArbitrationAuthorizationAndIdempotency(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key, DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	// Setup two teams: Team 1 (LeaderA) and Team 2 (LeaderB), plus Solo (teamless).
	for _, id := range []string{"LeaderA", "LeaderB", "Solo"} {
		if st, _ := callRPCTest(t, srv, id, 1003, CreateUserInfo{}); st != 0 {
			t.Fatalf("CreateUserInfo(%s) status=%d", id, st)
		}
	}
	st, body := callRPCTest(t, srv, "LeaderA", 1006, CreateTeam{F3: []byte("TeamA"), F4: []byte("TMA")})
	if st != 0 {
		t.Fatalf("CreateTeam A status=%d", st)
	}
	var uA UserInfo
	_ = UnmarshalProto(body, &uA)

	st, body = callRPCTest(t, srv, "LeaderB", 1006, CreateTeam{F3: []byte("TeamB"), F4: []byte("TMB")})
	if st != 0 {
		t.Fatalf("CreateTeam B status=%d", st)
	}
	var uB UserInfo
	_ = UnmarshalProto(body, &uB)

	// Pick an NPC block in Area 1.
	st, body = callRPCTest(t, srv, "LeaderA", 1096, RequestGetAttackableNPCBlock{F1: uA.F1, F2: uA.F3, F3: 1, F4: 1})
	if st != 0 {
		t.Fatalf("1096 status=%d", st)
	}
	var npc AttackableNPCBlock
	_ = UnmarshalProto(body, &npc)

	// 1. Unprepared RPC 1086 / 1090 with F2=0 or fake key MUST fail and MUST NOT
	// capture blocks or allocate fake teamExtras entries.
	for _, rpcID := range []uint32{1086, 1090} {
		var req any
		res := RequestRegisterArbitrationBattleResult{
			F1: uA.F1, F2: 0, F3: 1, F4: npc.F3, F5: npc.F4, F7: npc.F6, F8: 999999, F10: 0xFFFFFFFF,
		}
		if rpcID == 1086 {
			req = res
		} else {
			req = RequestCalcArbitrateBattleResult{F1: res}
		}
		if st, _ := callRPCTest(t, srv, "LeaderA", rpcID, req); st == 0 {
			t.Fatalf("RPC %d succeeded without valid arbitration session", rpcID)
		}
		res.F2 = 123456789
		if rpcID == 1086 {
			req = res
		} else {
			req = RequestCalcArbitrateBattleResult{F1: res}
		}
		if st, _ := callRPCTest(t, srv, "LeaderA", rpcID, req); st == 0 {
			t.Fatalf("RPC %d succeeded with unknown arbitration key", rpcID)
		}
	}
	srv.mu.Lock()
	if _, leaked := srv.teamExtras[999999]; leaked {
		srv.mu.Unlock()
		t.Fatal("unbounded teamExtras entry created for nonexistent team ID 999999")
	}
	if srv.territories[npc.F6].OwnerTeamID != 0 {
		srv.mu.Unlock()
		t.Fatal("NPC block captured by forged result RPC")
	}
	srv.mu.Unlock()

	// 2. Preparing on behalf of another team MUST fail.
	if st, _ := callRPCTest(t, srv, "LeaderB", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uB.F1, F2: uA.F3, F3: 1, F4: true, F6: 13, F7: npc.F3, F8: npc.F4, F10: npc.F5, F11: npc.F6,
	}); st == 0 {
		t.Fatal("RPC 1083 allowed preparing arbitration on behalf of another team")
	}
	// Teamless player cannot prepare arbitration.
	if st, _ := callRPCTest(t, srv, "Solo", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: 3, F2: 0, F3: 1, F4: true, F6: 13, F7: npc.F3, F8: npc.F4, F10: npc.F5, F11: npc.F6,
	}); st == 0 {
		t.Fatal("RPC 1083 allowed teamless player to prepare arbitration")
	}

	// 3. LeaderA prepares arbitration properly; submitting before Start (1085) MUST fail.
	st, body = callRPCTest(t, srv, "LeaderA", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uA.F1, F2: uA.F3, F3: 1, F4: true, F6: 13, F7: npc.F3, F8: npc.F4, F10: npc.F5, F11: npc.F6,
	})
	if st != 0 {
		t.Fatalf("valid 1083 failed: %d", st)
	}
	var arbA ArbitrationBattleSessionKey
	_ = UnmarshalProto(body, &arbA)

	if st, _ := callRPCTest(t, srv, "LeaderA", 1086, RequestRegisterArbitrationBattleResult{
		F1: uA.F1, F2: arbA.F1, F3: uA.F3, F4: 0, F5: 1, F6: 2, F7: 13, F8: npc.F3, F9: npc.F4, F10: npc.F5, F11: npc.F6,
	}); st == 0 {
		t.Fatal("RPC 1086 succeeded before arbitration battle was started (1085)")
	}

	// Foreign pilot LeaderB cannot start, cancel, or submit LeaderA's arbitration!
	if st, _ := callRPCTest(t, srv, "LeaderB", 1085, RequestArbitrationBattleStart{F1: uB.F1, F2: arbA.F1}); st == 0 {
		t.Fatal("foreign pilot started LeaderA's arbitration")
	}
	_, _ = callRPCTest(t, srv, "LeaderB", 1084, RequestCancelArbitrationBattlePrepare{F1: uB.F1, F3: arbA.F1})
	srv.mu.Lock()
	if srv.arbitrations[arbA.F1] == nil {
		srv.mu.Unlock()
		t.Fatal("foreign pilot cancelled LeaderA's arbitration")
	}
	srv.mu.Unlock()

	// LeaderA starts and captures the NPC block cleanly.
	if st, _ := callRPCTest(t, srv, "LeaderA", 1085, RequestArbitrationBattleStart{F1: uA.F1, F2: arbA.F1}); st != 0 {
		t.Fatalf("1085 failed: %d", st)
	}
	if st, _ := callRPCTest(t, srv, "LeaderB", 1086, RequestRegisterArbitrationBattleResult{
		F1: uB.F1, F2: arbA.F1, F3: uB.F3, F4: 0, F5: 1, F6: 2, F7: 13, F8: npc.F3, F9: npc.F4, F10: npc.F5, F11: npc.F6,
	}); st == 0 {
		t.Fatal("foreign pilot consumed LeaderA's arbitration")
	}
	if st, _ := callRPCTest(t, srv, "LeaderA", 1090, RequestCalcArbitrateBattleResult{
		F1: RequestRegisterArbitrationBattleResult{
			F1: uA.F1, F2: arbA.F1, F3: uA.F3, F4: 0, F5: 1, F6: 2, F7: 13, F8: npc.F3, F9: npc.F4, F10: npc.F5, F11: npc.F6,
		},
	}); st != 0 {
		t.Fatalf("valid 1090 failed: %d", st)
	}

	// 4. Now LeaderB attacks TeamA's player-owned block (Durability=1000) and sends arbitrary F10=0xFFFFFFFF.
	// Damage is server-authoritative (attackerWinDamage=500), so one battle cannot instant-capture,
	// AND calling 1086 right after 1090 with the same arbKey MUST be idempotent (no double damage).
	st, body = callRPCTest(t, srv, "LeaderB", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: uB.F1, F2: uB.F3, F3: 1, F4: true, F6: 13, F7: npc.F3, F8: npc.F4, F10: npc.F5, F11: npc.F6,
	})
	if st != 0 {
		t.Fatalf("LeaderB 1083 failed: %d", st)
	}
	var arbB ArbitrationBattleSessionKey
	_ = UnmarshalProto(body, &arbB)
	if st, _ := callRPCTest(t, srv, "LeaderB", 1085, RequestArbitrationBattleStart{F1: uB.F1, F2: arbB.F1}); st != 0 {
		t.Fatalf("LeaderB 1085 failed: %d", st)
	}
	resB := RequestRegisterArbitrationBattleResult{
		F1: uB.F1, F2: arbB.F1, F3: uB.F3, F4: uA.F3, F5: 1, F6: 2, F7: 13, F8: npc.F3, F9: npc.F4, F10: 0xFFFFFFFF, F11: npc.F6,
	}
	if st, _ := callRPCTest(t, srv, "LeaderB", 1090, RequestCalcArbitrateBattleResult{F1: resB}); st != 0 {
		t.Fatalf("LeaderB 1090 failed: %d", st)
	}
	// Idempotent replay via 1086 with same key succeeds without double-damaging!
	if st, _ := callRPCTest(t, srv, "LeaderB", 1086, resB); st != 0 {
		t.Fatalf("LeaderB idempotent 1086 failed: %d", st)
	}
	srv.mu.Lock()
	blk := srv.territories[npc.F6]
	if blk.OwnerTeamID != uA.F3 || blk.Durability != defaultBlockDurability-attackerWinDamage {
		srv.mu.Unlock()
		t.Fatalf("damage clamp/idempotency broken: owner=%d durability=%d (want owner=%d dur=%d)",
			blk.OwnerTeamID, blk.Durability, uA.F3, defaultBlockDurability-attackerWinDamage)
	}
	srv.mu.Unlock()

	// 5. RPC 1089 caps unbounded participant list to maxSessionParticipants.
	huge := make([]BattleNormalInfoPerPlayer, 50)
	for i := range huge {
		huge[i] = BattleNormalInfoPerPlayer{F1: uint32(i + 1)}
	}
	st, body = callRPCTest(t, srv, "LeaderA", 1089, RegisterBattleNormalResult{
		F1: uA.F1, F2: BattleNormalInfo{F1: 1, F2: 1, F10: huge},
	})
	if st != 0 {
		t.Fatalf("1089 status=%d", st)
	}
	var normRes BattleNormalResult
	_ = UnmarshalProto(body, &normRes)
	if len(normRes.F1) > maxSessionParticipants {
		t.Fatalf("1089 returned %d entries, exceeded cap %d", len(normRes.F1), maxSessionParticipants)
	}
}

func TestTeamJoinModeEnforcementAndPBKDF2Throttle(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key, DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"LeadApp", "LeadClosed", "LeadAuto", "Joiner", "Mover"} {
		if st, _ := callRPCTest(t, srv, id, 1003, CreateUserInfo{}); st != 0 {
			t.Fatalf("CreateUserInfo(%s) status=%d", id, st)
		}
	}

	// Team 1: Approval-only (F7=1), no password
	st, body := callRPCTest(t, srv, "LeadApp", 1006, CreateTeam{F3: []byte("ApprovalOnly"), F4: []byte("APP"), F7: teamJoinApproval})
	if st != 0 {
		t.Fatalf("CreateTeam approval failed: %d", st)
	}
	var uApp UserInfo
	_ = UnmarshalProto(body, &uApp)

	// Team 2: Closed / Invite-only (F7=0)
	st, body = callRPCTest(t, srv, "LeadClosed", 1006, CreateTeam{F3: []byte("ClosedTeam"), F4: []byte("CLS"), F7: teamJoinClosed})
	if st != 0 {
		t.Fatalf("CreateTeam closed failed: %d", st)
	}
	var uClosed UserInfo
	_ = UnmarshalProto(body, &uClosed)

	// Team 3: Free/Auto-join (F7=2)
	st, body = callRPCTest(t, srv, "LeadAuto", 1006, CreateTeam{F3: []byte("AutoTeam"), F4: []byte("AUT"), F7: teamJoinAuto})
	if st != 0 {
		t.Fatalf("CreateTeam auto failed: %d", st)
	}
	var uAuto UserInfo
	_ = UnmarshalProto(body, &uAuto)

	// Joiner joins AutoTeam (3) via 1040 -> succeeds.
	if st, _ := callRPCTest(t, srv, "Mover", 1040, RequestJoinTeamForAutoType{F2: uAuto.F3}); st != 0 {
		t.Fatalf("auto-join to auto team failed: %d", st)
	}

	// Direct auto-join (1040), password-join with empty password (1039), and team-move (1015)
	// MUST ALL BE REJECTED against Approval-only (1) and Closed (2) teams!
	for _, tid := range []uint32{uApp.F3, uClosed.F3} {
		if st, _ := callRPCTest(t, srv, "Joiner", 1040, RequestJoinTeamForAutoType{F2: tid}); st == 0 {
			t.Fatalf("1040 bypassed join mode on team %d", tid)
		}
		if st, _ := callRPCTest(t, srv, "Joiner", 1039, RequestJoinTeamForPasswordType{F2: tid, F3: []byte{}}); st == 0 {
			t.Fatalf("1039 empty password bypassed join mode on team %d", tid)
		}
		if st, _ := callRPCTest(t, srv, "Mover", 1015, RequestMoveTeam{F2: tid}); st == 0 {
			t.Fatalf("1015 move bypassed join mode on team %d", tid)
		}
	}
	// Approval request (1014) is rejected on Closed (0), accepted on Approval-only (1).
	if st, _ := callRPCTest(t, srv, "Joiner", 1014, RequestJoinTeam{F2: uClosed.F3}); st == 0 {
		t.Fatal("1014 allowed join request on closed team")
	}
	if st, _ := callRPCTest(t, srv, "Joiner", 1014, RequestJoinTeam{F2: uApp.F3}); st != 0 {
		t.Fatalf("1014 failed on approval team: %d", st)
	}

	// PBKDF2 password-set rate limit on RPC 1041 caps repeated leader rehashes.
	hitLimit := false
	for i := 0; i < teamPwOpMaxPerMin+3; i++ {
		st, _ := callRPCTest(t, srv, "LeadApp", 1041, ModifyLeaderChangableTeamInfo{
			F1: uApp.F3, F6: teamJoinPassword, F7: []byte("pw-rotate"),
		})
		if st != 0 {
			hitLimit = true
			break
		}
	}
	if !hitLimit {
		t.Fatal("expected PBKDF2 rate limit on repeated RPC 1041 password changes")
	}
}

func TestWorldSessionIdentityCapUDPSpoofResilienceAndAsyncPersist(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}

	// 1. Per-identity session cap (maxSessionsPerIdentity = 2) evicts oldest session.
	for i := 0; i < 4; i++ {
		if _, err := srv.registerSession(make([]byte, 16), "RepeatPilot", "198.51.100."+string(rune('1'+i))); err != nil {
			t.Fatalf("registerSession %d: %v", i, err)
		}
	}
	srv.mu.Lock()
	if len(srv.sessions) != maxSessionsPerIdentity {
		srv.mu.Unlock()
		t.Fatalf("expected %d sessions for RepeatPilot, got %d", maxSessionsPerIdentity, len(srv.sessions))
	}
	srv.mu.Unlock()

	// 2. Real pilot logs in via Gate + Game UDP while unknown-session UDP flood hits Game port.
	sess := gateLogin(t, srv, nil, syntheticTicket("ValidPilot"))
	g := newGameClient(t, srv, sess, "ValidPilot", 100)
	g.connect()

	// Blast 600 bogus unknown-session-ID datagrams at the Game UDP port.
	floodConn, err := net.DialUDP("udp4", nil, srv.GameAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer floodConn.Close()
	junk := make([]byte, 64)
	for i := 0; i < 600; i++ {
		junk[0] = byte(i)
		junk[1] = byte(i >> 8)
		_, _ = floodConn.Write(junk)
	}

	// Legitimate pilot RPC must STILL work with zero lockout.
	var ping ServerPing
	decodeOK(t, 1103, g.call(0, 1103, ServerPing{F1: 0x12345678}), &ping)
	if ping.F1 != 0x12345678 {
		t.Fatalf("ping after unknown-UDP flood = %#x", ping.F1)
	}

	// 3. Upload ACData blob asynchronously (RPC 1075), close server cleanly, verify durability on reload.
	acBytes := bytes.Repeat([]byte("ACV-BUILD-"), 200)
	var createdUser UserInfo
	decodeOK(t, 1003, g.call(0, 1003, CreateUserInfo{}), &createdUser)
	decodeOK(t, 1075, g.call(0, 1075, RequestRegisterACData{F2: acBytes}), nil)

	if err := srv.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	srv2, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatalf("reload after async Close: %v", err)
	}
	p2 := srv2.lookupPlayer("ValidPilot")
	if p2 == nil || !bytes.Equal(p2.acData, acBytes) {
		t.Fatalf("async ACData blob lost after Close+reload (len=%d)", len(p2.acData))
	}
}

func TestWorldPersistRetryRecoversAfterTransientError(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PrivateKey:             key,
		DataDir:                dir,
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Make dir read-only temporarily to force flush failure.
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	callRPCTest(t, srv, "RetryPilot", 1003, CreateUserInfo{})

	// Wait for initial coalesce window (500ms) to hit write error.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.StatusSnapshot().PersistDegraded {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !srv.StatusSnapshot().PersistDegraded {
		_ = os.Chmod(dir, 0700)
		t.Fatal("expected PersistDegraded=true after read-only dir write failure")
	}

	// Restore dir permissions -> retry timer (1s) must autonomously flush without new mutations!
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !srv.StatusSnapshot().PersistDegraded {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if srv.StatusSnapshot().PersistDegraded {
		t.Fatal("expected persistLoop backoff retry to clear PersistDegraded autonomously")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Fatalf("state.json missing after retry recovery: %v", err)
	}
}

func TestTicketDomainSeparationAndFreshnessWindow(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	tpub, err := ParseTicketPublicKey(pubPEM)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	gateVerify, err := NewRPCNTicketVerifier(tpub, TicketVerifierOptions{
		ExpectedServiceID:  DefaultACVServiceID,
		RejectCookiePrefix: []byte(OVRLTicketCookiePrefix),
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ovrlVerify, err := NewRPCNTicketVerifier(tpub, TicketVerifierOptions{
		ExpectedServiceID:   DefaultACVServiceID,
		RequireCookiePrefix: []byte(OVRLTicketCookiePrefix),
		MaxIssuedAge:        5 * time.Minute,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	signTicket := func(npid string, issued, expire time.Time, cookie []byte) []byte {
		body := buildRPCNTicketBody(42, npid, DefaultACVServiceID, issued, expire, cookie)
		digest := sha256.Sum256(body)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return wrapRPCNTicket(body, []byte("RPCN"), sig)
	}

	gateKey := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01}
	ovrlNonce := append([]byte(OVRLTicketCookiePrefix), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11)

	gateTkt := signTicket("Gilgamesh", now.Add(-10*time.Second), now.Add(time.Hour), gateKey)
	ovrlTkt := signTicket("Gilgamesh", now.Add(-10*time.Second), now.Add(time.Hour), ovrlNonce)
	staleOvrlTkt := signTicket("Gilgamesh", now.Add(-6*time.Minute), now.Add(12*time.Hour), ovrlNonce)

	// 1. Gate ticket accepted by Gate, REJECTED by OVRL.
	if id, ok := gateVerify(gateTkt, gateKey); !ok || id != "Gilgamesh" {
		t.Fatalf("gateVerify rejected valid Gate ticket: id=%q ok=%v", id, ok)
	}
	if _, ok := ovrlVerify(gateTkt, gateKey); ok {
		t.Fatal("ovrlVerify accepted a World Gate ticket (missing OVRL1 domain prefix)!")
	}

	// 2. OVRL ticket accepted by OVRL, REJECTED by Gate.
	if id, ok := ovrlVerify(ovrlTkt, ovrlNonce); !ok || id != "Gilgamesh" {
		t.Fatalf("ovrlVerify rejected valid OVRL1 ticket: id=%q ok=%v", id, ok)
	}
	if _, ok := gateVerify(ovrlTkt, ovrlNonce); ok {
		t.Fatal("gateVerify accepted an OVRL1 ticket (domain separation violated)!")
	}

	// 3. Stale OVRL ticket (>5m old even though expireAt is +12h) rejected by OVRL freshness window.
	if _, ok := ovrlVerify(staleOvrlTkt, ovrlNonce); ok {
		t.Fatal("ovrlVerify accepted stale 6-minute-old ticket beyond 5-minute MaxIssuedAge")
	}
}

func TestWorldUDPCrossIPRoamStrictSequencingAndQuotaIsolation(t *testing.T) {
	s := startWorld(t)
	sess := gateLogin(t, s, nil, syntheticTicket("RoamPilot"))
	g := newGameClient(t, s, sess, "RoamPilot", 100)
	g.connect()
	decodeOK(t, 902, g.call(1, 902, WaitForUserLogin{F1: []byte("RoamPilot"), F2: 1}), nil)

	// 1. Same-peer verbatim retransmit (duplicate CWC nonce) still gets an idempotent ACK
	// so retail clients that retransmit identical ciphertext on packet loss do not stall.
	hb1 := g.seal(sess.id, 0, nil, FSDPPacket{Seq: g.peer.seq, Ack: g.peer.ack, Type: Heartbeat, Window: 255})
	g.write(g.conn, hb1)
	if p, _ := g.await(ACK); p.Ack != g.peer.seq {
		t.Fatalf("first heartbeat ack=%d want=%d", p.Ack, g.peer.seq)
	}
	g.write(g.conn, hb1)
	if p, _ := g.await(ACK); p.Ack != g.peer.seq {
		t.Fatalf("verbatim retransmit heartbeat ack=%d want=%d", p.Ack, g.peer.seq)
	}

	// 2. Spoofed invalid ciphertext carrying victim's plaintext session ID MUST NOT burn
	// the victim's authenticated 200 pps UDP quota.
	spoofPeer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 55555}
	badCWC := append([]byte(nil), hb1...)
	badCWC[len(badCWC)-1] ^= 0xFF
	s.mu.Lock()
	for i := 0; i < maxUDPPacketsPerSecSess+50; i++ {
		s.handleDatagram(badCWC, spoofPeer)
	}
	s.mu.Unlock()
	var pingAfterSpoof ServerPing
	decodeOK(t, 1103, g.call(0, 1103, ServerPing{F1: 0x0badc0de}), &pingAfterSpoof)
	if pingAfterSpoof.F1 != 0x0badc0de {
		t.Fatalf("victim UDP quota was exhausted by spoofed bad CWC packets")
	}

	// 3. Cross-IP roam: Heartbeats and ACKs can NEVER migrate ss.peer even after 3s idle;
	// ONLY a strictly advancing sequenced Data/DataACK packet (fresh nonce + >=3s idle) migrates!
	origPeer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 41000}
	newPeer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 52000}

	s.mu.Lock()
	ss := s.sessions[sess.id]
	ss.peer = cloneUDPAddrWorld(origPeer)
	idleAt := time.Now().Add(-5 * time.Second)
	ss.lastSeen = idleAt
	ss.badCWCWindowStart = idleAt
	s.mu.Unlock()

	// 3a. Cross-IP Heartbeat and ACK MUST NOT migrate ss.peer or refresh ss.lastSeen.
	hbCross := g.seal(sess.id, 0, nil, FSDPPacket{Seq: g.peer.seq, Ack: g.peer.ack, Type: Heartbeat, Window: 255})
	ackCross := g.seal(sess.id, 0, nil, FSDPPacket{Seq: g.peer.seq, Ack: g.peer.ack, Type: ACK, Window: 255})
	s.mu.Lock()
	s.handleDatagram(hbCross, newPeer)
	s.handleDatagram(ackCross, newPeer)
	if !sameUDPAddr(ss.peer, origPeer) || !ss.lastSeen.Equal(idleAt) {
		s.mu.Unlock()
		t.Fatal("cross-IP Heartbeat/ACK migrated ss.peer or refreshed ss.lastSeen")
	}

	// 3b. Cross-IP Data packet with OLD sequence (d==0) MUST NOT migrate.
	oldData := g.seal(sess.id, 0, nil, FSDPPacket{Seq: g.peer.seq, Ack: g.peer.ack, Type: DataACK, Window: 255, Payload: []byte{1, 2, 3}})
	s.handleDatagram(oldData, newPeer)
	if !sameUDPAddr(ss.peer, origPeer) {
		s.mu.Unlock()
		t.Fatal("cross-IP stale-sequence Data packet migrated ss.peer")
	}

	// 3c. Cross-IP strictly advancing sequenced RPC Data packet (fresh nonce + >=3s idle) migrates cleanly!
	reqBody, _ := MarshalProto(ServerPing{F1: 0x55aa55aa})
	pkts := g.peer.request(t, RPC{ID: 1103, Correlation: 99, Body: reqBody})
	if len(pkts) != 1 {
		s.mu.Unlock()
		t.Fatalf("expected 1 packet for ServerPing, got %d", len(pkts))
	}
	advDatagram := g.seal(sess.id, 0, nil, pkts[0])
	s.handleDatagram(advDatagram, newPeer)
	if !sameUDPAddr(ss.peer, newPeer) {
		s.mu.Unlock()
		t.Fatalf("expected ss.peer to migrate to %v on advancing sequenced RPC, got %v", newPeer, ss.peer)
	}
	s.mu.Unlock()
}

func TestConquestLongBattleLockRefreshAndMinDuration(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PrivateKey:             key,
		DataDir:                t.TempDir(),
		MinArbitrationDuration: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := callRPCTest(t, srv, "LongPilot", 1003, CreateUserInfo{}); st != 0 {
		t.Fatalf("1003 status=%d", st)
	}
	st, body := callRPCTest(t, srv, "LongPilot", 1006, CreateTeam{F3: []byte("LongTeam"), F4: []byte("LNG")})
	if st != 0 {
		t.Fatalf("1006 status=%d", st)
	}
	var u UserInfo
	_ = UnmarshalProto(body, &u)

	st, body = callRPCTest(t, srv, "LongPilot", 1096, RequestGetAttackableNPCBlock{F1: u.F1, F2: u.F3, F3: 1, F4: 1})
	if st != 0 {
		t.Fatalf("1096 status=%d", st)
	}
	var npc AttackableNPCBlock
	_ = UnmarshalProto(body, &npc)

	st, body = callRPCTest(t, srv, "LongPilot", 1083, RequestRegisterArbitrationBattlePrepare{
		F1: u.F1, F2: u.F3, F3: 1, F4: true, F6: 13, F7: npc.F3, F8: npc.F4, F10: npc.F5, F11: npc.F6,
	})
	if st != 0 {
		t.Fatalf("1083 status=%d", st)
	}
	var arb ArbitrationBattleSessionKey
	_ = UnmarshalProto(body, &arb)

	// Start (1085) must extend block lock expiry to cover the full 30m arbitration window.
	if st, _ := callRPCTest(t, srv, "LongPilot", 1085, RequestArbitrationBattleStart{F1: u.F1, F2: arb.F1}); st != 0 {
		t.Fatalf("1085 status=%d", st)
	}
	srv.mu.Lock()
	a := srv.arbitrations[arb.F1]
	b := srv.territories[npc.F6]
	if a == nil || b == nil || b.LockExpiresUnix < a.expiresAt.Unix() {
		srv.mu.Unlock()
		t.Fatalf("1085 did not extend block lock expiry to cover arbitration window")
	}
	srv.mu.Unlock()

	// Immediate result submission (< MinArbitrationDuration) MUST be rejected.
	if st, _ := callRPCTest(t, srv, "LongPilot", 1086, RequestRegisterArbitrationBattleResult{
		F1: u.F1, F2: arb.F1, F3: u.F3, F4: 0, F5: 1, F6: 2, F7: 13, F8: npc.F3, F9: npc.F4, F10: npc.F5, F11: npc.F6,
	}); st == 0 {
		t.Fatal("RPC 1086 succeeded before MinArbitrationDuration elapsed")
	}

	// Simulate battle lasting >15m where lock was already swept (LockedByTeamID == 0),
	// and startedAt is past MinArbitrationDuration: result MUST still apply cleanly!
	srv.mu.Lock()
	a.startedAt = time.Now().Add(-10 * time.Second)
	b.LockedByTeamID = 0
	b.LockExpiresUnix = 0
	srv.mu.Unlock()
	if st, _ := callRPCTest(t, srv, "LongPilot", 1086, RequestRegisterArbitrationBattleResult{
		F1: u.F1, F2: arb.F1, F3: u.F3, F4: 0, F5: 1, F6: 2, F7: 13, F8: npc.F3, F9: npc.F4, F10: npc.F5, F11: npc.F6,
	}); st != 0 {
		t.Fatalf("valid post-min-duration 1086 failed: %d", st)
	}
}

func TestStoreInflightBlobOverlayAndFailedBlobBlocksStateCommit(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{PrivateKey: key, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}

	// Write a land blob on disk, then simulate an in-flight delete during persistLoop flush.
	if err := srv.store.saveBlob("land", 42, []byte("old-land")); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.inflightBlobs[blobKey{subdir: "land", id: 42, is64: false}] = blobWriteOp{del: true, gen: 1}
	data, found, deleted := srv.lookupOverlayBlobLocked("land", 42, false)
	delete(srv.inflightBlobs, blobKey{subdir: "land", id: 42, is64: false})
	srv.mu.Unlock()
	if !found || !deleted || data != nil {
		t.Fatalf("inflight delete overlay failed: found=%v deleted=%v len=%d", found, deleted, len(data))
	}

	// Remove initial state.json created by New(), then queue a blob write + dirty state
	// with acdata/ read-only while dir stays writable:
	// flushAllPending MUST fail AND MUST NOT commit state.json ahead of the failed blob!
	statePath := filepath.Join(dir, "state.json")
	_ = os.Remove(statePath)
	acDir := filepath.Join(dir, "acdata")
	if err := os.Chmod(acDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(acDir, 0700)

	srv.mu.Lock()
	srv.blobGen++
	srv.pendingBlobs[blobKey{subdir: "acdata", id: 99, is64: false}] = blobWriteOp{data: []byte("new-ac-blob"), gen: srv.blobGen}
	srv.persistDirty = true
	srv.mu.Unlock()

	if err := srv.flushAllPending(); err == nil {
		t.Fatal("expected flushAllPending error when acdata/ is read-only")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state.json was committed ahead of failed blob write (stat err=%v)", err)
	}
}
