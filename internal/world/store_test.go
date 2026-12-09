// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWorldPersistenceAndSchedule(t *testing.T) {
	dir := t.TempDir()
	key := rsaKey(t)

	// Start server 1 with persistence enabled.
	s1, err := New(Config{
		GateAddr:            "127.0.0.1:0",
		GameAddr:            "127.0.0.1:0",
		AdvertiseIPv4:       "127.0.0.1",
		PrivateKey:          key,
		DataDir:             dir,
		SeasonDays:          14,
		BossRotateHours:     48,
		AllBossesWeekend:    true,
		PublishBossMissions: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Start(); err != nil {
		t.Fatal(err)
	}

	sess := gateLogin(t, s1, nil, syntheticTicket(pilot))
	g := newGameClient(t, s1, sess, pilot, 100)
	g.connect()
	decodeOK(t, 902, g.call(1, 902, WaitForUserLogin{F1: []byte(pilot), F2: 1}), nil)

	var user UserInfo
	decodeOK(t, 1073, g.call(0, 1073, RequestRegisterPlayer{F2: []byte("Raven"), F3: []byte("GLHF")}), &user)
	var money SyncMoneyResult
	decodeOK(t, 1145, g.call(0, 1145, RequestSyncMoney{F4: 777000}), &money)
	decodeOK(t, 1006, g.call(0, 1006, CreateTeam{F3: []byte("Overed Squad"), F4: []byte("OV")}), &user)

	acBlob := bytes.Repeat([]byte("ACV5"), 6500) // 26 KB
	decodeOK(t, 1075, g.call(0, 1075, RequestRegisterACData{F1: user.F1, F2: acBlob}), nil)

	var bosses AvailableBossMissionList
	decodeOK(t, 1131, g.call(0, 1131, RequestGetAvailableBossMissionList{F2: 1}), &bosses)
	if len(bosses.F1) == 0 {
		t.Fatal("expected active boss missions when PublishBossMissions=true")
	}

	st1 := s1.StatusSnapshot()
	if !st1.Enabled || st1.RegisteredPilots != 1 || st1.Teams != 1 || st1.WorldEpoch == "" || st1.Season.Number != 1 {
		t.Fatalf("unexpected status snapshot: %+v", st1)
	}
	card := s1.LookupPilotCard("synth_pilot-01")
	if !card.Found || card.TeamName != "Overed Squad" || card.TeamTag != "OV" || !card.Online {
		t.Fatalf("unexpected pilot card: %+v", card)
	}

	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	// Start server 2 pointing at the same DataDir; verify full state survived restart.
	s2, err := New(Config{
		GateAddr:      "127.0.0.1:0",
		GameAddr:      "127.0.0.1:0",
		AdvertiseIPv4: "127.0.0.1",
		PrivateKey:    key,
		DataDir:       dir,
		SeasonDays:    14,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })

	st2 := s2.StatusSnapshot()
	if st2.WorldEpoch != st1.WorldEpoch || st2.RegisteredPilots != 1 || st2.Teams != 1 {
		t.Fatalf("state did not persist across restart: before=%+v after=%+v", st1, st2)
	}

	sess2 := gateLogin(t, s2, nil, syntheticTicket(pilot))
	g2 := newGameClient(t, s2, sess2, pilot, 200)
	g2.connect()
	decodeOK(t, 902, g2.call(1, 902, WaitForUserLogin{F1: []byte(pilot), F2: 1}), nil)

	var restoredUser UserInfo
	decodeOK(t, 1001, g2.call(0, 1001, GetUserInfo{}), &restoredUser)
	if restoredUser.F1 != user.F1 || restoredUser.F3 != 1 || string(restoredUser.F4) != "Raven" {
		t.Fatalf("restored user mismatch: %+v", restoredUser)
	}
	var restoredAC ACData
	decodeOK(t, 1074, g2.call(0, 1074, RequestGetACData{F1: restoredUser.F1}), &restoredAC)
	if !bytes.Equal(restoredAC.F1, acBlob) {
		t.Fatalf("restored ACData len=%d, want %d", len(restoredAC.F1), len(acBlob))
	}

	// Season rotation: move season window into the past and confirm HallOfFame records Season 1.
	s2.mu.Lock()
	s2.season.StartUnix = time.Now().UTC().Add(-48 * time.Hour).Unix()
	s2.season.EndUnix = time.Now().UTC().Add(-time.Hour).Unix()
	s2.mu.Unlock()
	stRotated := s2.StatusSnapshot()
	if stRotated.Season.Number != 2 || len(stRotated.HallOfFame) != 1 || stRotated.HallOfFame[0].TopTeam != "Overed Squad" {
		t.Fatalf("season rotation failed: %+v", stRotated)
	}
}

func TestWorldCorruptStateFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{not valid json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{
		GateAddr:      "127.0.0.1:0",
		GameAddr:      "127.0.0.1:0",
		AdvertiseIPv4: "127.0.0.1",
		PrivateKey:    rsaKey(t),
		DataDir:       dir,
	}); err == nil {
		t.Fatal("expected corrupt state.json to fail closed instead of wiping data")
	}
}

func TestWorldTicketVerifier(t *testing.T) {
	s, err := New(Config{
		GateAddr:      "127.0.0.1:0",
		GameAddr:      "127.0.0.1:0",
		AdvertiseIPv4: "127.0.0.1",
		PrivateKey:    rsaKey(t),
		TicketVerifier: func(ticket []byte) (string, bool) {
			if bytes.Equal(ticket, []byte("signed-ok-token")) {
				return "VerifiedPilot", true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// Verified ticket succeeds and binds the returned identity.
	sess := gateLogin(t, s, nil, []byte("signed-ok-token"))
	g := newGameClient(t, s, sess, "VerifiedPilot", 10)
	g.connect()
	decodeOK(t, 902, g.call(1, 902, WaitForUserLogin{F1: []byte("VerifiedPilot")}), nil)

	// Forged ticket is rejected by Gate cmd 3.
	c := dialGate(t, s)
	status, _ := (GetServiceStatus{F1: 1}).MarshalBinary()
	_ = gateCall(t, c, 2, oaep(t, s, status))
	_ = gateCall(t, c, 1, oaep(t, s, make([]byte, 16)))
	if err := WriteGateRecord(c, GateRecord{Command: 3, Body: []byte("forged-token")}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadGateRecord(c); err == nil {
		t.Fatal("Gate accepted forged ticket despite TicketVerifier")
	}
}

func TestWorldRefusesPublicBindWithoutTicketVerifier(t *testing.T) {
	if _, err := New(Config{
		GateAddr:      "0.0.0.0:50017",
		GameAddr:      "0.0.0.0:50018",
		AdvertiseIPv4: "203.0.113.10",
		PrivateKey:    rsaKey(t),
	}); err == nil {
		t.Fatal("expected public bind without TicketVerifier or AllowUnverifiedTickets to fail closed")
	}

	// Explicit AllowUnverifiedTickets allows LAN/dev binding.
	s, err := New(Config{
		GateAddr:               "0.0.0.0:0",
		GameAddr:               "0.0.0.0:0",
		AdvertiseIPv4:          "192.168.1.10",
		PrivateKey:             rsaKey(t),
		AllowUnverifiedTickets: true,
		SeasonDays:             999999999,
		BossRotateHours:        999999999,
	})
	if err != nil {
		t.Fatalf("unexpected error with AllowUnverifiedTickets and extreme schedule values: %v", err)
	}
	st := s.StatusSnapshot()
	if st.Season.EndUnix <= st.Season.StartUnix || len(st.ActiveBosses) == 0 {
		t.Fatalf("expected clamped valid season/bosses: %+v", st)
	}
}

func TestWorldDuplicatePlayerIDStateFailsClosed(t *testing.T) {
	dir := t.TempDir()
	bad := `{"version":1,"world_epoch":"abc","next_player":1,"next_team":0,"season":{"number":1,"name":"S1","start_unix":100,"end_unix":200},"players":{"a":{"info":{"F1":2}},"b":{"info":{"F1":2}}},"teams":{}}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{
		GateAddr:      "127.0.0.1:0",
		GameAddr:      "127.0.0.1:0",
		AdvertiseIPv4: "127.0.0.1",
		PrivateKey:    rsaKey(t),
		DataDir:       dir,
	}); err == nil {
		t.Fatal("expected duplicate player IDs / inconsistent next_player to fail closed")
	}
}

func TestQuiesceStoreFlushesAndSerializesWithFlushers(t *testing.T) {
	srv, err := New(Config{
		GateAddr:      "127.0.0.1:0",
		GameAddr:      "127.0.0.1:0",
		AdvertiseIPv4: "127.0.0.1",
		PrivateKey:    rsaKey(t),
		DataDir:       t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ran := false
	err = srv.QuiesceStore(func(flushErr error) error {
		ran = true
		if flushErr != nil {
			return flushErr
		}
		// No flush pass or store write may run while the callback holds the store.
		if srv.flushMu.TryLock() {
			srv.flushMu.Unlock()
			t.Error("flushMu not held during quiesced read")
		}
		if srv.persistMu.TryLock() {
			srv.persistMu.Unlock()
			t.Error("persistMu not held during quiesced read")
		}
		return nil
	})
	if err != nil || !ran {
		t.Fatalf("QuiesceStore: ran=%v err=%v", ran, err)
	}
	// Locks are released afterwards.
	if err := srv.flushAllPending(); err != nil {
		t.Fatal(err)
	}
}
