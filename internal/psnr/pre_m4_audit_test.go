// SPDX-License-Identifier: MIT
package psnr

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/world"
)

func TestPreM4DeploymentConfigAndPortalParity(t *testing.T) {
	// Verify all 9 default OVRL service IDs (including 3 digital PSN ACVD editions)
	// appear in entrypoint.sh, docker-compose.full.yml, and .env.full.example.
	repoRoot := filepath.Join("..", "..")
	wantIDs := world.DefaultOVRLServiceIDs()
	if len(wantIDs) != 9 {
		t.Fatalf("expected 9 default OVRL service IDs, got %d", len(wantIDs))
	}
	for _, rel := range []string{
		filepath.Join("deploy", "rpcn", "entrypoint.sh"),
		"docker-compose.full.yml",
		".env.full.example",
	} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		txt := string(raw)
		for _, id := range wantIDs {
			if !strings.Contains(txt, id) {
				t.Errorf("%s is missing service ID %q", rel, id)
			}
		}
	}

	// Verify static download fallback in web/index.html matches defaultClientReleaseTag.
	htmlBytes, err := os.ReadFile(filepath.Join(repoRoot, "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	wantSpan := `<span id="dl-ver">` + defaultClientReleaseTag + `</span>`
	if !strings.Contains(string(htmlBytes), wantSpan) {
		t.Errorf("web/index.html fallback tag out of sync with defaultClientReleaseTag %q", defaultClientReleaseTag)
	}

	// Verify open third-party client/emulator policy & technical connection spec (#74)
	// stay published and synchronized across CLIENT_INTEROP.md, README.md, and web/index.html.
	interopBytes, err := os.ReadFile(filepath.Join(repoRoot, "CLIENT_INTEROP.md"))
	if err != nil {
		t.Fatalf("read CLIENT_INTEROP.md: %v", err)
	}
	interopTxt := string(interopBytes)
	for _, id := range wantIDs {
		if !strings.Contains(interopTxt, id) {
			t.Errorf("CLIENT_INTEROP.md is missing service ID %q", id)
		}
	}
	for _, token := range []string{
		"NPWR03050_00",
		"NPWR04749_00",
		"v.overed.link:31313",
		"v.overed.link:50017",
		"v.overed.link:50018",
		"vd.overed.link:50011",
		"vd.overed.link:50012",
		"v.overed.link:36100",
		"http://vd.overed.link/regulation/contents_101.bin",
		"01.03",
		"01.02",
		"30 / 60 / 90 FPS",
		"BLUS30516GAMEDAT0C8",
		"MechanizedRecomp",
		"Xenia",
	} {
		if !strings.Contains(interopTxt, token) {
			t.Errorf("CLIENT_INTEROP.md missing required interop spec token %q", token)
		}
	}
	readmeBytes, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	if !strings.Contains(string(readmeBytes), "CLIENT_INTEROP.md") {
		t.Errorf("README.md must link to CLIENT_INTEROP.md")
	}
	htmlTxt := string(htmlBytes)
	for _, webToken := range []string{
		`data-conn="interop"`,
		`id="conn-interop"`,
		`CLIENT_INTEROP.md`,
		`MechanizedRecomp`,
		`Xenia`,
	} {
		if !strings.Contains(htmlTxt, webToken) {
			t.Errorf("web/index.html missing open client interop token %q", webToken)
		}
	}
}

func TestPreM4LeaderboardsHTTPValidationAndRPCNSource(t *testing.T) {
	rpcnStat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rpcn_stats/score/NPWR04749_00/2":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"board_id":2,"total_records":1,"scores":[{"rank":1,"npid":"VerdictAce","online_name":"VerdictAce","pcid":0,"score":987654,"timestamp":1766200000000000}]}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"board_id":1,"total_records":0,"scores":[]}`))
		}
	}))
	defer rpcnStat.Close()

	cfg := DefaultConfig()
	cfg.Unranked = true // default full-stack INDEPENDENT=true mode
	cfg.RPCNStatsURL = rpcnStat.URL + "/rpcn_stats/usage"
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Unknown title must return HTTP 400 (never silent fallback).
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/leaderboards?title=invalid_game", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("unknown title: got HTTP %d want 400", recBad.Code)
	}

	// 2. ACVD Hardcore leaderboard must be served live from RPCN even when Unranked=true.
	recVD := httptest.NewRecorder()
	h.ServeHTTP(recVD, httptest.NewRequest(http.MethodGet, "/api/leaderboards?title=acvd", nil))
	if recVD.Code != http.StatusOK {
		t.Fatalf("acvd leaderboard: got HTTP %d want 200", recVD.Code)
	}
	var snap leaderboardSnapshot
	if err := json.Unmarshal(recVD.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.Enabled || snap.Source != "rpcn" || snap.Board != "NPWR04749_00:2" || len(snap.Entries) != 1 {
		t.Fatalf("unexpected ACVD RPCN leaderboard snapshot: %+v", snap)
	}
	if snap.Entries[0].Pilot != "VerdictAce" || snap.Entries[0].Score != 987654 || snap.Entries[0].When != 1766200000 {
		t.Fatalf("unexpected ACVD entry: %+v", snap.Entries[0])
	}
}

type testPreM4PacketConn struct{}

func (*testPreM4PacketConn) ReadFromUDP([]byte) (int, *net.UDPAddr, error) {
	return 0, nil, net.ErrClosed
}
func (*testPreM4PacketConn) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	return len(b), nil
}
func (*testPreM4PacketConn) Close() error { return nil }

func TestPreM4OVRLPerRoomOpGenAndUDPGenFreshness(t *testing.T) {
	var mu sync.Mutex
	allowCh := make(chan struct{})
	cfg := DefaultConfig()
	cfg.OVRLRequireRoomVerify = true
	cfg.RPCNRoomMemberVerifierWithTitle = func(ctx context.Context, comID string, roomID uint64, npid string) bool {
		if roomID == 2002 {
			<-allowCh
		}
		mu.Lock()
		defer mu.Unlock()
		return true
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv.udp = &testPreM4PacketConn{}
	srv.ovrl.udp = srv.udp

	now := time.Now()
	oldAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 40001}
	newAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 49999}
	ses := &ovrlSession{
		token:    0xBEEF,
		comID:    "NPWR04749_00",
		npid:     "PilotOne",
		npidKey:  "pilotone",
		udp:      cloneUDPAddr(oldAddr),
		udpGen:   1,
		rooms:    map[uint64]time.Time{1001: now},
		lastSeen: now,
	}
	srv.ovrl.sessions[ses.token] = ses
	srv.ovrl.byNPID[ovrlPilotKey{comID: ses.comID, npidKey: ses.npidKey}] = ses

	// Start async JOIN for Room 2002 while captured at oldAddr (udpGen=1).
	ses.pendingBinds = 1
	origOpGen := ses.roomGen(2002)
	origUDPGen := ses.udpGen
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.processOVRLBindJoin(ovrlRegJob{
			kind:    ovrlJobBindJoin,
			token:   ses.token,
			roomID:  2002,
			opGen:   origOpGen,
			udpGen:  origUDPGen,
			comID:   ses.comID,
			npid:    ses.npid,
			npidKey: ses.npidKey,
			addr:    cloneUDPAddr(oldAddr),
		})
	}()

	// While Room 2002 verify is in flight:
	// 1) Leave unrelated Room 1001 (must NOT cancel Room 2002's JOIN!)
	// 2) Roam UDP endpoint to newAddr (slow verify must NOT revert ses.udp to oldAddr!)
	srv.ovrl.mu.Lock()
	ses.bumpRoomGen(1001)
	delete(ses.rooms, 1001)
	ses.updateUDP(newAddr)
	srv.ovrl.mu.Unlock()

	close(allowCh)
	<-done

	srv.ovrl.mu.Lock()
	defer srv.ovrl.mu.Unlock()
	if _, joined := ses.rooms[2002]; !joined {
		t.Fatal("leaving unrelated Room 1001 cancelled in-flight JOIN for Room 2002")
	}
	if ses.udp == nil || ses.udp.Port != newAddr.Port {
		t.Fatalf("stale async bind reverted ses.udp to %v, want port %d", ses.udp, newAddr.Port)
	}
}
