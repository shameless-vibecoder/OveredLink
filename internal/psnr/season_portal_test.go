// SPDX-License-Identifier: MIT
package psnr

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/world"
	"github.com/shameless-vibecoder/OveredLink/internal/world/acvd"
	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

func TestWorldSeasonsPortalEndpointsAndPrivacy(t *testing.T) {
	acvKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	acvdKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	ws, err := world.New(world.Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             acvKey,
		DataDir:                t.TempDir(),
		SeasonDays:             60,
		BossRotateHours:        168,
		AllBossesWeekend:       true,
		AutoResetTerritories:   true,
		PublishBossMissions:    true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	acvdWS, err := acvd.New(acvd.Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             acvdKey,
		DataDir:                t.TempDir(),
		SeasonDays:             60,
		BossRotateHours:        168,
		AllBossesWeekend:       true,
		AutoResetTerritories:   true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer acvdWS.Close()

	cfg := DefaultConfig()
	cfg.Worlds = map[string]WorldEndpointHooks{
		worldcore.TitleACV: {
			Title:         worldcore.TitleACV,
			StatusFn:      func() any { return ws.StatusSnapshot() },
			SeasonsFn:     func() any { return ws.SeasonsSnapshot() },
			TerritoriesFn: func() any { return ws.TerritoriesSnapshot() },
		},
		worldcore.TitleACVD: {
			Title:         worldcore.TitleACVD,
			StatusFn:      func() any { return acvdWS.StatusSnapshot() },
			SeasonsFn:     func() any { return acvdWS.SeasonsSnapshot() },
			TerritoriesFn: func() any { return acvdWS.TerritoriesSnapshot() },
		},
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	h := srv.Handler()

	// 1. Default / v.overed.link -> ACV 60-day season portal.
	reqACV := httptest.NewRequest(http.MethodGet, "http://v.overed.link/api/world/seasons", nil)
	reqACV.RemoteAddr = "127.0.0.1:45123"
	recACV := httptest.NewRecorder()
	h.ServeHTTP(recACV, reqACV)
	if recACV.Code != http.StatusOK {
		t.Fatalf("GET v.overed.link/api/world/seasons status=%d body=%s", recACV.Code, recACV.Body.String())
	}
	var acvSnap world.SeasonPortalSnapshot
	if err := json.Unmarshal(recACV.Body.Bytes(), &acvSnap); err != nil {
		t.Fatalf("unmarshal ACV SeasonPortalSnapshot: %v", err)
	}
	if !acvSnap.Enabled || acvSnap.Title != "acv" || acvSnap.SeasonDays != 60 || len(acvSnap.BossCatalog) != 5 {
		t.Fatalf("unexpected ACV SeasonPortalSnapshot: %+v", acvSnap)
	}

	// 2. Host vd.overed.link (without query param) -> ACVD Verdict War 60-day season portal.
	reqVD := httptest.NewRequest(http.MethodGet, "http://vd.overed.link/api/world/seasons", nil)
	reqVD.Host = "vd.overed.link"
	reqVD.RemoteAddr = "127.0.0.1:45124"
	recVD := httptest.NewRecorder()
	h.ServeHTTP(recVD, reqVD)
	if recVD.Code != http.StatusOK {
		t.Fatalf("GET vd.overed.link/api/world/seasons status=%d body=%s", recVD.Code, recVD.Body.String())
	}
	var vdSnap acvd.SeasonPortalSnapshot
	if err := json.Unmarshal(recVD.Body.Bytes(), &vdSnap); err != nil {
		t.Fatalf("unmarshal ACVD SeasonPortalSnapshot: %v", err)
	}
	if !vdSnap.Enabled || vdSnap.Title != "acvd" || vdSnap.SeasonDays != 60 || len(vdSnap.BossCatalog) != 8 {
		t.Fatalf("unexpected ACVD SeasonPortalSnapshot: %+v", vdSnap)
	}

	// 3. Explicit ?title=acvd on overed.link overrides Host cleanly.
	reqOverride := httptest.NewRequest(http.MethodGet, "http://overed.link/api/world/seasons?title=acvd", nil)
	reqOverride.RemoteAddr = "127.0.0.1:45125"
	recOverride := httptest.NewRecorder()
	h.ServeHTTP(recOverride, reqOverride)
	if recOverride.Code != http.StatusOK || !strings.Contains(recOverride.Body.String(), `"title":"acvd"`) {
		t.Fatalf("expected title=acvd override on overed.link, code=%d body=%s", recOverride.Code, recOverride.Body.String())
	}

	// 4. Reject unknown title with 400 and non-GET with 405.
	reqBad := httptest.NewRequest(http.MethodGet, "http://overed.link/api/world/seasons?title=ac6", nil)
	reqBad.RemoteAddr = "127.0.0.1:45126"
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported title, got %d", recBad.Code)
	}

	reqPost := httptest.NewRequest(http.MethodPost, "http://overed.link/api/world/seasons", nil)
	reqPost.RemoteAddr = "127.0.0.1:45127"
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/world/seasons, got %d", recPost.Code)
	}

	// 5. Privacy & embedded portal verification: no client IP leaked, and season archive DOM hooks embedded.
	for _, body := range []string{recACV.Body.String(), recVD.Body.String()} {
		if strings.Contains(body, "45123") || strings.Contains(body, "45124") || strings.Contains(body, "password") {
			t.Fatalf("portal response leaked sensitive data: %s", body)
		}
	}
	reqRoot := httptest.NewRequest(http.MethodGet, "http://overed.link/", nil)
	reqRoot.RemoteAddr = "127.0.0.1:45128"
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, reqRoot)
	rootHTML := recRoot.Body.String()
	for _, marker := range []string{`id="w-pilot-list"`, `id="w-archive-list"`, `id="btn-jump-world-standings"`} {
		if !strings.Contains(rootHTML, marker) {
			t.Fatalf("embedded index.html missing %s", marker)
		}
	}
	_ = time.Now()
}
