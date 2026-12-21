// SPDX-License-Identifier: MIT
package psnr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMultiWorldHostAndQueryRoutingIsolation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WorldStatusFn = func() any {
		return map[string]any{"enabled": true, "title": "acv", "pilots": 24}
	}
	cfg.WorldTerritoriesFn = func() any {
		return map[string]any{"enabled": true, "areas": []string{"Area01"}}
	}
	cfg.PilotLookupFn = func(name string) any {
		return map[string]any{"found": true, "title": "acv", "pilot": name}
	}
	cfg.WorldPubKeyPEM = []byte("-----BEGIN RSA PUBLIC KEY-----\nACVKEY\n-----END RSA PUBLIC KEY-----\n")
	cfg.WorldPublicHost = "v.overed.link"
	cfg.WorldGatePort = 50017

	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("psnr.New: %v", err)
	}
	h := srv.Handler()

	// 1. ACV via v.overed.link serves ACV status, pubkey, and RPCS3 patch.
	for _, ep := range []string{"/api/world/status", "/api/world/territories", "/api/world/pubkey", "/api/world/rpcs3-patch"} {
		req := httptest.NewRequest(http.MethodGet, "https://v.overed.link"+ep, nil)
		req.Host = "v.overed.link"
		req.RemoteAddr = "127.0.0.1:40001"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("v.overed.link %s: status=%d body=%s", ep, rec.Code, rec.Body.String())
		}
	}

	// 2. ACVD via vd.overed.link MUST NOT leak ACV status, pubkey, or BLUS30516 RPCS3 patch!
	{
		req := httptest.NewRequest(http.MethodGet, "https://vd.overed.link/api/world/status", nil)
		req.Host = "vd.overed.link"
		req.RemoteAddr = "127.0.0.1:40002"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("vd.overed.link status: code=%d", rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body["enabled"] != false || body["title"] != "acvd" || body["phase"] != "M4" {
			t.Fatalf("unexpected vd.overed.link /api/world/status: %+v", body)
		}
	}
	for _, ep := range []string{"/api/world/pubkey", "/api/world/rpcs3-patch"} {
		req := httptest.NewRequest(http.MethodGet, "https://vd.overed.link"+ep, nil)
		req.Host = "vd.overed.link"
		req.RemoteAddr = "127.0.0.1:40003"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("vd.overed.link %s leaked ACV resource: status=%d body=%s", ep, rec.Code, rec.Body.String())
		}
	}

	// 3. Explicit ?title=acvd on overed.link also isolates cleanly, and invalid ?title= returns 400.
	{
		req := httptest.NewRequest(http.MethodGet, "https://overed.link/api/world/pubkey?title=acvd", nil)
		req.Host = "overed.link"
		req.RemoteAddr = "127.0.0.1:40004"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("?title=acvd pubkey status=%d, want 404", rec.Code)
		}
	}
	{
		req := httptest.NewRequest(http.MethodGet, "https://overed.link/api/world/status?title=bogus", nil)
		req.Host = "overed.link"
		req.RemoteAddr = "127.0.0.1:40005"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("?title=bogus status=%d, want 400", rec.Code)
		}
	}

	// 4. /api/stats on vd.overed.link does NOT embed ACV's World Conquest status.
	{
		req := httptest.NewRequest(http.MethodGet, "https://vd.overed.link/api/stats", nil)
		req.Host = "vd.overed.link"
		req.RemoteAddr = "127.0.0.1:40006"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("vd.overed.link /api/stats: %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), `"world"`) {
			t.Fatalf("vd.overed.link /api/stats leaked ACV world payload: %s", rec.Body.String())
		}
	}

	// 5. Explicit ACVD hooks in Config.Worlds serve ACVD cleanly without affecting ACV.
	cfg2 := cfg
	cfg2.Worlds = map[string]WorldEndpointHooks{
		"acvd": {
			StatusFn:  func() any { return map[string]any{"enabled": true, "title": "acvd", "season": 1} },
			PubKeyPEM: []byte("-----BEGIN RSA PUBLIC KEY-----\nACVDKEY\n-----END RSA PUBLIC KEY-----\n"),
		},
	}
	srv2, err := New(cfg2)
	if err != nil {
		t.Fatalf("psnr.New(multi): %v", err)
	}
	reqVD := httptest.NewRequest(http.MethodGet, "https://vd.overed.link/api/world/pubkey", nil)
	reqVD.Host = "vd.overed.link"
	reqVD.RemoteAddr = "127.0.0.1:40007"
	recVD := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(recVD, reqVD)
	if recVD.Code != http.StatusOK || !strings.Contains(recVD.Body.String(), "ACVDKEY") {
		t.Fatalf("vd.overed.link pubkey with ACVD world registered: status=%d body=%s", recVD.Code, recVD.Body.String())
	}

	// 6. /regulation/ returns 404 when unconfigured and delegates when RegulationHandler is wired.
	recReg404 := httptest.NewRecorder()
	reqReg404 := httptest.NewRequest(http.MethodGet, "http://vd.overed.link/regulation/contents_101.bin", nil)
	reqReg404.RemoteAddr = "127.0.0.1:40008"
	srv2.Handler().ServeHTTP(recReg404, reqReg404)
	if recReg404.Code != http.StatusNotFound {
		t.Fatalf("unconfigured /regulation/ status=%d, want 404", recReg404.Code)
	}
	cfg3 := cfg2
	cfg3.RegulationHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("REG-MANIFEST-OK"))
	})
	srv3, err := New(cfg3)
	if err != nil {
		t.Fatalf("psnr.New(reg): %v", err)
	}
	recRegOK := httptest.NewRecorder()
	reqRegOK := httptest.NewRequest(http.MethodGet, "http://vd.overed.link/regulation/contents_101.bin", nil)
	reqRegOK.RemoteAddr = "127.0.0.1:40009"
	srv3.Handler().ServeHTTP(recRegOK, reqRegOK)
	if recRegOK.Code != http.StatusOK || recRegOK.Body.String() != "REG-MANIFEST-OK" {
		t.Fatalf("wired /regulation/ status=%d body=%q", recRegOK.Code, recRegOK.Body.String())
	}
}
