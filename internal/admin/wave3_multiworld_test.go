// SPDX-License-Identifier: MIT
package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shameless-vibecoder/OveredLink/internal/world"
)

func TestAdminMultiWorldEndpoints(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv.Precompute()
	ws, err := world.New(world.Config{
		PrivateKey:             priv,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("world.New: %v", err)
	}
	adm, err := NewServer(Config{
		DataDir: t.TempDir(),
		World:   ws,
	})
	if err != nil {
		t.Fatalf("admin.NewServer: %v", err)
	}
	h := adm.handler(false)

	// 1. GET /admin/v1/worlds lists ACV (enabled) and ACVD (disabled).
	{
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/v1/worlds", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /admin/v1/worlds: %d %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Worlds []struct {
				Title   string `json:"title"`
				Enabled bool   `json:"enabled"`
			} `json:"worlds"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Worlds) < 2 || resp.Worlds[0].Title != "acv" || !resp.Worlds[0].Enabled ||
			resp.Worlds[1].Title != "acvd" || resp.Worlds[1].Enabled {
			t.Fatalf("unexpected /admin/v1/worlds payload: %+v", resp.Worlds)
		}
	}

	// 2. GET /admin/v1/world?title=acvd reports disabled; POST /admin/v1/world/season/days?title=acvd returns 404.
	{
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/v1/world?title=acvd", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /admin/v1/world?title=acvd: %d", rec.Code)
		}
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body["enabled"] != false || body["title"] != "acvd" {
			t.Fatalf("unexpected ACVD admin world detail: %+v", body)
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/admin/v1/world/season/days?title=acvd", bytes.NewBufferString(`{"days":30}`))
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST /admin/v1/world/season/days?title=acvd: status=%d want 404", rec.Code)
		}
	}

	// 3. Invalid ?title= returns 400.
	{
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/v1/world?title=invalid", nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /admin/v1/world?title=invalid: status=%d want 400", rec.Code)
		}
	}
}
