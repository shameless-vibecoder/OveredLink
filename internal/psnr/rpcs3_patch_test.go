// SPDX-License-Identifier: MIT
package psnr

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildRPCS3WorldPatch(t *testing.T) {
	got, ok := BuildRPCS3WorldPatch("v.overed.link", 50017)
	if !ok {
		t.Fatal("expected valid RPCS3 World Mode patch")
	}
	wantSnippets := []string{
		"Version: 1.2",
		"PPU-0754b81a4ba2f4d0cc1ee0f9165284846ad445d3:",
		`"OveredLink World Mode (v.overed.link:50017)":`,
		"BLUS30516: [ 01.03 ]",
		"Patch Version: 1.3",
		"- [ be32, 0x0097f5f0, 0x90030098 ]",
		"- [ be32, 0x0097f724, 0x913d0098 ]",
		"- [ be32, 0x0024ea0c, 0x60000000 ]",
		"- [ be32, 0x0024ed54, 0x808282f4 ]",
		"- [ be32, 0x0024ee5c, 0x60000000 ]",
		"- [ be32, 0x01926178, 0x0076002e ]",
		"- [ be32, 0x01926190, 0x006b0000 ]",
		"- [ be32, 0x01926218, 0x00350030 ]",
		"- [ be32, 0x01926220, 0x00370000 ]",
	}
	for _, s := range wantSnippets {
		if !strings.Contains(got, s) {
			t.Fatalf("missing expected patch line %q in:\n%s", s, got)
		}
	}
	// Regression: must never patch Network.EnvironmentID (0x0024ede8) or overwrite
	// retail "50011" at 0x019261d8, or RPCS3 sends room attr 0x4F=0 instead of 50011
	// and cannot see OveredV / retail PS3 rooms.
	for _, line := range strings.Split(got, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "- [") {
			continue
		}
		for _, forbidden := range []string{"0x0024ede8", "0x019261d8"} {
			if strings.Contains(trimmed, forbidden) {
				t.Fatalf("RPCS3 patch must not modify %s (breaks crossplay attr 0x4F=50011):\n%s", forbidden, trimmed)
			}
		}
	}

	// Reject invalid/oversized/injection hosts and zero port.
	badHosts := []string{
		"",
		"-",
		"..",
		"a..b",
		"-bad.host",
		"bad.host-",
		".bad.host",
		"bad.host.",
		strings.Repeat("a", 26),
		"evil.com\n- [ be32, 0x0, 0x0 ]",
		"evil.com:50017",
		"bad host",
		`bad"quote`,
	}
	for _, h := range badHosts {
		if _, ok := BuildRPCS3WorldPatch(h, 50017); ok {
			t.Fatalf("expected host %q to be rejected", h)
		}
	}
	if _, ok := BuildRPCS3WorldPatch("v.overed.link", 0); ok {
		t.Fatal("expected port 0 to be rejected")
	}
}

func TestRPCS3WorldPatchEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WorldPubKeyPEM = []byte("-----BEGIN RSA PUBLIC KEY-----\nTEST\n-----END RSA PUBLIC KEY-----\n")
	cfg.WorldPublicHost = "v.overed.link"
	cfg.WorldGatePort = 50017
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/world/rpcs3-patch", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/world/rpcs3-patch status=%d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/yaml") {
		t.Fatalf("unexpected Content-Type %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "0x0097f5f0, 0x90030098") {
		t.Fatalf("unexpected patch body:\n%s", rec.Body.String())
	}

	recPub := httptest.NewRecorder()
	h.ServeHTTP(recPub, httptest.NewRequest(http.MethodGet, "/api/world/pubkey", nil))
	if recPub.Code != http.StatusOK {
		t.Fatalf("GET /api/world/pubkey status=%d, want 200", recPub.Code)
	}
	if cd := recPub.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="publickey.pem"`) {
		t.Fatalf("unexpected pubkey Content-Disposition %q", cd)
	}

	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/api/world/rpcs3-patch", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/world/rpcs3-patch status=%d, want 405", recPost.Code)
	}
}
