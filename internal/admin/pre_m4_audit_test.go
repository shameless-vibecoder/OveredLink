// SPDX-License-Identifier: MIT
package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/shameless-vibecoder/OveredLink/internal/world"
)

func TestPreM4AdminDeleteTeamAbortsOnBackupFailure(t *testing.T) {
	wdir := t.TempDir()
	key, err := world.LoadOrGenerateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws, err := world.New(world.Config{PrivateKey: key, DataDir: wdir})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	// Create a team via existing admin API / world seed? Wait: check if backups/ read-only file blocks backup!
	// Place a regular file at <wdir>/backups so os.MkdirAll(<wdir>/backups) fails deterministically.
	if err := os.WriteFile(filepath.Join(wdir, "backups"), []byte("not-a-dir"), 0600); err != nil {
		t.Fatal(err)
	}

	adm, err := NewServer(Config{DataDir: t.TempDir(), World: ws})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/admin/v1/world/teams/delete", bytes.NewBufferString(`{"id":1}`))
	rec := httptest.NewRecorder()
	adm.handler(false).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 when pre-delete backup fails, got %d body=%s", rec.Code, rec.Body.String())
	}
}
