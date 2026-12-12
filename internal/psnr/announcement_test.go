// SPDX-License-Identifier: MIT
package psnr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnnouncementValidationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	if s.ActiveAnnouncement() != nil {
		t.Fatalf("expected nil announcement initially")
	}

	// Reject bad inputs
	badCases := []Announcement{
		{Message: ""},
		{Message: "   "},
		{Message: "bad\nline"},
		{Title: "bad\tcontrol", Message: "ok"},
		{Level: "critical", Message: "ok"},
		{Message: "ok", URL: "javascript:alert(1)"},
		{Message: "ok", URL: "ftp://example.com/a"},
		{Message: strings.Repeat("x", maxAnnouncementMsgLen+1)},
		{Title: strings.Repeat("t", maxAnnouncementTitleLen+1), Message: "ok"},
	}
	for i, tc := range badCases {
		if _, err := s.AdminSetAnnouncement(tc); err == nil {
			t.Fatalf("case %d (%+v): expected validation error", i, tc)
		}
	}

	// Valid announcement persists atomically and reloads across restart.
	exp := time.Now().UTC().Add(2 * time.Hour).Unix()
	ann, err := s.AdminSetAnnouncement(Announcement{
		Level:       "event",
		Title:       "WEEKEND ALL-BOSS SURGE",
		Message:     "All 6 World Bosses active all weekend!",
		URL:         "https://overed.link/",
		ExpiresUnix: exp,
	})
	if err != nil {
		t.Fatalf("AdminSetAnnouncement: %v", err)
	}
	if ann.ID == "" || ann.Level != "event" || ann.UpdatedUnix <= 0 || ann.ExpiresUnix != exp {
		t.Fatalf("unexpected announcement: %+v", ann)
	}
	if _, err := os.Stat(filepath.Join(dir, announcementFileName)); err != nil {
		t.Fatalf("announcement.json missing: %v", err)
	}

	// Reload into a fresh server instance
	s2, err := New(Config{
		DataDir: dir,
		WorldStatusFn: func() any {
			return map[string]any{"enabled": true, "online_pilots": 7}
		},
	})
	if err != nil {
		t.Fatalf("New reload: %v", err)
	}
	defer s2.Close()

	got := s2.ActiveAnnouncement()
	if got == nil || got.ID != ann.ID || got.Title != "WEEKEND ALL-BOSS SURGE" || got.URL != "https://overed.link/" {
		t.Fatalf("reloaded announcement mismatch: %+v", got)
	}

	// /api/world/status merges active announcement while preserving world fields
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/world/status", nil)
	s2.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/world/status code = %d", rec.Code)
	}
	var payload struct {
		Enabled      bool          `json:"enabled"`
		OnlinePilots int           `json:"online_pilots"`
		Announcement *Announcement `json:"announcement"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /api/world/status: %v (%s)", err, rec.Body.String())
	}
	if !payload.Enabled || payload.OnlinePilots != 7 || payload.Announcement == nil || payload.Announcement.ID != ann.ID {
		t.Fatalf("unexpected /api/world/status payload: %+v", payload)
	}

	// Expired announcement is omitted from public /api/world/status, still visible via StoredAnnouncement
	past := time.Now().UTC().Add(-10 * time.Second).Unix()
	if _, err := s2.AdminSetAnnouncement(Announcement{
		Level:       "maint",
		Message:     "Already finished maintenance",
		ExpiresUnix: past,
	}); err != nil {
		t.Fatalf("set expired: %v", err)
	}
	if s2.ActiveAnnouncement() != nil {
		t.Fatalf("expired announcement should not be active")
	}
	if s2.StoredAnnouncement() == nil {
		t.Fatalf("expired announcement should still be stored for admin visibility")
	}
	rec2 := httptest.NewRecorder()
	s2.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/world/status", nil))
	if strings.Contains(rec2.Body.String(), `"announcement"`) {
		t.Fatalf("expired announcement leaked into /api/world/status: %s", rec2.Body.String())
	}

	// Clear removes file and clears state
	if err := s2.AdminClearAnnouncement(); err != nil {
		t.Fatalf("AdminClearAnnouncement: %v", err)
	}
	if s2.StoredAnnouncement() != nil {
		t.Fatalf("expected nil after clear")
	}
	if _, err := os.Stat(filepath.Join(dir, announcementFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected announcement.json removed after clear, got err=%v", err)
	}
}

func TestAnnouncementWithoutWorldMode(t *testing.T) {
	s, err := New(Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	if _, err := s.AdminSetAnnouncement(Announcement{
		Level:   "warning",
		Message: "Scheduled relay restart at 04:00 UTC",
	}); err != nil {
		t.Fatalf("AdminSetAnnouncement: %v", err)
	}

	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/world/status", nil))
	var payload struct {
		Enabled      bool          `json:"enabled"`
		Announcement *Announcement `json:"announcement"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload.Enabled {
		t.Fatalf("expected enabled=false without WorldStatusFn")
	}
	if payload.Announcement == nil || payload.Announcement.Level != "warn" || payload.Announcement.Message != "Scheduled relay restart at 04:00 UTC" {
		t.Fatalf("unexpected announcement: %+v", payload.Announcement)
	}
}
