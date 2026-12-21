// SPDX-License-Identifier: MIT
package psnr

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

const (
	announcementFileName    = "announcement.json"
	maxAnnouncementTitleLen = 64
	maxAnnouncementMsgLen   = 240
	maxAnnouncementURLLen   = 256
)

// Announcement is an operator-editable status / MOTD banner served via
// /api/world/status to both overed.link and the OveredV launcher.
type Announcement struct {
	ID          string `json:"id"`
	Level       string `json:"level"`
	Title       string `json:"title,omitempty"`
	Message     string `json:"message"`
	URL         string `json:"url,omitempty"`
	UpdatedUnix int64  `json:"updated_unix"`
	ExpiresUnix int64  `json:"expires_unix,omitempty"`
}

// IsExpiredAt reports whether a has a finite expiry that has passed by now.
func (a *Announcement) IsExpiredAt(now time.Time) bool {
	if a == nil || a.ExpiresUnix <= 0 {
		return false
	}
	return now.UTC().Unix() >= a.ExpiresUnix
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func normalizeAnnouncementLevel(level string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info", "notice":
		return "info", nil
	case "event":
		return "event", nil
	case "warn", "warning", "alert":
		return "warn", nil
	case "maint", "maintenance":
		return "maint", nil
	default:
		return "", fmt.Errorf("invalid announcement level %q (want info, event, warn, or maint)", level)
	}
}

func newAnnouncementID(now time.Time) string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%012x", now.UTC().UnixNano()&0xffffffffffff)
	}
	return hex.EncodeToString(b[:])
}

// ValidateAnnouncement normalizes and checks an operator announcement.
func ValidateAnnouncement(a Announcement, now time.Time) (Announcement, error) {
	lvl, err := normalizeAnnouncementLevel(a.Level)
	if err != nil {
		return Announcement{}, err
	}
	title := strings.TrimSpace(a.Title)
	msg := strings.TrimSpace(a.Message)
	rawURL := strings.TrimSpace(a.URL)

	if !utf8.ValidString(title) || hasControlChar(title) {
		return Announcement{}, errors.New("announcement title must be single-line UTF-8 without control characters")
	}
	if utf8.RuneCountInString(title) > maxAnnouncementTitleLen {
		return Announcement{}, fmt.Errorf("announcement title exceeds %d characters", maxAnnouncementTitleLen)
	}
	if msg == "" {
		return Announcement{}, errors.New("announcement message is required")
	}
	if !utf8.ValidString(msg) || hasControlChar(msg) {
		return Announcement{}, errors.New("announcement message must be single-line UTF-8 without control characters")
	}
	if utf8.RuneCountInString(msg) > maxAnnouncementMsgLen {
		return Announcement{}, fmt.Errorf("announcement message exceeds %d characters", maxAnnouncementMsgLen)
	}
	if rawURL != "" {
		if len(rawURL) > maxAnnouncementURLLen || !utf8.ValidString(rawURL) || hasControlChar(rawURL) {
			return Announcement{}, fmt.Errorf("announcement URL invalid or exceeds %d bytes", maxAnnouncementURLLen)
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Announcement{}, errors.New("announcement URL must be an absolute http:// or https:// URL")
		}
	}
	if a.ExpiresUnix < 0 {
		return Announcement{}, errors.New("announcement expires_unix must be >= 0")
	}

	id := strings.TrimSpace(a.ID)
	if id == "" || len(id) > 32 || hasControlChar(id) {
		id = newAnnouncementID(now)
	}
	updated := a.UpdatedUnix
	if updated <= 0 {
		updated = now.UTC().Unix()
	}
	return Announcement{
		ID:          id,
		Level:       lvl,
		Title:       title,
		Message:     msg,
		URL:         rawURL,
		UpdatedUnix: updated,
		ExpiresUnix: a.ExpiresUnix,
	}, nil
}

// ActiveAnnouncement returns a copy of the current non-expired announcement, or nil.
func (s *Server) ActiveAnnouncement() *Announcement {
	return s.activeAnnouncementAt(time.Now().UTC())
}

func (s *Server) activeAnnouncementAt(now time.Time) *Announcement {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.announcement == nil || s.announcement.IsExpiredAt(now) {
		return nil
	}
	cp := *s.announcement
	return &cp
}

// StoredAnnouncement returns a copy of the stored announcement (even if expired), or nil.
func (s *Server) StoredAnnouncement() *Announcement {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.announcement == nil {
		return nil
	}
	cp := *s.announcement
	return &cp
}

// AdminSetAnnouncement validates, persists, and activates a server announcement / MOTD.
func (s *Server) AdminSetAnnouncement(a Announcement) (Announcement, error) {
	now := time.Now().UTC()
	// Always mint a fresh ID & timestamp on operator update so clients re-surface dismissed banners.
	a.ID = ""
	a.UpdatedUnix = now.Unix()
	clean, err := ValidateAnnouncement(a, now)
	if err != nil {
		return Announcement{}, err
	}
	s.mu.Lock()
	prev := s.announcement
	s.announcement = &clean
	err = s.saveAnnouncementLocked()
	if err != nil {
		s.announcement = prev
	}
	s.mu.Unlock()
	if err != nil {
		return Announcement{}, err
	}
	summary := clean.Message
	if clean.Title != "" {
		summary = clean.Title + ": " + clean.Message
	}
	s.RecordEvent("admin", "info", fmt.Sprintf("Set MOTD [%s]: %s", clean.Level, summary))
	return clean, nil
}

// AdminClearAnnouncement removes the active server announcement / MOTD.
func (s *Server) AdminClearAnnouncement() error {
	s.mu.Lock()
	prev := s.announcement
	s.announcement = nil
	err := s.saveAnnouncementLocked()
	if err != nil {
		s.announcement = prev
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.RecordEvent("admin", "info", "Cleared server MOTD")
	return nil
}

func (s *Server) loadAnnouncement() error {
	if s.cfg.DataDir == "" {
		return nil
	}
	dst := filepath.Join(s.cfg.DataDir, announcementFileName)
	if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked %s", dst)
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		return err
	}
	var a Announcement
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	clean, err := ValidateAnnouncement(a, time.Now().UTC())
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.announcement = &clean
	s.mu.Unlock()
	return nil
}

func (s *Server) saveAnnouncementLocked() error {
	if s.cfg.DataDir == "" {
		return nil
	}
	dst := filepath.Join(s.cfg.DataDir, announcementFileName)
	if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to modify symlink %s", dst)
	}
	if s.announcement == nil {
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.MarshalIndent(s.announcement, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(s.cfg.DataDir, announcementFileName+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// worldStatusPayload builds the public /api/world/status JSON object for ACV
// (default title), attaching the active non-expired server announcement.
func (s *Server) worldStatusPayload() any {
	return s.worldStatusPayloadForTitle(worldcore.TitleACV)
}

func (s *Server) worldStatusPayloadForTitle(title string) any {
	ann := s.ActiveAnnouncement()
	hooks, ok := s.cfg.Worlds[title]
	if !ok || hooks.StatusFn == nil {
		resp := map[string]any{"enabled": false}
		if title == worldcore.TitleACVD {
			resp["title"] = worldcore.TitleACVD
			resp["phase"] = "M4"
			resp["message"] = "Armored Core: Verdict Day World Mode (Verdict War) is not enabled on this server yet."
		}
		if ann != nil {
			resp["announcement"] = ann
		}
		return resp
	}
	base := hooks.StatusFn()
	if ann == nil {
		return base
	}
	raw, err := json.Marshal(base)
	if err != nil {
		return base
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(raw, &merged); err != nil || merged == nil {
		return base
	}
	annRaw, err := json.Marshal(ann)
	if err != nil {
		return base
	}
	merged["announcement"] = annRaw
	return merged
}
