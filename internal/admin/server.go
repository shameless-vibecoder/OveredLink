// SPDX-License-Identifier: MIT
package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/backup"
	"github.com/shameless-vibecoder/OveredLink/internal/psnr"
	"github.com/shameless-vibecoder/OveredLink/internal/world"
	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// Config configures the local-only OveredLink Admin API server.
type Config struct {
	SocketPath       string // Unix domain socket path (0600); empty disables unix listener
	TCPAddr          string // Optional loopback TCP address (e.g. 127.0.0.1:36102); refuses non-loopback
	TokenFile        string // Bearer token file path (0600) for TCP auth
	DataDir          string
	HTTPAddr         string
	RPCNDBPath       string
	Relay            *psnr.Server
	World            *world.Server
	Worlds           map[string]*world.Server // optional title-indexed ACV-schema World servers
	ExtraWorldStatus map[string]func() any    // optional title-indexed status providers (e.g. "acvd")
	Backups          *backup.Manager          // optional full-snapshot manager (scheduled + on-demand)
}

// BackupEntry describes a saved backup file on disk.
type BackupEntry struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	SizeBytes   int64  `json:"size_bytes"`
	ModifiedSec int64  `json:"modified_unix"`
}

// HealthResponse is the single landing-screen overview for TUI and CLI `status`.
type HealthResponse struct {
	TimeUnix       int64                         `json:"time_unix"`
	DataDir        string                        `json:"data_dir"`
	HTTPAddr       string                        `json:"http_addr,omitempty"`
	AdminSocket    string                        `json:"admin_socket,omitempty"`
	AdminTCP       string                        `json:"admin_tcp,omitempty"`
	GoVersion      string                        `json:"go_version"`
	Goroutines     int                           `json:"goroutines"`
	Disk           DiskInfo                      `json:"disk"`
	LastBackupUnix int64                         `json:"last_backup_unix,omitempty"`
	BackupCount    int                           `json:"backup_count"`
	Snapshots      *backup.Status                `json:"snapshots,omitempty"`
	Relay          *psnr.AdminRelaySummary       `json:"relay,omitempty"`
	World          *world.WorldStatus            `json:"world,omitempty"`
	Worlds         map[string]*world.WorldStatus `json:"worlds,omitempty"`
	ExtraWorlds    map[string]any                `json:"extra_worlds,omitempty"`
	Announcement   *psnr.Announcement            `json:"announcement,omitempty"`
	RPCN           RPCNStats                     `json:"rpcn"`
	RecentEvents   []psnr.AdminLogEntry          `json:"recent_events,omitempty"`
}

// Server serves authenticated local-only administration endpoints.
type Server struct {
	cfg     Config
	worlds  map[string]*world.Server
	token   string
	rpcn    *rpcnDB
	mu      sync.Mutex
	logs    []psnr.AdminLogEntry
	unixLn  net.Listener
	tcpLn   net.Listener
	unixSrv *http.Server
	tcpSrv  *http.Server
	started bool
	closed  bool
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.TCPAddr != "" {
		host, _, err := net.SplitHostPort(cfg.TCPAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid admin TCP addr %q: %w", cfg.TCPAddr, err)
		}
		ip := net.ParseIP(host)
		if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("refusing non-loopback admin bind %q (use SSH tunnel or Unix socket)", cfg.TCPAddr)
		}
	}
	worlds := make(map[string]*world.Server, len(cfg.Worlds)+1)
	for rawTitle, ws := range cfg.Worlds {
		norm, ok := worldcore.NormalizeTitle(rawTitle)
		if !ok || norm == "" {
			return nil, fmt.Errorf("invalid world title %q in admin.Config.Worlds", rawTitle)
		}
		if ws != nil {
			worlds[norm] = ws
		}
	}
	if cfg.World != nil && worlds[worldcore.TitleACV] == nil {
		worlds[worldcore.TitleACV] = cfg.World
	}
	if cfg.World == nil && worlds[worldcore.TitleACV] != nil {
		cfg.World = worlds[worldcore.TitleACV]
	}
	s := &Server{cfg: cfg, worlds: worlds}
	if cfg.RPCNDBPath != "" {
		s.rpcn = &rpcnDB{path: cfg.RPCNDBPath}
	}
	if cfg.TCPAddr != "" {
		tok, err := loadOrCreateToken(cfg.TokenFile)
		if err != nil {
			return nil, err
		}
		s.token = tok
	}
	s.logEvent("admin", "info", "Admin API initialized")
	return s, nil
}

func loadOrCreateToken(path string) (string, error) {
	if path != "" {
		if fi, err := os.Lstat(path); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return "", fmt.Errorf("refusing non-regular or symlinked admin token file %q", path)
			}
			if runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
				return "", fmt.Errorf("refusing admin token file %q with overly permissive mode %04o (require 0600)", path, fi.Mode().Perm())
			}
			if raw, err := os.ReadFile(path); err == nil {
				t := strings.TrimSpace(string(raw))
				if len(t) >= 32 {
					return t, nil
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b[:])
	if path != "" {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", err
		}
		tmpFile, err := os.CreateTemp(dir, ".admin-token-*")
		if err != nil {
			return "", err
		}
		tmpPath := tmpFile.Name()
		cleanup := true
		defer func() {
			if cleanup {
				_ = os.Remove(tmpPath)
			}
		}()
		if err := tmpFile.Chmod(0600); err != nil {
			_ = tmpFile.Close()
			return "", err
		}
		if _, err := tmpFile.WriteString(tok + "\n"); err != nil {
			_ = tmpFile.Close()
			return "", err
		}
		if err := tmpFile.Sync(); err != nil {
			_ = tmpFile.Close()
			return "", err
		}
		if err := tmpFile.Close(); err != nil {
			return "", err
		}
		if err := os.Rename(tmpPath, path); err != nil {
			return "", err
		}
		cleanup = false
	}
	return tok, nil
}

func (s *Server) worldForTitle(title string) *world.Server {
	if title == worldcore.TitleACV && s.cfg.World != nil {
		return s.cfg.World
	}
	return s.worlds[title]
}

func (s *Server) Token() string { return s.token }

func (s *Server) SocketPath() string { return s.cfg.SocketPath }

func (s *Server) TCPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcpLn != nil {
		return s.tcpLn.Addr().String()
	}
	return s.cfg.TCPAddr
}

// RecordEvent appends an operational event to the admin/relay ring log.
func (s *Server) RecordEvent(service, level, msg string) {
	s.logEvent(service, level, msg)
}

func (s *Server) logEvent(service, level, msg string) {
	if s.cfg.Relay != nil {
		s.cfg.Relay.RecordEvent(service, level, msg)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, psnr.AdminLogEntry{
		TimeUnix: time.Now().UTC().Unix(),
		Service:  service,
		Level:    level,
		Message:  msg,
	})
	if len(s.logs) > 256 {
		s.logs = append([]psnr.AdminLogEntry(nil), s.logs[len(s.logs)-256:]...)
	}
}

func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}
	h := s.handler(false)
	if s.cfg.SocketPath != "" {
		if err := os.MkdirAll(filepath.Dir(s.cfg.SocketPath), 0700); err != nil {
			return err
		}
		if info, err := os.Lstat(s.cfg.SocketPath); err == nil {
			if info.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("admin socket path %s exists and is not a socket", s.cfg.SocketPath)
			}
			_ = os.Remove(s.cfg.SocketPath)
		}
		ln, err := net.Listen("unix", s.cfg.SocketPath)
		if err != nil {
			return fmt.Errorf("admin unix listen: %w", err)
		}
		if err := os.Chmod(s.cfg.SocketPath, 0600); err != nil {
			_ = ln.Close()
			_ = os.Remove(s.cfg.SocketPath)
			return err
		}
		s.unixLn = ln
		s.unixSrv = &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
		}
	}
	if s.cfg.TCPAddr != "" {
		ln, err := net.Listen("tcp", s.cfg.TCPAddr)
		if err != nil {
			if s.unixLn != nil {
				_ = s.unixLn.Close()
				_ = os.Remove(s.cfg.SocketPath)
				s.unixLn = nil
				s.unixSrv = nil
			}
			return fmt.Errorf("admin tcp listen: %w", err)
		}
		s.tcpLn = ln
		s.tcpSrv = &http.Server{
			Handler:           s.handler(true),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
		}
	}
	if s.unixSrv != nil && s.unixLn != nil {
		srv, ln := s.unixSrv, s.unixLn
		go func() { _ = srv.Serve(ln) }()
	}
	if s.tcpSrv != nil && s.tcpLn != nil {
		srv, ln := s.tcpSrv, s.tcpLn
		go func() { _ = srv.Serve(ln) }()
	}
	s.started = true
	return nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	us, ts := s.unixSrv, s.tcpSrv
	sockPath := s.cfg.SocketPath
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if us != nil {
		_ = us.Shutdown(ctx)
	}
	if ts != nil {
		_ = ts.Shutdown(ctx)
	}
	if sockPath != "" {
		_ = os.Remove(sockPath)
	}
	return nil
}

func (s *Server) listBackups() []BackupEntry {
	var dirs []string
	if s.cfg.DataDir != "" {
		dirs = append(dirs, filepath.Join(s.cfg.DataDir, "world", "backups"))
		dirs = append(dirs, filepath.Join(s.cfg.DataDir, "world-acvd", "backups"))
		dirs = append(dirs, filepath.Join(s.cfg.DataDir, "backups"))
	}
	seen := make(map[string]bool)
	var out []BackupEntry
	for _, dir := range dirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			full := filepath.Join(dir, e.Name())
			if seen[full] {
				continue
			}
			seen[full] = true
			if info, err := e.Info(); err == nil {
				out = append(out, BackupEntry{
					Name:        e.Name(),
					Path:        full,
					SizeBytes:   info.Size(),
					ModifiedSec: info.ModTime().UTC().Unix(),
				})
			}
		}
	}
	if s.cfg.Backups != nil {
		for _, e := range s.cfg.Backups.List() {
			if seen[e.Path] {
				continue
			}
			seen[e.Path] = true
			out = append(out, BackupEntry{Name: e.Name, Path: e.Path, SizeBytes: e.SizeBytes, ModifiedSec: e.CreatedUnix})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModifiedSec > out[j].ModifiedSec })
	return out
}

func (s *Server) snapshotStatus() *backup.Status {
	if s.cfg.Backups == nil {
		return nil
	}
	st := s.cfg.Backups.Status()
	return &st
}

func writeAdminJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeAdminBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Method != http.MethodPost {
		writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "failed reading request body"})
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body"})
		return false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body"})
		return false
	}
	return true
}

func (s *Server) handler(requireBearer bool) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/admin/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
			return
		}
		backups := s.listBackups()
		var lastBak int64
		if len(backups) > 0 {
			lastBak = backups[0].ModifiedSec
		}
		resp := HealthResponse{
			TimeUnix:       time.Now().UTC().Unix(),
			DataDir:        s.cfg.DataDir,
			HTTPAddr:       s.cfg.HTTPAddr,
			AdminSocket:    s.cfg.SocketPath,
			AdminTCP:       s.TCPAddr(),
			GoVersion:      runtime.Version(),
			Goroutines:     runtime.NumGoroutine(),
			Disk:           queryDiskInfo(s.cfg.DataDir),
			LastBackupUnix: lastBak,
			BackupCount:    len(backups),
			Snapshots:      s.snapshotStatus(),
			RPCN:           s.rpcn.Stats(r.Context()),
		}
		if s.cfg.Relay != nil {
			rs := s.cfg.Relay.AdminRelayStatus()
			resp.Relay = &rs
			resp.Announcement = s.cfg.Relay.ActiveAnnouncement()
			resp.RecentEvents = s.cfg.Relay.AdminEventLog(10, "", "")
		} else {
			s.mu.Lock()
			n := len(s.logs)
			start := max(0, n-10)
			resp.RecentEvents = append([]psnr.AdminLogEntry(nil), s.logs[start:]...)
			s.mu.Unlock()
		}
		if s.cfg.World != nil {
			ws := s.cfg.World.StatusSnapshot()
			resp.World = &ws
		}
		if len(s.worlds) > 0 || s.cfg.World != nil {
			resp.Worlds = make(map[string]*world.WorldStatus, len(s.worlds)+1)
			for title := range s.worlds {
				if srv := s.worldForTitle(title); srv != nil {
					ws := srv.StatusSnapshot()
					resp.Worlds[title] = &ws
				}
			}
			if s.cfg.World != nil {
				ws := s.cfg.World.StatusSnapshot()
				resp.Worlds[worldcore.TitleACV] = &ws
			}
		}
		if len(s.cfg.ExtraWorldStatus) > 0 {
			resp.ExtraWorlds = make(map[string]any, len(s.cfg.ExtraWorldStatus))
			for title, fn := range s.cfg.ExtraWorldStatus {
				if fn != nil {
					resp.ExtraWorlds[title] = fn()
				}
			}
		}
		writeAdminJSON(w, http.StatusOK, resp)
	})

	resolveAdminWorld := func(w http.ResponseWriter, r *http.Request) (string, *world.Server, bool) {
		rawTitle := r.URL.Query().Get("title")
		norm, ok := worldcore.NormalizeTitle(rawTitle)
		if !ok {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("invalid world title %q", rawTitle)})
			return "", nil, false
		}
		if norm == "" {
			norm = worldcore.TitleACV
		}
		return norm, s.worldForTitle(norm), true
	}

	mux.HandleFunc("/admin/v1/worlds", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
			return
		}
		titles := []string{worldcore.TitleACV, worldcore.TitleACVD}
		seen := map[string]bool{worldcore.TitleACV: true, worldcore.TitleACVD: true}
		for t := range s.worlds {
			if !seen[t] {
				titles = append(titles, t)
				seen[t] = true
			}
		}
		for t := range s.cfg.ExtraWorldStatus {
			if !seen[t] {
				titles = append(titles, t)
				seen[t] = true
			}
		}
		type worldSummary struct {
			Title   string `json:"title"`
			Enabled bool   `json:"enabled"`
			Status  any    `json:"status,omitempty"`
		}
		out := make([]worldSummary, 0, len(titles))
		for _, title := range titles {
			ws := s.worldForTitle(title)
			if ws != nil {
				st := ws.StatusSnapshot()
				out = append(out, worldSummary{Title: title, Enabled: true, Status: &st})
				continue
			}
			if fn := s.cfg.ExtraWorldStatus[title]; fn != nil {
				out = append(out, worldSummary{Title: title, Enabled: true, Status: fn()})
				continue
			}
			out = append(out, worldSummary{Title: title, Enabled: false})
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"worlds": out})
	})

	// ---- Relay Rooms / Pilots / Bans ----
	mux.HandleFunc("/admin/v1/rooms", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusOK, map[string]any{"rooms": []any{}})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"rooms": s.cfg.Relay.AdminListRooms()})
	})
	mux.HandleFunc("/admin/v1/rooms/close", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID uint64 `json:"id"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "relay not active"})
			return
		}
		if err := s.cfg.Relay.AdminCloseRoom(req.ID); err != nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "closed_room": req.ID})
	})

	mux.HandleFunc("/admin/v1/pilots", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusOK, map[string]any{"pilots": []any{}})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"pilots": s.cfg.Relay.AdminListPilots()})
	})
	mux.HandleFunc("/admin/v1/pilots/kick", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "relay not active"})
			return
		}
		kicked := s.cfg.Relay.AdminKickPilot(req.Name)
		if kicked == 0 {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("pilot %q not online on relay", req.Name)})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "kicked": kicked})
	})

	mux.HandleFunc("/admin/v1/bans", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusOK, map[string]any{"bans": []any{}})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"bans": s.cfg.Relay.AdminListBans()})
	})
	mux.HandleFunc("/admin/v1/bans/add", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "relay not active"})
			return
		}
		kicked, err := s.cfg.Relay.AdminBanCallsign(req.Name)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "callsign": req.Name, "kicked": kicked})
	})
	mux.HandleFunc("/admin/v1/bans/remove", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "relay not active"})
			return
		}
		if err := s.cfg.Relay.AdminUnbanCallsign(req.Name); err != nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "callsign": req.Name})
	})

	// ---- World Mode Administration ----
	mux.HandleFunc("/admin/v1/world", func(w http.ResponseWriter, r *http.Request) {
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusOK, map[string]any{"enabled": false, "title": title})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"enabled": true, "title": title, "detail": ws.AdminDetail()})
	})
	mux.HandleFunc("/admin/v1/world/season/advance", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ResetTerritories bool   `json:"reset_territories"`
			ExpectedSeason   uint32 `json:"expected_season"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		var bak string
		var bakErr error
		if !req.ResetTerritories {
			if req.ExpectedSeason > 0 {
				if cur := ws.StatusSnapshot().Season.Number; cur != req.ExpectedSeason {
					writeAdminJSON(w, http.StatusConflict, map[string]any{
						"ok":    false,
						"error": fmt.Sprintf("season conflict: current season is %d, expected %d", cur, req.ExpectedSeason),
					})
					return
				}
			}
			bak, bakErr = ws.AdminBackupVerified("")
		}
		seas, verifiedBak, err := ws.AdminAdvanceSeasonWithExpectation(req.ResetTerritories, req.ExpectedSeason)
		if verifiedBak != "" {
			bak = verifiedBak
		}
		if err != nil {
			code := http.StatusInternalServerError
			if strings.Contains(err.Error(), "season conflict") {
				code = http.StatusConflict
			}
			resp := map[string]any{"ok": false, "error": err.Error(), "backup": bak}
			if bakErr != nil {
				resp["backup_error"] = bakErr.Error()
			}
			writeAdminJSON(w, code, resp)
			return
		}
		bakLabel := "none"
		if bak != "" {
			bakLabel = filepath.Base(bak)
		}
		s.logEvent("world", "warn", fmt.Sprintf("[%s] Advanced season -> %s (reset_territories=%v, backup=%s)", title, seas.Name, req.ResetTerritories, bakLabel))
		resp := map[string]any{"ok": true, "title": title, "season": seas, "backup": bak}
		if bakErr != nil && !strings.Contains(bakErr.Error(), "memory-only") {
			resp["backup_error"] = bakErr.Error()
		}
		writeAdminJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("/admin/v1/world/season/days", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Days int `json:"days"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		seas, err := ws.AdminSetSeasonDays(req.Days)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("world", "info", fmt.Sprintf("[%s] Set season duration to %d days", title, req.Days))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "season": seas})
	})
	mux.HandleFunc("/admin/v1/world/boss/override", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Mode   string `json:"mode"`
			BossID uint32 `json:"boss_id"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		ov, err := ws.AdminSetBossOverride(req.Mode, req.BossID)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("world", "info", fmt.Sprintf("[%s] Boss override set to mode=%s boss_id=%d", title, ov.Mode, ov.BossID))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "boss_override": ov})
	})
	mux.HandleFunc("/admin/v1/world/boss/flags", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AllBossWeekend       *bool `json:"all_boss_weekend"`
			PublishBosses        *bool `json:"publish_bosses"`
			AutoResetTerritories *bool `json:"auto_reset_territories"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		if err := ws.AdminSetBossFlags(req.AllBossWeekend, req.PublishBosses); err != nil {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if req.AutoResetTerritories != nil {
			if err := ws.AdminSetAutoResetTerritories(*req.AutoResetTerritories); err != nil {
				writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		s.logEvent("world", "info", fmt.Sprintf("[%s] Updated World schedule flags", title))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title})
	})
	mux.HandleFunc("/admin/v1/world/teams/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID uint32 `json:"id"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		bak, bakErr := ws.AdminBackupVerified("")
		if bakErr != nil && !strings.Contains(bakErr.Error(), "memory-only") {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":    false,
				"error": "pre-delete backup failed (team NOT deleted): " + bakErr.Error(),
			})
			return
		}
		if err := ws.AdminDeleteTeam(req.ID); err != nil {
			resp := map[string]any{"ok": false, "error": err.Error(), "backup": bak}
			writeAdminJSON(w, http.StatusNotFound, resp)
			return
		}
		s.logEvent("world", "warn", fmt.Sprintf("[%s] Deleted World team #%d", title, req.ID))
		resp := map[string]any{"ok": true, "title": title, "deleted_team": req.ID, "backup": bak}
		writeAdminJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("/admin/v1/world/territories/set", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			BlockID uint32 `json:"block_id"`
			TeamID  uint32 `json:"team_id"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		b, err := ws.AdminSetTerritoryOwner(req.BlockID, req.TeamID)
		if err != nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("world", "info", fmt.Sprintf("[%s] Assigned territory block #%d -> team #%d", title, req.BlockID, req.TeamID))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "block": b})
	})
	mux.HandleFunc("/admin/v1/world/territories/reset", func(w http.ResponseWriter, r *http.Request) {
		var dummy map[string]any
		if !decodeAdminBody(w, r, &dummy) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		bak, bakErr := ws.AdminBackupVerified("")
		if bakErr != nil && !strings.Contains(bakErr.Error(), "memory-only") {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("pre-reset backup failed (territories not reset): %v", bakErr),
			})
			return
		}
		if err := ws.AdminResetTerritories(); err != nil {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error(), "backup": bak})
			return
		}
		s.logEvent("world", "warn", fmt.Sprintf("[%s] Reset all Conquest territories to NPC control", title))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "backup": bak})
	})
	mux.HandleFunc("/admin/v1/world/pilots/money", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Pilot string `json:"pilot"`
			Money uint64 `json:"money"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		pinfo, err := ws.AdminSetPilotMoney(req.Pilot, req.Money)
		if err != nil {
			code := http.StatusBadRequest
			if strings.Contains(err.Error(), "not found") {
				code = http.StatusNotFound
			}
			writeAdminJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("world", "warn", fmt.Sprintf("[%s] Set World pilot %s (#%d) balance -> %d Au", title, pinfo.OnlineID, pinfo.ID, pinfo.Money))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "pilot": pinfo})
	})
	mux.HandleFunc("/admin/v1/world/pilots/kick", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Pilot string `json:"pilot"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		kicked, err := ws.AdminKickWorldSession(req.Pilot)
		if err != nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("world", "warn", fmt.Sprintf("[%s] Kicked World session(s) for pilot %q (%d dropped)", title, req.Pilot, kicked))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "pilot": req.Pilot, "kicked": kicked})
	})
	mux.HandleFunc("/admin/v1/world/notices/send", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Pilot string `json:"pilot"`
			Type  uint32 `json:"type"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		delivered, err := ws.AdminSendNotice(req.Pilot, req.Type)
		if err != nil {
			code := http.StatusBadRequest
			if strings.Contains(err.Error(), "not found") {
				code = http.StatusNotFound
			}
			writeAdminJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		targetLabel := strings.TrimSpace(req.Pilot)
		if targetLabel == "" {
			targetLabel = "all"
		}
		s.logEvent("world", "info", fmt.Sprintf("[%s] Queued Team News notice #%d -> %s (%d pilot(s))", title, req.Type, targetLabel, delivered))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "type": req.Type, "target": targetLabel, "delivered": delivered})
	})
	mux.HandleFunc("/admin/v1/world/junk/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LineupID uint32 `json:"lineup_id"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		if err := ws.AdminDeleteJunkListing(req.LineupID); err != nil {
			code := http.StatusBadRequest
			if strings.Contains(err.Error(), "not found") {
				code = http.StatusNotFound
			}
			writeAdminJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("world", "warn", fmt.Sprintf("[%s] Removed Junk Shop listing #%d", title, req.LineupID))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "deleted_lineup_id": req.LineupID})
	})
	mux.HandleFunc("/admin/v1/world/junk/clear", func(w http.ResponseWriter, r *http.Request) {
		var dummy map[string]any
		if !decodeAdminBody(w, r, &dummy) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q", title)})
			return
		}
		n, err := ws.AdminClearJunkShop()
		if err != nil {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("world", "warn", fmt.Sprintf("[%s] Cleared Used/Junk Shop (%d listing(s) removed)", title, n))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "removed": n})
	})

	// ---- Backups ----
	mux.HandleFunc("/admin/v1/backups", func(w http.ResponseWriter, r *http.Request) {
		writeAdminJSON(w, http.StatusOK, map[string]any{"backups": s.listBackups(), "snapshots": s.snapshotStatus()})
	})
	mux.HandleFunc("/admin/v1/backup/full", func(w http.ResponseWriter, r *http.Request) {
		var req struct{}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		if s.cfg.Backups == nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "full snapshots are not available on this server"})
			return
		}
		// A snapshot can outlast the server's default write timeout.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(snapshotCallTimeout))
		// Detached from the request so a dropped admin connection cannot abort a half-written archive.
		res, err := s.cfg.Backups.Snapshot(context.Background())
		if err != nil {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": res})
	})
	mux.HandleFunc("/admin/v1/backup", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Dest string `json:"dest"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		title, ws, ok := resolveAdminWorld(w, r)
		if !ok {
			return
		}
		if ws == nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("world server not enabled for %q (nothing to snapshot)", title)})
			return
		}
		path, err := ws.AdminBackup(req.Dest)
		if err != nil {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.logEvent("admin", "info", fmt.Sprintf("[%s] Created atomic World backup: %s", title, filepath.Base(path)))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "title": title, "path": path})
	})
	mux.HandleFunc("/admin/v1/backup/verify", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		want := strings.TrimSpace(req.Name)
		if want == "" || !strings.HasSuffix(want, ".tar.gz") {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "select a .tar.gz full snapshot archive to verify"})
			return
		}
		var targetPath string
		for _, bk := range s.listBackups() {
			if bk.Name == want {
				targetPath = bk.Path
				break
			}
		}
		if targetPath == "" {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("snapshot %q not found", want)})
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(snapshotCallTimeout))
		man, err := backup.Verify(targetPath)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "name": want, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "name": want, "manifest": man})
	})

	// ---- RPCN DB Accounts ----
	mux.HandleFunc("/admin/v1/rpcn/stats", func(w http.ResponseWriter, r *http.Request) {
		writeAdminJSON(w, http.StatusOK, s.rpcn.Stats(r.Context()))
	})
	mux.HandleFunc("/admin/v1/rpcn/users", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		users, err := s.rpcn.ListUsers(r.Context(), q, lim)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "users": users})
	})
	mux.HandleFunc("/admin/v1/rpcn/ban", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		bak, err := s.rpcn.SetBanned(r.Context(), req.Username, true)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "backup": bak})
			return
		}
		s.logEvent("rpcn", "warn", fmt.Sprintf("Banned RPCN user %q", req.Username))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "username": req.Username, "banned": true, "backup": bak})
	})
	mux.HandleFunc("/admin/v1/rpcn/unban", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		bak, err := s.rpcn.SetBanned(r.Context(), req.Username, false)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "backup": bak})
			return
		}
		s.logEvent("rpcn", "info", fmt.Sprintf("Unbanned RPCN user %q", req.Username))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "username": req.Username, "banned": false, "backup": bak})
	})
	mux.HandleFunc("/admin/v1/rpcn/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		bak, err := s.rpcn.DeleteUser(r.Context(), req.Username)
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "backup": bak})
			return
		}
		s.logEvent("rpcn", "warn", fmt.Sprintf("Deleted RPCN user %q", req.Username))
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "username": req.Username, "deleted": true, "backup": bak})
	})

	// ---- Server Announcement / MOTD ----
	mux.HandleFunc("/admin/v1/motd", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "relay server not active"})
			return
		}
		if r.Method == http.MethodGet {
			stored := s.cfg.Relay.StoredAnnouncement()
			active := stored != nil && !stored.IsExpiredAt(time.Now().UTC())
			writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "active": active, "announcement": stored})
			return
		}
		var req struct {
			Level       string `json:"level"`
			Title       string `json:"title"`
			Message     string `json:"message"`
			URL         string `json:"url"`
			TTLSec      int64  `json:"ttl_sec"`
			ExpiresUnix int64  `json:"expires_unix"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		exp := req.ExpiresUnix
		if req.TTLSec < 0 {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "ttl_sec must be >= 0"})
			return
		}
		if req.TTLSec > 0 {
			exp = time.Now().UTC().Unix() + req.TTLSec
		}
		ann, err := s.cfg.Relay.AdminSetAnnouncement(psnr.Announcement{
			Level:       req.Level,
			Title:       req.Title,
			Message:     req.Message,
			URL:         req.URL,
			ExpiresUnix: exp,
		})
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "active": !ann.IsExpiredAt(time.Now().UTC()), "announcement": ann, "world_welcome_bridged": s.cfg.World != nil})
	})
	mux.HandleFunc("/admin/v1/motd/clear", func(w http.ResponseWriter, r *http.Request) {
		var req struct{}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		if s.cfg.Relay == nil {
			writeAdminJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "relay server not active"})
			return
		}
		if err := s.cfg.Relay.AdminClearAnnouncement(); err != nil {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"ok": true, "cleared": true, "world_welcome_bridged": s.cfg.World != nil})
	})

	// ---- Logs ----
	mux.HandleFunc("/admin/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		svc := r.URL.Query().Get("service")
		lvl := r.URL.Query().Get("level")
		var entries []psnr.AdminLogEntry
		if s.cfg.Relay != nil {
			entries = s.cfg.Relay.AdminEventLog(lim, svc, lvl)
		} else {
			svc = strings.ToLower(strings.TrimSpace(svc))
			lvl = strings.ToLower(strings.TrimSpace(lvl))
			if lim <= 0 || lim > 256 {
				lim = 50
			}
			s.mu.Lock()
			for i := len(s.logs) - 1; i >= 0 && len(entries) < lim; i-- {
				e := s.logs[i]
				if svc != "" && !strings.EqualFold(e.Service, svc) {
					continue
				}
				if lvl != "" && !strings.EqualFold(e.Level, lvl) {
					continue
				}
				entries = append(entries, e)
			}
			s.mu.Unlock()
			for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
				entries[i], entries[j] = entries[j], entries[i]
			}
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{"entries": entries})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requireBearer {
			auth := r.Header.Get("Authorization")
			want := "Bearer " + s.token
			if len(auth) != len(want) || subtle.ConstantTimeCompare([]byte(auth), []byte(want)) != 1 {
				writeAdminJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized (missing/invalid admin bearer token)"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}
