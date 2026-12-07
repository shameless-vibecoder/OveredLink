// SPDX-License-Identifier: MIT
package psnr

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxAdminEventLog = 256

// AdminLogEntry is a privacy-safe server event record (never logs client IPs).
type AdminLogEntry struct {
	TimeUnix int64  `json:"time_unix"`
	Service  string `json:"service"`
	Level    string `json:"level"`
	Message  string `json:"message"`
}

// AdminRelaySummary summarizes the Independent relay & RPCN bridge health.
type AdminRelaySummary struct {
	ServerName     string `json:"server_name"`
	UptimeSec      int64  `json:"uptime_sec"`
	RelayOnly      bool   `json:"relay_only"`
	Unranked       bool   `json:"unranked"`
	Listening      bool   `json:"listening"`
	ListenAddr     string `json:"listen_addr,omitempty"`
	OnlinePilots   int    `json:"online_pilots"`
	OpenRooms      int    `json:"open_rooms"`
	ActiveMatches  int    `json:"active_matches"`
	BannedCount    int    `json:"banned_count"`
	RPCNOnline     bool   `json:"rpcn_online"`
	RPCNPilots     int    `json:"rpcn_pilots"`
	RPCNConfigured bool   `json:"rpcn_configured"`
}

// AdminRoomView describes a live Independent relay room.
type AdminRoomView struct {
	ID         uint64   `json:"id"`
	Title      string   `json:"title"`
	Owner      string   `json:"owner"`
	Members    []string `json:"members"`
	MaxPlayers int      `json:"max_players"`
	InMatch    bool     `json:"in_match"`
	Flags      uint32   `json:"flags"`
}

// AdminPilotView describes a connected Independent relay pilot (no IP exposed).
type AdminPilotView struct {
	ID     uint32   `json:"id"`
	Name   string   `json:"name"`
	Title  string   `json:"title"`
	Region string   `json:"region"`
	Rooms  []uint64 `json:"rooms,omitempty"`
}

// AdminBanEntry represents a banned callsign on the Independent relay.
type AdminBanEntry struct {
	Callsign   string `json:"callsign"`
	BannedUnix int64  `json:"banned_unix"`
}

// RecordEvent appends a privacy-safe event to the in-memory admin ring buffer.
func (s *Server) RecordEvent(service, level, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordEventLocked(service, level, msg)
}

func (s *Server) recordEventLocked(service, level, msg string) {
	s.eventLog = append(s.eventLog, AdminLogEntry{
		TimeUnix: time.Now().UTC().Unix(),
		Service:  service,
		Level:    level,
		Message:  msg,
	})
	if len(s.eventLog) > maxAdminEventLog {
		s.eventLog = append([]AdminLogEntry(nil), s.eventLog[len(s.eventLog)-maxAdminEventLog:]...)
	}
}

func (s *Server) AdminEventLog(limit int, service, level string) []AdminLogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > maxAdminEventLog {
		limit = 100
	}
	service = strings.ToLower(strings.TrimSpace(service))
	level = strings.ToLower(strings.TrimSpace(level))
	out := make([]AdminLogEntry, 0, min(limit, len(s.eventLog)))
	for i := len(s.eventLog) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.eventLog[i]
		if service != "" && strings.ToLower(e.Service) != service {
			continue
		}
		if level != "" && strings.ToLower(e.Level) != level {
			continue
		}
		out = append(out, e)
	}
	// Return chronological order (oldest -> newest) for natural log reading.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (s *Server) AdminRelayStatus() AdminRelaySummary {
	st := s.snapshotStats()
	s.mu.Lock()
	listen := s.listener != nil
	listenAddr := ""
	if s.listener != nil {
		listenAddr = s.listener.Addr().String()
	}
	bannedCount := len(s.bannedNames)
	rpcnConfigured := s.cfg.RPCNStatsURL != "" || s.cfg.RPCNAddr != ""
	s.mu.Unlock()

	rpcnOn := false
	rpcnPilots := 0
	if st.RPCN != nil {
		rpcnOn = st.RPCN.Online
		rpcnPilots = st.RPCN.OnlinePilots
	}
	return AdminRelaySummary{
		ServerName:     st.ServerName,
		UptimeSec:      st.UptimeSec,
		RelayOnly:      st.RelayOnly,
		Unranked:       st.Unranked,
		Listening:      listen,
		ListenAddr:     listenAddr,
		OnlinePilots:   st.OnlinePilots,
		OpenRooms:      st.OpenRooms,
		ActiveMatches:  st.ActiveMatches,
		BannedCount:    bannedCount,
		RPCNOnline:     rpcnOn,
		RPCNPilots:     rpcnPilots,
		RPCNConfigured: rpcnConfigured,
	}
}

func (s *Server) AdminListRooms() []AdminRoomView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AdminRoomView, 0, len(s.rooms))
	for _, r := range s.rooms {
		owner := ""
		if o := r.members[r.owner]; o != nil {
			owner = o.name
		}
		mems := make([]string, 0, len(r.members))
		for _, m := range r.members {
			mems = append(mems, m.name)
		}
		sort.Strings(mems)
		out = append(out, AdminRoomView{
			ID:         r.id,
			Title:      r.title,
			Owner:      owner,
			Members:    mems,
			MaxPlayers: int(r.max),
			InMatch:    s.cfg.MatchFlag != 0 && (r.flags&s.cfg.MatchFlag) != 0,
			Flags:      r.flags,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) AdminCloseRoom(id uint64) error {
	s.mu.Lock()
	r := s.rooms[id]
	if r == nil {
		s.mu.Unlock()
		return fmt.Errorf("room #%d not found", id)
	}
	members := make([]*client, 0, len(r.members))
	for _, m := range r.members {
		members = append(members, m)
	}
	delete(s.rooms, id)
	for mid, m := range r.members {
		var k enc
		k.n64(r.id)
		s.send(m, Kicked, 0, k)
		delete(m.rooms, r.id)
		delete(r.members, mid)
	}
	s.recordEventLocked("admin", "warn", fmt.Sprintf("Closed Independent room #%d (%d members removed)", id, len(members)))
	s.mu.Unlock()
	return nil
}

func (s *Server) AdminListPilots() []AdminPilotView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AdminPilotView, 0, len(s.users))
	for _, u := range s.users {
		rids := make([]uint64, 0, len(u.rooms))
		for rid := range u.rooms {
			rids = append(rids, rid)
		}
		sort.Slice(rids, func(i, j int) bool { return rids[i] < rids[j] })
		out = append(out, AdminPilotView{
			ID:     u.id,
			Name:   u.name,
			Title:  u.title,
			Region: u.region.Region,
			Rooms:  rids,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) AdminKickPilot(name string) int {
	want := strings.ToLower(strings.TrimSpace(name))
	if want == "" {
		return 0
	}
	s.mu.Lock()
	var targets []*client
	for _, u := range s.users {
		if strings.ToLower(u.name) == want {
			targets = append(targets, u)
		}
	}
	if len(targets) > 0 {
		s.recordEventLocked("admin", "warn", fmt.Sprintf("Kicked relay pilot %q (%d session(s))", name, len(targets)))
	}
	s.mu.Unlock()
	for _, c := range targets {
		if c.conn != nil {
			_ = c.conn.Close()
		}
	}
	return len(targets)
}

func (s *Server) AdminBanCallsign(name string) (int, error) {
	clean := strings.TrimSpace(name)
	if !validPilotName(clean) {
		return 0, fmt.Errorf("invalid callsign %q", name)
	}
	key := strings.ToLower(clean)
	s.mu.Lock()
	s.bannedNames[key] = time.Now().UTC().Unix()
	err := s.saveBansLocked()
	s.recordEventLocked("admin", "warn", fmt.Sprintf("Banned relay callsign %q", clean))
	s.mu.Unlock()
	kicked := s.AdminKickPilot(clean)
	return kicked, err
}

func (s *Server) AdminUnbanCallsign(name string) error {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return fmt.Errorf("callsign required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bannedNames[key]; !ok {
		return fmt.Errorf("callsign %q is not banned", name)
	}
	delete(s.bannedNames, key)
	s.recordEventLocked("admin", "info", fmt.Sprintf("Unbanned relay callsign %q", name))
	return s.saveBansLocked()
}

func (s *Server) AdminListBans() []AdminBanEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AdminBanEntry, 0, len(s.bannedNames))
	for k, ts := range s.bannedNames {
		out = append(out, AdminBanEntry{Callsign: k, BannedUnix: ts})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Callsign < out[j].Callsign })
	return out
}

func (s *Server) loadBans() error {
	if s.cfg.DataDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "bans.json"))
	if err != nil {
		return err
	}
	var m map[string]int64
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	s.mu.Lock()
	for k, v := range m {
		s.bannedNames[strings.ToLower(k)] = v
	}
	s.mu.Unlock()
	return nil
}

func (s *Server) saveBansLocked() error {
	if s.cfg.DataDir == "" {
		return nil
	}
	raw, err := json.MarshalIndent(s.bannedNames, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := filepath.Join(s.cfg.DataDir, "bans.json")
	if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write symlink %s", dst)
	}
	tmp, err := os.CreateTemp(s.cfg.DataDir, "bans.json.tmp-*")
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
