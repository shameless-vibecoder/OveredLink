// SPDX-License-Identifier: MIT
package world

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// SeasonState describes the active Conquest / World season window.
type SeasonState struct {
	Number    uint32 `json:"number"`
	Name      string `json:"name"`
	StartUnix int64  `json:"start_unix"`
	EndUnix   int64  `json:"end_unix"`
}

// SeasonRecord stores the winner snapshot when a season rotates.
type SeasonRecord struct {
	Number     uint32 `json:"number"`
	Name       string `json:"name"`
	EndUnix    int64  `json:"end_unix"`
	TopTeam    string `json:"top_team,omitempty"`
	TeamCount  int    `json:"team_count"`
	PilotCount int    `json:"pilot_count"`
}

// BossSpec defines a World Boss / Extra Mission entry in the rotation schedule.
type BossSpec struct {
	ID   uint32 `json:"id"`
	Name string `json:"name"`
}

// BossWindow describes an active or upcoming World Boss availability window.
type BossWindow struct {
	ID        uint32 `json:"id"`
	Name      string `json:"name"`
	StartUnix int64  `json:"start_unix"`
	EndUnix   int64  `json:"end_unix"`
	Active    bool   `json:"active"`
}

// TeamSummary is a public, non-sensitive summary for the web portal.
type TeamSummary struct {
	ID      uint32 `json:"id"`
	Name    string `json:"name"`
	Tag     string `json:"tag,omitempty"`
	Members int    `json:"members"`
}

// PilotCardSummary is a public read-only summary for shareable pilot cards.
type PilotCardSummary struct {
	Found    bool   `json:"found"`
	Pilot    string `json:"pilot"`
	TeamID   uint32 `json:"team_id,omitempty"`
	TeamName string `json:"team_name,omitempty"`
	TeamTag  string `json:"team_tag,omitempty"`
	Online   bool   `json:"online"`
}

// WorldStatus is exported to /api/world/status and /api/stats.
type WorldStatus struct {
	Enabled           bool              `json:"enabled"`
	WorldEpoch        string            `json:"world_epoch,omitempty"`
	OnlinePilots      int               `json:"online_pilots"`
	RegisteredPilots  int               `json:"registered_pilots"`
	Teams             int               `json:"teams"`
	ActiveMercenaries int               `json:"active_mercenaries"`
	ActiveSessions    int               `json:"active_sessions"`
	Season            SeasonState       `json:"season"`
	ActiveBosses      []BossWindow      `json:"active_bosses"`
	UpcomingBosses    []BossWindow      `json:"upcoming_bosses"`
	TopTeams          []TeamSummary     `json:"top_teams"`
	HallOfFame        []SeasonRecord    `json:"hall_of_fame,omitempty"`
	Conquest          *ConquestSnapshot `json:"conquest,omitempty"`
	PersistDegraded   bool              `json:"persist_degraded,omitempty"`
}

// DefaultBossCatalog lists Armored Core V's iconic Extra / World Boss encounters.
// Operators can override IDs or schedules via Config.BossCatalog.
var DefaultBossCatalog = []BossSpec{
	{ID: 1, Name: "Exusia"},
	{ID: 2, Name: "Type-D No.5"},
	{ID: 3, Name: "LiV"},
	{ID: 4, Name: "Raijin"},
	{ID: 5, Name: "St. Elmo"},
	{ID: 6, Name: "LLL"},
}

func clampSeasonDays(days int) int {
	if days <= 0 {
		return 30
	}
	if days > 365 {
		return 365
	}
	return days
}

func clampBossHours(hours int) int {
	if hours <= 0 {
		return 48
	}
	if hours > 720 {
		return 720
	}
	return hours
}

func defaultSeason(now time.Time, days int) SeasonState {
	days = clampSeasonDays(days)
	start := now.UTC().Truncate(time.Hour)
	return SeasonState{
		Number:    1,
		Name:      "Season 1",
		StartUnix: start.Unix(),
		EndUnix:   start.Add(time.Duration(days) * 24 * time.Hour).Unix(),
	}
}

// ensureSeasonCurrentLocked advances the season automatically if EndUnix has passed.
// Must be called under s.mu.
func (s *Server) ensureSeasonCurrentLocked(now time.Time) bool {
	days := clampSeasonDays(s.cfg.SeasonDays)
	if s.season.Number == 0 || s.season.EndUnix <= s.season.StartUnix {
		s.season = defaultSeason(now, days)
		return true
	}
	nowUnix := now.UTC().Unix()
	if nowUnix < s.season.EndUnix {
		return false
	}
	topName := ""
	if top := s.topTeamsLocked(1); len(top) > 0 {
		topName = top[0].Name
	}
	s.hallOfFame = append(s.hallOfFame, SeasonRecord{
		Number:     s.season.Number,
		Name:       s.season.Name,
		EndUnix:    s.season.EndUnix,
		TopTeam:    topName,
		TeamCount:  len(s.teams),
		PilotCount: len(s.players),
	})
	if len(s.hallOfFame) > 24 {
		s.hallOfFame = s.hallOfFame[len(s.hallOfFame)-24:]
	}
	nextNum := s.season.Number + 1
	start := now.UTC().Truncate(time.Hour)
	s.season = SeasonState{
		Number:    nextNum,
		Name:      fmt.Sprintf("Season %d", nextNum),
		StartUnix: start.Unix(),
		EndUnix:   start.Add(time.Duration(days) * 24 * time.Hour).Unix(),
	}
	return true
}

func (s *Server) bossScheduleAt(now time.Time) (active []BossWindow, upcoming []BossWindow) {
	catalog := s.cfg.BossCatalog
	if len(catalog) == 0 {
		catalog = DefaultBossCatalog
	}
	if len(catalog) == 0 {
		return nil, nil
	}
	now = now.UTC()
	rotHours := clampBossHours(s.cfg.BossRotateHours)
	slotSec := int64(rotHours) * 3600
	epochSlot := now.Unix() / slotSec
	slotStart := epochSlot * slotSec
	slotEnd := slotStart + slotSec

	// Admin boss override ("all" or "single").
	switch s.bossOverride.Mode {
	case "all":
		for _, b := range catalog {
			active = append(active, BossWindow{
				ID:        b.ID,
				Name:      b.Name,
				StartUnix: slotStart,
				EndUnix:   slotEnd,
				Active:    true,
			})
		}
		return active, nil
	case "single":
		for _, b := range catalog {
			if b.ID == s.bossOverride.BossID {
				active = append(active, BossWindow{
					ID:        b.ID,
					Name:      b.Name,
					StartUnix: slotStart,
					EndUnix:   slotEnd,
					Active:    true,
				})
				return active, nil
			}
		}
	}

	// Weekend All-Bosses Surge (Saturday & Sunday UTC) when enabled.
	wd := now.Weekday()
	if s.cfg.AllBossesWeekend && (wd == time.Saturday || wd == time.Sunday) {
		dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		if wd == time.Sunday {
			dayStart = dayStart.Add(-24 * time.Hour)
		}
		weekendEnd := dayStart.Add(48 * time.Hour)
		for _, b := range catalog {
			active = append(active, BossWindow{
				ID:        b.ID,
				Name:      b.Name,
				StartUnix: dayStart.Unix(),
				EndUnix:   weekendEnd.Unix(),
				Active:    true,
			})
		}
		return active, nil
	}

	idx := int(epochSlot % int64(len(catalog)))
	if idx < 0 {
		idx += len(catalog)
	}
	cur := catalog[idx]
	active = append(active, BossWindow{
		ID:        cur.ID,
		Name:      cur.Name,
		StartUnix: slotStart,
		EndUnix:   slotEnd,
		Active:    true,
	})
	if len(catalog) > 1 {
		next := catalog[(idx+1)%len(catalog)]
		upcoming = append(upcoming, BossWindow{
			ID:        next.ID,
			Name:      next.Name,
			StartUnix: slotEnd,
			EndUnix:   slotEnd + slotSec,
			Active:    false,
		})
	}
	return active, upcoming
}

func (s *Server) activeBossProtoList(now time.Time) []BossMissionInfo {
	if !s.cfg.PublishBossMissions {
		// Opt-in flag so default Phase 1/2 servers stay safe until exact retail
		// boss mission IDs are verified against a live client menu capture.
		return nil
	}
	active, _ := s.bossScheduleAt(now)
	out := make([]BossMissionInfo, 0, len(active))
	for _, b := range active {
		out = append(out, BossMissionInfo{
			F1: b.ID,
			F2: dateTimeFrom(time.Unix(b.StartUnix, 0).UTC()),
			F3: dateTimeFrom(time.Unix(b.EndUnix, 0).UTC()),
		})
	}
	return out
}

func (s *Server) topTeamsLocked(limit int) []TeamSummary {
	out := make([]TeamSummary, 0, len(s.teams))
	for _, tm := range s.teams {
		name := strings.TrimSpace(string(tm.F3))
		if name == "" {
			name = fmt.Sprintf("Team #%d", tm.F1)
		}
		out = append(out, TeamSummary{
			ID:      tm.F1,
			Name:    name,
			Tag:     strings.TrimSpace(string(tm.F4)),
			Members: len(tm.F7),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Members != out[j].Members {
			return out[i].Members > out[j].Members
		}
		return out[i].ID < out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// StatusSnapshot returns a thread-safe public status summary for the web UI.
func (s *Server) StatusSnapshot() WorldStatus {
	now := time.Now().UTC()
	var persistSnap *persistedState
	var persistGen uint64
	s.mu.Lock()
	if s.ensureSeasonCurrentLocked(now) && s.store != nil {
		if s.markStateDirtyLocked() {
			cp := s.snapshotPersistedStateLocked()
			persistSnap = &cp
			persistGen = s.stateGen
		}
	}
	online := 0
	for _, ss := range s.sessions {
		if ss.peer != nil {
			online++
		}
	}
	s.sweepExpiredMercenariesLocked(now)
	s.sweepExpiredSessionsLocked(now)
	s.sweepConquestLocked(now)
	active, upcoming := s.bossScheduleAt(now)
	conq := s.conquestSnapshotLocked(now)
	st := WorldStatus{
		Enabled:           true,
		WorldEpoch:        s.worldEpoch,
		OnlinePilots:      online,
		RegisteredPilots:  len(s.players),
		Teams:             len(s.teams),
		ActiveMercenaries: len(s.mercenaries),
		ActiveSessions:    len(s.matchingSessions) + len(s.battleSessions),
		Season:            s.season,
		ActiveBosses:      active,
		UpcomingBosses:    upcoming,
		TopTeams:          s.topTeamsLocked(10),
		HallOfFame:        append([]SeasonRecord(nil), s.hallOfFame...),
		Conquest:          &conq,
		PersistDegraded:   s.lastPersistErr != "",
	}
	s.mu.Unlock()
	if persistSnap != nil {
		_ = s.persistSnapshot(*persistSnap, persistGen)
	}
	return st
}

// LookupPilotCard returns a read-only public Pilot Card summary for a pilot name.
func (s *Server) LookupPilotCard(name string) PilotCardSummary {
	clean := cleanIdentity([]byte(name))
	if clean == "" {
		return PilotCardSummary{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.lookupPlayer(clean)
	online := false
	for _, ss := range s.sessions {
		if ss.peer != nil && strings.EqualFold(ss.identity, clean) {
			online = true
			break
		}
	}
	if p == nil {
		return PilotCardSummary{Found: false, Pilot: clean, Online: online}
	}
	card := PilotCardSummary{
		Found:  true,
		Pilot:  string(p.info.F2),
		TeamID: p.info.F3,
		Online: online,
	}
	if card.Pilot == "" {
		card.Pilot = clean
	}
	if tm, ok := s.teams[p.info.F3]; ok {
		card.TeamName = strings.TrimSpace(string(tm.F3))
		card.TeamTag = strings.TrimSpace(string(tm.F4))
	}
	return card
}
