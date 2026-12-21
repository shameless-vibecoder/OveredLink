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
// ID must match Armored Core V's missionmenudataparam.bin Category==3 row ID (3000..3004).
type BossSpec struct {
	ID     uint32 `json:"id"`
	Name   string `json:"name"`
	AreaID uint32 `json:"area_id,omitempty"` // wire Conquest area ID 1..8
}

// BossWindow describes an active or upcoming World Boss availability window.
type BossWindow struct {
	ID        uint32 `json:"id"`
	Name      string `json:"name"`
	AreaID    uint32 `json:"area_id,omitempty"`
	AreaName  string `json:"area_name,omitempty"`
	StartUnix int64  `json:"start_unix"`
	EndUnix   int64  `json:"end_unix"`
	Active    bool   `json:"active"`
}

// FlashpointInfo identifies the active weekly featured Conquest sector, or the
// end-of-season Finale window (final 4 days of a 60-day campaign).
type FlashpointInfo struct {
	AreaID       uint32 `json:"area_id,omitempty"`
	Code         string `json:"code,omitempty"`
	Name         string `json:"name,omitempty"`
	Week         int    `json:"week,omitempty"`
	TotalWeeks   int    `json:"total_weeks,omitempty"`
	StartUnix    int64  `json:"start_unix,omitempty"`
	EndUnix      int64  `json:"end_unix,omitempty"`
	FinaleActive bool   `json:"finale_active,omitempty"`
}

// TeamSummary is a public, non-sensitive summary for the web portal.
type TeamSummary struct {
	ID      uint32 `json:"id"`
	Name    string `json:"name"`
	Tag     string `json:"tag,omitempty"`
	Members int    `json:"members"`
	Blocks  int    `json:"blocks,omitempty"`
	Wins    uint32 `json:"wins,omitempty"`
}

// PilotCardSummary is a public read-only summary for shareable pilot cards.
type PilotCardSummary struct {
	Found        bool   `json:"found"`
	Pilot        string `json:"pilot"`
	TeamID       uint32 `json:"team_id,omitempty"`
	TeamName     string `json:"team_name,omitempty"`
	TeamTag      string `json:"team_tag,omitempty"`
	Online       bool   `json:"online"`
	PartsCount   int    `json:"parts_count,omitempty"`
	GrownParts   int    `json:"grown_parts,omitempty"`
	LastSeenUnix int64  `json:"last_seen_unix,omitempty"`
}

// WorldStatus is exported to /api/world/status and /api/stats.
type WorldStatus struct {
	Enabled              bool              `json:"enabled"`
	WorldEpoch           string            `json:"world_epoch,omitempty"`
	OnlinePilots         int               `json:"online_pilots"`
	RegisteredPilots     int               `json:"registered_pilots"`
	Teams                int               `json:"teams"`
	ActiveMercenaries    int               `json:"active_mercenaries"`
	ActiveSessions       int               `json:"active_sessions"`
	Season               SeasonState       `json:"season"`
	SeasonDays           int               `json:"season_days,omitempty"`
	AutoResetTerritories bool              `json:"auto_reset_territories,omitempty"`
	PublishBosses        bool              `json:"publish_bosses"`
	AllBossWeekend       bool              `json:"all_boss_weekend"`
	BossCatalogCount     int               `json:"boss_catalog_count,omitempty"`
	Flashpoint           *FlashpointInfo   `json:"flashpoint,omitempty"`
	BossScheduleMode     string            `json:"boss_schedule_mode,omitempty"`
	ActiveBosses         []BossWindow      `json:"active_bosses"`
	UpcomingBosses       []BossWindow      `json:"upcoming_bosses"`
	TopTeams             []TeamSummary     `json:"top_teams"`
	HallOfFame           []SeasonRecord    `json:"hall_of_fame,omitempty"`
	Conquest             *ConquestSnapshot `json:"conquest,omitempty"`
	PersistDegraded      bool              `json:"persist_degraded,omitempty"`
	QuarantinedBlobs     uint64            `json:"quarantined_blobs,omitempty"`
}

// DefaultBossCatalog lists Armored Core V's 5 retail Extra / World Boss encounters
// from BLUS30516 missionmenudataparam.bin (Category==3 rows 3000..3004, BossIconType 0..4).
// Operators can override IDs or schedules via Config.BossCatalog.
var DefaultBossCatalog = []BossSpec{
	{ID: 3000, Name: "Raijin", AreaID: 2},       // Huge Canyon (client AreaID 101)
	{ID: 3001, Name: "St. Elmo", AreaID: 7},     // Marine Facility (client AreaID 106)
	{ID: 3002, Name: "Type D No. 5", AreaID: 5}, // Executive Sector (client AreaID 104)
	{ID: 3003, Name: "L.L.L.", AreaID: 6},       // Abandoned Facility (client AreaID 105)
	{ID: 3004, Name: "Exusia", AreaID: 6},       // Abandoned Facility (client AreaID 105)
}

func (s *Server) bossCatalog() []BossSpec {
	if len(s.cfg.BossCatalog) > 0 {
		return s.cfg.BossCatalog
	}
	return DefaultBossCatalog
}

func normalizeBossOverride(ov BossOverride, catalog []BossSpec) BossOverride {
	mode := strings.ToLower(strings.TrimSpace(ov.Mode))
	switch mode {
	case "", "auto":
		return BossOverride{Mode: "auto"}
	case "all":
		return BossOverride{Mode: "all"}
	case "single":
		for _, b := range catalog {
			if b.ID == ov.BossID {
				return BossOverride{Mode: "single", BossID: b.ID}
			}
		}
		return BossOverride{Mode: "auto"}
	default:
		return BossOverride{Mode: "auto"}
	}
}

func areaNameByID(id uint32) string {
	for _, a := range DefaultConquestAreas {
		if a.ID == id {
			return a.Name
		}
	}
	return ""
}

func utcMidnight(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func clampSeasonDays(days int) int {
	if days <= 0 {
		return 60
	}
	if days > 365 {
		return 365
	}
	return days
}

func clampBossHours(hours int) int {
	if hours <= 0 {
		return 168
	}
	if hours > 720 {
		return 720
	}
	return hours
}

func defaultSeason(now time.Time, days int) SeasonState {
	days = clampSeasonDays(days)
	start := utcMidnight(now)
	return SeasonState{
		Number:    1,
		Name:      "Season 1",
		StartUnix: start.Unix(),
		EndUnix:   start.AddDate(0, 0, days).Unix(),
	}
}

// seasonFinaleSeconds returns the length of the end-of-season Finale window
// (all sectors open, all 5 World Bosses active continuously).
// For a 60-day season: Days 1-56 = 8 weekly Flashpoints (1 per Conquest Area)
// and Days 57-60 = 4-day Season Finale ending cleanly at 00:00:00Z.
func seasonFinaleSeconds(startUnix, endUnix int64) int64 {
	total := endUnix - startUnix
	if total >= 14*86400 {
		return 4 * 86400
	}
	if total >= 5*86400 {
		return 86400
	}
	return 0
}

func (s *Server) flashpointAtLocked(now time.Time) FlashpointInfo {
	if len(DefaultConquestAreas) == 0 || s.season.EndUnix <= s.season.StartUnix {
		return FlashpointInfo{}
	}
	nowUnix := now.UTC().Unix()
	finaleSec := seasonFinaleSeconds(s.season.StartUnix, s.season.EndUnix)
	finaleStart := s.season.EndUnix - finaleSec
	campaignSec := finaleStart - s.season.StartUnix
	totalWeeks := 0
	if campaignSec > 0 {
		totalWeeks = int((campaignSec + 7*86400 - 1) / (7 * 86400))
	}
	if finaleSec > 0 && nowUnix >= finaleStart && nowUnix < s.season.EndUnix {
		return FlashpointInfo{
			TotalWeeks:   totalWeeks,
			StartUnix:    finaleStart,
			EndUnix:      s.season.EndUnix,
			FinaleActive: true,
		}
	}
	elapsed := nowUnix - s.season.StartUnix
	if elapsed < 0 {
		elapsed = 0
	}
	weekIdx := int(elapsed / (7 * 86400))
	area := DefaultConquestAreas[weekIdx%len(DefaultConquestAreas)]
	weekStart := s.season.StartUnix + int64(weekIdx)*7*86400
	weekEnd := weekStart + 7*86400
	if finaleSec > 0 && weekEnd > finaleStart {
		weekEnd = finaleStart
	} else if weekEnd > s.season.EndUnix {
		weekEnd = s.season.EndUnix
	}
	return FlashpointInfo{
		AreaID:       area.ID,
		Code:         area.Code,
		Name:         area.Name,
		Week:         weekIdx + 1,
		TotalWeeks:   totalWeeks,
		StartUnix:    weekStart,
		EndUnix:      weekEnd,
		FinaleActive: false,
	}
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// clearSeasonEphemeralLocked drops queued Conquest matching registrations and
// unstarted arbitrations when a season rolls over so pre-rollover queues cannot
// bleed into Season N+1. Already-started battles keep running with their original
// seasonGen and settle without mutating Season N+1 blocks.
func (s *Server) clearSeasonEphemeralLocked() {
	for id, ms := range s.matchingSessions {
		if ms.isConquest() {
			delete(s.matchingSessions, id)
		}
	}
	for k, a := range s.arbitrations {
		if a.started {
			continue
		}
		if a.isAttacker && a.locked {
			if b := s.territories[a.blockID]; b != nil {
				s.releaseBlockLockByArbLocked(b, a.attackerTeamID, a.key)
			}
		}
		delete(s.arbitrations, k)
	}
	// Clear all territory locks on season rollover (even when resetTerritories == false)
	// so pre-rollover locks cannot carry into Season N+1.
	for _, b := range s.territories {
		if b != nil {
			b.LockedByTeamID = 0
			b.LockedByArbKey = 0
			b.LockExpiresUnix = 0
		}
	}
}

func (s *Server) seasonRolloverDueLocked(now time.Time) bool {
	return s.season.Number > 0 && s.season.EndUnix > s.season.StartUnix && now.UTC().Unix() >= s.season.EndUnix
}

// ensureSeasonCurrentLocked advances the season automatically if EndUnix has passed,
// snapping the next season boundary cleanly to 00:00:00Z.
// Callers with a disk store should prefer ensureSeasonCurrentTransactional() so a
// verified full backup (JSON + land blobs) completes before any territory reset.
// Must be called under s.mu.
func (s *Server) ensureSeasonCurrentLocked(now time.Time) bool {
	rolled, deferredDeletes := s.ensureSeasonCurrentDeferredLocked(now, false)
	for _, bid := range deferredDeletes {
		s.queueDeleteBlobLocked("land", bid)
	}
	return rolled
}

func (s *Server) ensureSeasonCurrentDeferredLocked(now time.Time, deferPreStartDeletes bool) (bool, []uint32) {
	days := clampSeasonDays(s.cfg.SeasonDays)
	if s.season.Number == 0 || s.season.EndUnix <= s.season.StartUnix {
		s.season = defaultSeason(now, days)
		return true, nil
	}
	nowUTC := now.UTC()
	nowUnix := nowUTC.Unix()
	if nowUnix < s.season.EndUnix {
		return false, nil
	}
	prevSeason := s.season
	topName := ""
	if top := s.topTeamsLocked(1); len(top) > 0 {
		topName = top[0].Name
	}
	s.hallOfFame = append(s.hallOfFame, SeasonRecord{
		Number:     prevSeason.Number,
		Name:       prevSeason.Name,
		EndUnix:    prevSeason.EndUnix,
		TopTeam:    topName,
		TeamCount:  len(s.teams),
		PilotCount: len(s.players),
	})
	if len(s.hallOfFame) > 24 {
		s.hallOfFame = s.hallOfFame[len(s.hallOfFame)-24:]
	}
	nextNum := prevSeason.Number + 1
	start := utcMidnight(time.Unix(prevSeason.EndUnix, 0).UTC())
	end := start.AddDate(0, 0, days)
	if !end.After(nowUTC) {
		start = utcMidnight(nowUTC)
		end = start.AddDate(0, 0, days)
	}
	s.season = SeasonState{
		Number:    nextNum,
		Name:      fmt.Sprintf("Season %d", nextNum),
		StartUnix: start.Unix(),
		EndUnix:   end.Unix(),
	}
	s.clearSeasonEphemeralLocked()
	resetSummary := ""
	var deferredDeletes []uint32
	if s.cfg.AutoResetTerritories {
		if deferPreStartDeletes && !s.started {
			deferredDeletes = s.collectAndClearAllLandBlobsLocked()
		} else {
			s.clearAllLandBlobsLocked()
		}
		s.territories = defaultTerritories(nowUnix)
		resetSummary = " All 24 territory blocks reset for the new campaign."
	}
	s.addHeadlineLocked(HeadlineEvent{
		Category:    3,
		TeamName:    topName,
		Title:       fmt.Sprintf("%s has begun!", s.season.Name),
		Summary:     fmt.Sprintf("%s concluded. Leading squad: %s.%s", prevSeason.Name, nonEmptyOr(topName, "None"), resetSummary),
		CreatedUnix: nowUnix,
	})
	if s.cfg.Logger != nil {
		s.cfg.Logger.Printf("world season rollover: %s -> %s (ends %s, winner=%q, reset_territories=%v)",
			prevSeason.Name, s.season.Name, end.Format("2006-01-02 15:04Z"), topName, s.cfg.AutoResetTerritories)
	}
	return true, deferredDeletes
}

// ensureSeasonCurrentTransactional is the single unified season rollover path used by
// startup, background ticks, StatusSnapshot, and RPC 1044. When AutoResetTerritories is
// active on a persisted store, it writes and verifies a complete snapshot (state JSON +
// custom defense land blobs) BEFORE resetting territories, and re-verifies territoryGen
// under s.mu so concurrent RPC 1059 defense uploads cannot be missed between backup and reset.
func (s *Server) ensureSeasonCurrentTransactional(now time.Time) bool {
	// Fast unlocked check before acquiring rolloverMu so ordinary StatusSnapshot / RPC 1044
	// calls never contend with an active backup unless a rollover is actually due.
	s.mu.Lock()
	if !s.seasonRolloverDueLocked(now) && s.season.Number > 0 && s.season.EndUnix > s.season.StartUnix {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()

	s.rolloverMu.Lock()
	defer s.rolloverMu.Unlock()

	var persistSnap *persistedState
	var persistGen uint64
	var rolled bool
	var preStartLandDeletes []uint32

	const maxBackupRetries = 3
	for attempt := 0; attempt < maxBackupRetries; attempt++ {
		s.mu.Lock()
		due := s.seasonRolloverDueLocked(now)
		needBackup := due && s.cfg.AutoResetTerritories && s.store != nil
		s.mu.Unlock()

		var backupGen uint64
		if needBackup {
			path, gen, err := s.adminBackupVerifiedWithGen("")
			if err != nil {
				s.mu.Lock()
				s.lastRolloverBackupErr = fmt.Sprintf("pre-rollover backup failed: %v", err)
				s.mu.Unlock()
				if s.cfg.Logger != nil {
					s.cfg.Logger.Printf("pre-rollover world backup failed (deferring territory reset): %v", err)
				}
				return false
			}
			backupGen = gen
			if s.cfg.Logger != nil && path != "" {
				s.cfg.Logger.Printf("pre-rollover verified world backup saved: %s", path)
			}
		}

		s.mu.Lock()
		// Re-check needBackup in case AutoResetTerritories was flipped on while unlocked,
		// or territory defenses mutated while the backup ran unlocked.
		stillDue := s.seasonRolloverDueLocked(now)
		if stillDue && s.cfg.AutoResetTerritories && s.store != nil && (!needBackup || s.territoryGen != backupGen) {
			s.mu.Unlock()
			if attempt+1 == maxBackupRetries {
				s.mu.Lock()
				s.lastRolloverBackupErr = "pre-rollover backup invalidated by concurrent territory defense updates (deferring reset)"
				s.mu.Unlock()
				return false
			}
			continue
		}
		rolled, preStartLandDeletes = s.ensureSeasonCurrentDeferredLocked(now, true)
		if rolled {
			s.lastRolloverBackupErr = ""
			if s.store != nil {
				if s.markStateDirtyLocked() {
					cp := s.snapshotPersistedStateLocked()
					persistSnap = &cp
					persistGen = s.stateGen
				}
			}
		}
		s.mu.Unlock()
		break
	}

	if persistSnap != nil {
		if err := s.persistSnapshot(*persistSnap, persistGen); err != nil {
			s.mu.Lock()
			s.persistDirty = true
			s.lastPersistErr = err.Error()
			s.mu.Unlock()
			return rolled
		}
		// Only remove pre-start land blobs AFTER replacement state.json has been committed.
		for _, bid := range preStartLandDeletes {
			s.persistMu.Lock()
			_ = s.store.deleteBlob("land", bid)
			s.persistMu.Unlock()
		}
	}
	return rolled
}

// checkAutonomousSeasonRollover advances an expired season on a background tick
// even if no players or web visitors are currently connected.
func (s *Server) checkAutonomousSeasonRollover(now time.Time) {
	_ = s.ensureSeasonCurrentTransactional(now)
}

func makeBossWindow(b BossSpec, startUnix, endUnix int64, active bool) BossWindow {
	return BossWindow{
		ID:        b.ID,
		Name:      b.Name,
		AreaID:    b.AreaID,
		AreaName:  areaNameByID(b.AreaID),
		StartUnix: startUnix,
		EndUnix:   endUnix,
		Active:    active,
	}
}

// bossScheduleAtLocked computes active/upcoming World Bosses and the active schedule mode.
// Must be called under s.mu.
func (s *Server) bossScheduleAtLocked(now time.Time) (active []BossWindow, upcoming []BossWindow, mode string) {
	catalog := s.bossCatalog()
	if len(catalog) == 0 {
		return nil, nil, ""
	}
	now = now.UTC()
	rotHours := clampBossHours(s.cfg.BossRotateHours)
	slotSec := int64(rotHours) * 3600

	// Compute current slot boundaries cleanly:
	// - Weekly (168h, default): anchored to UTC Monday 00:00:00Z so Mon-Fri is 1 featured boss
	//   and Sat-Sun UTC is All-Boss Surge without mid-week Thursday drift.
	// - Custom intervals (!= 168h): aligned to UTC epoch slotSec intervals.
	var slotStart, slotEnd int64
	var slotIdx int64
	const mondayEpochUnix = int64(4 * 86400) // 1970-01-05T00:00:00Z (Monday)
	if rotHours == 168 {
		daysSinceMon := (int(now.Weekday()) + 6) % 7 // Mon=0..Sun=6
		monStart := utcMidnight(now).AddDate(0, 0, -daysSinceMon)
		slotStart = monStart.Unix()
		slotEnd = monStart.AddDate(0, 0, 7).Unix()
		slotIdx = (slotStart - mondayEpochUnix) / (7 * 86400)
	} else {
		slotIdx = now.Unix() / slotSec
		slotStart = slotIdx * slotSec
		slotEnd = slotStart + slotSec
	}

	// 1. Admin boss override ("all" or "single").
	switch s.bossOverride.Mode {
	case "all":
		for _, b := range catalog {
			active = append(active, makeBossWindow(b, slotStart, slotEnd, true))
		}
		return active, nil, "override_all"
	case "single":
		for _, b := range catalog {
			if b.ID == s.bossOverride.BossID {
				active = append(active, makeBossWindow(b, slotStart, slotEnd, true))
				return active, nil, "override_single"
			}
		}
	}

	// 2. End-of-season Finale All-Boss Surge (final 4 days of a 60-day campaign).
	fp := s.flashpointAtLocked(now)
	if fp.FinaleActive && fp.EndUnix > fp.StartUnix {
		for _, b := range catalog {
			active = append(active, makeBossWindow(b, fp.StartUnix, fp.EndUnix, true))
		}
		return active, nil, "finale"
	}

	// 3. Weekend All-Boss Surge (Saturday & Sunday 00:00Z -> Monday 00:00Z) when enabled.
	wd := now.Weekday()
	if s.cfg.AllBossesWeekend && (wd == time.Saturday || wd == time.Sunday) {
		satStart := utcMidnight(now)
		if wd == time.Sunday {
			satStart = satStart.AddDate(0, 0, -1)
		}
		monNext := satStart.AddDate(0, 0, 2)
		for _, b := range catalog {
			active = append(active, makeBossWindow(b, satStart.Unix(), monNext.Unix(), true))
		}
		// Preview Monday's next featured boss so players can see what rotates in at 00:00Z Mon.
		var nextIdx int
		var nextEnd int64
		if rotHours == 168 {
			nextWeekIdx := (monNext.Unix() - mondayEpochUnix) / (7 * 86400)
			nextIdx = int(nextWeekIdx % int64(len(catalog)))
			nextEnd = monNext.AddDate(0, 0, 5).Unix() // Mon 00:00Z -> Sat 00:00Z
		} else {
			nextSlot := monNext.Unix() / slotSec
			nextIdx = int(nextSlot % int64(len(catalog)))
			nextEnd = (nextSlot + 1) * slotSec
		}
		if nextIdx < 0 {
			nextIdx += len(catalog)
		}
		upcoming = append(upcoming, makeBossWindow(catalog[nextIdx], monNext.Unix(), nextEnd, false))
		return active, upcoming, "weekend_surge"
	}

	// 4. Normal rotation (Mon-Fri single featured boss for 168h, or custom interval).
	idx := int(slotIdx % int64(len(catalog)))
	if idx < 0 {
		idx += len(catalog)
	}
	cur := catalog[idx]
	activeEnd := slotEnd
	nextStart := slotEnd
	nextEnd := slotEnd + slotSec
	schedMode := "rotating"
	if rotHours == 168 {
		schedMode = "weekly"
		monStart := time.Unix(slotStart, 0).UTC()
		if s.cfg.AllBossesWeekend {
			// Featured boss runs Mon 00:00Z -> Sat 00:00Z (before Sat-Sun All-Boss Surge).
			activeEnd = monStart.AddDate(0, 0, 5).Unix()
			nextStart = monStart.AddDate(0, 0, 7).Unix()
			nextEnd = monStart.AddDate(0, 0, 12).Unix()
		}
	}
	// If the 4-day Season Finale starts earlier than activeEnd, transition cleanly into Finale.
	if finaleSec := seasonFinaleSeconds(s.season.StartUnix, s.season.EndUnix); finaleSec > 0 {
		finaleStart := s.season.EndUnix - finaleSec
		if finaleStart > slotStart && finaleStart < activeEnd {
			activeEnd = finaleStart
		}
	}
	active = append(active, makeBossWindow(cur, slotStart, activeEnd, true))
	if len(catalog) > 1 {
		next := catalog[(idx+1)%len(catalog)]
		upcoming = append(upcoming, makeBossWindow(next, nextStart, nextEnd, false))
	}
	return active, upcoming, schedMode
}

// activeBossProtoListLocked returns RPC 1131 BossMissionInfo entries.
// Must be called under s.mu (e.g. from dispatch).
func (s *Server) activeBossProtoListLocked(now time.Time) []BossMissionInfo {
	if !s.cfg.PublishBossMissions {
		return nil
	}
	active, _, _ := s.bossScheduleAtLocked(now)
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
	blockCounts := make(map[uint32]int)
	for _, b := range s.territories {
		if b != nil && b.OwnerTeamID != 0 {
			blockCounts[b.OwnerTeamID]++
		}
	}
	out := make([]TeamSummary, 0, len(s.teams))
	for _, tm := range s.teams {
		name := strings.TrimSpace(string(tm.F3))
		if name == "" {
			name = fmt.Sprintf("Team #%d", tm.F1)
		}
		var wins uint32
		if ex := s.teamExtras[tm.F1]; ex != nil {
			wins = ex.Wins
		}
		out = append(out, TeamSummary{
			ID:      tm.F1,
			Name:    name,
			Tag:     strings.TrimSpace(string(tm.F4)),
			Members: len(tm.F7),
			Blocks:  blockCounts[tm.F1],
			Wins:    wins,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Blocks != out[j].Blocks {
			return out[i].Blocks > out[j].Blocks
		}
		if out[i].Wins != out[j].Wins {
			return out[i].Wins > out[j].Wins
		}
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
	_ = s.ensureSeasonCurrentTransactional(now)
	s.mu.Lock()
	online := 0
	for _, ss := range s.sessions {
		if ss.peer != nil {
			online++
		}
	}
	s.sweepExpiredMercenariesLocked(now)
	s.sweepExpiredSessionsLocked(now)
	s.sweepConquestLocked(now)
	active, upcoming, bossMode := s.bossScheduleAtLocked(now)
	fp := s.flashpointAtLocked(now)
	var fpPtr *FlashpointInfo
	if fp.AreaID != 0 || fp.FinaleActive {
		fpCopy := fp
		fpPtr = &fpCopy
	}
	conq := s.conquestSnapshotLocked(now)
	st := WorldStatus{
		Enabled:              true,
		WorldEpoch:           s.worldEpoch,
		OnlinePilots:         online,
		RegisteredPilots:     len(s.players),
		Teams:                len(s.teams),
		ActiveMercenaries:    len(s.mercenaries),
		ActiveSessions:       len(s.matchingSessions) + len(s.battleSessions),
		Season:               s.season,
		SeasonDays:           clampSeasonDays(s.cfg.SeasonDays),
		AutoResetTerritories: s.cfg.AutoResetTerritories,
		PublishBosses:        s.cfg.PublishBossMissions,
		AllBossWeekend:       s.cfg.AllBossesWeekend,
		BossCatalogCount:     len(s.bossCatalog()),
		Flashpoint:           fpPtr,
		BossScheduleMode:     bossMode,
		ActiveBosses:         active,
		UpcomingBosses:       upcoming,
		TopTeams:             s.topTeamsLocked(10),
		HallOfFame:           append([]SeasonRecord(nil), s.hallOfFame...),
		Conquest:             &conq,
		PersistDegraded:      s.lastPersistErr != "" || s.lastRolloverBackupErr != "",
		QuarantinedBlobs:     s.quarantinedBlobs,
	}
	s.mu.Unlock()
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
	grown := 0
	for _, it := range p.items {
		if it.CurGrow > 0 {
			grown++
		}
	}
	card := PilotCardSummary{
		Found:        true,
		Pilot:        string(p.info.F2),
		TeamID:       p.info.F3,
		Online:       online,
		PartsCount:   len(p.items),
		GrownParts:   grown,
		LastSeenUnix: p.lastSeenUnix,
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
