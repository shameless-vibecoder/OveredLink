// SPDX-License-Identifier: MIT
package world

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const stateFileVersion = 1

type persistedPlayer struct {
	Info         UserInfo `json:"info"`
	Money        uint64   `json:"money"`
	EmblemUGC    uint64   `json:"emblem_ugc,omitempty"`
	LastSeenUnix int64    `json:"last_seen_unix,omitempty"`
}

type persistedState struct {
	Version      int                         `json:"version"`
	WorldEpoch   string                      `json:"world_epoch"`
	NextPlayer   uint32                      `json:"next_player"`
	NextTeam     uint32                      `json:"next_team"`
	NextUGC      uint64                      `json:"next_ugc,omitempty"`
	NextHeadline uint64                      `json:"next_headline,omitempty"`
	Season       SeasonState                 `json:"season"`
	HallOfFame   []SeasonRecord              `json:"hall_of_fame,omitempty"`
	BossOverride BossOverride                `json:"boss_override,omitempty"`
	Players      map[string]persistedPlayer  `json:"players"`
	Teams        map[uint32]TeamInfo         `json:"teams"`
	TeamExtras   map[uint32]teamExtra        `json:"team_extras,omitempty"`
	UGCOwners    map[uint64]uint32           `json:"ugc_owners,omitempty"`
	MercProfiles map[uint32]mercenaryProfile `json:"merc_profiles,omitempty"`
	Territories  map[uint32]TerritoryBlock   `json:"territories,omitempty"`
	Headlines    []HeadlineEvent             `json:"headlines,omitempty"`
}

type worldStore struct {
	dir string
}

func openWorldStore(dir string) (*worldStore, error) {
	if dir == "" {
		return nil, nil
	}
	for _, sub := range []string{"", "acdata", "emblems", "team_emblems", "ugc", "land"} {
		p := filepath.Join(dir, sub)
		if info, err := os.Lstat(p); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return nil, fmt.Errorf("refusing non-directory or symlink path %s", p)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		} else if err := os.MkdirAll(p, 0700); err != nil {
			return nil, err
		}
		if err := os.Chmod(p, 0700); err != nil {
			return nil, err
		}
		// Clean up crash-leftover atomic temp files.
		if entries, err := os.ReadDir(p); err == nil {
			for _, ent := range entries {
				if strings.Contains(ent.Name(), ".tmp-") {
					_ = os.Remove(filepath.Join(p, ent.Name()))
				}
			}
		}
	}
	return &worldStore{dir: dir}, nil
}

func newWorldEpoch() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (st *worldStore) load() (*persistedState, error) {
	if st == nil {
		return nil, nil
	}
	path := filepath.Join(st.dir, "state.json")
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("refusing symlinked world state file")
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ps persistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, fmt.Errorf("corrupt world state.json (refusing to overwrite): %w", err)
	}
	if ps.Version != stateFileVersion {
		return nil, fmt.Errorf("unsupported world state version %d", ps.Version)
	}
	if ps.Players == nil {
		ps.Players = make(map[string]persistedPlayer)
	}
	if ps.Teams == nil {
		ps.Teams = make(map[uint32]TeamInfo)
	}
	if ps.TeamExtras == nil {
		ps.TeamExtras = make(map[uint32]teamExtra)
	}
	if ps.UGCOwners == nil {
		ps.UGCOwners = make(map[uint64]uint32)
	}
	if ps.MercProfiles == nil {
		ps.MercProfiles = make(map[uint32]mercenaryProfile)
	}
	if ps.Territories == nil {
		ps.Territories = make(map[uint32]TerritoryBlock)
	}
	seenKeys := make(map[string]bool, len(ps.Players))
	seenPIDs := make(map[uint32]bool, len(ps.Players))
	var maxPID uint32
	for k, pp := range ps.Players {
		lk := strings.ToLower(k)
		if seenKeys[lk] {
			return nil, fmt.Errorf("corrupt world state.json: duplicate player key %q", lk)
		}
		seenKeys[lk] = true
		if pp.Info.F1 == 0 {
			return nil, fmt.Errorf("corrupt world state.json: zero player ID for %q", lk)
		}
		if seenPIDs[pp.Info.F1] {
			return nil, fmt.Errorf("corrupt world state.json: duplicate player ID %d", pp.Info.F1)
		}
		seenPIDs[pp.Info.F1] = true
		if pp.Info.F1 > maxPID {
			maxPID = pp.Info.F1
		}
	}
	if ps.NextPlayer < maxPID {
		return nil, fmt.Errorf("corrupt world state.json: next_player %d < max player ID %d", ps.NextPlayer, maxPID)
	}
	var maxTID uint32
	for id, tm := range ps.Teams {
		if id == 0 || (tm.F1 != 0 && tm.F1 != id) {
			return nil, fmt.Errorf("corrupt world state.json: mismatched team ID %d", id)
		}
		if id > maxTID {
			maxTID = id
		}
	}
	if ps.NextTeam < maxTID {
		return nil, fmt.Errorf("corrupt world state.json: next_team %d < max team ID %d", ps.NextTeam, maxTID)
	}
	var maxUGC uint64
	for uid := range ps.UGCOwners {
		if uid == 0 {
			return nil, fmt.Errorf("corrupt world state.json: zero UGC ID")
		}
		if uid > maxUGC {
			maxUGC = uid
		}
	}
	if ps.NextUGC < maxUGC {
		return nil, fmt.Errorf("corrupt world state.json: next_ugc %d < max UGC ID %d", ps.NextUGC, maxUGC)
	}
	if ps.WorldEpoch == "" {
		ps.WorldEpoch = newWorldEpoch()
	}
	return &ps, nil
}

func (st *worldStore) saveState(ps persistedState) error {
	if st == nil {
		return nil
	}
	ps.Version = stateFileVersion
	raw, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomicSync(st.dir, "state.json", raw, 0600)
}

func (st *worldStore) loadBlob(subdir string, playerID uint32, maxBytes int) []byte {
	if st == nil || playerID == 0 {
		return nil
	}
	path := filepath.Join(st.dir, subdir, fmt.Sprintf("%d.bin", playerID))
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > int64(maxBytes) {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return b
}

func (st *worldStore) saveBlob(subdir string, playerID uint32, data []byte) error {
	if st == nil || playerID == 0 {
		return nil
	}
	return writeFileAtomicSync(filepath.Join(st.dir, subdir), fmt.Sprintf("%d.bin", playerID), data, 0600)
}

func (st *worldStore) loadBlob64(subdir string, id uint64, maxBytes int) []byte {
	if st == nil || id == 0 {
		return nil
	}
	path := filepath.Join(st.dir, subdir, fmt.Sprintf("%d.bin", id))
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > int64(maxBytes) {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return b
}

func (st *worldStore) saveBlob64(subdir string, id uint64, data []byte) error {
	if st == nil || id == 0 {
		return nil
	}
	return writeFileAtomicSync(filepath.Join(st.dir, subdir), fmt.Sprintf("%d.bin", id), data, 0600)
}

func (st *worldStore) deleteBlob(subdir string, id uint32) {
	if st == nil || id == 0 {
		return
	}
	_ = os.Remove(filepath.Join(st.dir, subdir, fmt.Sprintf("%d.bin", id)))
}

func (st *worldStore) deleteBlob64(subdir string, id uint64) {
	if st == nil || id == 0 {
		return
	}
	_ = os.Remove(filepath.Join(st.dir, subdir, fmt.Sprintf("%d.bin", id)))
}

func writeFileAtomicSync(dir, name string, data []byte, perm os.FileMode) error {
	target := filepath.Join(dir, name)
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write symlink %s", name)
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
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
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// snapshotPersistedStateLocked must be called under s.mu.
func (s *Server) snapshotPersistedStateLocked() persistedState {
	ps := persistedState{
		Version:      stateFileVersion,
		WorldEpoch:   s.worldEpoch,
		NextPlayer:   s.nextPlayer,
		NextTeam:     s.nextTeam,
		NextUGC:      s.nextUGC,
		NextHeadline: s.nextHeadline,
		Season:       s.season,
		HallOfFame:   append([]SeasonRecord(nil), s.hallOfFame...),
		BossOverride: s.bossOverride,
		Players:      make(map[string]persistedPlayer, len(s.players)),
		Teams:        make(map[uint32]TeamInfo, len(s.teams)),
		TeamExtras:   make(map[uint32]teamExtra, len(s.teamExtras)),
		UGCOwners:    make(map[uint64]uint32, len(s.ugcOwners)),
		MercProfiles: make(map[uint32]mercenaryProfile, len(s.mercProfiles)),
		Territories:  make(map[uint32]TerritoryBlock, len(s.territories)),
		Headlines:    append([]HeadlineEvent(nil), s.headlines...),
	}
	for k, p := range s.players {
		ps.Players[strings.ToLower(k)] = persistedPlayer{
			Info:         p.info,
			Money:        p.money,
			EmblemUGC:    p.emblemUGC,
			LastSeenUnix: p.lastSeenUnix,
		}
	}
	for id, tm := range s.teams {
		ps.Teams[id] = tm
	}
	for id, ex := range s.teamExtras {
		if ex == nil {
			continue
		}
		cp := cloneTeamExtra(ex)
		cp.emblem = nil
		ps.TeamExtras[id] = *cp
	}
	for uid, owner := range s.ugcOwners {
		ps.UGCOwners[uid] = owner
	}
	for pid, mp := range s.mercProfiles {
		if mp == nil {
			continue
		}
		ps.MercProfiles[pid] = *cloneMercenaryProfile(mp)
	}
	for bid, b := range s.territories {
		if b == nil {
			continue
		}
		ps.Territories[bid] = *cloneTerritoryBlock(b)
	}
	return ps
}

// persistSnapshot writes a state snapshot to disk outside s.mu, serialized by persistMu,
// rejecting stale generations so out-of-order writers can never regress state.json.
func (s *Server) persistSnapshot(ps persistedState, gen uint64) error {
	if s.store == nil {
		return nil
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	if gen > 0 && gen <= s.lastWrittenGen {
		return nil
	}
	if err := s.store.saveState(ps); err != nil {
		s.cfg.Logger.Printf("world persist state failed: %v", err)
		return err
	}
	if gen > s.lastWrittenGen {
		s.lastWrittenGen = gen
	}
	return nil
}

// markStateDirtyLocked increments stateGen and schedules an async coalesced flush when
// the server is running; when not started (e.g. unit tests) it returns true so callers
// can flush synchronously. Must be called under s.mu.
func (s *Server) markStateDirtyLocked() bool {
	s.stateGen++
	if s.store == nil {
		return false
	}
	if !s.started || s.persistWake == nil {
		return true
	}
	s.persistDirty = true
	select {
	case s.persistWake <- struct{}{}:
	default:
	}
	return false
}

// persistStateWhileUnlocking queues a coalesced background write when the server is running
// (never blocking the single UDP loop on disk fsync), or writes synchronously before Start().
func (s *Server) persistStateWhileUnlocking() error {
	if s.store == nil {
		return nil
	}
	if !s.markStateDirtyLocked() {
		return nil
	}
	gen := s.stateGen
	snap := s.snapshotPersistedStateLocked()
	s.mu.Unlock()
	err := s.persistSnapshot(snap, gen)
	s.mu.Lock()
	return err
}

func (s *Server) flushDirtyState() {
	if s.store == nil {
		return
	}
	s.mu.Lock()
	if !s.persistDirty {
		s.mu.Unlock()
		return
	}
	gen := s.stateGen
	snap := s.snapshotPersistedStateLocked()
	s.persistDirty = false
	s.mu.Unlock()
	if err := s.persistSnapshot(snap, gen); err != nil {
		// Re-mark dirty so a subsequent tick or shutdown retries.
		s.mu.Lock()
		if !s.persistDirty {
			s.persistDirty = true
		}
		s.mu.Unlock()
	}
}

func (s *Server) persistLoop() {
	defer s.wg.Done()
	const coalesceWindow = 500 * time.Millisecond
	for {
		select {
		case <-s.persistStop:
			s.flushDirtyState()
			return
		case <-s.persistWake:
			t := time.NewTimer(coalesceWindow)
			select {
			case <-s.persistStop:
				t.Stop()
				s.flushDirtyState()
				return
			case <-t.C:
				s.flushDirtyState()
			}
		}
	}
}

// persistBlobWhileUnlocking writes an ACData/emblem blob outside s.mu, then re-locks s.mu.
func (s *Server) persistBlobWhileUnlocking(subdir string, playerID uint32, data []byte) error {
	if s.store == nil {
		return nil
	}
	cp := append([]byte(nil), data...)
	s.mu.Unlock()
	s.persistMu.Lock()
	err := s.store.saveBlob(subdir, playerID, cp)
	s.persistMu.Unlock()
	s.mu.Lock()
	if err != nil {
		s.cfg.Logger.Printf("world persist %s failed: %v", subdir, err)
	}
	return err
}

func (s *Server) persistBlob64WhileUnlocking(subdir string, id uint64, data []byte) error {
	if s.store == nil {
		if subdir == "ugc" && id != 0 && len(s.ugcMemBlobs) < 256 {
			s.ugcMemBlobs[id] = append([]byte(nil), data...)
		}
		return nil
	}
	cp := append([]byte(nil), data...)
	s.mu.Unlock()
	s.persistMu.Lock()
	err := s.store.saveBlob64(subdir, id, cp)
	s.persistMu.Unlock()
	s.mu.Lock()
	if err != nil {
		s.cfg.Logger.Printf("world persist %s failed: %v", subdir, err)
	}
	return err
}

func (s *Server) loadBlob64WhileUnlocking(subdir string, id uint64, maxBytes int) []byte {
	if s.store == nil {
		if subdir == "ugc" {
			return append([]byte(nil), s.ugcMemBlobs[id]...)
		}
		return nil
	}
	s.mu.Unlock()
	s.persistMu.Lock()
	b := s.store.loadBlob64(subdir, id, maxBytes)
	s.persistMu.Unlock()
	s.mu.Lock()
	return b
}
