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
	"sort"
	"strings"
	"time"
)

const stateFileVersion = 1

type persistedPlayer struct {
	Info                UserInfo       `json:"info"`
	Money               uint64         `json:"money"`
	MoneySynced         bool           `json:"money_synced,omitempty"`
	LastMoneySyncTS     uint64         `json:"last_money_sync_ts,omitempty"`
	EmblemUGC           uint64         `json:"emblem_ugc,omitempty"`
	LastSeenUnix        int64          `json:"last_seen_unix,omitempty"`
	Items               []OwnedPart    `json:"items,omitempty"`
	KeyItems            []OwnedKeyItem `json:"key_items,omitempty"`
	GarageThemeID       uint32         `json:"garage_theme_id,omitempty"`
	GaragePropsMask     uint64         `json:"garage_props_mask,omitempty"`
	BonusInventorySlots uint32         `json:"bonus_inventory_slots,omitempty"`
	ClaimedRewards      []string       `json:"claimed_rewards,omitempty"`
	Notices             []PlayerNotice `json:"notices,omitempty"`
}

func stringSetToSortedSlice(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v && k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func sliceToStringSet(xs []string) map[string]bool {
	if len(xs) == 0 {
		return nil
	}
	out := make(map[string]bool, len(xs))
	for _, s := range xs {
		if s != "" && len(out) < maxClaimedRewardsPlayer {
			out[s] = true
		}
	}
	return out
}

type persistedState struct {
	Version              int                         `json:"version"`
	WorldEpoch           string                      `json:"world_epoch"`
	NextPlayer           uint32                      `json:"next_player"`
	NextTeam             uint32                      `json:"next_team"`
	NextUGC              uint64                      `json:"next_ugc,omitempty"`
	NextHeadline         uint64                      `json:"next_headline,omitempty"`
	NextItemID           uint64                      `json:"next_item_id,omitempty"`
	NextKeyItemSerial    uint64                      `json:"next_key_item_serial,omitempty"`
	NextJunkLineupID     uint32                      `json:"next_junk_lineup_id,omitempty"`
	NextNoticeID         uint32                      `json:"next_notice_id,omitempty"`
	Season               SeasonState                 `json:"season"`
	HallOfFame           []SeasonRecord              `json:"hall_of_fame,omitempty"`
	BossOverride         BossOverride                `json:"boss_override,omitempty"`
	AllBossesWeekend     *bool                       `json:"all_bosses_weekend,omitempty"`
	PublishBossMissions  *bool                       `json:"publish_boss_missions,omitempty"`
	AutoResetTerritories *bool                       `json:"auto_reset_territories,omitempty"`
	SeasonDays           *int                        `json:"season_days,omitempty"`
	Players              map[string]persistedPlayer  `json:"players"`
	Teams                map[uint32]TeamInfo         `json:"teams"`
	TeamExtras           map[uint32]teamExtra        `json:"team_extras,omitempty"`
	UGCOwners            map[uint64]uint32           `json:"ugc_owners,omitempty"`
	MercProfiles         map[uint32]mercenaryProfile `json:"merc_profiles,omitempty"`
	Territories          map[uint32]TerritoryBlock   `json:"territories,omitempty"`
	Headlines            []HeadlineEvent             `json:"headlines,omitempty"`
	JunkPool             []JunkListing               `json:"junk_pool,omitempty"`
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
	var maxItemID, maxKeySerial uint64
	var maxNoticeID uint32
	for _, pp := range ps.Players {
		for _, it := range pp.Items {
			if it.ItemID > maxItemID {
				maxItemID = it.ItemID
			}
		}
		for _, ki := range pp.KeyItems {
			if ki.Serial > maxKeySerial {
				maxKeySerial = ki.Serial
			}
		}
		for _, n := range pp.Notices {
			if n.ID > maxNoticeID {
				maxNoticeID = n.ID
			}
		}
	}
	if ps.NextItemID < maxItemID {
		ps.NextItemID = maxItemID
	}
	if ps.NextKeyItemSerial < maxKeySerial {
		ps.NextKeyItemSerial = maxKeySerial
	}
	if ps.NextNoticeID < maxNoticeID {
		ps.NextNoticeID = maxNoticeID
	}
	var maxJunk uint32
	for _, jl := range ps.JunkPool {
		if jl.LineupID > maxJunk {
			maxJunk = jl.LineupID
		}
	}
	if ps.NextJunkLineupID < maxJunk {
		ps.NextJunkLineupID = maxJunk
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

func (st *worldStore) deleteBlob(subdir string, id uint32) error {
	if st == nil || id == 0 {
		return nil
	}
	if err := os.Remove(filepath.Join(st.dir, subdir, fmt.Sprintf("%d.bin", id))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (st *worldStore) deleteBlob64(subdir string, id uint64) error {
	if st == nil || id == 0 {
		return nil
	}
	if err := os.Remove(filepath.Join(st.dir, subdir, fmt.Sprintf("%d.bin", id))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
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
		Version:              stateFileVersion,
		WorldEpoch:           s.worldEpoch,
		NextPlayer:           s.nextPlayer,
		NextTeam:             s.nextTeam,
		NextUGC:              s.nextUGC,
		NextHeadline:         s.nextHeadline,
		NextItemID:           s.nextItemID,
		NextKeyItemSerial:    s.nextKeyItemSerial,
		NextJunkLineupID:     s.nextJunkLineupID,
		NextNoticeID:         s.nextNoticeID,
		Season:               s.season,
		HallOfFame:           append([]SeasonRecord(nil), s.hallOfFame...),
		BossOverride:         s.bossOverride,
		AllBossesWeekend:     cloneBoolPtr(s.overrideAllBossesWeekend),
		PublishBossMissions:  cloneBoolPtr(s.overridePublishBossMissions),
		AutoResetTerritories: cloneBoolPtr(s.overrideAutoResetTerritories),
		SeasonDays:           cloneIntPtr(s.overrideSeasonDays),
		Players:              make(map[string]persistedPlayer, len(s.players)),
		Teams:                make(map[uint32]TeamInfo, len(s.teams)),
		TeamExtras:           make(map[uint32]teamExtra, len(s.teamExtras)),
		UGCOwners:            make(map[uint64]uint32, len(s.ugcOwners)),
		MercProfiles:         make(map[uint32]mercenaryProfile, len(s.mercProfiles)),
		Territories:          make(map[uint32]TerritoryBlock, len(s.territories)),
		Headlines:            append([]HeadlineEvent(nil), s.headlines...),
		JunkPool:             cloneJunkPool(s.junkPool),
	}
	for k, p := range s.players {
		info := playerUserInfoLocked(p)
		ps.Players[strings.ToLower(k)] = persistedPlayer{
			Info:                info,
			Money:               p.money,
			MoneySynced:         p.moneySynced,
			LastMoneySyncTS:     p.lastMoneySyncTS,
			EmblemUGC:           p.emblemUGC,
			LastSeenUnix:        p.lastSeenUnix,
			Items:               cloneOwnedParts(p.items),
			KeyItems:            cloneOwnedKeyItems(p.keyItems),
			GarageThemeID:       p.garageThemeID,
			GaragePropsMask:     p.garagePropsMask,
			BonusInventorySlots: p.bonusInventorySlots,
			ClaimedRewards:      stringSetToSortedSlice(p.claimedRewards),
			Notices:             clonePlayerNotices(p.notices),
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

// persistDegradedLocked reports whether the background persistence loop is
// currently in an error state (e.g. disk full or read-only storage).
func (s *Server) persistDegradedLocked() bool {
	return s.store != nil && s.started && s.lastPersistErr != ""
}

// persistStateWhileUnlocking queues a coalesced background write when the server is running
// (never blocking the single UDP loop on disk fsync), or writes synchronously before Start().
func (s *Server) persistStateWhileUnlocking() error {
	if s.store == nil {
		return nil
	}
	if s.persistDegradedLocked() {
		return fmt.Errorf("world persistence degraded: %s", s.lastPersistErr)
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

type blobKey struct {
	subdir string
	id     uint64
	is64   bool
}

type blobWriteOp struct {
	data []byte
	del  bool
	gen  uint64
}

func (s *Server) wakePersistLocked() {
	if s.persistWake == nil {
		return
	}
	select {
	case s.persistWake <- struct{}{}:
	default:
	}
}

func (s *Server) lookupOverlayBlobLocked(subdir string, id uint64, is64 bool) ([]byte, bool, bool) {
	k := blobKey{subdir: subdir, id: id, is64: is64}
	if op, ok := s.pendingBlobs[k]; ok {
		if op.del {
			return nil, true, true
		}
		return append([]byte(nil), op.data...), true, false
	}
	if op, ok := s.inflightBlobs[k]; ok {
		if op.del {
			return nil, true, true
		}
		return append([]byte(nil), op.data...), true, false
	}
	return nil, false, false
}

func (s *Server) flushPendingBlobs() error {
	if s.store == nil {
		return nil
	}
	s.mu.Lock()
	if len(s.pendingBlobs) == 0 {
		s.mu.Unlock()
		return nil
	}
	batch := make(map[blobKey]blobWriteOp, len(s.pendingBlobs))
	for k, op := range s.pendingBlobs {
		batch[k] = op
		s.inflightBlobs[k] = op
	}
	s.pendingBlobs = make(map[blobKey]blobWriteOp)
	s.mu.Unlock()

	var firstErr error
	for k, op := range batch {
		var err error
		s.persistMu.Lock()
		if op.del {
			if k.is64 {
				err = s.store.deleteBlob64(k.subdir, k.id)
			} else {
				err = s.store.deleteBlob(k.subdir, uint32(k.id))
			}
		} else if k.is64 {
			err = s.store.saveBlob64(k.subdir, k.id, op.data)
		} else {
			err = s.store.saveBlob(k.subdir, uint32(k.id), op.data)
		}
		s.persistMu.Unlock()

		s.mu.Lock()
		if cur, ok := s.inflightBlobs[k]; ok && cur.gen == op.gen {
			delete(s.inflightBlobs, k)
		}
		if err != nil {
			s.cfg.Logger.Printf("world persist %s failed: %v", k.subdir, err)
			if firstErr == nil {
				firstErr = err
			}
			if cur, exists := s.pendingBlobs[k]; !exists || cur.gen < op.gen {
				s.pendingBlobs[k] = op
			}
		}
		s.mu.Unlock()
	}
	return firstErr
}

func (s *Server) flushDirtyState() error {
	if s.store == nil {
		return nil
	}
	s.mu.Lock()
	if !s.persistDirty {
		s.mu.Unlock()
		return nil
	}
	gen := s.stateGen
	snap := s.snapshotPersistedStateLocked()
	s.persistDirty = false
	s.mu.Unlock()
	if err := s.persistSnapshot(snap, gen); err != nil {
		// Re-mark dirty so backoff retry or shutdown flushes it.
		s.mu.Lock()
		if !s.persistDirty {
			s.persistDirty = true
		}
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *Server) flushAllPending() error {
	// One flush pass at a time: two interleaved passes could write an older blob
	// batch after a newer one.
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	return s.flushAllPendingLocked()
}

func (s *Server) flushAllPendingLocked() error {
	if s.store == nil {
		return nil
	}
	// Atomically capture pending blobs AND matching state snapshot under ONE s.mu
	// acquisition so state.json can never advance past the blob generation written
	// right before it.
	s.mu.Lock()
	var batch map[blobKey]blobWriteOp
	if len(s.pendingBlobs) > 0 {
		batch = make(map[blobKey]blobWriteOp, len(s.pendingBlobs))
		for k, op := range s.pendingBlobs {
			batch[k] = op
			s.inflightBlobs[k] = op
		}
		s.pendingBlobs = make(map[blobKey]blobWriteOp)
	}
	needState := s.persistDirty
	var snap persistedState
	var gen uint64
	if needState {
		gen = s.stateGen
		snap = s.snapshotPersistedStateLocked()
		s.persistDirty = false
	}
	s.mu.Unlock()

	// Phase 1: Write new/updated blobs BEFORE state.json so metadata never references
	// an unwritten blob on restart. Defer deletes until AFTER state.json is durable.
	var deleteOps []struct {
		k  blobKey
		op blobWriteOp
	}
	var blobErr error
	for k, op := range batch {
		if op.del {
			deleteOps = append(deleteOps, struct {
				k  blobKey
				op blobWriteOp
			}{k: k, op: op})
			continue
		}
		var err error
		s.persistMu.Lock()
		if k.is64 {
			err = s.store.saveBlob64(k.subdir, k.id, op.data)
		} else {
			err = s.store.saveBlob(k.subdir, uint32(k.id), op.data)
		}
		s.persistMu.Unlock()

		s.mu.Lock()
		if cur, ok := s.inflightBlobs[k]; ok && cur.gen == op.gen {
			delete(s.inflightBlobs, k)
		}
		if err != nil {
			s.cfg.Logger.Printf("world persist %s failed: %v", k.subdir, err)
			if s.blobRetryCount == nil {
				s.blobRetryCount = make(map[blobKey]int)
			}
			s.blobRetryCount[k]++
			const maxBlobPersistRetries = 5
			if s.blobRetryCount[k] >= maxBlobPersistRetries {
				// Quarantine permanently failing blob after N retries so one corrupted/symlinked
				// file never permanently blocks state.json commits for all other players, while
				// surfacing the quarantine counter in WorldStatus for operator visibility.
				s.quarantinedBlobs++
				s.cfg.Logger.Printf("world persist %s id=%d quarantined after %d failures (total quarantined=%d): %v",
					k.subdir, k.id, s.blobRetryCount[k], s.quarantinedBlobs, err)
				delete(s.blobRetryCount, k)
			} else {
				if blobErr == nil {
					blobErr = err
				}
				if cur, exists := s.pendingBlobs[k]; !exists || cur.gen < op.gen {
					s.pendingBlobs[k] = op
				}
			}
		} else if s.blobRetryCount != nil {
			delete(s.blobRetryCount, k)
		}
		s.mu.Unlock()
	}

	requeueDeletes := func() {
		for _, d := range deleteOps {
			if cur, ok := s.inflightBlobs[d.k]; ok && cur.gen == d.op.gen {
				delete(s.inflightBlobs, d.k)
			}
			if cur, exists := s.pendingBlobs[d.k]; !exists || cur.gen < d.op.gen {
				s.pendingBlobs[d.k] = d.op
			}
		}
	}

	if blobErr != nil {
		// Never commit state.json or execute blob deletes ahead of failed blob writes.
		s.mu.Lock()
		requeueDeletes()
		if needState {
			s.persistDirty = true
		}
		s.lastPersistErr = blobErr.Error()
		s.mu.Unlock()
		return blobErr
	}

	// Phase 2: Commit replacement state.json durably BEFORE deleting obsolete blobs,
	// so if state.json fails to write, the prior state.json on disk still has all blobs intact.
	var err error
	if needState {
		err = s.persistSnapshot(snap, gen)
		if err != nil {
			s.mu.Lock()
			requeueDeletes()
			s.persistDirty = true
			s.lastPersistErr = err.Error()
			s.mu.Unlock()
			return err
		}
	}

	// Phase 3: Execute deferred blob deletions now that replacement state.json is durable.
	var delErr error
	for _, d := range deleteOps {
		var derr error
		s.persistMu.Lock()
		if d.k.is64 {
			derr = s.store.deleteBlob64(d.k.subdir, d.k.id)
		} else {
			derr = s.store.deleteBlob(d.k.subdir, uint32(d.k.id))
		}
		s.persistMu.Unlock()

		s.mu.Lock()
		if cur, ok := s.inflightBlobs[d.k]; ok && cur.gen == d.op.gen {
			delete(s.inflightBlobs, d.k)
		}
		if derr != nil {
			s.cfg.Logger.Printf("world delete %s failed: %v", d.k.subdir, derr)
			if delErr == nil {
				delErr = derr
			}
			if cur, exists := s.pendingBlobs[d.k]; !exists || cur.gen < d.op.gen {
				s.pendingBlobs[d.k] = d.op
			}
		}
		s.mu.Unlock()
	}

	s.mu.Lock()
	if delErr != nil {
		s.lastPersistErr = delErr.Error()
	} else {
		s.lastPersistErr = ""
	}
	s.mu.Unlock()
	return delErr
}

// QuiesceStore writes all pending blob and state changes to disk, then runs read while
// no store write can happen, so read sees state.json and the blobs it references as one
// consistent set. flushErr reports a failed flush (the files on disk are then the last
// good state). read must be quick: store writers wait for it. Safe while running.
func (s *Server) QuiesceStore(read func(flushErr error) error) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	flushErr := s.flushAllPendingLocked()
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	return read(flushErr)
}

func (s *Server) persistLoop(wakeCh <-chan struct{}, stopCh <-chan struct{}) {
	defer s.persistWG.Done()
	const (
		coalesceWindow = 500 * time.Millisecond
		minRetryDelay  = 1 * time.Second
		maxRetryDelay  = 30 * time.Second
	)
	retryDelay := minRetryDelay
	var retryTimer *time.Timer
	var retryC <-chan time.Time
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
			retryC = nil
		}
	}
	armRetry := func() {
		stopRetry()
		retryTimer = time.NewTimer(retryDelay)
		retryC = retryTimer.C
		retryDelay *= 2
		if retryDelay > maxRetryDelay {
			retryDelay = maxRetryDelay
		}
	}
	runFlush := func() {
		if err := s.flushAllPending(); err != nil {
			armRetry()
		} else {
			stopRetry()
			retryDelay = minRetryDelay
		}
	}
	seasonTicker := time.NewTicker(time.Minute)
	defer seasonTicker.Stop()
	for {
		select {
		case <-stopCh:
			stopRetry()
			err := s.flushAllPending()
			s.mu.Lock()
			s.finalPersistErr = err
			s.mu.Unlock()
			return
		case <-seasonTicker.C:
			s.checkAutonomousSeasonRollover(time.Now().UTC())
		case <-retryC:
			retryTimer = nil
			retryC = nil
			runFlush()
		case <-wakeCh:
			t := time.NewTimer(coalesceWindow)
			select {
			case <-stopCh:
				t.Stop()
				stopRetry()
				err := s.flushAllPending()
				s.mu.Lock()
				s.finalPersistErr = err
				s.mu.Unlock()
				return
			case <-t.C:
				runFlush()
			}
		}
	}
}

func (s *Server) queueSaveBlobLocked(subdir string, id uint32, data []byte) {
	if s.store == nil || id == 0 {
		return
	}
	cp := append([]byte(nil), data...)
	if s.started && s.persistWake != nil {
		s.blobGen++
		s.pendingBlobs[blobKey{subdir: subdir, id: uint64(id), is64: false}] = blobWriteOp{data: cp, gen: s.blobGen}
		s.wakePersistLocked()
		return
	}
	s.persistMu.Lock()
	_ = s.store.saveBlob(subdir, id, cp)
	s.persistMu.Unlock()
}

func (s *Server) queueDeleteBlobLocked(subdir string, id uint32) {
	if s.store == nil || id == 0 {
		return
	}
	if s.started && s.persistWake != nil {
		s.blobGen++
		s.pendingBlobs[blobKey{subdir: subdir, id: uint64(id), is64: false}] = blobWriteOp{del: true, gen: s.blobGen}
		s.wakePersistLocked()
		return
	}
	s.persistMu.Lock()
	_ = s.store.deleteBlob(subdir, id)
	s.persistMu.Unlock()
}

func (s *Server) queueDeleteBlob64Locked(subdir string, id uint64) {
	if s.store == nil || id == 0 {
		return
	}
	if s.started && s.persistWake != nil {
		s.blobGen++
		s.pendingBlobs[blobKey{subdir: subdir, id: id, is64: true}] = blobWriteOp{del: true, gen: s.blobGen}
		s.wakePersistLocked()
		return
	}
	s.persistMu.Lock()
	_ = s.store.deleteBlob64(subdir, id)
	s.persistMu.Unlock()
}

// persistBlobWhileUnlocking queues an async coalesced blob write when the server is running
// (never blocking the single UDP game loop on fsync), or writes synchronously before Start().
func (s *Server) persistBlobWhileUnlocking(subdir string, playerID uint32, data []byte) error {
	if s.store == nil {
		return nil
	}
	cp := append([]byte(nil), data...)
	if s.started && s.persistWake != nil {
		s.blobGen++
		s.pendingBlobs[blobKey{subdir: subdir, id: uint64(playerID), is64: false}] = blobWriteOp{data: cp, gen: s.blobGen}
		s.wakePersistLocked()
		return nil
	}
	var err error
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		s.persistMu.Lock()
		err = s.store.saveBlob(subdir, playerID, cp)
		s.persistMu.Unlock()
	}()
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
	if s.started && s.persistWake != nil {
		s.blobGen++
		s.pendingBlobs[blobKey{subdir: subdir, id: id, is64: true}] = blobWriteOp{data: cp, gen: s.blobGen}
		s.wakePersistLocked()
		return nil
	}
	var err error
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		s.persistMu.Lock()
		err = s.store.saveBlob64(subdir, id, cp)
		s.persistMu.Unlock()
	}()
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
	if subdir == "ugc" {
		if cached, ok := s.ugcMemBlobs[id]; ok {
			return append([]byte(nil), cached...)
		}
	}
	if data, found, deleted := s.lookupOverlayBlobLocked(subdir, id, true); found {
		if deleted || len(data) > maxBytes {
			return nil
		}
		return data
	}
	// Atomic writeFileAtomicSync commits blobs via temp+rename, so readers never
	// need persistMu (which backups/flushes hold) to read immutable committed blobs.
	// Capture blobGen before unlocking so a concurrent write/delete cannot be
	// overwritten by a stale disk read populating ugcMemBlobs.
	genBefore := s.blobGen
	var b []byte
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		b = s.store.loadBlob64(subdir, id, maxBytes)
	}()
	if subdir == "ugc" && len(b) > 0 && s.blobGen == genBefore {
		if _, exists := s.ugcMemBlobs[id]; !exists {
			if _, found, _ := s.lookupOverlayBlobLocked(subdir, id, true); !found && len(s.ugcMemBlobs) < 256 {
				s.ugcMemBlobs[id] = append([]byte(nil), b...)
			}
		}
	}
	return b
}

func (s *Server) loadBlobWhileUnlocking(subdir string, id uint32, maxBytes int) []byte {
	if s.store == nil {
		return nil
	}
	if data, found, deleted := s.lookupOverlayBlobLocked(subdir, uint64(id), false); found {
		if deleted || len(data) > maxBytes {
			return nil
		}
		return data
	}
	var b []byte
	func() {
		s.mu.Unlock()
		defer s.mu.Lock()
		b = s.store.loadBlob(subdir, id, maxBytes)
	}()
	return b
}
