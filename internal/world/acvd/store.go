// SPDX-License-Identifier: MIT
package acvd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const acvdStateSchemaVersion = 1

type blobKey struct {
	bucket string
	name   string
}

type blobWriteOp struct {
	delete bool
	data   []byte
}

type acvdStore struct {
	dir string
}

var blobBuckets = []string{
	"acdata",
	"emblems",
	"team_emblems",
	"unac",
	"missions",
	"land",
	"screenshots",
}

func openACVDStore(dir string) (*acvdStore, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0700)
	for _, b := range blobBuckets {
		sub := filepath.Join(dir, b)
		if err := os.MkdirAll(sub, 0700); err != nil {
			return nil, err
		}
		_ = os.Chmod(sub, 0700)
	}
	return &acvdStore{dir: dir}, nil
}

func (st *acvdStore) statePath() string {
	return filepath.Join(st.dir, "state.json")
}

func (st *acvdStore) blobPath(k blobKey) (string, error) {
	if k.bucket == "" || k.name == "" || strings.Contains(k.name, "/") || strings.Contains(k.name, "\\") || strings.Contains(k.name, "..") {
		return "", fmt.Errorf("acvd store: unsafe blob path %q/%q", k.bucket, k.name)
	}
	validBucket := false
	for _, b := range blobBuckets {
		if k.bucket == b {
			validBucket = true
			break
		}
	}
	if !validBucket {
		return "", fmt.Errorf("acvd store: unknown blob bucket %q", k.bucket)
	}
	return filepath.Join(st.dir, k.bucket, k.name), nil
}

func writeFileAtomic0600(dir, name string, data []byte) error {
	target := filepath.Join(dir, name)
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("acvd store: refusing symlink %q", target)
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
	if err := tmp.Chmod(0600); err != nil {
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

type persistedState struct {
	SchemaVersion int                      `json:"schema_version"`
	UpdatedUnix   int64                    `json:"updated_unix"`
	Season        SeasonState              `json:"season"`
	HallOfFame    []SeasonArchive          `json:"hall_of_fame,omitempty"`
	Headlines     []HeadLineNews           `json:"headlines,omitempty"`
	Players       map[string]*PlayerRecord `json:"players"`
	Teams         map[uint32]*TeamRecord   `json:"teams"`
	Areas         map[uint32]*AreaState    `json:"areas"`
	UGCOwners     map[uint64]uint32        `json:"ugc_owners,omitempty"`
	NextPlayerID  uint32                   `json:"next_player_id"`
	NextTeamID    uint32                   `json:"next_team_id"`
	NextUGCID     uint64                   `json:"next_ugc_id"`
	NextItemID    uint64                   `json:"next_item_id"`
	NextKeySer    uint64                   `json:"next_key_ser"`
	NextNoticeID  uint32                   `json:"next_notice_id"`
}

func (s *Server) loadStateFromStore() error {
	if s.store == nil {
		return nil
	}
	raw, err := os.ReadFile(s.store.statePath())
	if errors.Is(err, os.ErrNotExist) {
		// Seed initial state.json on fresh directory so backups have a valid root.
		s.markDirtyLocked()
		return s.flushNow()
	}
	if err != nil {
		return fmt.Errorf("acvd store read state.json: %w", err)
	}
	var ps persistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return fmt.Errorf("acvd store corrupt state.json (fail-closed): %w", err)
	}
	if ps.Season.Number > 0 {
		s.season = ps.Season
	}
	s.hallOfFame = cloneSeasonArchives(ps.HallOfFame)
	s.headlines = ps.Headlines
	for k, p := range ps.Players {
		if p == nil {
			continue
		}
		low := strings.ToLower(k)
		s.players[low] = p
		s.playersByID[p.PlayerID] = p
		if p.PlayerID >= s.nextPlayerID {
			s.nextPlayerID = p.PlayerID + 1
		}
	}
	for id, t := range ps.Teams {
		if t == nil {
			continue
		}
		if t.MemberRoles == nil {
			t.MemberRoles = make(map[uint32]uint32)
		}
		if t.Comments == nil {
			t.Comments = make(map[uint32]string)
		}
		s.teams[id] = t
		if id >= s.nextTeamID {
			s.nextTeamID = id + 1
		}
	}
	for id, a := range ps.Areas {
		if a != nil {
			if a.FrontlineBase == 0 || a.FrontlineBase > 8 {
				a.FrontlineBase = 1
			}
			if a.BaseAP == 0 && a.Power > 0 {
				a.BaseAP = 1000
			}
			s.areas[id] = a
		}
	}
	s.initDefaultWorldLocked(time.Now().UTC())
	if ps.UGCOwners != nil {
		s.ugcOwners = ps.UGCOwners
	}
	if ps.NextPlayerID > s.nextPlayerID {
		s.nextPlayerID = ps.NextPlayerID
	}
	if ps.NextTeamID > s.nextTeamID {
		s.nextTeamID = ps.NextTeamID
	}
	if ps.NextUGCID > s.nextUGCID {
		s.nextUGCID = ps.NextUGCID
	}
	if ps.NextItemID > s.nextItemID {
		s.nextItemID = ps.NextItemID
	}
	if ps.NextKeySer > s.nextKeySer {
		s.nextKeySer = ps.NextKeySer
	}
	if ps.NextNoticeID > s.nextNoticeID {
		s.nextNoticeID = ps.NextNoticeID
	}
	return nil
}

func (s *Server) markDirtyLocked() {
	s.stateGen++
	s.persistDirty = true
	select {
	case s.persistWake <- struct{}{}:
	default:
	}
}

func (s *Server) queueWriteBlobLocked(bucket, name string, data []byte) {
	k := blobKey{bucket: bucket, name: name}
	cp := bytes.Clone(data)
	s.memBlobs[k] = cp
	if s.store != nil {
		s.pendingBlobs[k] = blobWriteOp{delete: false, data: cp}
		s.markDirtyLocked()
	}
}

func (s *Server) queueDeleteBlobLocked(bucket, name string) {
	k := blobKey{bucket: bucket, name: name}
	delete(s.memBlobs, k)
	if s.store != nil {
		s.pendingBlobs[k] = blobWriteOp{delete: true}
		s.markDirtyLocked()
	}
}

func (s *Server) readBlob(bucket, name string) ([]byte, bool) {
	k := blobKey{bucket: bucket, name: name}
	s.mu.Lock()
	if b, ok := s.memBlobs[k]; ok {
		out := bytes.Clone(b)
		s.mu.Unlock()
		return out, true
	}
	st := s.store
	s.mu.Unlock()

	if st == nil {
		return nil, false
	}
	p, err := st.blobPath(k)
	if err != nil {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	if len(data) > maxBlobBytes {
		return nil, false
	}
	s.mu.Lock()
	if _, exists := s.memBlobs[k]; !exists {
		s.memBlobs[k] = bytes.Clone(data)
	}
	s.mu.Unlock()
	return data, true
}

func (s *Server) persistLoop() {
	defer s.persistWG.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.persistStop:
			return
		case <-s.persistWake:
			_ = s.flushNow()
		case <-ticker.C:
			s.mu.Lock()
			dirty := s.persistDirty || len(s.pendingBlobs) > 0
			s.mu.Unlock()
			if dirty {
				_ = s.flushNow()
			}
		}
	}
}

func (s *Server) flushNow() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	return s.flushUnlocked()
}

func (s *Server) flushUnlocked() error {
	if s.store == nil {
		return nil
	}
	s.mu.Lock()
	if !s.persistDirty && len(s.pendingBlobs) == 0 {
		s.mu.Unlock()
		return nil
	}
	snapGen := s.stateGen
	blobs := make(map[blobKey]blobWriteOp, len(s.pendingBlobs))
	for k, op := range s.pendingBlobs {
		blobs[k] = op
	}
	s.pendingBlobs = make(map[blobKey]blobWriteOp)

	ps := persistedState{
		SchemaVersion: acvdStateSchemaVersion,
		UpdatedUnix:   time.Now().Unix(),
		Season:        s.season,
		HallOfFame:    cloneSeasonArchives(s.hallOfFame),
		Headlines:     append([]HeadLineNews(nil), s.headlines...),
		Players:       s.players,
		Teams:         s.teams,
		Areas:         s.areas,
		UGCOwners:     s.ugcOwners,
		NextPlayerID:  s.nextPlayerID,
		NextTeamID:    s.nextTeamID,
		NextUGCID:     s.nextUGCID,
		NextItemID:    s.nextItemID,
		NextKeySer:    s.nextKeySer,
		NextNoticeID:  s.nextNoticeID,
	}
	stateJSON, err := json.MarshalIndent(ps, "", "  ")
	s.mu.Unlock()

	if err != nil {
		s.mu.Lock()
		s.lastPersistErr = err.Error()
		s.mu.Unlock()
		return err
	}

	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	// Write blobs before committing replacement state.json (deletions after commit).
	var firstErr error
	var toDelete []blobKey
	for k, op := range blobs {
		if op.delete {
			toDelete = append(toDelete, k)
			continue
		}
		p, perr := s.store.blobPath(k)
		if perr != nil {
			if firstErr == nil {
				firstErr = perr
			}
			continue
		}
		if werr := writeFileAtomic0600(filepath.Dir(p), filepath.Base(p), op.data); werr != nil && firstErr == nil {
			firstErr = werr
		}
	}
	if firstErr == nil {
		if err := writeFileAtomic0600(s.store.dir, "state.json", stateJSON); err != nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		for _, k := range toDelete {
			if p, perr := s.store.blobPath(k); perr == nil {
				_ = os.Remove(p)
			}
		}
	}

	s.mu.Lock()
	if firstErr != nil {
		s.lastPersistErr = firstErr.Error()
		for k, op := range blobs {
			if _, newer := s.pendingBlobs[k]; !newer {
				s.pendingBlobs[k] = op
			}
		}
		s.persistDirty = true
	} else {
		s.lastPersistErr = ""
		if snapGen > s.lastWrittenGen {
			s.lastWrittenGen = snapGen
		}
		if s.stateGen == snapGen && len(s.pendingBlobs) == 0 {
			s.persistDirty = false
		}
	}
	s.mu.Unlock()
	return firstErr
}
