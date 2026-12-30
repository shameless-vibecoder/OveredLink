// SPDX-License-Identifier: MIT

// Package backup writes scheduled, self-verifying snapshot archives of an OveredLink
// data directory (World Mode state + blobs, relay scores/bans and, when configured, an
// online copy of the self-hosted RPCN sqlite database) and prunes old ones.
//
// A snapshot is a plain .tar.gz that any tar can extract. Its last member, MANIFEST.json,
// lists every file with its size and SHA-256, so an archive can be checked anywhere with
// `overedlink admin backup verify <file>` without a running server.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// FormatVersion is the MANIFEST.json schema version written by this package.
	FormatVersion = 1
	// ManifestName is the archive member holding the manifest.
	ManifestName = "MANIFEST.json"

	nameStamp       = "20060102T150405Z"
	tmpPrefix       = ".tmp-snapshot-"
	maxMemberBytes  = 64 << 20 // per small file (state.json, blobs, keys)
	maxVerifyBytes  = 1 << 30  // hard upper cap per tar member during Verify (blocks gzip bombs)
	maxArchiveFiles = 1 << 20
	staleTmpAge     = time.Hour
	sqliteTimeout   = 2 * time.Minute
)

var (
	nameRE            = regexp.MustCompile(`^overedlink-(\d{8}T\d{6}Z)(?:-\d{1,3})?\.tar\.gz$`)
	worldBackupNameRE = regexp.MustCompile(`^world_state_\d{8}_\d{6}(?:-\d{1,3})?\.json$`)
	rpcnBackupNameRE  = regexp.MustCompile(`^rpcn_\d{8}_\d{6}_[0-9a-f]{8}\.db\.bak$`)
	// worldBlobDirs are the per-ID binary blob directories under the world state dir.
	worldBlobDirs = []string{"acdata", "emblems", "team_emblems", "ugc", "land"}
)

// ErrNothingToSnapshot is returned when no source file exists yet (a fresh server).
var ErrNothingToSnapshot = errors.New("nothing to snapshot yet (no state on disk)")

// WorldSource describes an additional title-isolated World storage root
// (e.g. ACVD at <DataDir>/world-acvd archived under "world-acvd/").
// Additional title roots must be siblings of WorldDir, never nested inside it.
type WorldSource struct {
	Title          string                                      // e.g. "acvd"
	ArchivePrefix  string                                      // defaults to "world-" + Title
	Dir            string                                      // e.g. <DataDir>/world-acvd
	KeyDir         string                                      // optional title-isolated RSA key dir; archived under <ArchivePrefix>-keys/ when IncludeKeys is set
	RegulationPath string                                      // optional regulation.bnd / REGU.DAT path (defaults to <Dir>/regulation.bnd if present)
	BlobDirs       []string                                    // defaults to worldBlobDirs
	Quiesce        func(read func(flushErr error) error) error // optional store quiesce hook
}

// Config configures a snapshot Manager.
type Config struct {
	DataDir     string        // server data dir (scores.json, bans.json)
	WorldDir    string        // primary ACV world state dir; defaults to <DataDir>/world
	ExtraWorlds []WorldSource // additional title-isolated world roots (e.g. world-acvd)
	KeyDir      string        // world RSA key dir; only read when IncludeKeys is set
	Dir         string        // snapshot output dir; defaults to <DataDir>/backups/auto
	RPCNDBPath  string        // optional self-hosted RPCN sqlite database

	Interval    time.Duration // time between scheduled snapshots; 0 disables the schedule
	KeepRecent  int           // newest snapshots always kept (minimum 1)
	KeepWeekly  int           // additionally keep the newest snapshot of this many ISO weeks
	IncludeKeys bool          // also archive KeyDir (contains the World Gate private key)

	// Quiesce, when set, wraps the read of the world files: it must flush pending
	// in-memory writes, then call read while no world write can happen. flushErr
	// reports a failed flush. Without it the files are read as they are on disk.
	Quiesce func(read func(flushErr error) error) error
	// Log receives one line per noteworthy event; level is "info", "warn" or "error".
	Log func(level, msg string)

	StartupDelay time.Duration    // delay before an overdue snapshot at startup (default 1m)
	Now          func() time.Time // test hook
}

// FileEntry is one archived file in a manifest.
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is the MANIFEST.json document stored inside every snapshot.
type Manifest struct {
	Format      int             `json:"format"`
	Tool        string          `json:"tool"`
	CreatedUnix int64           `json:"created_unix"`
	Created     string          `json:"created"`
	World       bool            `json:"world"`
	ExtraWorlds map[string]bool `json:"extra_worlds,omitempty"`
	RPCNDB      bool            `json:"rpcn_db"`
	Keys        bool            `json:"keys"`
	Warnings    []string        `json:"warnings,omitempty"`
	Files       []FileEntry     `json:"files"`
}

// Entry describes a snapshot archive on disk.
type Entry struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	SizeBytes   int64  `json:"size_bytes"`
	CreatedUnix int64  `json:"created_unix"`
}

// Result is returned by a completed snapshot run.
type Result struct {
	Entry
	Files       int             `json:"files"`
	World       bool            `json:"world"`
	ExtraWorlds map[string]bool `json:"extra_worlds,omitempty"`
	RPCNDB      bool            `json:"rpcn_db"`
	Keys        bool            `json:"keys"`
	Warnings    []string        `json:"warnings,omitempty"`
	Pruned      []string        `json:"pruned,omitempty"`
}

// Status summarizes the snapshot schedule for the admin API.
type Status struct {
	Scheduled       bool     `json:"scheduled"`
	Dir             string   `json:"dir"`
	IntervalSec     int64    `json:"interval_sec"`
	KeepRecent      int      `json:"keep_recent"`
	KeepWeekly      int      `json:"keep_weekly"`
	RPCNDB          bool     `json:"rpcn_db"`
	Keys            bool     `json:"keys"`
	Count           int      `json:"count"`
	TotalBytes      int64    `json:"total_bytes"`
	LastSuccessUnix int64    `json:"last_success_unix,omitempty"`
	LastName        string   `json:"last_name,omitempty"`
	LastWarnings    []string `json:"last_warnings,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	LastErrorUnix   int64    `json:"last_error_unix,omitempty"`
	NextRunUnix     int64    `json:"next_run_unix,omitempty"`
}

// Manager creates, verifies, lists and prunes snapshots, optionally on a schedule.
type Manager struct {
	cfg Config

	runMu sync.Mutex // serializes snapshot + prune runs

	mu       sync.Mutex
	st       Status
	started  bool
	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

func validWorldTitle(s string) bool {
	if len(s) == 0 || len(s) > 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isSubpathOf(child, parent string) bool {
	if child == "" || parent == "" {
		return false
	}
	absChild, err1 := filepath.Abs(child)
	absParent, err2 := filepath.Abs(parent)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absParent, absChild)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// New validates cfg and returns a Manager. It does not touch the disk.
func New(cfg Config) (*Manager, error) {
	if cfg.DataDir == "" && cfg.WorldDir == "" && len(cfg.ExtraWorlds) == 0 && cfg.RPCNDBPath == "" {
		return nil, errors.New("backup: nothing to back up (no data dir, world dir or RPCN database)")
	}
	if cfg.WorldDir == "" && cfg.DataDir != "" {
		cfg.WorldDir = filepath.Join(cfg.DataDir, "world")
	}
	if len(cfg.ExtraWorlds) > 0 {
		seenTitles := make(map[string]bool, len(cfg.ExtraWorlds))
		seenPrefixes := make(map[string]bool, len(cfg.ExtraWorlds))
		var seenKeyDirs []string
		normalized := make([]WorldSource, 0, len(cfg.ExtraWorlds))
		for _, ew := range cfg.ExtraWorlds {
			title := strings.ToLower(strings.TrimSpace(ew.Title))
			if !validWorldTitle(title) || title == "acv" {
				return nil, fmt.Errorf("backup: invalid extra world title %q", ew.Title)
			}
			prefix := strings.TrimSpace(ew.ArchivePrefix)
			wantPrefix := "world-" + title
			if prefix == "" {
				prefix = wantPrefix
			}
			if prefix != wantPrefix {
				return nil, fmt.Errorf("backup: extra world %q archive prefix must be %q (got %q)", title, wantPrefix, prefix)
			}
			if ew.Dir == "" {
				return nil, fmt.Errorf("backup: extra world %q requires a storage directory", title)
			}
			if cfg.WorldDir != "" && (isSubpathOf(ew.Dir, cfg.WorldDir) || isSubpathOf(cfg.WorldDir, ew.Dir)) {
				return nil, fmt.Errorf("backup: extra world %q dir %q must be a sibling of primary world dir %q, not nested", title, ew.Dir, cfg.WorldDir)
			}
			ewKeyDir := strings.TrimSpace(ew.KeyDir)
			if ewKeyDir != "" {
				if isSubpathOf(ewKeyDir, ew.Dir) || isSubpathOf(ew.Dir, ewKeyDir) {
					return nil, fmt.Errorf("backup: extra world %q key dir %q must not overlap world dir %q", title, ewKeyDir, ew.Dir)
				}
				if cfg.WorldDir != "" && (isSubpathOf(ewKeyDir, cfg.WorldDir) || isSubpathOf(cfg.WorldDir, ewKeyDir)) {
					return nil, fmt.Errorf("backup: extra world %q key dir %q must not overlap primary world dir %q", title, ewKeyDir, cfg.WorldDir)
				}
				if cfg.KeyDir != "" && (isSubpathOf(ewKeyDir, cfg.KeyDir) || isSubpathOf(cfg.KeyDir, ewKeyDir)) {
					return nil, fmt.Errorf("backup: extra world %q key dir %q must be isolated from primary key dir %q", title, ewKeyDir, cfg.KeyDir)
				}
				for _, prevKD := range seenKeyDirs {
					if isSubpathOf(ewKeyDir, prevKD) || isSubpathOf(prevKD, ewKeyDir) {
						return nil, fmt.Errorf("backup: extra world %q key dir %q overlaps another extra world key dir %q", title, ewKeyDir, prevKD)
					}
				}
				seenKeyDirs = append(seenKeyDirs, ewKeyDir)
			}
			if seenTitles[title] || seenPrefixes[prefix] {
				return nil, fmt.Errorf("backup: duplicate extra world %q", title)
			}
			seenTitles[title] = true
			seenPrefixes[prefix] = true
			blobs := ew.BlobDirs
			if len(blobs) == 0 {
				blobs = worldBlobDirs
			}
			normalized = append(normalized, WorldSource{
				Title:          title,
				ArchivePrefix:  prefix,
				Dir:            ew.Dir,
				KeyDir:         ewKeyDir,
				RegulationPath: strings.TrimSpace(ew.RegulationPath),
				BlobDirs:       append([]string(nil), blobs...),
				Quiesce:        ew.Quiesce,
			})
		}
		cfg.ExtraWorlds = normalized
	}
	if cfg.Dir == "" {
		if cfg.DataDir == "" {
			return nil, errors.New("backup: snapshot directory required when no data dir is set")
		}
		cfg.Dir = filepath.Join(cfg.DataDir, "backups", "auto")
	}
	if cfg.Interval < 0 {
		return nil, errors.New("backup: interval must not be negative")
	}
	if cfg.Interval > 0 && cfg.Interval < time.Minute {
		return nil, errors.New("backup: interval must be at least 1m (or 0 to disable the schedule)")
	}
	if cfg.KeepRecent < 1 {
		cfg.KeepRecent = 1
	}
	if cfg.KeepWeekly < 0 {
		cfg.KeepWeekly = 0
	}
	hasAnyKeyDir := cfg.KeyDir != ""
	for _, ew := range cfg.ExtraWorlds {
		if ew.KeyDir != "" {
			hasAnyKeyDir = true
			break
		}
	}
	if cfg.IncludeKeys && !hasAnyKeyDir {
		return nil, errors.New("backup: key dir required when including keys")
	}
	if cfg.StartupDelay <= 0 {
		cfg.StartupDelay = time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = func(string, string) {}
	}
	m := &Manager{cfg: cfg, stopCh: make(chan struct{}), doneCh: make(chan struct{})}
	m.st = Status{
		Scheduled:   cfg.Interval > 0,
		Dir:         cfg.Dir,
		IntervalSec: int64(cfg.Interval / time.Second),
		KeepRecent:  cfg.KeepRecent,
		KeepWeekly:  cfg.KeepWeekly,
		RPCNDB:      cfg.RPCNDBPath != "",
		Keys:        cfg.IncludeKeys,
	}
	return m, nil
}

// Dir returns the snapshot output directory.
func (m *Manager) Dir() string { return m.cfg.Dir }

// Start launches the schedule goroutine (a no-op when Interval is 0).
func (m *Manager) Start() {
	m.mu.Lock()
	if m.started || m.cfg.Interval <= 0 {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()
	go m.loop()
}

// Close stops the schedule and waits for an in-flight snapshot to finish.
func (m *Manager) Close() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.mu.Lock()
	started := m.started
	m.mu.Unlock()
	if started {
		<-m.doneCh
	}
	// Wait out a manually triggered run as well.
	m.runMu.Lock()
	m.runMu.Unlock() //nolint:staticcheck // intentional barrier
}

func (m *Manager) loop() {
	defer close(m.doneCh)
	next := m.cfg.Now().Add(m.cfg.StartupDelay)
	if list := m.List(); len(list) > 0 {
		if due := time.Unix(list[0].CreatedUnix, 0).Add(m.cfg.Interval); due.After(next) {
			next = due
		}
	}
	for {
		m.mu.Lock()
		m.st.NextRunUnix = next.Unix()
		m.mu.Unlock()
		wait := next.Sub(m.cfg.Now())
		if wait < 0 {
			wait = 0
		}
		t := time.NewTimer(wait)
		select {
		case <-m.stopCh:
			t.Stop()
			return
		case <-t.C:
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-m.stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		_, err := m.Snapshot(ctx)
		cancel()
		delay := m.cfg.Interval
		if err != nil && !errors.Is(err, ErrNothingToSnapshot) && delay > time.Hour {
			delay = time.Hour // retry sooner than a full day after a failure
		}
		next = m.cfg.Now().Add(delay)
	}
}

// Status returns the current schedule status plus on-disk totals.
func (m *Manager) Status() Status {
	list := m.List()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.st
	st.LastWarnings = append([]string(nil), st.LastWarnings...)
	st.Count = len(list)
	st.TotalBytes = 0
	for _, e := range list {
		st.TotalBytes += e.SizeBytes
	}
	if len(list) > 0 && st.LastSuccessUnix == 0 {
		st.LastSuccessUnix = list[0].CreatedUnix
		st.LastName = list[0].Name
	}
	return st
}

// List returns snapshot archives in the output directory, newest first.
func (m *Manager) List() []Entry { return ListDir(m.cfg.Dir) }

// ListDir returns snapshot archives found in dir, newest first.
func ListDir(dir string) []Entry {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Entry
	for _, e := range ents {
		ts, ok := parseName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Entry{
			Name:        e.Name(),
			Path:        filepath.Join(dir, e.Name()),
			SizeBytes:   info.Size(),
			CreatedUnix: ts.Unix(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedUnix != out[j].CreatedUnix {
			return out[i].CreatedUnix > out[j].CreatedUnix
		}
		return out[i].Name > out[j].Name
	})
	return out
}

func parseName(name string) (time.Time, bool) {
	mm := nameRE.FindStringSubmatch(name)
	if mm == nil {
		return time.Time{}, false
	}
	ts, err := time.Parse(nameStamp, mm[1])
	if err != nil {
		return time.Time{}, false
	}
	return ts.UTC(), true
}

// selectPrune returns the entries (from a newest-first list) that retention discards:
// everything except the newest keepRecent and the newest entry of each of the latest
// keepWeekly ISO weeks.
func selectPrune(list []Entry, keepRecent, keepWeekly int) []Entry {
	if keepRecent < 1 {
		keepRecent = 1
	}
	keep := make(map[string]bool, len(list))
	weeks := make(map[[2]int]bool)
	for i, e := range list {
		if i < keepRecent {
			keep[e.Name] = true
		}
		y, w := time.Unix(e.CreatedUnix, 0).UTC().ISOWeek()
		k := [2]int{y, w}
		if !weeks[k] && len(weeks) < keepWeekly {
			weeks[k] = true
			keep[e.Name] = true
		}
	}
	var drop []Entry
	for _, e := range list {
		if !keep[e.Name] {
			drop = append(drop, e)
		}
	}
	return drop
}

// Prune applies the retention policy and returns the removed archive names.
func (m *Manager) Prune() ([]string, error) {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	return m.pruneLocked("")
}

// pruneLocked never removes protect (the archive just published), even when a clock
// step backwards makes it sort as the oldest.
func (m *Manager) pruneLocked(protect string) ([]string, error) {
	var removed []string
	var firstErr error
	for _, e := range selectPrune(m.List(), m.cfg.KeepRecent, m.cfg.KeepWeekly) {
		if e.Name == protect {
			continue
		}
		if err := os.Remove(e.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed = append(removed, e.Name)
	}
	return removed, firstErr
}

// Snapshot writes, verifies and publishes one snapshot archive now, then applies
// retention. A snapshot that could not include a configured source (for example the
// RPCN database) is still published, with the problem recorded in Result.Warnings.
func (m *Manager) Snapshot(ctx context.Context) (Result, error) {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	res, err := m.snapshotLocked(ctx)
	if errors.Is(err, ErrNothingToSnapshot) {
		// A fresh server is not a failure worth alarming an operator over.
		m.cfg.Log("info", "Snapshot skipped: "+err.Error())
		return res, err
	}
	now := m.cfg.Now().UTC().Unix()
	m.mu.Lock()
	if err != nil {
		m.st.LastError = err.Error()
		m.st.LastErrorUnix = now
	} else {
		m.st.LastSuccessUnix = res.CreatedUnix
		m.st.LastName = res.Name
		m.st.LastWarnings = append([]string(nil), res.Warnings...)
		m.st.LastError = ""
		m.st.LastErrorUnix = 0
	}
	m.mu.Unlock()
	if err != nil {
		m.cfg.Log("error", "Snapshot failed: "+err.Error())
		return res, err
	}
	msg := fmt.Sprintf("Snapshot %s written and verified (%d files, %d bytes", res.Name, res.Files, res.SizeBytes)
	if len(res.Pruned) > 0 {
		msg += fmt.Sprintf(", pruned %d old", len(res.Pruned))
	}
	msg += ")"
	if len(res.Warnings) > 0 {
		m.cfg.Log("warn", msg+" INCOMPLETE: "+strings.Join(res.Warnings, "; "))
	} else {
		m.cfg.Log("info", msg)
	}
	return res, nil
}

type archiveWriter struct {
	tw    *tar.Writer
	mtime time.Time
	files []FileEntry
	seen  map[string]bool
}

func (a *archiveWriter) addBytes(name string, data []byte) error {
	return a.addStream(name, int64(len(data)), bytes.NewReader(data))
}

func (a *archiveWriter) addStream(name string, size int64, r io.Reader) error {
	if a.seen[name] {
		return fmt.Errorf("duplicate archive member %q", name)
	}
	if len(a.files) >= maxArchiveFiles {
		return errors.New("too many files for one snapshot")
	}
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0600, Size: size, ModTime: a.mtime}
	if err := a.tw.WriteHeader(hdr); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(a.tw, h), io.LimitReader(r, size))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("short read archiving %q (%d of %d bytes)", name, n, size)
	}
	a.seen[name] = true
	a.files = append(a.files, FileEntry{Path: name, Size: size, SHA256: hex.EncodeToString(h.Sum(nil))})
	return nil
}

// errTrackingReader wraps an io.Reader and captures the first non-EOF read error
// so callers can distinguish I/O corruption from JSON syntax errors.
type errTrackingReader struct {
	r   io.Reader
	err error
}

func (e *errTrackingReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

// validateJSONStream checks that r contains exactly one valid JSON value with no
// trailing garbage, using O(nesting-depth) memory (never materializes an `any` tree).
func validateJSONStream(r io.Reader) bool {
	dec := json.NewDecoder(r)
	depth := 0
	seenRoot := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return seenRoot && depth == 0
		}
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if seenRoot && depth == 0 {
					return false
				}
				seenRoot = true
				depth++
			case '}', ']':
				depth--
				if depth < 0 {
					return false
				}
			}
		} else {
			if seenRoot && depth == 0 {
				return false
			}
			seenRoot = true
		}
		if seenRoot && depth == 0 {
			// Must reach EOF immediately with no second value or trailing garbage.
			_, err := dec.Token()
			return errors.Is(err, io.EOF)
		}
	}
}

// validateJSONFile checks JSON syntax by streaming from disk (supports files >64 MiB).
func validateJSONFile(p string) (ok bool, valid bool, err error) {
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if !info.Mode().IsRegular() {
		return false, false, fmt.Errorf("refusing non-regular file %s", p)
	}
	if info.Size() > maxVerifyBytes {
		return false, false, fmt.Errorf("%s exceeds max snapshot size (%d bytes)", p, info.Size())
	}
	f, err := os.Open(p)
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	er := &errTrackingReader{r: f}
	valid = validateJSONStream(er)
	if er.err != nil {
		return true, false, er.err
	}
	return true, valid, nil
}

// addRegularFile streams any regular file up to maxVerifyBytes directly into tar+sha256.
func (a *archiveWriter) addRegularFile(archiveName, diskPath string) (bool, error) {
	info, err := os.Lstat(diskPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("refusing non-regular file %s", diskPath)
	}
	if info.Size() > maxVerifyBytes {
		return false, fmt.Errorf("%s exceeds max snapshot size (%d bytes)", diskPath, info.Size())
	}
	f, err := os.Open(diskPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	if err := a.addStream(archiveName, info.Size(), f); err != nil {
		return false, err
	}
	return true, nil
}

// copyOrHardlinkFile stages a committed file quickly (hardlink first, streaming copy fallback).
func copyOrHardlinkFile(src, dst string) (bool, error) {
	info, err := os.Lstat(src)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("refusing non-regular file %s", src)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return false, err
	}
	if err := os.Link(src, dst); err == nil {
		return true, nil
	}
	in, err := os.Open(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return false, err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return false, err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return false, err
	}
	return true, nil
}

// readSmallFile reads a regular, non-symlink file fully. ok is false when it is absent.
func readSmallFile(p string) (data []byte, ok bool, err error) {
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("refusing non-regular file %s", p)
	}
	if info.Size() > maxMemberBytes {
		return nil, false, fmt.Errorf("%s is too large to snapshot (%d bytes)", p, info.Size())
	}
	data, err = os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// addDir archives every regular file directly inside dir whose name passes keep.
func (a *archiveWriter) addDir(dir, prefix string, keep func(name string) bool) (int, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range ents {
		name := e.Name()
		if !e.Type().IsRegular() || strings.Contains(name, ".tmp") || !keep(name) {
			continue
		}
		data, ok, err := readSmallFile(filepath.Join(dir, name))
		if err != nil {
			return n, err
		}
		if !ok {
			continue // deleted while we were listing
		}
		if err := a.addBytes(prefix+"/"+name, data); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (m *Manager) snapshotLocked(ctx context.Context) (res Result, err error) {
	cfg := m.cfg
	// An existing directory (possibly a symlink to another volume) is used as it is;
	// one we create is private.
	if info, serr := os.Stat(cfg.Dir); serr == nil {
		if !info.IsDir() {
			return res, fmt.Errorf("snapshot dir %s is not a directory", cfg.Dir)
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return res, serr
	} else {
		if err = os.MkdirAll(cfg.Dir, 0700); err != nil {
			return res, err
		}
		_ = os.Chmod(cfg.Dir, 0700)
	}
	m.cleanStaleTemps()

	now := cfg.Now().UTC().Truncate(time.Second)
	var warnings []string

	tmp, err := os.CreateTemp(cfg.Dir, tmpPrefix+"*")
	if err != nil {
		return res, err
	}
	tmpPath := tmp.Name()
	published := false
	defer func() {
		_ = tmp.Close()
		if !published {
			_ = os.Remove(tmpPath)
		}
	}()
	if err = tmp.Chmod(0600); err != nil {
		return res, err
	}

	gz, _ := gzip.NewWriterLevel(tmp, gzip.BestCompression)
	gz.ModTime = now
	aw := &archiveWriter{tw: tar.NewWriter(gz), mtime: now, seen: make(map[string]bool)}
	man := Manifest{Format: FormatVersion, Tool: "overedlink", CreatedUnix: now.Unix(), Created: now.Format(time.RFC3339)}

	// Relay data.
	if cfg.DataDir != "" {
		for _, name := range []string{"scores.json", "bans.json", "announcement.json"} {
			data, ok, rerr := readSmallFile(filepath.Join(cfg.DataDir, name))
			if rerr != nil {
				return res, rerr
			}
			if !ok {
				continue
			}
			if !json.Valid(data) {
				warnings = append(warnings, name+" on disk is not valid JSON (archived as-is)")
			}
			if err = aw.addBytes(name, data); err != nil {
				return res, err
			}
		}
	}

	// World state: fast-stage state.json + referenced blobs into a temp directory while
	// quiesced (milliseconds, releasing persistMu immediately), then tar+gzip OUTSIDE
	// Quiesce so compression never blocks world writes or gameLoop!
	degradedWorldFlush := false
	degradedWorldMissing := false
	if cfg.WorldDir != "" {
		stageDir, serr := os.MkdirTemp(cfg.Dir, ".tmp-world-stage-")
		if serr != nil {
			return res, serr
		}
		defer os.RemoveAll(stageDir)
		hasStagedState := false
		hasStagedCatalog := false
		stageWorld := func(flushErr error) error {
			if flushErr != nil {
				degradedWorldFlush = true
				warnings = append(warnings, "flush of pending world writes failed (retention pruning skipped), archived the last state on disk: "+flushErr.Error())
			}
			ok, cerr := copyOrHardlinkFile(filepath.Join(cfg.WorldDir, "state.json"), filepath.Join(stageDir, "state.json"))
			if cerr != nil {
				return cerr
			}
			if !ok {
				degradedWorldMissing = true
				warnings = append(warnings, "world state.json missing (retention pruning skipped)")
				return nil
			}
			hasStagedState = true
			if catOK, cerr2 := copyOrHardlinkFile(filepath.Join(cfg.WorldDir, "shop_catalog.json"), filepath.Join(stageDir, "shop_catalog.json")); cerr2 != nil {
				return cerr2
			} else if catOK {
				hasStagedCatalog = true
			}
			for _, sub := range worldBlobDirs {
				if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
				srcSub := filepath.Join(cfg.WorldDir, sub)
				ents, rerr := os.ReadDir(srcSub)
				if errors.Is(rerr, os.ErrNotExist) {
					continue
				}
				if rerr != nil {
					return rerr
				}
				for _, e := range ents {
					nm := e.Name()
					if !e.Type().IsRegular() || strings.Contains(nm, ".tmp") || !strings.HasSuffix(nm, ".bin") {
						continue
					}
					if _, cerr2 := copyOrHardlinkFile(filepath.Join(srcSub, nm), filepath.Join(stageDir, sub, nm)); cerr2 != nil {
						return cerr2
					}
				}
			}
			return nil
		}
		if cfg.Quiesce != nil {
			err = cfg.Quiesce(stageWorld)
		} else {
			err = stageWorld(nil)
		}
		if err != nil {
			return res, err
		}
		if hasStagedState {
			stPath := filepath.Join(stageDir, "state.json")
			_, valid, verr := validateJSONFile(stPath)
			if verr != nil {
				return res, verr
			}
			if !valid {
				return res, errors.New("world/state.json on disk is not valid JSON; refusing to publish a snapshot of it")
			}
			if _, werr := aw.addRegularFile("world/state.json", stPath); werr != nil {
				return res, werr
			}
			man.World = true
			if hasStagedCatalog {
				catPath := filepath.Join(stageDir, "shop_catalog.json")
				if _, catValid, cerr := validateJSONFile(catPath); cerr != nil {
					return res, cerr
				} else if !catValid {
					warnings = append(warnings, "world/shop_catalog.json on disk is not valid JSON (archived as-is)")
				}
				if _, werr := aw.addRegularFile("world/shop_catalog.json", catPath); werr != nil {
					return res, werr
				}
			}
			for _, sub := range worldBlobDirs {
				if cerr := ctx.Err(); cerr != nil {
					return res, cerr
				}
				if _, werr := aw.addDir(filepath.Join(stageDir, sub), "world/"+sub, func(n string) bool {
					return strings.HasSuffix(n, ".bin")
				}); werr != nil {
					return res, werr
				}
			}
		}
	}

	// Additional title-isolated World storage roots (e.g. world-acvd).
	degradedExtraWorld := false
	for _, ew := range cfg.ExtraWorlds {
		if cerr := ctx.Err(); cerr != nil {
			return res, cerr
		}
		if man.ExtraWorlds == nil {
			man.ExtraWorlds = make(map[string]bool, len(cfg.ExtraWorlds))
		}
		stageDir, serr := os.MkdirTemp(cfg.Dir, ".tmp-world-stage-")
		if serr != nil {
			return res, serr
		}
		defer os.RemoveAll(stageDir)
		hasStagedState := false
		hasStagedCatalog := false
		hasStagedRegulation := false
		stageExtra := func(flushErr error) error {
			if flushErr != nil {
				degradedExtraWorld = true
				warnings = append(warnings, fmt.Sprintf("flush of pending %s world writes failed (retention pruning skipped), archived the last state on disk: %v", ew.Title, flushErr))
			}
			ok, cerr := copyOrHardlinkFile(filepath.Join(ew.Dir, "state.json"), filepath.Join(stageDir, "state.json"))
			if cerr != nil {
				return cerr
			}
			if !ok {
				degradedExtraWorld = true
				warnings = append(warnings, fmt.Sprintf("%s/state.json missing (retention pruning skipped)", ew.ArchivePrefix))
				return nil
			}
			hasStagedState = true
			if catOK, cerr2 := copyOrHardlinkFile(filepath.Join(ew.Dir, "shop_catalog.json"), filepath.Join(stageDir, "shop_catalog.json")); cerr2 != nil {
				return cerr2
			} else if catOK {
				hasStagedCatalog = true
			}
			regSrc := ew.RegulationPath
			if regSrc == "" {
				regSrc = filepath.Join(ew.Dir, "regulation.bnd")
			}
			if regOK, rerr := copyOrHardlinkFile(regSrc, filepath.Join(stageDir, "regulation.bnd")); rerr != nil {
				return rerr
			} else if regOK {
				hasStagedRegulation = true
			}
			for _, sub := range ew.BlobDirs {
				if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
				srcSub := filepath.Join(ew.Dir, sub)
				ents, rerr := os.ReadDir(srcSub)
				if errors.Is(rerr, os.ErrNotExist) {
					continue
				}
				if rerr != nil {
					return rerr
				}
				for _, e := range ents {
					nm := e.Name()
					if !e.Type().IsRegular() || strings.Contains(nm, ".tmp") || !strings.HasSuffix(nm, ".bin") {
						continue
					}
					if _, cerr2 := copyOrHardlinkFile(filepath.Join(srcSub, nm), filepath.Join(stageDir, sub, nm)); cerr2 != nil {
						return cerr2
					}
				}
			}
			return nil
		}
		if ew.Quiesce != nil {
			err = ew.Quiesce(stageExtra)
		} else {
			err = stageExtra(nil)
		}
		if err != nil {
			return res, err
		}
		if hasStagedState {
			stPath := filepath.Join(stageDir, "state.json")
			_, valid, verr := validateJSONFile(stPath)
			if verr != nil {
				return res, verr
			}
			if !valid {
				return res, fmt.Errorf("%s/state.json on disk is not valid JSON; refusing to publish a snapshot of it", ew.ArchivePrefix)
			}
			if _, werr := aw.addRegularFile(ew.ArchivePrefix+"/state.json", stPath); werr != nil {
				return res, werr
			}
			man.ExtraWorlds[ew.Title] = true
			if hasStagedCatalog {
				catPath := filepath.Join(stageDir, "shop_catalog.json")
				if _, catValid, cerr := validateJSONFile(catPath); cerr != nil {
					return res, cerr
				} else if !catValid {
					warnings = append(warnings, ew.ArchivePrefix+"/shop_catalog.json on disk is not valid JSON (archived as-is)")
				}
				if _, werr := aw.addRegularFile(ew.ArchivePrefix+"/shop_catalog.json", catPath); werr != nil {
					return res, werr
				}
			}
			if hasStagedRegulation {
				if _, werr := aw.addRegularFile(ew.ArchivePrefix+"/regulation.bnd", filepath.Join(stageDir, "regulation.bnd")); werr != nil {
					return res, werr
				}
			}
			for _, sub := range ew.BlobDirs {
				if cerr := ctx.Err(); cerr != nil {
					return res, cerr
				}
				if _, werr := aw.addDir(filepath.Join(stageDir, sub), ew.ArchivePrefix+"/"+sub, func(n string) bool {
					return strings.HasSuffix(n, ".bin")
				}); werr != nil {
					return res, werr
				}
			}
		} else {
			man.ExtraWorlds[ew.Title] = false
		}
	}

	// World Gate & Regulation signing keys (opt-in: the archive then contains private keys).
	if cfg.IncludeKeys {
		totalKeys := 0
		if cfg.KeyDir != "" {
			n, kerr := aw.addDir(cfg.KeyDir, "world-keys", func(string) bool { return true })
			if kerr != nil {
				return res, kerr
			}
			totalKeys += n
			if n == 0 && (man.World || len(cfg.ExtraWorlds) == 0) {
				warnings = append(warnings, "no key files found in "+cfg.KeyDir)
			}
		}
		for _, ew := range cfg.ExtraWorlds {
			if ew.KeyDir == "" {
				continue
			}
			en, ekerr := aw.addDir(ew.KeyDir, ew.ArchivePrefix+"-keys", func(string) bool { return true })
			if ekerr != nil {
				return res, ekerr
			}
			totalKeys += en
			if en == 0 && man.ExtraWorlds[ew.Title] {
				warnings = append(warnings, "no key files found in "+ew.KeyDir)
			}
		}
		if totalKeys > 0 {
			man.Keys = true
		}
	}

	// RPCN accounts database: online sqlite backup + integrity check, then archive the copy.
	if cfg.RPCNDBPath != "" {
		if derr := m.addRPCNDB(ctx, aw); derr != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			warnings = append(warnings, "RPCN database NOT included (retention pruning skipped): "+derr.Error())
		} else {
			man.RPCNDB = true
		}
	}

	if len(aw.files) == 0 {
		return res, ErrNothingToSnapshot
	}

	man.Warnings = warnings
	man.Files = aw.files
	raw, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return res, err
	}
	raw = append(raw, '\n')
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: ManifestName, Mode: 0600, Size: int64(len(raw)), ModTime: now}
	if err = aw.tw.WriteHeader(hdr); err != nil {
		return res, err
	}
	if _, err = aw.tw.Write(raw); err != nil {
		return res, err
	}
	if err = aw.tw.Close(); err != nil {
		return res, err
	}
	if err = gz.Close(); err != nil {
		return res, err
	}
	if err = tmp.Sync(); err != nil {
		return res, err
	}
	if err = tmp.Close(); err != nil {
		return res, err
	}

	// Read the finished archive back before it is allowed to replace anything.
	if _, err = Verify(tmpPath); err != nil {
		return res, fmt.Errorf("snapshot failed self-verification: %w", err)
	}

	final := ""
	for i := 0; i < 1000; i++ {
		name := "overedlink-" + now.Format(nameStamp)
		if i > 0 {
			name += fmt.Sprintf("-%d", i)
		}
		cand := filepath.Join(cfg.Dir, name+".tar.gz")
		if _, serr := os.Lstat(cand); errors.Is(serr, os.ErrNotExist) {
			final = cand
			break
		}
	}
	if final == "" {
		return res, errors.New("could not pick a free snapshot name")
	}
	if err = os.Rename(tmpPath, final); err != nil {
		return res, err
	}
	published = true
	if df, derr := os.Open(cfg.Dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}

	res.Name = filepath.Base(final)
	res.Path = final
	res.CreatedUnix = now.Unix()
	if info, serr := os.Stat(final); serr == nil {
		res.SizeBytes = info.Size()
	}
	res.Files = len(aw.files)
	res.World, res.RPCNDB, res.Keys = man.World, man.RPCNDB, man.Keys
	if len(man.ExtraWorlds) > 0 {
		res.ExtraWorlds = make(map[string]bool, len(man.ExtraWorlds))
		for k, v := range man.ExtraWorlds {
			res.ExtraWorlds[k] = v
		}
	}
	res.Warnings = warnings

	// Never prune older complete snapshots when this snapshot is degraded
	// (e.g. pending world flush failed, world state.json missing, or RPCN DB backup failed).
	degraded := (cfg.RPCNDBPath != "" && !man.RPCNDB) || (cfg.WorldDir != "" && !man.World) || degradedWorldFlush || degradedWorldMissing || degradedExtraWorld
	if !degraded {
		pruned, perr := m.pruneLocked(res.Name)
		res.Pruned = pruned
		if perr != nil {
			m.cfg.Log("warn", "Snapshot retention could not remove an old archive: "+perr.Error())
		}
		// Keep managed auxiliary world/backups/world_state_*.json and rpcn/backups/rpcn_*.db.bak bounded.
		if cfg.WorldDir != "" {
			pruneOldMatches(filepath.Join(cfg.WorldDir, "backups"), worldBackupNameRE.MatchString, 16)
		}
		for _, ew := range cfg.ExtraWorlds {
			pruneOldMatches(filepath.Join(ew.Dir, "backups"), worldBackupNameRE.MatchString, 16)
		}
		if cfg.RPCNDBPath != "" {
			pruneOldMatches(filepath.Join(filepath.Dir(cfg.RPCNDBPath), "backups"), rpcnBackupNameRE.MatchString, 8)
		}
	}
	return res, nil
}

func pruneOldMatches(dir string, match func(string) bool, keep int) {
	if dir == "" || match == nil || keep <= 0 {
		return
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	var matched []item
	for _, e := range ents {
		if !e.Type().IsRegular() || !match(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		matched = append(matched, item{path: filepath.Join(dir, e.Name()), mod: info.ModTime()})
	}
	if len(matched) <= keep {
		return
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].mod.After(matched[j].mod) })
	for _, m := range matched[keep:] {
		_ = os.Remove(m.path)
	}
}

func (m *Manager) cleanStaleTemps() {
	ents, err := os.ReadDir(m.cfg.Dir)
	if err != nil {
		return
	}
	cutoff := m.cfg.Now().Add(-staleTmpAge)
	for _, e := range ents {
		name := e.Name()
		isSnapTmp := strings.HasPrefix(name, tmpPrefix)
		isStageTmp := strings.HasPrefix(name, ".tmp-world-stage-")
		if !isSnapTmp && !isStageTmp {
			continue
		}
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			p := filepath.Join(m.cfg.Dir, name)
			if isStageTmp && info.IsDir() {
				_ = os.RemoveAll(p)
			} else {
				_ = os.Remove(p)
			}
		}
	}
}

func runSQLite(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "sqlite3", args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return strings.TrimSpace(out.String()), nil
}

func (m *Manager) addRPCNDB(ctx context.Context, aw *archiveWriter) error {
	// Absolute, so a path beginning with "-" can never be read as a sqlite3 option.
	src, err := filepath.Abs(m.cfg.RPCNDBPath)
	if err != nil {
		return err
	}
	if info, err := os.Stat(src); err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	if _, err := exec.LookPath("sqlite3"); err != nil {
		return errors.New("sqlite3 CLI not found on PATH (required for a safe online backup)")
	}
	f, err := os.CreateTemp(m.cfg.Dir, tmpPrefix+"rpcn-*.db")
	if err != nil {
		return err
	}
	dst := f.Name()
	_ = f.Close()
	defer func() {
		// A WAL-mode source yields a WAL-mode copy, so sqlite may leave sidecars.
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			_ = os.Remove(dst + suffix)
		}
	}()
	if strings.ContainsAny(dst, "'\r\n") {
		return fmt.Errorf("unsafe snapshot directory path %q", m.cfg.Dir)
	}
	sctx, cancel := context.WithTimeout(ctx, sqliteTimeout)
	defer cancel()
	if _, err := runSQLite(sctx, "-cmd", ".timeout 5000", src, fmt.Sprintf(".backup '%s'", dst)); err != nil {
		return fmt.Errorf("sqlite3 online backup failed: %w", err)
	}
	if err := os.Chmod(dst, 0600); err != nil {
		return err
	}
	out, err := runSQLite(sctx, "-readonly", dst, "PRAGMA integrity_check;")
	if err != nil {
		return fmt.Errorf("sqlite3 integrity_check failed: %w", err)
	}
	if out != "ok" {
		if len(out) > 200 {
			out = out[:200]
		}
		return fmt.Errorf("sqlite3 integrity_check reported: %s", out)
	}
	in, err := os.Open(dst)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return errors.New("sqlite3 produced an empty database copy")
	}
	return aw.addStream("rpcn/rpcn.db", info.Size(), in)
}

// Verify reads a snapshot archive end to end and checks every member against the
// embedded manifest (presence, size, SHA-256), rejecting unsafe or unexpected members.
func Verify(archivePath string) (*Manifest, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	type got struct {
		size int64
		sum  string
	}
	members := make(map[string]got)
	var manRaw []byte
	jsonBad := ""
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("corrupt archive: %w", err)
		}
		name := hdr.Name
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unexpected non-regular member %q", name)
		}
		if name == "" || path.IsAbs(name) || path.Clean(name) != name || name == ".." ||
			strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\\x00") {
			return nil, fmt.Errorf("unsafe member path %q", name)
		}
		if _, dup := members[name]; dup || (name == ManifestName && manRaw != nil) {
			return nil, fmt.Errorf("duplicate member %q", name)
		}
		if len(members) >= maxArchiveFiles {
			return nil, errors.New("too many members")
		}
		if name == ManifestName {
			manRaw, err = io.ReadAll(io.LimitReader(tr, maxMemberBytes+1))
			if err != nil {
				return nil, fmt.Errorf("corrupt archive: %w", err)
			}
			if len(manRaw) > maxMemberBytes {
				return nil, errors.New("manifest too large")
			}
			continue
		}
		isWorldStateJSON := name == "world/state.json" ||
			(strings.HasPrefix(name, "world-") && strings.HasSuffix(name, "/state.json") && strings.Count(name, "/") == 1)
		if isWorldStateJSON {
			// Stream SHA-256 + JSON validation simultaneously in O(depth) memory
			// so world/state.json files >64 MiB (up to maxVerifyBytes) verify cleanly.
			h := sha256.New()
			er := &errTrackingReader{r: tr}
			lr := &io.LimitedReader{R: er, N: maxVerifyBytes + 1}
			trHash := io.TeeReader(lr, h)
			if !validateJSONStream(trHash) {
				jsonBad = name
			}
			if _, err := io.Copy(io.Discard, trHash); err != nil {
				return nil, fmt.Errorf("corrupt archive at %q: %w", name, err)
			}
			if er.err != nil {
				return nil, fmt.Errorf("corrupt archive at %q: %w", name, er.err)
			}
			n := (maxVerifyBytes + 1) - lr.N
			if n > maxVerifyBytes {
				return nil, fmt.Errorf("member %q exceeds maximum allowed size", name)
			}
			members[name] = got{size: n, sum: hex.EncodeToString(h.Sum(nil))}
			continue
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(tr, maxVerifyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("corrupt archive at %q: %w", name, err)
		}
		if n > maxVerifyBytes {
			return nil, fmt.Errorf("member %q exceeds maximum allowed size", name)
		}
		members[name] = got{size: n, sum: hex.EncodeToString(h.Sum(nil))}
	}
	// Drain to EOF so the gzip CRC and length trailer are checked too.
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return nil, fmt.Errorf("corrupt archive: %w", err)
	}
	if manRaw == nil {
		return nil, errors.New("archive has no " + ManifestName)
	}
	var man Manifest
	if err := json.Unmarshal(manRaw, &man); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if man.Format != FormatVersion {
		return nil, fmt.Errorf("unsupported manifest format %d", man.Format)
	}
	if len(man.Files) == 0 {
		return nil, errors.New("manifest lists no files")
	}
	listed := make(map[string]bool, len(man.Files))
	for _, fe := range man.Files {
		if listed[fe.Path] {
			return nil, fmt.Errorf("manifest lists %q twice", fe.Path)
		}
		listed[fe.Path] = true
		g, ok := members[fe.Path]
		if !ok {
			return nil, fmt.Errorf("missing member %q", fe.Path)
		}
		if g.size != fe.Size {
			return nil, fmt.Errorf("size mismatch for %q (manifest %d, archive %d)", fe.Path, fe.Size, g.size)
		}
		if !strings.EqualFold(g.sum, fe.SHA256) {
			return nil, fmt.Errorf("SHA-256 mismatch for %q", fe.Path)
		}
	}
	for name := range members {
		if !listed[name] {
			return nil, fmt.Errorf("member %q is not in the manifest", name)
		}
	}
	if jsonBad != "" {
		return nil, fmt.Errorf("%s is not valid JSON", jsonBad)
	}
	if man.World != listed["world/state.json"] {
		return nil, errors.New("manifest world flag disagrees with archive contents")
	}
	for title, present := range man.ExtraWorlds {
		if !validWorldTitle(title) || title == "acv" {
			return nil, fmt.Errorf("manifest has invalid extra world title %q", title)
		}
		if present != listed["world-"+title+"/state.json"] {
			return nil, fmt.Errorf("manifest extra_worlds[%q] flag disagrees with archive contents", title)
		}
	}
	if man.RPCNDB != listed["rpcn/rpcn.db"] {
		return nil, errors.New("manifest rpcn_db flag disagrees with archive contents")
	}
	hasKeyMember := false
	for p := range listed {
		if strings.HasPrefix(p, "world-keys/") || (strings.HasPrefix(p, "world-") && strings.Contains(p, "-keys/")) {
			hasKeyMember = true
			break
		}
	}
	if man.Keys != hasKeyMember {
		return nil, errors.New("manifest keys flag disagrees with archive contents")
	}
	return &man, nil
}
