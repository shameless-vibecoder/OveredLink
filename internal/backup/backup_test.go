// SPDX-License-Identifier: MIT
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

// seedDataDir builds a dummy data directory resembling a live server's.
func seedDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "scores.json"), `{"scores":[]}`)
	writeFile(t, filepath.Join(dir, "bans.json"), `[]`)
	writeFile(t, filepath.Join(dir, "admin.token"), "secret-token")
	writeFile(t, filepath.Join(dir, "world", "state.json"), `{"version":1,"players":{}}`)
	writeFile(t, filepath.Join(dir, "world", "acdata", "1.bin"), "AC-ONE")
	writeFile(t, filepath.Join(dir, "world", "acdata", "2.bin"), "AC-TWO")
	writeFile(t, filepath.Join(dir, "world", "acdata", "3.bin.tmp-123"), "partial")
	writeFile(t, filepath.Join(dir, "world", "emblems", "1.bin"), "EMBLEM")
	writeFile(t, filepath.Join(dir, "world", "land", "7.bin"), "LAND")
	writeFile(t, filepath.Join(dir, "world", "backups", "world_state_x.json"), `{}`)
	writeFile(t, filepath.Join(dir, "world-keys", "PrivateKey.pem"), "PRIVATE")
	writeFile(t, filepath.Join(dir, "world-keys", "PublicKey.pem"), "PUBLIC")
	return dir
}

func readArchive(t *testing.T, p string) map[string]string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := make(map[string]string)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name] = string(b)
	}
	return out
}

func TestSnapshotRoundTripAndExclusions(t *testing.T) {
	dir := seedDataDir(t)
	flushed := 0
	var logs []string
	m, err := New(Config{
		DataDir: dir,
		KeyDir:  filepath.Join(dir, "world-keys"),
		Quiesce: func(read func(error) error) error { flushed++; return read(nil) },
		Log:     func(level, msg string) { logs = append(logs, level+": "+msg) },
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if flushed != 1 {
		t.Fatalf("expected one flush, got %d", flushed)
	}
	if !res.World || res.RPCNDB || res.Keys || len(res.Warnings) != 0 {
		t.Fatalf("unexpected result flags: %+v", res)
	}
	if filepath.Dir(res.Path) != filepath.Join(dir, "backups", "auto") {
		t.Fatalf("unexpected snapshot location %s", res.Path)
	}
	if _, ok := parseName(res.Name); !ok {
		t.Fatalf("snapshot name %q does not parse", res.Name)
	}
	if info, err := os.Stat(res.Path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot must be 0600: %v %v", info, err)
	}
	if info, err := os.Stat(m.Dir()); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("snapshot dir must be 0700: %v %v", info, err)
	}

	got := readArchive(t, res.Path)
	want := map[string]string{
		"scores.json":         `{"scores":[]}`,
		"bans.json":           `[]`,
		"world/state.json":    `{"version":1,"players":{}}`,
		"world/acdata/1.bin":  "AC-ONE",
		"world/acdata/2.bin":  "AC-TWO",
		"world/emblems/1.bin": "EMBLEM",
		"world/land/7.bin":    "LAND",
	}
	for name, body := range want {
		if got[name] != body {
			t.Errorf("member %s = %q, want %q", name, got[name], body)
		}
	}
	if len(got) != len(want)+1 {
		t.Errorf("unexpected member set: %v", keys(got))
	}
	for name := range got {
		if strings.Contains(name, "token") || strings.Contains(name, "world-keys") ||
			strings.Contains(name, "tmp") || strings.Contains(name, "backups") {
			t.Errorf("member %s must not be archived by default", name)
		}
	}

	man, err := Verify(res.Path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(man.Files) != len(want) || !man.World {
		t.Fatalf("unexpected manifest: %+v", man)
	}
	st := m.Status()
	if st.Count != 1 || st.LastName != res.Name || st.LastError != "" || st.Scheduled {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(logs) != 1 || !strings.HasPrefix(logs[0], "info: ") {
		t.Fatalf("unexpected logs: %v", logs)
	}
	// No temp files may be left behind.
	ents, _ := os.ReadDir(m.Dir())
	if len(ents) != 1 {
		t.Fatalf("expected exactly one file in snapshot dir, got %d", len(ents))
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestSnapshotIncludeKeysOptIn(t *testing.T) {
	dir := seedDataDir(t)
	m, err := New(Config{DataDir: dir, KeyDir: filepath.Join(dir, "world-keys"), IncludeKeys: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := readArchive(t, res.Path)
	if got["world-keys/PrivateKey.pem"] != "PRIVATE" || got["world-keys/PublicKey.pem"] != "PUBLIC" || !res.Keys {
		t.Fatalf("keys not archived: %v", keys(got))
	}
	if _, err := New(Config{DataDir: dir, IncludeKeys: true}); err == nil {
		t.Fatal("expected error for IncludeKeys without KeyDir")
	}
}

func TestSnapshotRefusesCorruptStateAndEmptyDir(t *testing.T) {
	dir := seedDataDir(t)
	writeFile(t, filepath.Join(dir, "world", "state.json"), `{"version":1,`)
	m, _ := New(Config{DataDir: dir})
	if _, err := m.Snapshot(context.Background()); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("expected corrupt-state refusal, got %v", err)
	}
	if st := m.Status(); st.LastError == "" || st.Count != 0 {
		t.Fatalf("status must record the failure: %+v", st)
	}
	if ents, _ := os.ReadDir(m.Dir()); len(ents) != 0 {
		t.Fatalf("failed snapshot left %d files behind", len(ents))
	}

	empty := t.TempDir()
	m2, _ := New(Config{DataDir: empty})
	if _, err := m2.Snapshot(context.Background()); err == nil || !strings.Contains(err.Error(), "nothing to snapshot") {
		t.Fatalf("expected nothing-to-snapshot error, got %v", err)
	}
}

func TestSnapshotFlushFailureIsWarning(t *testing.T) {
	dir := seedDataDir(t)
	var logs []string
	m, _ := New(Config{
		DataDir: dir,
		Quiesce: func(read func(error) error) error { return read(fmt.Errorf("disk full")) },
		Log:     func(level, msg string) { logs = append(logs, level+": "+msg) },
	})
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "disk full") {
		t.Fatalf("expected flush warning, got %v", res.Warnings)
	}
	man, err := Verify(res.Path)
	if err != nil || len(man.Warnings) != 1 {
		t.Fatalf("manifest must carry the warning: %+v %v", man, err)
	}
	if len(logs) != 1 || !strings.HasPrefix(logs[0], "warn: ") || !strings.Contains(logs[0], "INCOMPLETE") {
		t.Fatalf("unexpected logs: %v", logs)
	}
}

func TestSnapshotRPCNDatabase(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not available")
	}
	dir := seedDataDir(t)
	dbDir := t.TempDir()
	db := filepath.Join(dbDir, "rpcn.db")
	sql := "PRAGMA journal_mode=WAL; CREATE TABLE account(user_id INTEGER PRIMARY KEY, username TEXT);" +
		"INSERT INTO account(username) VALUES ('Gilgamesh'),('Enkidu');"
	if out, err := exec.Command("sqlite3", db, sql).CombinedOutput(); err != nil {
		t.Fatalf("seed db: %v %s", err, out)
	}
	m, _ := New(Config{DataDir: dir, RPCNDBPath: db})
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.RPCNDB || len(res.Warnings) != 0 {
		t.Fatalf("RPCN database not included: %+v", res)
	}
	if _, err := Verify(res.Path); err != nil {
		t.Fatal(err)
	}
	// The archived copy must be a complete, standalone database.
	got := readArchive(t, res.Path)
	restored := filepath.Join(t.TempDir(), "restored.db")
	writeFile(t, restored, got["rpcn/rpcn.db"])
	out, err := exec.Command("sqlite3", "-readonly", restored, "SELECT group_concat(username) FROM account;").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "Gilgamesh,Enkidu" {
		t.Fatalf("restored db query: %v %q", err, out)
	}
	ents, _ := os.ReadDir(m.Dir())
	if len(ents) != 1 {
		t.Fatalf("temp database copy left behind (%d files)", len(ents))
	}
}

func TestSnapshotMissingRPCNDatabaseStillPublishesWorld(t *testing.T) {
	dir := seedDataDir(t)
	m, _ := New(Config{DataDir: dir, RPCNDBPath: filepath.Join(dir, "nope", "rpcn.db")})
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.RPCNDB || !res.World || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "RPCN database NOT included") {
		t.Fatalf("unexpected result: %+v", res)
	}
	if st := m.Status(); len(st.LastWarnings) != 1 {
		t.Fatalf("status must surface the warning: %+v", st)
	}
}

// buildArchive writes a hand-made archive so Verify can be tested against bad input.
func buildArchive(t *testing.T, members [][2]string, man *Manifest, extraHdr *tar.Header) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "overedlink-20261209T000000Z.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, mb := range members {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: mb[0], Mode: 0600, Size: int64(len(mb[1]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(mb[1]))
	}
	if extraHdr != nil {
		if err := tw.WriteHeader(extraHdr); err != nil {
			t.Fatal(err)
		}
	}
	if man != nil {
		raw, _ := json.Marshal(man)
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: ManifestName, Mode: 0600, Size: int64(len(raw))})
		_, _ = tw.Write(raw)
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()
	return p
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestVerifyRejectsBadArchives(t *testing.T) {
	state := `{"version":1}`
	good := FileEntry{Path: "world/state.json", Size: int64(len(state)), SHA256: sum(state)}
	okMan := func() *Manifest {
		return &Manifest{Format: FormatVersion, World: true, Files: []FileEntry{good}}
	}
	if _, err := Verify(buildArchive(t, [][2]string{{"world/state.json", state}}, okMan(), nil)); err != nil {
		t.Fatalf("baseline archive must verify: %v", err)
	}

	cases := []struct {
		name    string
		members [][2]string
		man     *Manifest
		extra   *tar.Header
		want    string
	}{
		{"no manifest", [][2]string{{"world/state.json", state}}, nil, nil, "no MANIFEST.json"},
		{"hash mismatch", [][2]string{{"world/state.json", `{"version":2}`}}, okMan(), nil, "SHA-256 mismatch"},
		{"size mismatch", [][2]string{{"world/state.json", state + " "}}, okMan(), nil, "size mismatch"},
		{"missing member", nil, okMan(), nil, "missing member"},
		{"unlisted member", [][2]string{{"world/state.json", state}, {"world/acdata/9.bin", "x"}}, okMan(), nil, "not in the manifest"},
		{"traversal", [][2]string{{"../evil", "x"}}, okMan(), nil, "unsafe member path"},
		{"absolute", [][2]string{{"/etc/passwd", "x"}}, okMan(), nil, "unsafe member path"},
		{"symlink", [][2]string{{"world/state.json", state}}, okMan(),
			&tar.Header{Typeflag: tar.TypeSymlink, Name: "world/link", Linkname: "/etc/passwd"}, "non-regular member"},
		{"bad format", [][2]string{{"world/state.json", state}},
			&Manifest{Format: 99, World: true, Files: []FileEntry{good}}, nil, "unsupported manifest format"},
		{"world flag lie", [][2]string{{"world/state.json", state}},
			&Manifest{Format: FormatVersion, Files: []FileEntry{good}}, nil, "world flag disagrees"},
		{"invalid state json", [][2]string{{"world/state.json", `{"v":`}},
			&Manifest{Format: FormatVersion, World: true, Files: []FileEntry{{Path: "world/state.json", Size: 5, SHA256: sum(`{"v":`)}}}, nil, "not valid JSON"},
	}
	for _, tc := range cases {
		_, err := Verify(buildArchive(t, tc.members, tc.man, tc.extra))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want error containing %q", tc.name, err, tc.want)
		}
	}

	// Truncation and bit rot in a real snapshot must both be caught.
	dir := seedDataDir(t)
	m, _ := New(Config{DataDir: dir})
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(res.Path)
	trunc := filepath.Join(t.TempDir(), "trunc.tar.gz")
	_ = os.WriteFile(trunc, raw[:len(raw)/2], 0600)
	if _, err := Verify(trunc); err == nil {
		t.Error("truncated archive verified")
	}
	flipped := append([]byte(nil), raw...)
	flipped[len(flipped)/2] ^= 0xFF
	rot := filepath.Join(t.TempDir(), "rot.tar.gz")
	_ = os.WriteFile(rot, flipped, 0600)
	if _, err := Verify(rot); err == nil {
		t.Error("bit-flipped archive verified")
	}
	if _, err := Verify(filepath.Join(dir, "scores.json")); err == nil {
		t.Error("non-archive verified")
	}
}

func entryAt(ts time.Time) Entry {
	return Entry{Name: "overedlink-" + ts.Format(nameStamp) + ".tar.gz", CreatedUnix: ts.Unix()}
}

func TestSelectPruneRetention(t *testing.T) {
	// 60 daily snapshots, newest first, ending Wed 2026-12-09.
	newest := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	var list []Entry
	for i := 0; i < 60; i++ {
		list = append(list, entryAt(newest.AddDate(0, 0, -i)))
	}
	drop := selectPrune(list, 14, 8)
	dropped := make(map[string]bool)
	for _, e := range drop {
		dropped[e.Name] = true
	}
	var kept []Entry
	for _, e := range list {
		if !dropped[e.Name] {
			kept = append(kept, e)
		}
	}
	// 14 recent cover ISO weeks 50, 49 and part of 48 (3 weeks); 5 more weekly keepers follow.
	if len(kept) != 14+5 {
		t.Fatalf("kept %d snapshots, want 19", len(kept))
	}
	for i := 0; i < 14; i++ {
		if kept[i].Name != list[i].Name {
			t.Fatalf("recent snapshot %d was pruned", i)
		}
	}
	weeks := make(map[[2]int]bool)
	for _, e := range kept {
		y, w := time.Unix(e.CreatedUnix, 0).UTC().ISOWeek()
		weeks[[2]int{y, w}] = true
	}
	if len(weeks) != 8 {
		t.Fatalf("kept snapshots span %d ISO weeks, want 8", len(weeks))
	}
	// Weekly keepers are the newest of their week (Sundays for full weeks).
	for _, e := range kept[14:] {
		if wd := time.Unix(e.CreatedUnix, 0).UTC().Weekday(); wd != time.Sunday {
			t.Fatalf("weekly keeper %s is a %s, want Sunday", e.Name, wd)
		}
	}

	if d := selectPrune(list[:3], 0, 0); len(d) != 2 {
		t.Fatalf("keepRecent must clamp to 1, dropped %d of 3", len(d))
	}
	if d := selectPrune(nil, 14, 8); len(d) != 0 {
		t.Fatal("empty list must prune nothing")
	}
}

func TestPruneOnlyTouchesSnapshotArchives(t *testing.T) {
	dir := seedDataDir(t)
	clock := time.Date(2026, 12, 1, 4, 0, 0, 0, time.UTC)
	m, _ := New(Config{DataDir: dir, KeepRecent: 2, KeepWeekly: 0, Now: func() time.Time { return clock }})
	var names []string
	for i := 0; i < 5; i++ {
		res, err := m.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, res.Name)
		clock = clock.Add(24 * time.Hour)
		if i == 0 {
			writeFile(t, filepath.Join(m.Dir(), "operator-notes.txt"), "keep me")
			writeFile(t, filepath.Join(m.Dir(), "overedlink-manual-copy.tar.gz"), "keep me too")
		}
	}
	list := m.List()
	if len(list) != 2 || list[0].Name != names[4] || list[1].Name != names[3] {
		t.Fatalf("retention kept the wrong snapshots: %+v", list)
	}
	for _, keep := range []string{"operator-notes.txt", "overedlink-manual-copy.tar.gz"} {
		if _, err := os.Stat(filepath.Join(m.Dir(), keep)); err != nil {
			t.Fatalf("prune removed unrelated file %s", keep)
		}
	}
}

func TestSameSecondSnapshotsDoNotCollide(t *testing.T) {
	dir := seedDataDir(t)
	clock := time.Date(2026, 12, 1, 4, 0, 0, 0, time.UTC)
	m, _ := New(Config{DataDir: dir, KeepRecent: 5, Now: func() time.Time { return clock }})
	a, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if a.Name == b.Name || len(m.List()) != 2 {
		t.Fatalf("same-second snapshots collided: %s %s", a.Name, b.Name)
	}
}

func TestScheduleRunsAndStops(t *testing.T) {
	dir := seedDataDir(t)
	var mu sync.Mutex
	done := make(chan struct{}, 8)
	m, err := New(Config{
		DataDir:      dir,
		Interval:     time.Minute,
		StartupDelay: 20 * time.Millisecond,
		Log: func(level, msg string) {
			mu.Lock()
			defer mu.Unlock()
			done <- struct{}{}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.Start()
	m.Start() // idempotent
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("scheduled snapshot never ran")
	}
	m.Close()
	m.Close() // idempotent
	st := m.Status()
	if !st.Scheduled || st.Count != 1 || st.LastError != "" {
		t.Fatalf("unexpected status after scheduled run: %+v", st)
	}
	// The next run must be a full interval out, not immediate.
	if st.NextRunUnix < time.Now().Add(30*time.Second).Unix() {
		t.Fatalf("next run scheduled too soon: %+v", st)
	}

	// A fresh manager must not snapshot again while the last one is recent.
	m2, _ := New(Config{DataDir: dir, Interval: time.Hour, StartupDelay: 10 * time.Millisecond})
	m2.Start()
	time.Sleep(150 * time.Millisecond)
	m2.Close()
	if n := len(m2.List()); n != 1 {
		t.Fatalf("restart re-ran a snapshot that was not due (%d archives)", n)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("expected error for empty config")
	}
	if _, err := New(Config{DataDir: "x", Interval: time.Second}); err == nil {
		t.Fatal("expected error for sub-minute interval")
	}
	if _, err := New(Config{DataDir: "x", Interval: -time.Hour}); err == nil {
		t.Fatal("expected error for negative interval")
	}
}

func TestExistingOrSymlinkedSnapshotDirIsUsedUnchanged(t *testing.T) {
	dir := seedDataDir(t)
	real := filepath.Join(t.TempDir(), "volume")
	if err := os.Mkdir(real, 0750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	m, _ := New(Config{DataDir: dir, Dir: link})
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot into symlinked dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(real, res.Name)); err != nil {
		t.Fatalf("archive not on the target volume: %v", err)
	}
	if info, _ := os.Stat(real); info.Mode().Perm() != 0750 {
		t.Fatalf("operator directory mode changed to %04o", info.Mode().Perm())
	}
	// A plain file in the way is refused.
	blocked := filepath.Join(t.TempDir(), "file")
	writeFile(t, blocked, "x")
	m2, _ := New(Config{DataDir: dir, Dir: blocked})
	if _, err := m2.Snapshot(context.Background()); err == nil {
		t.Fatal("snapshot into a non-directory must fail")
	}
}

func TestClockStepBackNeverPrunesNewSnapshot(t *testing.T) {
	dir := seedDataDir(t)
	clock := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	m, _ := New(Config{DataDir: dir, KeepRecent: 1, KeepWeekly: 0, Now: func() time.Time { return clock }})
	if _, err := m.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock = clock.AddDate(0, 0, -30) // clock stepped backwards
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(res.Path); err != nil {
		t.Fatalf("snapshot reported as created was pruned: %v", err)
	}
	if len(res.Pruned) != 0 {
		t.Fatalf("unexpected prune: %v", res.Pruned)
	}
}

func TestWave1StreamingVerifyLargeStateAndTrailingGarbage(t *testing.T) {
	// OL-11a: validateJSONStream rejects trailing garbage, duplicate roots, empty, and truncated JSON.
	for _, bad := range []string{"", "   ", `{"a":1`, `{"a":1} trailing`, `{"a":1}{}`, `[1,]`} {
		if validateJSONStream(strings.NewReader(bad)) {
			t.Fatalf("validateJSONStream erroneously accepted %q", bad)
		}
	}
	for _, good := range []string{`{}`, `{"version":1,"arr":[1,2,true,null,"ok"]}`, "  {\"k\": 123}  \n"} {
		if !validateJSONStream(strings.NewReader(good)) {
			t.Fatalf("validateJSONStream erroneously rejected %q", good)
		}
	}

	// OL-11b: End-to-end Snapshot + Verify MUST succeed when world/state.json exceeds 64 MiB (maxMemberBytes)!
	dir := t.TempDir()
	wdir := filepath.Join(dir, "world")
	if err := os.MkdirAll(wdir, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(wdir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"version":1,"pad":"`); err != nil {
		f.Close()
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("A"), 1<<20) // 1 MiB compressible ASCII
	for i := 0; i < 65; i++ {                 // 65 MiB > 64 MiB maxMemberBytes
		if _, err := f.Write(chunk); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if _, err := f.WriteString(`"}` + "\n"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	m, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot failed on >64 MiB world/state.json: %v", err)
	}
	man, err := Verify(res.Path)
	if err != nil || !man.World {
		t.Fatalf("Verify failed on >64 MiB world/state.json: man=%+v err=%v", man, err)
	}
}

func TestWave1FlushFailureSkipsRetentionPruningAndPruneOldMatchesSafety(t *testing.T) {
	// OL-12: A degraded snapshot where Quiesce flush failed MUST NOT prune prior complete snapshots.
	dir := seedDataDir(t)
	clock := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	failFlush := false
	m, err := New(Config{
		DataDir:    dir,
		KeepRecent: 1,
		KeepWeekly: 0,
		Now:        func() time.Time { return clock },
		Quiesce: func(read func(error) error) error {
			if failFlush {
				return read(fmt.Errorf("transient flush error"))
			}
			return read(nil)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	good1, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Hour)
	failFlush = true
	deg, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(deg.Pruned) != 0 {
		t.Fatalf("degraded flush-failed snapshot pruned prior good backup: %v", deg.Pruned)
	}
	if _, err := os.Stat(good1.Path); err != nil {
		t.Fatalf("prior complete backup %s was deleted by degraded snapshot: %v", good1.Name, err)
	}

	// OL-13: pruneOldMatches must only delete managed filenames, ignore operator files, and reject symlinked dirs.
	auxDir := filepath.Join(t.TempDir(), "backups")
	if err := os.MkdirAll(auxDir, 0700); err != nil {
		t.Fatal(err)
	}
	operatorFile := filepath.Join(auxDir, "operator_manual_keep.json")
	writeFile(t, operatorFile, `{}`)
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("world_state_20261210_00000%d.json", i)
		p := filepath.Join(auxDir, name)
		writeFile(t, p, `{}`)
		ts := clock.Add(time.Duration(i) * time.Minute)
		_ = os.Chtimes(p, ts, ts)
	}
	pruneOldMatches(auxDir, worldBackupNameRE.MatchString, 2)
	if _, err := os.Stat(operatorFile); err != nil {
		t.Fatalf("pruneOldMatches deleted unmanaged operator json file: %v", err)
	}
	ents, _ := os.ReadDir(auxDir)
	if len(ents) != 3 { // 2 kept managed backups + 1 operator file
		t.Fatalf("expected 3 files left in auxDir, got %d", len(ents))
	}

	// Symlinked directory must be refused without deleting anything in target.
	targetDir := filepath.Join(t.TempDir(), "target")
	if err := os.MkdirAll(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		writeFile(t, filepath.Join(targetDir, fmt.Sprintf("rpcn_20261210_00000%d_deadbeef.db.bak", i)), "x")
	}
	linkDir := filepath.Join(t.TempDir(), "symlink_backups")
	if err := os.Symlink(targetDir, linkDir); err == nil {
		pruneOldMatches(linkDir, rpcnBackupNameRE.MatchString, 1)
		tEnts, _ := os.ReadDir(targetDir)
		if len(tEnts) != 3 {
			t.Fatalf("pruneOldMatches followed symlinked directory and deleted files: left=%d", len(tEnts))
		}
	}
}

func TestExtraWorldsACVDStateRegulationAndIsolatedKeysBackupRestore(t *testing.T) {
	dir := seedDataDir(t)
	acvdDir := filepath.Join(dir, "world-acvd")
	acvdKeyDir := filepath.Join(dir, "world-acvd-keys")
	acvdState := `{"schema_version":1,"season":{"number":3,"war_count":1},"areas":{"1":{"power":600},"2":{"power":450},"3":{"power":500},"4":{"power":300},"5":{"power":700},"6":{"power":550},"7":{"power":400}}}`
	writeFile(t, filepath.Join(acvdDir, "state.json"), acvdState)
	writeFile(t, filepath.Join(acvdDir, "regulation.bnd"), "BND30.00-CLEANROOM-TEST")
	writeFile(t, filepath.Join(acvdDir, "unac", "101.bin"), "UNAC-CHIP-DATA")
	writeFile(t, filepath.Join(acvdDir, "screenshots", "202.bin"), "SCREENSHOT-DATA")
	writeFile(t, filepath.Join(acvdKeyDir, "PrivateKey.pem"), "ACVD-PRIVATE-KEY")
	writeFile(t, filepath.Join(acvdKeyDir, "PublicKey.pem"), "ACVD-PUBLIC-KEY")

	// Reject overlapping key directories between ACV and ACVD.
	if _, err := New(Config{
		DataDir:     dir,
		KeyDir:      filepath.Join(dir, "world-keys"),
		IncludeKeys: true,
		ExtraWorlds: []WorldSource{{
			Title:  "acvd",
			Dir:    acvdDir,
			KeyDir: filepath.Join(dir, "world-keys"),
		}},
	}); err == nil {
		t.Fatal("expected error when ExtraWorld KeyDir overlaps primary KeyDir")
	}

	acvdQuiesced := 0
	m, err := New(Config{
		DataDir:     dir,
		KeyDir:      filepath.Join(dir, "world-keys"),
		IncludeKeys: true,
		ExtraWorlds: []WorldSource{{
			Title:    "acvd",
			Dir:      acvdDir,
			KeyDir:   acvdKeyDir,
			BlobDirs: []string{"acdata", "emblems", "team_emblems", "unac", "missions", "land", "screenshots"},
			Quiesce: func(read func(error) error) error {
				acvdQuiesced++
				return read(nil)
			},
		}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if acvdQuiesced != 1 || !res.World || !res.ExtraWorlds["acvd"] || !res.Keys || len(res.Warnings) != 0 {
		t.Fatalf("unexpected snapshot result: quiesced=%d res=%+v", acvdQuiesced, res)
	}

	man, err := Verify(res.Path)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !man.World || !man.ExtraWorlds["acvd"] || !man.Keys {
		t.Fatalf("unexpected manifest flags: %+v", man)
	}

	got := readArchive(t, res.Path)
	wantMembers := map[string]string{
		"world/state.json":               `{"version":1,"players":{}}`,
		"world-keys/PrivateKey.pem":      "PRIVATE",
		"world-keys/PublicKey.pem":       "PUBLIC",
		"world-acvd/state.json":          acvdState,
		"world-acvd/regulation.bnd":      "BND30.00-CLEANROOM-TEST",
		"world-acvd/unac/101.bin":        "UNAC-CHIP-DATA",
		"world-acvd/screenshots/202.bin": "SCREENSHOT-DATA",
		"world-acvd-keys/PrivateKey.pem": "ACVD-PRIVATE-KEY",
		"world-acvd-keys/PublicKey.pem":  "ACVD-PUBLIC-KEY",
	}
	for k, want := range wantMembers {
		if got[k] != want {
			t.Fatalf("archive member %s = %q, want %q", k, got[k], want)
		}
	}

	// Default IncludeKeys=false must omit both world-keys/* and world-acvd-keys/*.
	mNoKeys, err := New(Config{
		DataDir: dir,
		KeyDir:  filepath.Join(dir, "world-keys"),
		ExtraWorlds: []WorldSource{{
			Title:    "acvd",
			Dir:      acvdDir,
			KeyDir:   acvdKeyDir,
			BlobDirs: []string{"acdata", "emblems", "team_emblems", "unac", "missions", "land", "screenshots"},
		}},
	})
	if err != nil {
		t.Fatalf("New(no keys): %v", err)
	}
	resNoKeys, err := mNoKeys.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot(no keys): %v", err)
	}
	gotNoKeys := readArchive(t, resNoKeys.Path)
	for name := range gotNoKeys {
		if strings.Contains(name, "-keys/") {
			t.Fatalf("IncludeKeys=false leaked key member %q", name)
		}
	}
}
