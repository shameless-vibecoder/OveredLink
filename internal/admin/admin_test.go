// SPDX-License-Identifier: MIT
package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/backup"
	"github.com/shameless-vibecoder/OveredLink/internal/psnr"
	"github.com/shameless-vibecoder/OveredLink/internal/world"
)

func setupTestStack(t *testing.T) (string, *psnr.Server, *world.Server, *Server) {
	t.Helper()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "world-keys")
	priv, err := world.LoadOrGenerateKey(keyDir)
	if err != nil {
		t.Fatalf("world key: %v", err)
	}
	ws, err := world.New(world.Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             priv,
		DataDir:                filepath.Join(dir, "world"),
		SeasonDays:             30,
		BossRotateHours:        48,
		AllBossesWeekend:       true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("world new: %v", err)
	}
	if err := ws.Start(); err != nil {
		t.Fatalf("world start: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })

	rcfg := psnr.DefaultConfig()
	rcfg.DataDir = dir
	rcfg.WorldStatusFn = func() any { return ws.StatusSnapshot() }
	rcfg.WorldTerritoriesFn = func() any { return ws.TerritoriesSnapshot() }
	relay, err := psnr.New(rcfg)
	if err != nil {
		t.Fatalf("psnr new: %v", err)
	}
	ws.SetAnnouncementProvider(func() *world.AnnouncementBanner {
		ann := relay.ActiveAnnouncement()
		if ann == nil {
			return nil
		}
		return &world.AnnouncementBanner{
			ID:          ann.ID,
			Level:       ann.Level,
			Title:       ann.Title,
			Message:     ann.Message,
			URL:         ann.URL,
			UpdatedUnix: ann.UpdatedUnix,
			ExpiresUnix: ann.ExpiresUnix,
		}
	})
	if err := relay.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("psnr start: %v", err)
	}
	t.Cleanup(func() { _ = relay.Close() })

	sockPath := filepath.Join(dir, "admin.sock")
	if runtime.GOOS == "windows" {
		sockPath = ""
	}
	bak, err := backup.New(backup.Config{DataDir: dir, KeyDir: keyDir, Quiesce: ws.QuiesceStore})
	if err != nil {
		t.Fatalf("backup new: %v", err)
	}
	t.Cleanup(bak.Close)
	adm, err := NewServer(Config{
		SocketPath: sockPath,
		TCPAddr:    "127.0.0.1:0",
		TokenFile:  filepath.Join(dir, "admin.token"),
		DataDir:    dir,
		HTTPAddr:   "127.0.0.1:36101",
		Relay:      relay,
		World:      ws,
		Backups:    bak,
	})
	if err != nil {
		t.Fatalf("admin new: %v", err)
	}
	if err := adm.Start(); err != nil {
		t.Fatalf("admin start: %v", err)
	}
	t.Cleanup(func() { _ = adm.Close() })
	return dir, relay, ws, adm
}

func TestAdminRefusesNonLoopbackBind(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:36102", "192.168.1.50:36102", "[::]:36102"} {
		if _, err := NewServer(Config{TCPAddr: bad}); err == nil {
			t.Fatalf("expected non-loopback bind %q to be rejected", bad)
		}
	}
}

func TestAdminSocketPermissionsAndBearerAuth(t *testing.T) {
	dir, _, _, adm := setupTestStack(t)

	if runtime.GOOS != "windows" {
		info, err := os.Stat(adm.SocketPath())
		if err != nil {
			t.Fatalf("stat unix socket: %v", err)
		}
		if mode := info.Mode().Perm(); mode != 0600 {
			t.Fatalf("expected socket mode 0600, got %o", mode)
		}
		tokInfo, err := os.Stat(filepath.Join(dir, "admin.token"))
		if err != nil {
			t.Fatalf("stat token file: %v", err)
		}
		if mode := tokInfo.Mode().Perm(); mode != 0600 {
			t.Fatalf("expected token mode 0600, got %o", mode)
		}
	}

	// Unauthenticated TCP request must get 401.
	resp, err := http.Get("http://" + adm.TCPAddr() + "/admin/v1/health")
	if err != nil {
		t.Fatalf("tcp get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Wrong bearer token must get 401.
	req, _ := http.NewRequest("GET", "http://"+adm.TCPAddr()+"/admin/v1/health", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("tcp wrong token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp.StatusCode)
	}

	// Valid bearer token must get 200.
	req, _ = http.NewRequest("GET", "http://"+adm.TCPAddr()+"/admin/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+adm.Token())
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("tcp valid token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", resp.StatusCode)
	}
}

func runCLI(t *testing.T, adm *Server, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	full := []string{"--addr", adm.TCPAddr(), "--token-file", filepath.Join(adm.cfg.DataDir, "admin.token"), "--no-color"}
	full = append(full, args...)
	code := RunCLIWithIO(full, nil, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestAdminCLIFlowsAndExitCodes(t *testing.T) {
	_, _, _, adm := setupTestStack(t)

	// 1. status --json
	code, out, errOut := runCLI(t, adm, "status", "--json")
	if code != ExitOK {
		t.Fatalf("status failed (%d): %s", code, errOut)
	}
	var health HealthResponse
	if err := json.Unmarshal([]byte(out), &health); err != nil {
		t.Fatalf("status json: %v\n%s", err, out)
	}
	if health.World == nil || !health.World.Enabled {
		t.Fatalf("expected world enabled in health: %+v", health.World)
	}

	// 2. Destructive action without --yes must exit with ExitConfirmNeeded (4).
	code, _, _ = runCLI(t, adm, "world", "season", "advance")
	if code != ExitConfirmNeeded {
		t.Fatalf("expected exit %d without --yes, got %d", ExitConfirmNeeded, code)
	}

	// 3. --dry-run previews without modifying season.
	code, out, errOut = runCLI(t, adm, "world", "season", "advance", "--dry-run")
	if code != ExitOK || !strings.Contains(out, "DRY-RUN") {
		t.Fatalf("dry-run failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, _ = runCLI(t, adm, "world", "status", "--json")
	var wresp struct {
		Enabled bool                   `json:"enabled"`
		Detail  world.AdminWorldDetail `json:"detail"`
	}
	if err := json.Unmarshal([]byte(out), &wresp); err != nil {
		t.Fatalf("world status json: %v", err)
	}
	origSeason := wresp.Detail.Status.Season.Number

	// 4. Advance season with --yes.
	code, _, errOut = runCLI(t, adm, "world", "season", "advance", "--yes")
	if code != ExitOK {
		t.Fatalf("season advance failed (%d): %s", code, errOut)
	}
	code, out, _ = runCLI(t, adm, "world", "status", "--json")
	_ = json.Unmarshal([]byte(out), &wresp)
	if wresp.Detail.Status.Season.Number != origSeason+1 {
		t.Fatalf("expected season %d, got %d", origSeason+1, wresp.Detail.Status.Season.Number)
	}

	// 5. Boss override set + clear + flags.
	code, _, errOut = runCLI(t, adm, "world", "boss", "set", "2")
	if code != ExitOK {
		t.Fatalf("boss set 2 failed (%d): %s", code, errOut)
	}
	code, _, errOut = runCLI(t, adm, "world", "boss", "set", "auto")
	if code != ExitOK {
		t.Fatalf("boss set auto failed (%d): %s", code, errOut)
	}
	code, _, errOut = runCLI(t, adm, "world", "boss", "weekend", "on")
	if code != ExitOK {
		t.Fatalf("boss weekend on failed (%d): %s", code, errOut)
	}
	code, _, errOut = runCLI(t, adm, "world", "season", "auto-reset", "on")
	if code != ExitOK {
		t.Fatalf("season auto-reset on failed (%d): %s", code, errOut)
	}
	code, out, _ = runCLI(t, adm, "world", "status", "--json")
	_ = json.Unmarshal([]byte(out), &wresp)
	if !wresp.Detail.AutoResetTerritories || wresp.Detail.Status.Flashpoint == nil {
		t.Fatalf("expected auto_reset_territories=true and non-nil flashpoint, got %+v", wresp.Detail)
	}

	// 6. Conquest territories list + reset.
	code, out, errOut = runCLI(t, adm, "world", "territories", "list", "--json")
	if code != ExitOK {
		t.Fatalf("territories list failed (%d): %s", code, errOut)
	}
	var tresp struct {
		Enabled bool                   `json:"enabled"`
		Detail  world.AdminWorldDetail `json:"detail"`
	}
	if err := json.Unmarshal([]byte(out), &tresp); err != nil {
		t.Fatalf("territories json: %v", err)
	}
	if tresp.Detail.Conquest.TotalBlocks != 24 {
		t.Fatalf("expected 24 conquest blocks, got %d", tresp.Detail.Conquest.TotalBlocks)
	}
	code, _, errOut = runCLI(t, adm, "world", "territories", "reset", "--yes")
	if code != ExitOK {
		t.Fatalf("territories reset failed (%d): %s", code, errOut)
	}

	// 7. Pilot ban -> bans -> unban.
	code, _, errOut = runCLI(t, adm, "pilots", "ban", "BadPilot", "--yes")
	if code != ExitOK {
		t.Fatalf("pilots ban failed (%d): %s", code, errOut)
	}
	code, out, _ = runCLI(t, adm, "pilots", "bans", "--json")
	if code != ExitOK || !strings.Contains(strings.ToLower(out), "badpilot") {
		t.Fatalf("expected badpilot in bans (%d): %s", code, out)
	}
	code, _, errOut = runCLI(t, adm, "pilots", "unban", "BadPilot")
	if code != ExitOK {
		t.Fatalf("pilots unban failed (%d): %s", code, errOut)
	}

	// 8. Backup create + list + logs.
	code, out, errOut = runCLI(t, adm, "backup", "create")
	if code != ExitOK || !strings.Contains(out, "Created backup") {
		t.Fatalf("backup create failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, adm, "backup", "list", "--json")
	if code != ExitOK || !strings.Contains(out, "world_state_") {
		t.Fatalf("backup list failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, _, errOut = runCLI(t, adm, "logs", "--json")
	if code != ExitOK {
		t.Fatalf("logs failed (%d): %s", code, errOut)
	}

	// 9. Full snapshot archive: create, list, status, offline verify, tamper detection.
	code, out, errOut = runCLI(t, adm, "backup", "full", "--json")
	if code != ExitOK {
		t.Fatalf("backup full failed (%d): out=%q err=%q", code, out, errOut)
	}
	var full struct {
		OK       bool          `json:"ok"`
		Snapshot backup.Result `json:"snapshot"`
	}
	if err := json.Unmarshal([]byte(out), &full); err != nil || !full.OK {
		t.Fatalf("backup full json: %v %q", err, out)
	}
	if !full.Snapshot.World || full.Snapshot.Keys || full.Snapshot.Files == 0 || len(full.Snapshot.Warnings) != 0 {
		t.Fatalf("unexpected snapshot result: %+v", full.Snapshot)
	}
	code, out, _ = runCLI(t, adm, "backup", "list")
	if code != ExitOK || !strings.Contains(out, full.Snapshot.Name) || !strings.Contains(out, "world_state_") {
		t.Fatalf("backup list must show both snapshot kinds (%d): %q", code, out)
	}
	code, out, _ = runCLI(t, adm, "backup", "status")
	if code != ExitOK || !strings.Contains(out, full.Snapshot.Name) || !strings.Contains(out, "on-demand only") {
		t.Fatalf("backup status unexpected (%d): %q", code, out)
	}
	code, out, _ = runCLI(t, adm, "status", "--json")
	var health2 HealthResponse
	if err := json.Unmarshal([]byte(out), &health2); code != ExitOK || err != nil || health2.Snapshots == nil || health2.Snapshots.Count != 1 {
		t.Fatalf("health must report snapshots (%d, %v): %q", code, err, out)
	}
	code, out, errOut = runCLI(t, adm, "backup", "verify", full.Snapshot.Path)
	if code != ExitOK || !strings.HasPrefix(out, "OK ") {
		t.Fatalf("backup verify failed (%d): out=%q err=%q", code, out, errOut)
	}
	raw, err := os.ReadFile(full.Snapshot.Path)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.tar.gz")
	if err := os.WriteFile(bad, raw[:len(raw)-40], 0600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI(t, adm, "backup", "verify", bad, "--json")
	if code != ExitError || !strings.Contains(out, `"ok":false`) {
		t.Fatalf("truncated snapshot must fail verification (%d): %q", code, out)
	}
}

// Archive verification must not need a reachable server.
func TestBackupVerifyWorksOffline(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := RunCLIWithIO([]string{"--socket", filepath.Join(t.TempDir(), "absent.sock"), "backup", "verify", filepath.Join(t.TempDir(), "missing.tar.gz")}, nil, &stdout, &stderr)
	if code != ExitError || !strings.Contains(stdout.String(), "FAILED") {
		t.Fatalf("offline verify of a missing file: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	code = RunCLIWithIO([]string{"backup", "verify"}, nil, &stdout, &stderr)
	if code != ExitUsage {
		t.Fatalf("verify without a path must be a usage error, got %d", code)
	}
}

func TestTUIRenderAllTabsAndSmallTerminal(t *testing.T) {
	_, _, _, adm := setupTestStack(t)
	cli, err := NewClient(adm.SocketPath(), adm.TCPAddr(), filepath.Join(adm.cfg.DataDir, "admin.token"), adm.cfg.DataDir)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	st := &tuiState{cli: cli, noColor: true}
	st.refresh()

	for tab := 0; tab < len(tabNames); tab++ {
		st.tab = tab
		frame := st.renderFrame(80, 24)
		if !strings.Contains(frame, "OVEREDLINK ADMIN") {
			t.Fatalf("tab %d missing header", tab)
		}
		if len(frame) < 100 {
			t.Fatalf("tab %d rendered unexpectedly short frame", tab)
		}
	}

	// Small terminal graceful degradation must never panic and must explain resize.
	small := st.renderFrame(50, 12)
	if !strings.Contains(small, "Terminal too small") {
		t.Fatalf("expected small terminal warning, got %q", small)
	}
}

func TestAdminMotdCLIAndTUI(t *testing.T) {
	_, _, _, adm := setupTestStack(t)

	// Initially empty
	code, out, errOut := runCLI(t, adm, "motd", "show")
	if code != ExitOK || !strings.Contains(out, "No server MOTD") {
		t.Fatalf("motd show initial: code=%d out=%q err=%q", code, out, errOut)
	}

	// Dry-run does not modify state
	code, out, _ = runCLI(t, adm, "--dry-run", "motd", "set", "--level", "event", "Weekend Bosses")
	if code != ExitOK || !strings.Contains(out, "[dry-run]") {
		t.Fatalf("motd dry-run: code=%d out=%q", code, out)
	}
	code, out, _ = runCLI(t, adm, "motd", "show")
	if !strings.Contains(out, "No server MOTD") {
		t.Fatalf("dry-run should not have saved MOTD: %q", out)
	}

	// Publish MOTD with title, TTL, and URL
	code, out, errOut = runCLI(t, adm, "motd", "set", "--level", "event", "--title", "ALL-BOSS SURGE", "--ttl", "48h", "--url", "https://overed.link/", "All", "6", "World", "Bosses", "active!")
	if code != ExitOK || !strings.Contains(out, "Published MOTD [EVENT]") || !strings.Contains(out, "ALL-BOSS SURGE") {
		t.Fatalf("motd set failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// Status & TUI overview show the live banner
	code, out, _ = runCLI(t, adm, "status")
	if code != ExitOK || !strings.Contains(out, "MOTD Banner") || !strings.Contains(out, "ALL-BOSS SURGE") {
		t.Fatalf("status missing MOTD: code=%d out=%q", code, out)
	}
	cli, err := NewClient(adm.SocketPath(), adm.TCPAddr(), filepath.Join(adm.cfg.DataDir, "admin.token"), adm.cfg.DataDir)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	st := &tuiState{cli: cli, noColor: true}
	st.refresh()
	frame := st.renderFrame(110, 30)
	if !strings.Contains(frame, "MOTD Banner") || !strings.Contains(frame, "ALL-BOSS SURGE") {
		t.Fatalf("TUI overview missing MOTD banner:\n%s", frame)
	}

	// Clear MOTD
	code, out, errOut = runCLI(t, adm, "motd", "clear")
	if code != ExitOK || !strings.Contains(out, "Cleared server MOTD") {
		t.Fatalf("motd clear failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = runCLI(t, adm, "motd", "show", "--json")
	if code != ExitOK || !strings.Contains(out, `"active":false`) {
		t.Fatalf("motd show after clear: code=%d out=%q", code, out)
	}
}

func TestAdminNewWorldOpsAndTUIInteractions(t *testing.T) {
	dir, _, ws, adm := setupTestStack(t)

	// Seed a World pilot & Junk Shop listing through World state reload so we test real persisted state.
	_ = ws.Close()
	seedState := map[string]any{
		"version":             1,
		"world_epoch":         "testepoch0000001",
		"next_player":         2,
		"next_team":           1,
		"next_junk_lineup_id": 2,
		"season": map[string]any{
			"number":     1,
			"name":       "Season 1",
			"start_unix": 1700000000,
			"end_unix":   1900000000,
		},
		"players": map[string]any{
			"raven": map[string]any{
				"info": map[string]any{
					"F1":  1,
					"F2":  "UmF2ZW4=", // "Raven"
					"F4":  "UmF2ZW4=",
					"F11": 50000,
				},
				"money":        50000,
				"money_synced": true,
				"items": []map[string]any{
					{"item_id": 10001, "category": 10, "parts_id": 420, "price": 20000, "cur_grow": 9, "max_grow": 9, "grow_type": 2, "custom_name": "MAX-PWR-9/9"},
				},
			},
		},
		"teams": map[string]any{},
		"junk_pool": []map[string]any{
			{
				"lineup_id":   1,
				"listed_unix": 1700000100,
				"part": map[string]any{
					"item_id":      10002,
					"category":     10,
					"parts_id":     420,
					"price":        20000,
					"custom_name":  "BAD-ENGRAVING",
					"grow_type":    2,
					"cur_grow":     4,
					"max_grow":     9,
					"creator_name": "Raven",
				},
			},
		},
	}
	rawSeed, _ := json.Marshal(seedState)
	if err := os.WriteFile(filepath.Join(dir, "world", "state.json"), rawSeed, 0600); err != nil {
		t.Fatalf("write seed state: %v", err)
	}
	priv, err := world.LoadOrGenerateKey(filepath.Join(dir, "world-keys"))
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	ws2, err := world.New(world.Config{
		GateAddr:               "127.0.0.1:0",
		GameAddr:               "127.0.0.1:0",
		AdvertiseIPv4:          "127.0.0.1",
		PrivateKey:             priv,
		DataDir:                filepath.Join(dir, "world"),
		SeasonDays:             30,
		BossRotateHours:        48,
		AllBossesWeekend:       true,
		AllowUnverifiedTickets: true,
	})
	if err != nil {
		t.Fatalf("world reload: %v", err)
	}
	if err := ws2.Start(); err != nil {
		t.Fatalf("world restart: %v", err)
	}
	t.Cleanup(func() { _ = ws2.Close() })
	ws2.SetAnnouncementProvider(func() *world.AnnouncementBanner {
		ann := adm.cfg.Relay.ActiveAnnouncement()
		if ann == nil {
			return nil
		}
		return &world.AnnouncementBanner{
			ID:          ann.ID,
			Level:       ann.Level,
			Title:       ann.Title,
			Message:     ann.Message,
			URL:         ann.URL,
			UpdatedUnix: ann.UpdatedUnix,
			ExpiresUnix: ann.ExpiresUnix,
		}
	})
	adm.cfg.World = ws2

	// 1. World Pilots list + set-money + max clamp + kick.
	code, out, errOut := runCLI(t, adm, "world", "pilots", "list")
	if code != ExitOK || !strings.Contains(out, "Raven") || !strings.Contains(out, "50000 Au") || !strings.Contains(out, "parts=1(1 grown)") {
		t.Fatalf("world pilots list unexpected (%d): out=%q err=%q", code, out, errOut)
	}
	// Missing --yes must return ExitConfirmNeeded.
	code, _, _ = runCLI(t, adm, "world", "pilots", "set-money", "Raven", "250000")
	if code != ExitConfirmNeeded {
		t.Fatalf("expected ExitConfirmNeeded, got %d", code)
	}
	// Overflow (>999,999,999) rejected.
	code, _, _ = runCLI(t, adm, "world", "pilots", "set-money", "Raven", "1000000000", "--yes")
	if code == ExitOK {
		t.Fatalf("expected overflow Au balance to be rejected")
	}
	code, out, errOut = runCLI(t, adm, "world", "pilots", "set-money", "Raven", "250000", "--yes")
	if code != ExitOK || !strings.Contains(out, "250000 Au") {
		t.Fatalf("set-money failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, adm, "world", "pilots", "kick", "Raven", "--yes")
	if code != ExitOK || !strings.Contains(out, "Dropped 0 active World session") {
		t.Fatalf("world kick failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 2. Team News notices (codes list, valid send, invalid code rejected, broadcast requires --yes).
	code, out, _ = runCLI(t, adm, "world", "notices", "codes")
	if code != ExitOK || !strings.Contains(out, "1011") {
		t.Fatalf("notices codes failed (%d): %q", code, out)
	}
	code, _, _ = runCLI(t, adm, "world", "notices", "send", "all", "1011")
	if code != ExitConfirmNeeded {
		t.Fatalf("broadcast notice without --yes should require confirm, got %d", code)
	}
	code, _, _ = runCLI(t, adm, "world", "notices", "send", "Raven", "9999")
	if code == ExitOK {
		t.Fatalf("invalid notice type 9999 must be rejected")
	}
	code, out, errOut = runCLI(t, adm, "world", "notices", "send", "all", "1011", "--yes")
	if code != ExitOK || !strings.Contains(out, "1 pilot(s)") {
		t.Fatalf("notices send failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 3. Junk Shop list + delete.
	code, out, errOut = runCLI(t, adm, "world", "junk", "list")
	if code != ExitOK || !strings.Contains(out, "BAD-ENGRAVING") {
		t.Fatalf("junk list failed (%d): out=%q err=%q", code, out, errOut)
	}
	code, _, _ = runCLI(t, adm, "world", "junk", "delete", "1")
	if code != ExitConfirmNeeded {
		t.Fatalf("junk delete without --yes must require confirm, got %d", code)
	}
	code, out, errOut = runCLI(t, adm, "world", "junk", "delete", "1", "--yes")
	if code != ExitOK || !strings.Contains(out, "Removed Used/Junk Shop listing #1") {
		t.Fatalf("junk delete failed (%d): out=%q err=%q", code, out, errOut)
	}

	// 4. Server-side backup verify path traversal check + valid verify.
	cli, err := NewClient(adm.SocketPath(), adm.TCPAddr(), filepath.Join(adm.cfg.DataDir, "admin.token"), adm.cfg.DataDir)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := cli.DoJSON("POST", "/admin/v1/backup/verify", map[string]any{"name": "../etc/passwd.tar.gz"}, nil); err == nil {
		t.Fatalf("expected path traversal snapshot name to fail")
	}
	var fullOut struct {
		Snapshot backup.Result `json:"snapshot"`
	}
	if _, err := cli.DoJSON("POST", "/admin/v1/backup/full", map[string]any{}, &fullOut); err != nil {
		t.Fatalf("full snapshot: %v", err)
	}
	var verOut struct {
		OK       bool             `json:"ok"`
		Manifest *backup.Manifest `json:"manifest"`
	}
	if _, err := cli.DoJSON("POST", "/admin/v1/backup/verify", map[string]any{"name": fullOut.Snapshot.Name}, &verOut); err != nil || !verOut.OK || verOut.Manifest == nil {
		t.Fatalf("server-side verify failed: err=%v out=%+v", err, verOut)
	}

	// 5. TUI interactive MOTD wizard (with paste + Ctrl+U + arrow ignore) -> bridges into @Welcome Page 1!
	st := &tuiState{cli: cli, noColor: true}
	st.refresh()
	st.handleKey([]byte{'m'}) // start MOTD wizard
	if !st.promptMode {
		t.Fatalf("expected promptMode after pressing 'm'")
	}
	// Arrow key inside promptMode must NOT cancel prompt!
	st.handleKey([]byte{27, '[', 'A'})
	if !st.promptMode {
		t.Fatalf("arrow escape sequence must not cancel prompt")
	}
	// Ctrl+U clears default "info", paste "event", Enter
	st.handleKey([]byte{21})
	st.handleKey([]byte("event\r"))
	// Step 2: Title
	st.handleKey([]byte("TUI LIVE EVENT\r"))
	// Step 3: Message
	st.handleKey([]byte("Live MOTD bridged to @Welcome!\r"))
	// Step 4: URL (empty)
	st.handleKey([]byte("\r"))
	// Step 5: TTL ("24h")
	st.handleKey([]byte("24h\r"))
	if st.promptMode || st.statusErr {
		t.Fatalf("MOTD wizard failed: prompt=%v err=%v msg=%q", st.promptMode, st.statusErr, st.statusMsg)
	}

	// Verify CLI `world welcome` and TUI Tab 3 @Welcome subview both display the live MOTD on Page 1.
	code, out, errOut = runCLI(t, adm, "world", "welcome")
	if code != ExitOK || !strings.Contains(out, "[EVENT] TUI LIVE EVENT") || !strings.Contains(out, "Live MOTD bridged to @Welcome!") {
		t.Fatalf("world welcome missing live MOTD (%d): out=%q err=%q", code, out, errOut)
	}

	// Render EVERY tab and EVERY subview at both 80x24 and 120x34 to guarantee no panics or empty renders.
	subCounts := []int{1, 3, 3, 3, 1, 2}
	for tab, subs := range subCounts {
		st.tab = tab
		for sv := 0; sv < subs; sv++ {
			st.subView = sv
			st.sel = 0
			for _, sz := range [][2]int{{80, 24}, {120, 34}} {
				frame := st.renderFrame(sz[0], sz[1])
				if !strings.Contains(frame, "OVEREDLINK ADMIN") {
					t.Fatalf("tab=%d sub=%d (%dx%d) missing header", tab, sv, sz[0], sz[1])
				}
			}
		}
	}
	// Verify Tab 3 @Welcome subview specifically renders Page 1 MOTD & Tab 4 Pilots shows Raven 250000 Au.
	st.tab, st.subView, st.sel = 2, 1, 0
	if f := st.renderFrame(110, 30); !strings.Contains(f, "[EVENT] TUI LIVE EVENT") {
		t.Fatalf("World @Welcome subview missing MOTD:\n%s", f)
	}
	st.tab, st.subView, st.sel = 3, 1, 0
	if f := st.renderFrame(110, 30); !strings.Contains(f, "Raven") || !strings.Contains(f, "250000 Au") {
		t.Fatalf("Conquest Pilots subview missing Raven 250000 Au:\n%s", f)
	}
	// Verify help screen renders cleanly.
	st.showHelp = true
	if f := st.renderFrame(100, 28); !strings.Contains(f, "KEYBOARD REFERENCE") || !strings.Contains(f, "Full .tar.gz") {
		t.Fatalf("Help screen missing updated bindings:\n%s", f)
	}
}

func TestCLIAndTUIM1Hardening(t *testing.T) {
	_, _, _, adm := setupTestStack(t)

	// 1. `world season` with no subcommand must return ExitUsage (never panic).
	code, _, errOut := runCLI(t, adm, "world", "season")
	if code != ExitUsage || !strings.Contains(errOut, "usage:") {
		t.Fatalf("world season missing subcmd got code=%d err=%q, want ExitUsage", code, errOut)
	}

	// 2. `--dry-run` must prevent mutation on `world season set-days`, `auto-reset`, and `world territories set`.
	code, out, errOut := runCLI(t, adm, "--dry-run", "world", "season", "set-days", "14")
	if code != ExitOK || !strings.Contains(out, "[dry-run]") {
		t.Fatalf("dry-run set-days got code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, adm, "--dry-run", "world", "season", "auto-reset", "off")
	if code != ExitOK || !strings.Contains(out, "[dry-run]") {
		t.Fatalf("dry-run auto-reset got code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI(t, adm, "--dry-run", "world", "territories", "set", "1", "99")
	if code != ExitOK || !strings.Contains(out, "[dry-run]") {
		t.Fatalf("dry-run territories set got code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. sanitizeTUI strips ANSI CSI, OSC, and control characters from untrusted strings.
	dirty := "Bad\x1b[31mPilot\x1b]0;pwned\x07\r\n\x00Name\x1b]2;osc2\x1b\\OK"
	clean := sanitizeTUI(dirty)
	if strings.ContainsAny(clean, "\x1b\x07\x00\r\n") || !strings.Contains(clean, "BadPilot") || !strings.Contains(clean, "OK") {
		t.Fatalf("sanitizeTUI(%q) = %q", dirty, clean)
	}

	// 4. TUI renders PERSIST DEGRADED alert loudly when World persistence is degraded.
	cli, err := NewClient(adm.SocketPath(), adm.TCPAddr(), filepath.Join(adm.cfg.DataDir, "admin.token"), adm.cfg.DataDir)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	st := &tuiState{cli: cli, noColor: true}
	st.refresh()
	st.health.World.PersistDegraded = true
	frame := st.renderFrame(110, 28)
	if !strings.Contains(frame, "PERSIST DEGRADED") {
		t.Fatalf("Overview missing PERSIST DEGRADED alert:\n%s", frame)
	}
}

func TestSlice3DAdminSeasonConflictEscParserStalenessAndLogBridge(t *testing.T) {
	_, _, _, adm := setupTestStack(t)

	// 1. Season advance with stale --expected-season must fail with conflict (409 -> ExitError) without advancing.
	code, out, _ := runCLI(t, adm, "world", "status", "--json")
	if code != ExitOK {
		t.Fatalf("world status failed: %d", code)
	}
	var wresp struct {
		Detail world.AdminWorldDetail `json:"detail"`
	}
	if err := json.Unmarshal([]byte(out), &wresp); err != nil {
		t.Fatalf("unmarshal world status: %v", err)
	}
	cur := wresp.Detail.Status.Season.Number
	code, _, errOut := runCLI(t, adm, "world", "season", "advance", "--expected-season", "999", "--yes")
	if code == ExitOK || !strings.Contains(strings.ToLower(errOut), "season conflict") {
		t.Fatalf("expected season conflict error, got code=%d err=%q", code, errOut)
	}
	// Matching --expected-season succeeds and reports actual backup file.
	code, out, errOut = runCLI(t, adm, "world", "season", "advance", "--expected-season", "1", "--yes")
	if code != ExitOK || !strings.Contains(out, "pre-change backup:") {
		t.Fatalf("expected matching season advance (%d) to succeed with backup, got code=%d out=%q err=%q", cur, code, out, errOut)
	}

	// 2. --dry-run + --json emits valid JSON.
	code, out, errOut = runCLI(t, adm, "--dry-run", "--json", "world", "season", "set-days", "45")
	if code != ExitOK {
		t.Fatalf("dry-run json set-days failed: %d %s", code, errOut)
	}
	var dry map[string]any
	if err := json.Unmarshal([]byte(out), &dry); err != nil || dry["dry_run"] != true {
		t.Fatalf("dry-run json invalid: err=%v out=%q", err, out)
	}

	// 3. RecordEvent bridges world events into /admin/v1/logs?service=world.
	adm.RecordEvent("world", "warn", "Simulated persistence check")
	code, out, errOut = runCLI(t, adm, "logs", "20", "world")
	if code != ExitOK || !strings.Contains(out, "Simulated persistence check") {
		t.Fatalf("world log bridge missing event (%d): out=%q err=%q", code, out, errOut)
	}

	// 4. TUI split SSH CSI & SS3 escape reassembly, g vs e/$ keybindings, and World staleness/publish flags.
	cli, err := NewClient(adm.SocketPath(), adm.TCPAddr(), filepath.Join(adm.cfg.DataDir, "admin.token"), adm.cfg.DataDir)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	st := &tuiState{cli: cli, noColor: true}
	st.refresh()
	st.tab = 3
	st.subView = 1
	st.worldDet.Pilots = []world.AdminPilotInfo{
		{ID: 1, OnlineID: "Alpha", Money: 1000},
		{ID: 2, OnlineID: "Bravo", Money: 2000},
	}
	st.sel = 0
	t0 := time.Now()
	// Split CSI Down arrow across 3 reads: ESC, [, B
	st.feedTTYInput([]byte{27}, t0)
	st.feedTTYInput([]byte{'['}, t0.Add(5*time.Millisecond))
	st.feedTTYInput([]byte{'B'}, t0.Add(10*time.Millisecond))
	if st.sel != 1 {
		t.Fatalf("split CSI Down arrow failed: sel=%d, want 1", st.sel)
	}
	// g must jump to top of list (NOT open Edit Au prompt).
	st.feedTTYInput([]byte{'g'}, t0.Add(20*time.Millisecond))
	if st.sel != 0 || st.promptMode {
		t.Fatalf("key 'g' on Pilots subview should jump to top without opening prompt: sel=%d prompt=%v", st.sel, st.promptMode)
	}
	// e opens Edit Au prompt, and lone ESC flushed after 60ms cancels it.
	st.feedTTYInput([]byte{'e'}, t0.Add(25*time.Millisecond))
	if !st.promptMode || !strings.Contains(st.promptTitle, "Set Au balance") {
		t.Fatalf("key 'e' did not open Edit Au prompt: prompt=%v title=%q", st.promptMode, st.promptTitle)
	}
	st.feedTTYInput([]byte{27}, t0.Add(30*time.Millisecond))
	if !st.promptMode {
		t.Fatalf("bare ESC should wait briefly in case CSI follows")
	}
	if !st.flushPendingEsc(t0.Add(100 * time.Millisecond)) || st.promptMode {
		t.Fatalf("flushing bare ESC after 70ms should cancel prompt: prompt=%v", st.promptMode)
	}
	// Split SS3 Up arrow (\x1b O A) works too.
	st.sel = 1
	st.feedTTYInput([]byte{27, 'O'}, t0.Add(110*time.Millisecond))
	st.feedTTYInput([]byte{'A'}, t0.Add(115*time.Millisecond))
	if st.sel != 0 {
		t.Fatalf("split SS3 Up arrow failed: sel=%d, want 0", st.sel)
	}

	// Transient /admin/v1/world error must show STALE WORLD FEED, NOT "World Mode is disabled".
	st.applySnapshot(tuiSnapshot{healthOK: true, health: st.health, worldOK: false, worldErr: "timeout"})
	st.tab = 2
	st.subView = 0
	st.worldDet.PublishBosses = false
	frame := st.renderFrame(110, 30)
	if !strings.Contains(frame, "STALE WORLD FEED") || strings.Contains(frame, "World Mode is disabled") {
		t.Fatalf("transient world error rendered wrong message:\n%s", frame)
	}
	if !strings.Contains(frame, "NOT PUBLISHED IN-GAME") {
		t.Fatalf("Tab 3 missing unpublished boss indicator:\n%s", frame)
	}
}

func TestWave1AdminRejectsUnknownJSONAndStaleSnapshot(t *testing.T) {
	// OL-24: Stale lower-generation async snapshot MUST be discarded instead of overwriting newer state.
	st := &tuiState{syncGen: 5, statusMsg: "fresh"}
	if st.applySnapshot(tuiSnapshot{gen: 4, healthOK: true, manual: true}) {
		t.Fatal("stale lower-generation snapshot was applied")
	}
	if st.statusMsg != "fresh" {
		t.Fatalf("stale snapshot mutated statusMsg: %q", st.statusMsg)
	}

	// OL-25: Unknown JSON fields (e.g., typo'd expected_season_number) MUST return 400 Bad Request
	// instead of silently disabling optimistic locking.
	_, _, _, adm := setupTestStack(t)
	cli, err := NewClient(adm.SocketPath(), adm.TCPAddr(), filepath.Join(adm.cfg.DataDir, "admin.token"), adm.cfg.DataDir)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if raw, err := cli.DoJSON("POST", "/admin/v1/world/season/advance", map[string]any{"expected_season_number": 99}, nil); err == nil {
		t.Fatalf("unknown JSON field should have been rejected, got body=%q", string(raw))
	}
}
