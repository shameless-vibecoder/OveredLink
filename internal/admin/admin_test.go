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
