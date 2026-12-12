// SPDX-License-Identifier: MIT
package admin

import (
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/psnr"
	"github.com/shameless-vibecoder/OveredLink/internal/world"
)

type tuiState struct {
	cli          *Client
	noColor      bool
	tab          int // 0=Overview, 1=Relay, 2=World/Boss, 3=Teams/Conquest, 4=RPCN, 5=Backups/Logs
	sel          int
	subView      int // secondary toggle inside tabs (e.g. Teams vs Territories)
	paused       bool
	logFilter    string
	showHelp     bool
	promptMode   bool
	promptTitle  string
	promptExpect string
	promptBuf    string
	promptExec   func(input string) (cliCmd string, msg string, err error)

	lastSync   time.Time
	statusMsg  string
	statusErr  bool
	lastCLICmd string

	health    HealthResponse
	rooms     []psnr.AdminRoomView
	pilots    []psnr.AdminPilotView
	bans      []psnr.AdminBanEntry
	worldOn   bool
	worldDet  world.AdminWorldDetail
	backups   []BackupEntry
	logs      []psnr.AdminLogEntry
	rpcnUsers []RPCNUserView
	rpcnQuery string
}

var tabNames = []string{
	"1 OVERVIEW",
	"2 RELAY",
	"3 WORLD/BOSS",
	"4 CONQUEST",
	"5 RPCN",
	"6 LOGS/BAK",
}

// RunTUI runs the interactive zero-dependency SSH-safe ANSI admin dashboard.
func RunTUI(cli *Client, stdin, stdout *os.File, noColor bool) error {
	tty, err := makeRawTTY(stdin)
	if err != nil {
		return err
	}
	defer func() {
		fmt.Fprint(stdout, "\x1b[?25h\x1b[0m\x1b[?1049l")
		tty.Restore()
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	fmt.Fprint(stdout, "\x1b[?1049h\x1b[?25l")
	st := &tuiState{
		cli:       cli,
		noColor:   noColor,
		statusMsg: "Connected. Press ? for keybindings, q to quit.",
	}
	st.refresh()

	buf := make([]byte, 16)
	lastTick := time.Now()
	dirty := true
	lastCols, lastRows := 0, 0
	for {
		select {
		case <-sigCh:
			return nil
		default:
		}
		if !st.paused && time.Since(lastTick) >= 3*time.Second && !st.promptMode {
			st.refresh()
			lastTick = time.Now()
			dirty = true
		}
		cols, rows := terminalSize(stdout)
		if dirty || cols != lastCols || rows != lastRows {
			fmt.Fprint(stdout, st.renderFrame(cols, rows))
			lastCols, lastRows = cols, rows
			dirty = false
		}

		n, _ := stdin.Read(buf)
		if n <= 0 {
			continue
		}
		if st.handleKey(buf[:n]) {
			return nil
		}
		dirty = true
	}
}

func (st *tuiState) refresh() {
	var h HealthResponse
	if _, err := st.cli.DoJSON("GET", "/admin/v1/health", nil, &h); err != nil {
		st.statusMsg = "Refresh failed: " + err.Error()
		st.statusErr = true
		return
	}
	st.health = h
	st.lastSync = time.Now()

	var rr struct {
		Rooms []psnr.AdminRoomView `json:"rooms"`
	}
	if _, err := st.cli.DoJSON("GET", "/admin/v1/rooms", nil, &rr); err == nil {
		st.rooms = rr.Rooms
	}
	var pp struct {
		Pilots []psnr.AdminPilotView `json:"pilots"`
	}
	if _, err := st.cli.DoJSON("GET", "/admin/v1/pilots", nil, &pp); err == nil {
		st.pilots = pp.Pilots
	}
	var bb struct {
		Bans []psnr.AdminBanEntry `json:"bans"`
	}
	if _, err := st.cli.DoJSON("GET", "/admin/v1/bans", nil, &bb); err == nil {
		st.bans = bb.Bans
	}
	var ww struct {
		Enabled bool                   `json:"enabled"`
		Detail  world.AdminWorldDetail `json:"detail"`
	}
	if _, err := st.cli.DoJSON("GET", "/admin/v1/world", nil, &ww); err == nil {
		st.worldOn = ww.Enabled
		st.worldDet = ww.Detail
	}
	var bk struct {
		Backups []BackupEntry `json:"backups"`
	}
	if _, err := st.cli.DoJSON("GET", "/admin/v1/backups", nil, &bk); err == nil {
		st.backups = bk.Backups
	}
	var lg struct {
		Entries []psnr.AdminLogEntry `json:"entries"`
	}
	if _, err := st.cli.DoJSON("GET", "/admin/v1/logs?limit=40&service="+url.QueryEscape(st.logFilter), nil, &lg); err == nil {
		st.logs = lg.Entries
	}
	if st.health.RPCN.Available {
		var ru struct {
			Users []RPCNUserView `json:"users"`
		}
		if _, err := st.cli.DoJSON("GET", "/admin/v1/rpcn/users?limit=50&q="+url.QueryEscape(st.rpcnQuery), nil, &ru); err == nil {
			st.rpcnUsers = ru.Users
		}
	}
	st.clampSel()
}

func (st *tuiState) maxSel() int {
	switch st.tab {
	case 1:
		if st.subView == 0 {
			return len(st.rooms)
		}
		if st.subView == 1 {
			return len(st.pilots)
		}
		return len(st.bans)
	case 3:
		if st.subView == 0 {
			return len(st.worldDet.Teams)
		}
		return len(st.allBlocks())
	case 4:
		return len(st.rpcnUsers)
	case 5:
		return len(st.backups)
	default:
		return 0
	}
}

func (st *tuiState) clampSel() {
	n := st.maxSel()
	if n <= 0 {
		st.sel = 0
		return
	}
	if st.sel < 0 {
		st.sel = 0
	}
	if st.sel >= n {
		st.sel = n - 1
	}
}

func (st *tuiState) allBlocks() []world.TerritoryBlockView {
	var out []world.TerritoryBlockView
	for _, a := range st.worldDet.Conquest.Areas {
		out = append(out, a.Blocks...)
	}
	return out
}

func (st *tuiState) startPrompt(title, expect string, fn func(string) (string, string, error)) {
	st.promptMode = true
	st.promptTitle = title
	st.promptExpect = expect
	st.promptBuf = ""
	st.promptExec = fn
}

func (st *tuiState) handleKey(raw []byte) (quit bool) {
	if len(raw) == 0 {
		return false
	}
	// Ctrl+C always exits cleanly.
	if raw[0] == 3 {
		return true
	}

	if st.promptMode {
		switch raw[0] {
		case 27: // Esc cancels prompt
			st.promptMode = false
			st.statusMsg = "Cancelled."
			st.statusErr = false
		case 13, 10: // Enter confirms
			val := strings.TrimSpace(st.promptBuf)
			st.promptMode = false
			if st.promptExpect != "" && val != st.promptExpect {
				st.statusMsg = fmt.Sprintf("Confirmation mismatch (expected %q) — aborted.", st.promptExpect)
				st.statusErr = true
				return false
			}
			if st.promptExec != nil {
				cmdStr, msg, err := st.promptExec(val)
				st.lastCLICmd = cmdStr
				if err != nil {
					st.statusMsg = "Error: " + err.Error()
					st.statusErr = true
				} else {
					st.statusMsg = msg
					st.statusErr = false
					st.refresh()
				}
			}
		case 127, 8: // Backspace
			if len(st.promptBuf) > 0 {
				st.promptBuf = st.promptBuf[:len(st.promptBuf)-1]
			}
		default:
			if raw[0] >= 32 && raw[0] < 127 && len(st.promptBuf) < 48 {
				st.promptBuf += string(raw[0])
			}
		}
		return false
	}

	if st.showHelp {
		if raw[0] == '?' || raw[0] == 27 || raw[0] == 'q' {
			st.showHelp = false
		}
		return false
	}

	// Arrow escape sequences
	if len(raw) >= 3 && raw[0] == 27 && raw[1] == '[' {
		switch raw[2] {
		case 'A': // Up
			st.sel--
			st.clampSel()
		case 'B': // Down
			st.sel++
			st.clampSel()
		case 'C': // Right
			st.tab = (st.tab + 1) % len(tabNames)
			st.sel, st.subView = 0, 0
		case 'D': // Left
			st.tab = (st.tab + len(tabNames) - 1) % len(tabNames)
			st.sel, st.subView = 0, 0
		}
		return false
	}

	switch raw[0] {
	case 'q', 'Q':
		return true
	case '?':
		st.showHelp = true
	case '\t':
		st.tab = (st.tab + 1) % len(tabNames)
		st.sel, st.subView = 0, 0
	case '1', '2', '3', '4', '5', '6':
		st.tab = int(raw[0] - '1')
		st.sel, st.subView = 0, 0
	case 'j':
		st.sel++
		st.clampSel()
	case 'k':
		st.sel--
		st.clampSel()
	case 'r':
		st.refresh()
		st.statusMsg = "Refreshed."
		st.statusErr = false
	case ' ':
		st.paused = !st.paused
		st.statusMsg = boolLabel(st.paused, "Auto-refresh PAUSED.", "Auto-refresh RESUMED.")
		st.statusErr = false
	case 's':
		if st.tab == 1 {
			st.subView = (st.subView + 1) % 3
			st.sel = 0
		} else if st.tab == 3 {
			st.subView = (st.subView + 1) % 2
			st.sel = 0
		}
	case 'x': // Close selected room (Relay tab)
		if st.tab == 1 && st.subView == 0 && st.sel < len(st.rooms) {
			rid := st.rooms[st.sel].ID
			st.startPrompt(fmt.Sprintf("Close room #%d? Type 'room %d'", rid, rid), fmt.Sprintf("room %d", rid), func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/rooms/close", map[string]any{"id": rid}, nil)
				return fmt.Sprintf("overedlink admin rooms close %d --yes", rid), fmt.Sprintf("Closed room #%d.", rid), err
			})
		}
	case 'K': // Kick selected pilot (Relay tab)
		if st.tab == 1 && st.subView == 1 && st.sel < len(st.pilots) {
			nm := st.pilots[st.sel].Name
			st.startPrompt(fmt.Sprintf("Kick pilot %s? Type '%s'", nm, nm), nm, func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/pilots/kick", map[string]any{"name": nm}, nil)
				return fmt.Sprintf("overedlink admin pilots kick %s --yes", nm), fmt.Sprintf("Kicked %s.", nm), err
			})
		}
	case 'b': // Ban pilot (Relay or RPCN tab)
		if st.tab == 1 {
			def := ""
			if st.subView == 1 && st.sel < len(st.pilots) {
				def = st.pilots[st.sel].Name
			}
			st.startPrompt(fmt.Sprintf("Ban relay callsign (enter name%s)", nonEmptyWrap(def)), "", func(in string) (string, string, error) {
				if in == "" {
					in = def
				}
				_, err := st.cli.DoJSON("POST", "/admin/v1/bans/add", map[string]any{"name": in}, nil)
				return fmt.Sprintf("overedlink admin pilots ban %s --yes", in), fmt.Sprintf("Banned %s on relay.", in), err
			})
		} else if st.tab == 4 && st.sel < len(st.rpcnUsers) {
			u := st.rpcnUsers[st.sel].Username
			st.startPrompt(fmt.Sprintf("Ban RPCN user %s? Type '%s'", u, u), u, func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/rpcn/ban", map[string]any{"username": u}, nil)
				return fmt.Sprintf("overedlink admin rpcn ban %s --yes", u), fmt.Sprintf("Banned RPCN user %s.", u), err
			})
		}
	case 'u': // Unban
		if st.tab == 1 && st.subView == 2 && st.sel < len(st.bans) {
			nm := st.bans[st.sel].Callsign
			_, err := st.cli.DoJSON("POST", "/admin/v1/bans/remove", map[string]any{"name": nm}, nil)
			st.lastCLICmd = fmt.Sprintf("overedlink admin pilots unban %s", nm)
			if err != nil {
				st.statusMsg, st.statusErr = err.Error(), true
			} else {
				st.statusMsg, st.statusErr = fmt.Sprintf("Unbanned %s.", nm), false
				st.refresh()
			}
		} else if st.tab == 4 && st.sel < len(st.rpcnUsers) {
			u := st.rpcnUsers[st.sel].Username
			_, err := st.cli.DoJSON("POST", "/admin/v1/rpcn/unban", map[string]any{"username": u}, nil)
			st.lastCLICmd = fmt.Sprintf("overedlink admin rpcn unban %s", u)
			if err != nil {
				st.statusMsg, st.statusErr = err.Error(), true
			} else {
				st.statusMsg, st.statusErr = fmt.Sprintf("Unbanned RPCN user %s.", u), false
				st.refresh()
			}
		}
	case 'a': // Boss All Surge (World tab)
		if st.tab == 2 && st.worldOn {
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/override", map[string]any{"mode": "all"}, nil)
			st.lastCLICmd = "overedlink admin world boss set all"
			st.applyResult("All World Bosses Surge activated.", err)
		}
	case 'o': // Boss Auto Rotation (World tab)
		if st.tab == 2 && st.worldOn {
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/override", map[string]any{"mode": "auto"}, nil)
			st.lastCLICmd = "overedlink admin world boss set auto"
			st.applyResult("World Bosses returned to automatic rotation.", err)
		}
	case 'w': // Toggle Weekend Surge (World tab)
		if st.tab == 2 && st.worldOn {
			nv := !st.worldDet.AllBossWeekend
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/flags", map[string]any{"all_boss_weekend": nv}, nil)
			st.lastCLICmd = "overedlink admin world boss weekend " + boolLabel(nv, "on", "off")
			st.applyResult("Toggled Weekend All-Bosses Surge.", err)
		}
	case 'p': // Toggle RPC 1131 Publish (World tab)
		if st.tab == 2 && st.worldOn {
			nv := !st.worldDet.PublishBosses
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/flags", map[string]any{"publish_bosses": nv}, nil)
			st.lastCLICmd = "overedlink admin world boss publish " + boolLabel(nv, "on", "off")
			st.applyResult("Toggled RPC 1131 Boss Publish.", err)
		}
	case 'n': // Advance Season (World tab)
		if st.tab == 2 && st.worldOn {
			cur := st.worldDet.Status.Season.Number
			exp := fmt.Sprintf("season %d", cur)
			st.startPrompt(fmt.Sprintf("End Season %d & archive Hall of Fame? Type '%s'", cur, exp), exp, func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/season/advance", map[string]any{"reset_territories": false}, nil)
				return "overedlink admin world season advance --yes", fmt.Sprintf("Advanced to Season %d (backup saved).", cur+1), err
			})
		}
	case 'd': // Delete team (Conquest tab) or RPCN account (RPCN tab)
		if st.tab == 3 && st.subView == 0 && st.sel < len(st.worldDet.Teams) {
			tm := st.worldDet.Teams[st.sel]
			st.startPrompt(fmt.Sprintf("Delete team #%d (%s)? Type '%s'", tm.ID, tm.Name, tm.Name), tm.Name, func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/teams/delete", map[string]any{"id": tm.ID}, nil)
				return fmt.Sprintf("overedlink admin world teams delete %d --yes", tm.ID), fmt.Sprintf("Deleted team #%d.", tm.ID), err
			})
		} else if st.tab == 4 && st.sel < len(st.rpcnUsers) {
			u := st.rpcnUsers[st.sel].Username
			st.startPrompt(fmt.Sprintf("PERMANENTLY delete RPCN user %s? Type '%s'", u, u), u, func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/rpcn/delete", map[string]any{"username": u}, nil)
				return fmt.Sprintf("overedlink admin rpcn delete %s --yes", u), fmt.Sprintf("Deleted RPCN user %s.", u), err
			})
		}
	case 'A': // Assign selected territory block to team ID
		if st.tab == 3 && st.subView == 1 {
			blocks := st.allBlocks()
			if st.sel < len(blocks) {
				bid := blocks[st.sel].ID
				st.startPrompt(fmt.Sprintf("Assign block #%d to team ID (0 = NPC)", bid), "", func(in string) (string, string, error) {
					tid, err := strconv.ParseUint(in, 10, 32)
					if err != nil {
						return "", "", fmt.Errorf("enter numeric team ID (0 for NPC)")
					}
					_, err = st.cli.DoJSON("POST", "/admin/v1/world/territories/set", map[string]any{"block_id": bid, "team_id": tid}, nil)
					return fmt.Sprintf("overedlink admin world territories set %d %d", bid, tid), fmt.Sprintf("Assigned block #%d -> team #%d.", bid, tid), err
				})
			}
		}
	case 'R': // Reset all territories
		if st.tab == 3 && st.worldOn {
			n := len(st.allBlocks())
			if n == 0 {
				n = 24
			}
			st.startPrompt(fmt.Sprintf("Reset ALL %d Conquest territories to NPC? Type 'reset'", n), "reset", func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/territories/reset", map[string]any{}, nil)
				return "overedlink admin world territories reset --yes", "Reset all Conquest territories to NPC.", err
			})
		}
	case 'c': // Create atomic World backup immediately (Overview or Logs/Backups tab)
		if st.tab == 0 || st.tab == 5 {
			var out struct {
				Path string `json:"path"`
			}
			_, err := st.cli.DoJSON("POST", "/admin/v1/backup", map[string]any{}, &out)
			st.lastCLICmd = "overedlink admin backup create"
			st.applyResult("Backup created: "+out.Path, err)
		}
	case 'f': // Cycle log service filter
		if st.tab == 5 {
			order := []string{"", "relay", "world", "admin", "rpcn"}
			idx := 0
			for i, v := range order {
				if v == st.logFilter {
					idx = (i + 1) % len(order)
					break
				}
			}
			st.logFilter = order[idx]
			st.refresh()
		}
	case '/': // Search RPCN users
		if st.tab == 4 && st.health.RPCN.Available {
			st.startPrompt("Filter RPCN callsigns (empty = all)", "", func(in string) (string, string, error) {
				st.rpcnQuery = in
				return fmt.Sprintf("overedlink admin rpcn list %s", in), "Filter updated.", nil
			})
		}
	}
	return false
}

func (st *tuiState) applyResult(okMsg string, err error) {
	if err != nil {
		st.statusMsg, st.statusErr = "Error: "+err.Error(), true
	} else {
		st.statusMsg, st.statusErr = okMsg, false
		st.refresh()
	}
}

func nonEmptyWrap(s string) string {
	if s == "" {
		return ""
	}
	return ", default: " + s
}

func (st *tuiState) c(code, s string) string {
	if st.noColor {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// renderFrame renders one complete ANSI frame sized cleanly to cols x rows.
func (st *tuiState) renderFrame(cols, rows int) string {
	var b strings.Builder
	b.WriteString("\x1b[H\x1b[2J")
	if cols < 76 || rows < 20 {
		b.WriteString(st.c("1;33", "OVEREDLINK ADMIN — Terminal too small\r\n"))
		b.WriteString(fmt.Sprintf("Current: %dx%d  |  Minimum: 76x20\r\n", cols, rows))
		b.WriteString("Resize terminal or press 'q' to exit and use CLI commands.\r\n")
		return b.String()
	}

	// Header line
	syncAge := "never"
	if !st.lastSync.IsZero() {
		syncAge = fmt.Sprintf("%ds ago", int(time.Since(st.lastSync).Seconds()))
	}
	hdr := fmt.Sprintf(" OVEREDLINK ADMIN // %s ", st.cli.Target())
	right := fmt.Sprintf(" %s | updated %s ", boolLabel(st.paused, "PAUSED", "LIVE"), syncAge)
	pad := cols - len(hdr) - len(right)
	if pad < 1 {
		pad = 1
	}
	b.WriteString(st.c("1;38;5;208", hdr) + strings.Repeat(" ", pad) + st.c("36", right) + "\r\n")

	// Tab strip
	for i, name := range tabNames {
		if i == st.tab {
			b.WriteString(st.c("1;30;48;5;208", " "+name+" "))
		} else {
			b.WriteString(st.c("37", " "+name+" "))
		}
	}
	b.WriteString("\r\n" + st.c("38;5;240", strings.Repeat("─", cols)) + "\r\n")

	bodyRows := rows - 7
	var lines []string
	if st.showHelp {
		lines = []string{
			st.c("1;36", "KEYBOARD REFERENCE"),
			"  1..6 / Tab / Left-Right  Switch views",
			"  j / k / Up-Down          Move row selection",
			"  s                        Switch sub-table (Rooms/Pilots/Bans or Teams/Territories)",
			"  r / Space                Refresh now / Pause auto-refresh",
			"  Relay tab:               [x] Close room  [K] Kick pilot  [b] Ban  [u] Unban",
			"  World/Boss tab:          [a] All Bosses  [o] Auto  [w] Weekend  [p] Publish  [n] Next Season",
			"  Conquest tab:            [s] Teams/Blocks  [d] Delete team  [A] Assign block  [R] Reset map",
			"  RPCN tab:                [/] Search  [b] Ban  [u] Unban  [d] Delete",
			"  Logs/Backups tab:        [c] Create backup now  [f] Filter service",
			"  ? / Esc / q              Close help / Quit cleanly",
		}
	} else {
		lines = st.renderActiveTab(cols, bodyRows)
	}

	for i := 0; i < bodyRows; i++ {
		if i < len(lines) {
			b.WriteString(truncateANSI(lines[i], cols) + "\r\n")
		} else {
			b.WriteString("\r\n")
		}
	}

	b.WriteString(st.c("38;5;240", strings.Repeat("─", cols)) + "\r\n")
	if st.promptMode {
		b.WriteString(st.c("1;33", " CONFIRM: "+st.promptTitle+" > ") + st.promptBuf + "_\r\n")
	} else {
		msgCol := "32"
		if st.statusErr {
			msgCol = "1;31"
		}
		b.WriteString(" " + st.c(msgCol, st.statusMsg) + "\r\n")
	}
	cliHint := st.lastCLICmd
	if cliHint == "" {
		cliHint = "CLI fallback: overedlink admin <status|rooms|pilots|world|backup|rpcn|logs> [--json]"
	} else {
		cliHint = "CLI equiv: " + cliHint
	}
	b.WriteString(" " + st.c("36", truncatePlain(cliHint, cols-2)) + "\r\n")
	b.WriteString(" " + st.c("2", "1-6 Tabs  ↑↓/jk Move  s Subview  r Refresh  Space Pause  ? Help  q Quit"))
	return b.String()
}

func (st *tuiState) renderActiveTab(cols, maxRows int) []string {
	var out []string
	switch st.tab {
	case 0: // OVERVIEW
		out = append(out, st.c("1;36", "SERVICE HEALTH & OVERVIEW"))
		if st.health.Relay != nil {
			r := st.health.Relay
			out = append(out, fmt.Sprintf("  INDEPENDENT Relay  %-10s  addr=%-18s  pilots=%d  rooms=%d  sorties=%d  up=%s",
				st.badge(r.Listening, "ONLINE", "OFF"), nonEmptyStr(r.ListenAddr, "-"), r.OnlinePilots, r.OpenRooms, r.ActiveMatches, fmtDurationSec(r.UptimeSec)))
			rpcnText := st.c("2", "STANDALONE")
			if r.RPCNConfigured {
				rpcnText = st.badge(r.RPCNOnline, fmt.Sprintf("ONLINE (%d)", r.RPCNPilots), "DOWN")
			}
			out = append(out, fmt.Sprintf("  OVERED RPCN        %s  portal=%s", rpcnText, nonEmptyStr(st.health.HTTPAddr, "-")))
		}
		if st.health.World != nil && st.health.World.Enabled {
			w := st.health.World
			claimed, total, cont := 0, 0, 0
			if w.Conquest != nil {
				claimed, total, cont = w.Conquest.ClaimedBlocks, w.Conquest.TotalBlocks, w.Conquest.Contested
			}
			out = append(out, fmt.Sprintf("  ACVSV World Mode   %s  epoch=%s  pilots=%d/%d  teams=%d",
				st.badge(true, "ONLINE", "OFF"), w.WorldEpoch, w.OnlinePilots, w.RegisteredPilots, w.Teams))
			out = append(out, fmt.Sprintf("  Season & Conquest  %s  |  blocks=%d/%d claimed (%d contested)  |  active bosses=%d",
				w.Season.Name, claimed, total, cont, len(w.ActiveBosses)))
		} else {
			out = append(out, "  ACVSV World Mode   "+st.c("2", "DISABLED"))
		}
		if st.health.Disk.Available {
			out = append(out, fmt.Sprintf("  Disk & Backups     %d MB free (%d%% used)  |  %d backups (last: %s)  |  [c] Backup now",
				st.health.Disk.FreeMB, st.health.Disk.UsedPct, st.health.BackupCount, fmtAgeUnix(st.health.LastBackupUnix)))
		}
		out = append(out, fmt.Sprintf("  Data Directory     %s", nonEmptyStr(st.health.DataDir, "(memory)")))
		if a := st.health.Announcement; a != nil {
			col := "1;36"
			switch a.Level {
			case "event":
				col = "1;38;5;208"
			case "warn":
				col = "1;33"
			case "maint":
				col = "1;31"
			}
			body := a.Message
			if a.Title != "" {
				body = a.Title + ": " + body
			}
			out = append(out, fmt.Sprintf("  MOTD Banner        %s %s", st.c(col, "["+strings.ToUpper(a.Level)+"]"), body))
		}
		out = append(out, "")
		out = append(out, st.c("1;36", "RECENT EVENTS"))
		if len(st.health.RecentEvents) == 0 {
			out = append(out, "  (no events recorded yet)")
		}
		for _, e := range st.health.RecentEvents {
			ts := time.Unix(e.TimeUnix, 0).UTC().Format("15:04:05")
			out = append(out, fmt.Sprintf("  %s [%-5s] %s", ts, strings.ToUpper(e.Service), e.Message))
		}

	case 1: // RELAY & ROOMS
		subLabels := []string{"ROOMS", "PILOTS", "BANS"}
		out = append(out, fmt.Sprintf("%s  [s] View: %s  |  [x] Close Room  [K] Kick  [b] Ban  [u] Unban",
			st.c("1;36", "INDEPENDENT RELAY"), st.c("1;33", subLabels[st.subView])))
		if st.subView == 0 {
			if len(st.rooms) == 0 {
				out = append(out, "  No open Independent rooms.")
			}
			for i, r := range st.rooms {
				prefix := "  "
				if i == st.sel {
					prefix = st.c("1;38;5;208", "> ")
				}
				out = append(out, fmt.Sprintf("%s#%-4d %-6s [%d/%d] owner=%-16s members=%s",
					prefix, r.ID, boolLabel(r.InMatch, "SORTIE", "LOBBY"), len(r.Members), r.MaxPlayers, r.Owner, strings.Join(r.Members, ",")))
			}
		} else if st.subView == 1 {
			if len(st.pilots) == 0 {
				out = append(out, "  No pilots connected to relay.")
			}
			for i, p := range st.pilots {
				prefix := "  "
				if i == st.sel {
					prefix = st.c("1;38;5;208", "> ")
				}
				out = append(out, fmt.Sprintf("%sid=%-5d %-16s region=%-16s rooms=%v", prefix, p.ID, p.Name, p.Region, p.Rooms))
			}
		} else {
			if len(st.bans) == 0 {
				out = append(out, "  No callsigns banned on relay.")
			}
			for i, bn := range st.bans {
				prefix := "  "
				if i == st.sel {
					prefix = st.c("1;38;5;208", "> ")
				}
				out = append(out, fmt.Sprintf("%s%-16s banned %s", prefix, bn.Callsign, time.Unix(bn.BannedUnix, 0).UTC().Format("2006-01-02 15:04 UTC")))
			}
		}

	case 2: // WORLD & BOSSES
		out = append(out, st.c("1;36", "WORLD MODE — SEASONS & BOSS SCHEDULE"))
		if !st.worldOn {
			out = append(out, "  World Mode is disabled on this node (start overedlink serve with -world).")
			return out
		}
		d := st.worldDet
		out = append(out, fmt.Sprintf("  Season     : %s (duration %d days, ends %s)",
			d.Status.Season.Name, d.SeasonDays, time.Unix(d.Status.Season.EndUnix, 0).UTC().Format("2006-01-02 15:04 UTC")))
		out = append(out, fmt.Sprintf("  Gate/Game  : %s  |  %s", d.GateAddr, d.GameAddr))
		out = append(out, fmt.Sprintf("  Boss Flags : override=%s  weekend_surge=%v  publish_rpc1131=%v",
			nonEmptyStr(d.BossOverride.Mode, "auto"), d.AllBossWeekend, d.PublishBosses))
		out = append(out, "  Actions    : [a] All-Boss Surge  [o] Auto Rotate  [w] Weekend  [p] Publish  [n] Advance Season")
		out = append(out, "")
		out = append(out, st.c("1;33", "ACTIVE WORLD BOSSES"))
		for _, b := range d.Status.ActiveBosses {
			out = append(out, fmt.Sprintf("  #%-2d %-14s active until %s", b.ID, b.Name, time.Unix(b.EndUnix, 0).UTC().Format("2006-01-02 15:04 UTC")))
		}
		if len(d.Status.UpcomingBosses) > 0 {
			out = append(out, st.c("36", "UPCOMING"))
			for _, b := range d.Status.UpcomingBosses {
				out = append(out, fmt.Sprintf("  #%-2d %-14s starts %s", b.ID, b.Name, time.Unix(b.StartUnix, 0).UTC().Format("2006-01-02 15:04 UTC")))
			}
		}

	case 3: // TEAMS & CONQUEST
		out = append(out, fmt.Sprintf("%s  [s] View: %s  |  [d] Delete Team  [A] Assign Block  [R] Reset Map",
			st.c("1;36", "TEAMS & CONQUEST"), st.c("1;33", boolLabel(st.subView == 0, "TEAMS", "TERRITORIES"))))
		if !st.worldOn {
			out = append(out, "  World Mode is disabled.")
			return out
		}
		if st.subView == 0 {
			if len(st.worldDet.Teams) == 0 {
				out = append(out, "  No teams registered yet.")
			}
			for i, tm := range st.worldDet.Teams {
				prefix := "  "
				if i == st.sel {
					prefix = st.c("1;38;5;208", "> ")
				}
				out = append(out, fmt.Sprintf("%s#%-4d %-20s [%-6s] members=%-2d blocks=%-2d wins=%d",
					prefix, tm.ID, tm.Name, tm.Tag, len(tm.Members), tm.Blocks, tm.Wins))
			}
		} else {
			blocks := st.allBlocks()
			start := 0
			if st.sel >= maxRows-2 {
				start = st.sel - (maxRows - 3)
			}
			for i := start; i < len(blocks) && len(out) < maxRows; i++ {
				b := blocks[i]
				prefix := "  "
				if i == st.sel {
					prefix = st.c("1;38;5;208", "> ")
				}
				owner := "NPC"
				if b.OwnerTeamID != 0 {
					owner = fmt.Sprintf("#%d %s", b.OwnerTeamID, b.OwnerTeamName)
				}
				out = append(out, fmt.Sprintf("%sblk=%-3d A%d %-21s owner=%-18s hp=%4d%s",
					prefix, b.ID, b.AreaID, truncatePlain(b.Name, 21), truncatePlain(owner, 18), b.Durability,
					boolLabel(b.Contested, " *", "")))
			}
		}

	case 4: // RPCN ACCOUNTS
		out = append(out, st.c("1;36", "RPCN ACCOUNTS  [/] Search  [b] Ban  [u] Unban  [d] Delete"))
		if !st.health.RPCN.Configured {
			out = append(out, "  RPCN database not configured.")
			out = append(out, "  Pass -rpcn-db /var/lib/rpcn/db/rpcn.db to overedlink serve to enable account admin.")
			return out
		}
		if !st.health.RPCN.Available {
			out = append(out, "  RPCN DB unavailable: "+st.health.RPCN.Error)
			return out
		}
		out = append(out, fmt.Sprintf("  Total: %d  |  Verified: %d  |  Banned: %d  |  Filter: %q",
			st.health.RPCN.Users, st.health.RPCN.Verified, st.health.RPCN.Banned, st.rpcnQuery))
		for i, u := range st.rpcnUsers {
			prefix := "  "
			if i == st.sel {
				prefix = st.c("1;38;5;208", "> ")
			}
			out = append(out, fmt.Sprintf("%s%-18s verified=%-5v banned=%v", prefix, u.Username, u.Verified, u.Banned))
		}

	case 5: // BACKUPS & LOGS
		out = append(out, fmt.Sprintf("%s  [c] Create Backup  [f] Service Filter (%s)",
			st.c("1;36", "BACKUPS & EVENT LOG"), nonEmptyStr(st.logFilter, "ALL")))
		if sn := st.health.Snapshots; sn != nil {
			sched := "on-demand only"
			if sn.Scheduled {
				sched = fmt.Sprintf("every %s, next %s", time.Duration(sn.IntervalSec)*time.Second, fmtUntilUnix(sn.NextRunUnix))
			}
			line := fmt.Sprintf("  Full snapshots: %s  |  last good %s  |  rpcn_db=%v", sched, fmtAgeUnix(sn.LastSuccessUnix), sn.RPCNDB)
			out = append(out, line)
			if sn.LastError != "" {
				out = append(out, st.c("1;31", "  SNAPSHOT FAILED: "+sn.LastError))
			} else if len(sn.LastWarnings) > 0 {
				out = append(out, st.c("1;33", "  SNAPSHOT INCOMPLETE: "+sn.LastWarnings[0]))
			}
		}
		out = append(out, fmt.Sprintf("  Snapshots (%d):", len(st.backups)))
		for i, bk := range st.backups {
			if i >= 4 {
				break
			}
			out = append(out, fmt.Sprintf("    %-32s %7d B  %s", bk.Name, bk.SizeBytes, fmtAgeUnix(bk.ModifiedSec)))
		}
		out = append(out, st.c("1;33", "  Event Log:"))
		for _, e := range st.logs {
			ts := time.Unix(e.TimeUnix, 0).UTC().Format("15:04:05")
			out = append(out, fmt.Sprintf("    %s [%-5s] %-5s %s", ts, strings.ToUpper(e.Service), strings.ToUpper(e.Level), e.Message))
		}
	}
	return out
}

func fmtUntilUnix(sec int64) string {
	if sec <= 0 {
		return "pending"
	}
	d := time.Until(time.Unix(sec, 0)).Round(time.Minute)
	if d <= 0 {
		return "now"
	}
	return "in " + strings.TrimSuffix(d.String(), "0s")
}

func (st *tuiState) badge(ok bool, up, down string) string {
	if ok {
		return st.c("1;32", up)
	}
	return st.c("1;31", down)
}

func truncatePlain(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func truncateANSI(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	var out strings.Builder
	vis := 0
	inEsc := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == 0x1b {
			inEsc = true
			out.WriteByte(ch)
			continue
		}
		if inEsc {
			out.WriteByte(ch)
			if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') {
				inEsc = false
			}
			continue
		}
		if vis >= maxCols {
			break
		}
		out.WriteByte(ch)
		vis++
	}
	return out.String()
}
