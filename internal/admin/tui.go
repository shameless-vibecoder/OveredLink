// SPDX-License-Identifier: MIT
package admin

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shameless-vibecoder/OveredLink/internal/backup"
	"github.com/shameless-vibecoder/OveredLink/internal/psnr"
	"github.com/shameless-vibecoder/OveredLink/internal/world"
)

const maxPromptRunes = 240

type tuiState struct {
	cli          *Client
	noColor      bool
	tab          int // 0=Overview, 1=Relay, 2=World, 3=Conquest, 4=RPCN, 5=Logs/Bak
	sel          int
	subView      int // secondary toggle inside tabs
	paused       bool
	logFilter    string
	showHelp     bool
	promptMode   bool
	promptTitle  string
	promptExpect string
	promptBuf    string
	promptExec   func(input string) (cliCmd string, msg string, err error)

	lastSync   time.Time
	syncGen    uint64
	healthErr  string
	statusMsg  string
	statusErr  bool
	lastCLICmd string

	health      HealthResponse
	rooms       []psnr.AdminRoomView
	pilots      []psnr.AdminPilotView
	bans        []psnr.AdminBanEntry
	worldSynced bool
	worldOn     bool
	worldErr    string
	worldDet    world.AdminWorldDetail
	backups     []BackupEntry
	logs        []psnr.AdminLogEntry
	rpcnUsers   []RPCNUserView
	rpcnQuery   string

	// Stateful SSH escape parser for split CSI/SS3 packets across TTY reads.
	escBuf []byte
	escAt  time.Time
}

type tuiSnapshot struct {
	gen         uint64
	logFilter   string
	rpcnQuery   string
	manual      bool
	healthOK    bool
	healthErr   string
	health      HealthResponse
	roomsOK     bool
	rooms       []psnr.AdminRoomView
	pilotsOK    bool
	pilots      []psnr.AdminPilotView
	bansOK      bool
	bans        []psnr.AdminBanEntry
	worldOK     bool
	worldErr    string
	worldOn     bool
	worldDet    world.AdminWorldDetail
	backupsOK   bool
	backups     []BackupEntry
	logsOK      bool
	logs        []psnr.AdminLogEntry
	rpcnUsersOK bool
	rpcnUsers   []RPCNUserView
}

var tabNames = []string{
	"1 OVERVIEW",
	"2 RELAY",
	"3 WORLD",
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
	signal.Notify(sigCh, tuiStopSignals()...)
	defer signal.Stop(sigCh)

	fmt.Fprint(stdout, "\x1b[?1049h\x1b[?25l")
	st := &tuiState{
		cli:       cli,
		noColor:   noColor,
		statusMsg: "Connected. Press ? for keybindings, q to quit.",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	snapCh := make(chan tuiSnapshot, 1)
	refreshing := false
	startAsyncRefresh := func(manual bool) {
		if refreshing {
			return
		}
		refreshing = true
		st.syncGen++
		gen := st.syncGen
		logFilter := st.logFilter
		rpcnQuery := st.rpcnQuery
		go func() {
			snap := fetchTUISnapshot(ctx, cli, logFilter, rpcnQuery, manual)
			snap.gen = gen
			snap.logFilter = logFilter
			snap.rpcnQuery = rpcnQuery
			select {
			case snapCh <- snap:
			case <-ctx.Done():
			}
		}()
	}
	startAsyncRefresh(false)

	buf := make([]byte, 256)
	lastTick := time.Now()
	dirty := true
	lastCols, lastRows := 0, 0
	for {
		select {
		case <-sigCh:
			return nil
		case snap := <-snapCh:
			refreshing = false
			st.applySnapshot(snap)
			dirty = true
		default:
		}
		if !st.paused && !refreshing && time.Since(lastTick) >= 3*time.Second && !st.promptMode {
			startAsyncRefresh(false)
			lastTick = time.Now()
		}
		cols, rows := terminalSize(stdout)
		if dirty || cols != lastCols || rows != lastRows {
			fmt.Fprint(stdout, st.renderFrame(cols, rows))
			lastCols, lastRows = cols, rows
			dirty = false
		}

		n, eof, rerr := readTTYInput(stdin, buf, 60)
		if rerr != nil {
			return rerr
		}
		if eof {
			return nil
		}
		if n <= 0 {
			if st.flushPendingEsc(time.Now()) {
				dirty = true
			}
			continue
		}
		if st.feedTTYInput(buf[:n], time.Now()) {
			return nil
		}
		dirty = true
	}
}

func fetchTUISnapshot(ctx context.Context, cli *Client, logFilter, rpcnQuery string, manual bool) tuiSnapshot {
	snap := tuiSnapshot{manual: manual}
	if ctx.Err() != nil {
		return snap
	}
	if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/health", nil, &snap.health); err != nil {
		snap.healthErr = err.Error()
		return snap
	}
	snap.healthOK = true

	var rr struct {
		Rooms []psnr.AdminRoomView `json:"rooms"`
	}
	if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/rooms", nil, &rr); err == nil {
		snap.roomsOK, snap.rooms = true, rr.Rooms
	}
	var pp struct {
		Pilots []psnr.AdminPilotView `json:"pilots"`
	}
	if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/pilots", nil, &pp); err == nil {
		snap.pilotsOK, snap.pilots = true, pp.Pilots
	}
	var bb struct {
		Bans []psnr.AdminBanEntry `json:"bans"`
	}
	if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/bans", nil, &bb); err == nil {
		snap.bansOK, snap.bans = true, bb.Bans
	}
	var ww struct {
		Enabled bool                   `json:"enabled"`
		Detail  world.AdminWorldDetail `json:"detail"`
	}
	if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/world", nil, &ww); err == nil {
		snap.worldOK, snap.worldOn, snap.worldDet = true, ww.Enabled, ww.Detail
	} else {
		snap.worldErr = err.Error()
	}
	var bk struct {
		Backups []BackupEntry `json:"backups"`
	}
	if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/backups", nil, &bk); err == nil {
		snap.backupsOK, snap.backups = true, bk.Backups
	}
	var lg struct {
		Entries []psnr.AdminLogEntry `json:"entries"`
	}
	if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/logs?limit=100&service="+url.QueryEscape(logFilter), nil, &lg); err == nil {
		snap.logsOK, snap.logs = true, lg.Entries
	}
	if snap.health.RPCN.Available {
		var ru struct {
			Users []RPCNUserView `json:"users"`
		}
		if _, err := cli.DoJSONContext(ctx, "GET", "/admin/v1/rpcn/users?limit=100&q="+url.QueryEscape(rpcnQuery), nil, &ru); err == nil {
			snap.rpcnUsersOK, snap.rpcnUsers = true, ru.Users
		}
	}
	return snap
}

func (st *tuiState) applySnapshot(snap tuiSnapshot) bool {
	if snap.gen != 0 && snap.gen < st.syncGen {
		return false
	}
	if !snap.healthOK {
		st.healthErr = snap.healthErr
		if snap.healthErr != "" {
			st.statusMsg = "Refresh failed: " + snap.healthErr
			st.statusErr = true
		}
		return false
	}
	st.healthErr = ""
	st.health = snap.health
	st.lastSync = time.Now()
	if snap.roomsOK {
		st.rooms = snap.rooms
	}
	if snap.pilotsOK {
		st.pilots = snap.pilots
	}
	if snap.bansOK {
		st.bans = snap.bans
	}
	if snap.worldOK {
		st.worldSynced = true
		st.worldOn = snap.worldOn
		st.worldDet = snap.worldDet
		st.worldErr = ""
	} else if snap.worldErr != "" {
		st.worldErr = snap.worldErr
	}
	if snap.backupsOK {
		st.backups = snap.backups
	}
	if snap.logsOK && (snap.gen == 0 || snap.logFilter == st.logFilter) {
		st.logs = snap.logs
	}
	if snap.rpcnUsersOK && (snap.gen == 0 || snap.rpcnQuery == st.rpcnQuery) {
		st.rpcnUsers = snap.rpcnUsers
	}
	st.clampSel()
	if snap.manual {
		if st.worldErr != "" {
			st.statusMsg = "Refreshed (World feed stale: " + st.worldErr + ")"
			st.statusErr = true
		} else {
			st.statusMsg = "Refreshed."
			st.statusErr = false
		}
	}
	return true
}

func (st *tuiState) refresh() bool {
	st.syncGen++
	gen := st.syncGen
	snap := fetchTUISnapshot(context.Background(), st.cli, st.logFilter, st.rpcnQuery, false)
	snap.gen = gen
	snap.logFilter = st.logFilter
	snap.rpcnQuery = st.rpcnQuery
	return st.applySnapshot(snap)
}

// feedTTYInput reassembles split CSI/SS3 escape sequences across SSH packet
// boundaries before dispatching tokens to handleKey.
func (st *tuiState) feedTTYInput(raw []byte, now time.Time) (quit bool) {
	if len(raw) == 0 {
		return false
	}
	if len(st.escBuf) > 0 {
		raw = append(append([]byte(nil), st.escBuf...), raw...)
		st.escBuf = nil
	}
	if st.promptMode {
		if raw[0] == 27 {
			if len(raw) == 1 {
				st.escBuf = []byte{27}
				st.escAt = now
				return false
			}
			if raw[1] == '[' || raw[1] == 'O' {
				seqLen, complete := parseEscapeSeq(raw)
				if !complete {
					st.escBuf = append([]byte(nil), raw...)
					st.escAt = now
					return false
				}
				// Ignore arrow/function sequence inside prompt; process any trailing text.
				if seqLen < len(raw) {
					return st.handleKey(raw[seqLen:])
				}
				return false
			}
		}
		return st.handleKey(raw)
	}
	for len(raw) > 0 {
		if raw[0] == 27 {
			if len(raw) == 1 {
				st.escBuf = []byte{27}
				st.escAt = now
				return false
			}
			if raw[1] == '[' || raw[1] == 'O' {
				seqLen, complete := parseEscapeSeq(raw)
				if !complete {
					st.escBuf = append([]byte(nil), raw...)
					st.escAt = now
					return false
				}
				if st.handleKey(raw[:seqLen]) {
					return true
				}
				raw = raw[seqLen:]
				continue
			}
			if st.handleKey(raw[:1]) {
				return true
			}
			raw = raw[1:]
			continue
		}
		if st.handleKey(raw[:1]) {
			return true
		}
		raw = raw[1:]
	}
	return false
}

func (st *tuiState) flushPendingEsc(now time.Time) bool {
	if len(st.escBuf) == 0 {
		return false
	}
	if now.Sub(st.escAt) < 50*time.Millisecond {
		return false
	}
	pending := st.escBuf
	st.escBuf = nil
	if len(pending) == 1 && pending[0] == 27 {
		st.handleKey(pending)
		return true
	}
	return false
}

// parseEscapeSeq inspects a CSI (ESC [ ...) or SS3 (ESC O ...) prefix.
// Returns (length, true) when complete or (0, false) if more bytes are needed.
func parseEscapeSeq(b []byte) (int, bool) {
	if len(b) < 2 || b[0] != 27 {
		return 1, true
	}
	if b[1] == 'O' {
		if len(b) < 3 {
			return 0, false
		}
		return 3, true
	}
	if b[1] == '[' {
		for i := 2; i < len(b); i++ {
			if b[i] >= 0x40 && b[i] <= 0x7e {
				return i + 1, true
			}
			if i >= 16 {
				return i + 1, true
			}
		}
		return 0, false
	}
	return 1, true
}

func (st *tuiState) maxSel() int {
	switch st.tab {
	case 1: // Relay
		switch st.subView {
		case 0:
			return len(st.rooms)
		case 1:
			return len(st.pilots)
		default:
			return len(st.bans)
		}
	case 2: // World
		switch st.subView {
		case 1:
			return len(st.worldDet.WelcomePages)
		case 2:
			return len(st.worldDet.JunkShop)
		default:
			return 0
		}
	case 3: // Conquest
		switch st.subView {
		case 0:
			return len(st.worldDet.Teams)
		case 1:
			return len(st.worldDet.Pilots)
		default:
			return len(st.allBlocks())
		}
	case 4: // RPCN
		return len(st.rpcnUsers)
	case 5: // Logs/Backups
		if st.subView == 0 {
			return len(st.backups)
		}
		return len(st.logs)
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
	st.startPromptDefault(title, expect, "", fn)
}

func (st *tuiState) startPromptDefault(title, expect, initial string, fn func(string) (string, string, error)) {
	st.promptMode = true
	st.promptTitle = title
	st.promptExpect = expect
	st.promptBuf = initial
	st.promptExec = fn
}

// startMOTDWizard runs a chained prompt (level -> title -> message -> url -> ttl)
// to publish an MOTD banner to overed.link, OveredV Launcher, and in-game @Welcome Page 1.
func (st *tuiState) startMOTDWizard() {
	if st.health.Relay == nil {
		st.statusMsg = "Relay server not active — MOTD unavailable."
		st.statusErr = true
		return
	}
	defLevel, defTitle, defMsg, defURL := "info", "", "", ""
	if a := st.health.Announcement; a != nil {
		if a.Level != "" {
			defLevel = a.Level
		}
		defTitle = a.Title
		defMsg = a.Message
		defURL = a.URL
	}
	st.startPromptDefault("MOTD 1/5 Level (info|event|warn|maint)", "", defLevel, func(lvl string) (string, string, error) {
		lvl = strings.ToLower(strings.TrimSpace(lvl))
		if lvl == "" {
			lvl = "info"
		}
		switch lvl {
		case "info", "event", "warn", "maint":
		default:
			return "", "", fmt.Errorf("level must be info, event, warn, or maint")
		}
		st.startPromptDefault("MOTD 2/5 Title (optional, <=64 chars)", "", defTitle, func(title string) (string, string, error) {
			title = strings.TrimSpace(title)
			st.startPromptDefault("MOTD 3/5 Message (required)", "", defMsg, func(msg string) (string, string, error) {
				msg = strings.TrimSpace(msg)
				if msg == "" {
					return "", "", fmt.Errorf("MOTD message cannot be empty")
				}
				st.startPromptDefault("MOTD 4/5 URL (optional https://...)", "", defURL, func(link string) (string, string, error) {
					link = strings.TrimSpace(link)
					st.startPromptDefault("MOTD 5/5 TTL (e.g. 24h, 7d; empty=never)", "", "", func(ttlStr string) (string, string, error) {
						var ttlSec int64
						if s := strings.TrimSpace(ttlStr); s != "" {
							d, err := parseOperatorDuration(s)
							if err != nil || d <= 0 {
								return "", "", fmt.Errorf("invalid TTL %q (use e.g. 6h, 24h, 7d)", s)
							}
							ttlSec = int64(d.Seconds())
						}
						_, err := st.cli.DoJSON("POST", "/admin/v1/motd", map[string]any{
							"level":   lvl,
							"title":   title,
							"message": msg,
							"url":     link,
							"ttl_sec": ttlSec,
						}, nil)
						cliParts := []string{"overedlink admin motd set", "--level", lvl}
						if title != "" {
							cliParts = append(cliParts, "--title", strconv.Quote(title))
						}
						if link != "" {
							cliParts = append(cliParts, "--url", strconv.Quote(link))
						}
						if s := strings.TrimSpace(ttlStr); s != "" {
							cliParts = append(cliParts, "--ttl", s)
						}
						cliParts = append(cliParts, strconv.Quote(msg))
						note := "Published MOTD (Web + Launcher)."
						if st.worldOn {
							note = "Published MOTD (Web + Launcher + in-game @Welcome Page 1)."
						}
						return strings.Join(cliParts, " "), note, err
					})
					return "", "", nil
				})
				return "", "", nil
			})
			return "", "", nil
		})
		return "", "", nil
	})
}

func (st *tuiState) startClearMOTDPrompt() {
	if st.health.Relay == nil {
		st.statusMsg = "Relay server not active."
		st.statusErr = true
		return
	}
	st.startPrompt("Clear active MOTD banner (Web/Launcher/@Welcome)? Type 'clear'", "clear", func(_ string) (string, string, error) {
		_, err := st.cli.DoJSON("POST", "/admin/v1/motd/clear", map[string]any{}, nil)
		return "overedlink admin motd clear", "Cleared active MOTD banner.", err
	})
}

func (st *tuiState) startSendNoticePrompt(defaultTarget string) {
	if !st.worldOn {
		st.statusMsg = "World Mode is disabled."
		st.statusErr = true
		return
	}
	target := strings.TrimSpace(defaultTarget)
	if target == "" {
		target = "all"
	}
	st.startPromptDefault("Team News target (all | callsign | pilot ID)", "", target, func(tgt string) (string, string, error) {
		tgt = strings.TrimSpace(tgt)
		if tgt == "" {
			tgt = "all"
		}
		st.startPromptDefault("Notice code (1011=Shop 1018=Rank 2003=Au 2004=Parts 1004=Terr)", "", "1011", func(codeStr string) (string, string, error) {
			n, err := strconv.ParseUint(strings.TrimSpace(codeStr), 10, 32)
			if err != nil || n == 0 {
				return "", "", fmt.Errorf("enter a valid retail notice code (1000..1020, 1500, 2000..2004)")
			}
			var out struct {
				Delivered int `json:"delivered"`
			}
			_, err = st.cli.DoJSON("POST", "/admin/v1/world/notices/send", map[string]any{
				"pilot": tgt,
				"type":  uint32(n),
			}, &out)
			yesFlag := ""
			if strings.EqualFold(tgt, "all") {
				yesFlag = " --yes"
			}
			return fmt.Sprintf("overedlink admin world notices send %s %d%s", tgt, n, yesFlag),
				fmt.Sprintf("Queued Team News notice #%d -> %s (%d pilot(s)).", n, tgt, out.Delivered), err
		})
		return "", "", nil
	})
}

func (st *tuiState) runFullSnapshot() {
	var out struct {
		Snapshot backup.Result `json:"snapshot"`
	}
	_, err := st.cli.WithTimeout(snapshotCallTimeout).DoJSON("POST", "/admin/v1/backup/full", map[string]any{}, &out)
	st.lastCLICmd = "overedlink admin backup full"
	if err != nil {
		st.applyResult("", err)
		return
	}
	r := out.Snapshot
	msg := fmt.Sprintf("Full snapshot created: %s (%d files, %d B, rpcn=%v)", r.Path, r.Files, r.SizeBytes, r.RPCNDB)
	if len(r.Warnings) > 0 {
		msg += " WARN: " + r.Warnings[0]
	}
	st.applyResult(msg, nil)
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
		// Lone Esc cancels; escape sequences (arrow keys, etc.) are ignored while typing.
		if raw[0] == 27 {
			if len(raw) == 1 {
				st.promptMode = false
				st.statusMsg = "Cancelled."
				st.statusErr = false
			}
			return false
		}
		// Process byte-by-byte / rune-by-rune so SSH pastes work cleanly.
		for len(raw) > 0 {
			switch raw[0] {
			case 13, 10: // Enter confirms
				val := strings.TrimSpace(st.promptBuf)
				expect := st.promptExpect
				execFn := st.promptExec
				st.promptMode = false
				if expect != "" && val != expect {
					st.statusMsg = fmt.Sprintf("Confirmation mismatch (expected %q) — aborted.", expect)
					st.statusErr = true
					return false
				}
				if execFn != nil {
					cmdStr, msg, err := execFn(val)
					// If execFn chained another prompt, leave it active untouched.
					if st.promptMode {
						return false
					}
					if cmdStr != "" {
						st.lastCLICmd = cmdStr
					}
					if err != nil {
						st.statusMsg = "Error: " + err.Error()
						st.statusErr = true
					} else {
						st.statusMsg = msg
						st.statusErr = false
						st.refresh()
					}
				}
				return false
			case 21: // Ctrl+U clears input line
				st.promptBuf = ""
				raw = raw[1:]
			case 127, 8: // Backspace (UTF-8 rune-safe)
				if len(st.promptBuf) > 0 {
					_, sz := utf8.DecodeLastRuneInString(st.promptBuf)
					if sz <= 0 {
						sz = 1
					}
					st.promptBuf = st.promptBuf[:len(st.promptBuf)-sz]
				}
				raw = raw[1:]
			case 27: // Embedded escape sequence inside burst -> stop
				return false
			default:
				r, sz := utf8.DecodeRune(raw)
				if sz <= 0 {
					return false
				}
				raw = raw[sz:]
				if r != utf8.RuneError && r >= 32 && r != 127 && utf8.RuneCountInString(st.promptBuf) < maxPromptRunes {
					st.promptBuf += string(r)
				}
			}
		}
		return false
	}

	if st.showHelp {
		if raw[0] == '?' || raw[0] == 27 || raw[0] == 'q' || raw[0] == 'Q' {
			st.showHelp = false
		}
		return false
	}

	// CSI (\x1b[...) and SS3 (\x1bO...) escape sequences (arrows, Shift+Tab, PgUp/PgDn, Home/End)
	if len(raw) >= 3 && raw[0] == 27 && (raw[1] == '[' || raw[1] == 'O') {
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
		case 'Z': // Shift+Tab
			st.tab = (st.tab + len(tabNames) - 1) % len(tabNames)
			st.sel, st.subView = 0, 0
		case 'H': // Home
			st.sel = 0
		case 'F': // End
			if n := st.maxSel(); n > 0 {
				st.sel = n - 1
			}
		case '5': // PgUp (\x1b[5~)
			st.sel -= 10
			st.clampSel()
		case '6': // PgDn (\x1b[6~)
			st.sel += 10
			st.clampSel()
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
	case 'g': // Top of list (consistent across all tabs)
		st.sel = 0
	case 'e', '$': // Edit Pilot Au Balance on Conquest->Pilots
		if st.tab == 3 && st.subView == 1 && st.sel < len(st.worldDet.Pilots) {
			p := st.worldDet.Pilots[st.sel]
			st.startPromptDefault(fmt.Sprintf("Set Au balance for %s (#%d) (0..999999999)", p.OnlineID, p.ID), "", strconv.FormatUint(p.Money, 10), func(in string) (string, string, error) {
				amt, err := strconv.ParseUint(strings.TrimSpace(in), 10, 64)
				if err != nil {
					return "", "", fmt.Errorf("enter numeric Au amount (0..999999999)")
				}
				var out struct {
					Pilot world.AdminPilotInfo `json:"pilot"`
				}
				_, err = st.cli.DoJSON("POST", "/admin/v1/world/pilots/money", map[string]any{"pilot": p.OnlineID, "money": amt}, &out)
				return fmt.Sprintf("overedlink admin world pilots set-money %s %d --yes", p.OnlineID, amt),
					fmt.Sprintf("Set %s balance -> %d Au.", p.OnlineID, out.Pilot.Money), err
			})
		}
	case 'G': // Bottom of list
		if n := st.maxSel(); n > 0 {
			st.sel = n - 1
		}
	case 'r':
		if st.refresh() {
			if st.worldErr != "" {
				st.statusMsg = "Refreshed (World feed stale: " + st.worldErr + ")"
				st.statusErr = true
			} else {
				st.statusMsg = "Refreshed."
				st.statusErr = false
			}
		}
	case ' ':
		st.paused = !st.paused
		st.statusMsg = boolLabel(st.paused, "Auto-refresh PAUSED.", "Auto-refresh RESUMED.")
		st.statusErr = false
	case 's':
		switch st.tab {
		case 1:
			st.subView = (st.subView + 1) % 3
			st.sel = 0
		case 2:
			st.subView = (st.subView + 1) % 3
			st.sel = 0
		case 3:
			st.subView = (st.subView + 1) % 3
			st.sel = 0
		case 5:
			st.subView = (st.subView + 1) % 2
			st.sel = 0
			if st.subView == 1 && len(st.logs) > 0 {
				st.sel = len(st.logs) - 1
			}
		}
	case 'm': // Set MOTD (Overview or World tab)
		if st.tab == 0 || st.tab == 2 {
			st.startMOTDWizard()
		}
	case 'M': // Clear MOTD (Overview or World tab)
		if st.tab == 0 || st.tab == 2 {
			st.startClearMOTDPrompt()
		}
	case 't': // Send Team News (RPC 1064) notice
		if st.tab == 2 && st.worldOn {
			st.startSendNoticePrompt("all")
		} else if st.tab == 3 && st.subView == 1 && st.sel < len(st.worldDet.Pilots) {
			st.startSendNoticePrompt(st.worldDet.Pilots[st.sel].OnlineID)
		}
	case 'x': // Close selected room (Relay tab) | Toggle Auto-Reset Territories (World Schedule)
		if st.tab == 1 && st.subView == 0 && st.sel < len(st.rooms) {
			rid := st.rooms[st.sel].ID
			st.startPrompt(fmt.Sprintf("Close room #%d? Type 'room %d'", rid, rid), fmt.Sprintf("room %d", rid), func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/rooms/close", map[string]any{"id": rid}, nil)
				return fmt.Sprintf("overedlink admin rooms close %d --yes", rid), fmt.Sprintf("Closed room #%d.", rid), err
			})
		} else if st.tab == 2 && st.subView == 0 && st.worldOn {
			nv := !st.worldDet.AutoResetTerritories
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/flags", map[string]any{"auto_reset_territories": nv}, nil)
			st.lastCLICmd = "overedlink admin world season auto-reset " + boolLabel(nv, "on", "off")
			st.applyResult("Toggled 0000Z Season Auto-Reset Territories.", err)
		}
	case 'X': // Clear Junk Shop (World -> Junk Shop subview)
		if st.tab == 2 && st.subView == 2 && st.worldOn && len(st.worldDet.JunkShop) > 0 {
			n := len(st.worldDet.JunkShop)
			st.startPrompt(fmt.Sprintf("Clear ALL %d Used/Junk Shop listing(s)? Type 'clear'", n), "clear", func(_ string) (string, string, error) {
				var out struct {
					Removed int `json:"removed"`
				}
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/junk/clear", map[string]any{}, &out)
				return "overedlink admin world junk clear --yes", fmt.Sprintf("Cleared Used/Junk Shop (%d listing(s) removed).", out.Removed), err
			})
		}
	case 'K': // Kick selected pilot (Relay tab or Conquest -> Pilots subview)
		if st.tab == 1 && st.subView == 1 && st.sel < len(st.pilots) {
			nm := st.pilots[st.sel].Name
			st.startPrompt(fmt.Sprintf("Kick relay pilot %s? Type '%s'", nm, nm), nm, func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/pilots/kick", map[string]any{"name": nm}, nil)
				return fmt.Sprintf("overedlink admin pilots kick %s --yes", nm), fmt.Sprintf("Kicked %s.", nm), err
			})
		} else if st.tab == 3 && st.subView == 1 && st.sel < len(st.worldDet.Pilots) {
			p := st.worldDet.Pilots[st.sel]
			st.startPrompt(fmt.Sprintf("Kick World session for %s? Type '%s'", p.OnlineID, p.OnlineID), p.OnlineID, func(_ string) (string, string, error) {
				var out struct {
					Kicked int `json:"kicked"`
				}
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/pilots/kick", map[string]any{"pilot": p.OnlineID}, &out)
				return fmt.Sprintf("overedlink admin world pilots kick %s --yes", p.OnlineID),
					fmt.Sprintf("Dropped %d active World session(s) for %s.", out.Kicked, p.OnlineID), err
			})
		}
	case 'b': // Ban pilot (Relay/RPCN) OR Pin Single Boss (World -> Schedule)
		if st.tab == 1 {
			def := ""
			if st.subView == 1 && st.sel < len(st.pilots) {
				def = st.pilots[st.sel].Name
			}
			st.startPromptDefault("Ban relay callsign", "", def, func(in string) (string, string, error) {
				if in == "" {
					in = def
				}
				_, err := st.cli.DoJSON("POST", "/admin/v1/bans/add", map[string]any{"name": in}, nil)
				return fmt.Sprintf("overedlink admin pilots ban %s --yes", in), fmt.Sprintf("Banned %s on relay.", in), err
			})
		} else if st.tab == 2 && st.subView == 0 && st.worldOn {
			st.startPrompt("Pin World Boss (1/3000=Raijin 2/3001=St.Elmo 3/3002=Type-D 4/3003=L.L.L. 5/3004=Exusia)", "", func(in string) (string, string, error) {
				bid, err := strconv.ParseUint(strings.TrimSpace(in), 10, 32)
				if err != nil || !((bid >= 1 && bid <= 5) || (bid >= 3000 && bid <= 3004)) {
					return "", "", fmt.Errorf("enter boss slot 1..5 or mission ID 3000..3004")
				}
				var out struct {
					BossOverride world.BossOverride `json:"boss_override"`
				}
				_, err = st.cli.DoJSON("POST", "/admin/v1/world/boss/override", map[string]any{"mode": "single", "boss_id": uint32(bid)}, &out)
				resolved := uint32(bid)
				if out.BossOverride.BossID > 0 {
					resolved = out.BossOverride.BossID
				}
				return fmt.Sprintf("overedlink admin world boss set %d", resolved), fmt.Sprintf("Pinned World Boss #%d.", resolved), err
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
			st.applyResult(fmt.Sprintf("Unbanned %s.", nm), err)
		} else if st.tab == 4 && st.sel < len(st.rpcnUsers) {
			u := st.rpcnUsers[st.sel].Username
			_, err := st.cli.DoJSON("POST", "/admin/v1/rpcn/unban", map[string]any{"username": u}, nil)
			st.lastCLICmd = fmt.Sprintf("overedlink admin rpcn unban %s", u)
			st.applyResult(fmt.Sprintf("Unbanned RPCN user %s.", u), err)
		}
	case 'a': // Boss All Surge (World tab)
		if st.tab == 2 && st.subView == 0 && st.worldOn {
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/override", map[string]any{"mode": "all"}, nil)
			st.lastCLICmd = "overedlink admin world boss set all"
			st.applyResult("All World Bosses Surge activated.", err)
		}
	case 'o': // Boss Auto Rotation (World tab)
		if st.tab == 2 && st.subView == 0 && st.worldOn {
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/override", map[string]any{"mode": "auto"}, nil)
			st.lastCLICmd = "overedlink admin world boss set auto"
			st.applyResult("World Bosses returned to automatic rotation.", err)
		}
	case 'w': // Toggle Weekend Surge (World tab)
		if st.tab == 2 && st.subView == 0 && st.worldOn {
			nv := !st.worldDet.AllBossWeekend
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/flags", map[string]any{"all_boss_weekend": nv}, nil)
			st.lastCLICmd = "overedlink admin world boss weekend " + boolLabel(nv, "on", "off")
			st.applyResult("Toggled Weekend All-Bosses Surge.", err)
		}
	case 'p': // Toggle RPC 1131 Publish (World tab)
		if st.tab == 2 && st.subView == 0 && st.worldOn {
			nv := !st.worldDet.PublishBosses
			_, err := st.cli.DoJSON("POST", "/admin/v1/world/boss/flags", map[string]any{"publish_bosses": nv}, nil)
			st.lastCLICmd = "overedlink admin world boss publish " + boolLabel(nv, "on", "off")
			st.applyResult("Toggled RPC 1131 Boss Publish.", err)
		}
	case 'n': // Advance Season (keep territories)
		if st.tab == 2 && st.subView == 0 && st.worldOn {
			cur := st.worldDet.Status.Season.Number
			exp := fmt.Sprintf("season %d", cur)
			st.startPrompt(fmt.Sprintf("End Season %d (keep map) & archive HoF? Type '%s'", cur, exp), exp, func(_ string) (string, string, error) {
				var out struct {
					Season      world.SeasonState `json:"season"`
					Backup      string            `json:"backup"`
					BackupError string            `json:"backup_error"`
				}
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/season/advance", map[string]any{"reset_territories": false, "expected_season": cur}, &out)
				nextNum := out.Season.Number
				if nextNum == 0 {
					nextNum = cur + 1
				}
				bakNote := "no pre-change backup"
				if out.Backup != "" {
					bakNote = "backup: " + filepath.Base(out.Backup)
				} else if out.BackupError != "" {
					bakNote = "BACKUP FAILED: " + out.BackupError
				}
				return fmt.Sprintf("overedlink admin world season advance --expected-season %d --yes", cur),
					fmt.Sprintf("Advanced to Season %d (%s).", nextNum, bakNote), err
			})
		}
	case 'N': // Advance Season + Reset Territories
		if st.tab == 2 && st.subView == 0 && st.worldOn {
			cur := st.worldDet.Status.Season.Number
			exp := fmt.Sprintf("reset season %d", cur)
			st.startPrompt(fmt.Sprintf("End Season %d + RESET MAP? Type '%s'", cur, exp), exp, func(_ string) (string, string, error) {
				var out struct {
					Season      world.SeasonState `json:"season"`
					Backup      string            `json:"backup"`
					BackupError string            `json:"backup_error"`
				}
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/season/advance", map[string]any{"reset_territories": true, "expected_season": cur}, &out)
				nextNum := out.Season.Number
				if nextNum == 0 {
					nextNum = cur + 1
				}
				bakNote := "no pre-change backup"
				if out.Backup != "" {
					bakNote = "backup: " + filepath.Base(out.Backup)
				} else if out.BackupError != "" {
					bakNote = "BACKUP FAILED: " + out.BackupError
				}
				return fmt.Sprintf("overedlink admin world season advance --reset-territories --expected-season %d --yes", cur),
					fmt.Sprintf("Advanced to Season %d with territory reset (%s).", nextNum, bakNote), err
			})
		}
	case 'd': // Set Season Days (World->Schedule) | Delete Junk Listing (World->Junk) | Delete Team (Conquest->Teams) | Delete RPCN User
		if st.tab == 2 && st.subView == 0 && st.worldOn {
			st.startPromptDefault("Set season duration in days (1..365)", "", strconv.Itoa(st.worldDet.SeasonDays), func(in string) (string, string, error) {
				days, err := strconv.Atoi(strings.TrimSpace(in))
				if err != nil || days < 1 || days > 365 {
					return "", "", fmt.Errorf("days must be 1..365")
				}
				_, err = st.cli.DoJSON("POST", "/admin/v1/world/season/days", map[string]any{"days": days}, nil)
				return fmt.Sprintf("overedlink admin world season set-days %d", days), fmt.Sprintf("Season duration set to %d days.", days), err
			})
		} else if st.tab == 2 && st.subView == 2 && st.sel < len(st.worldDet.JunkShop) {
			jl := st.worldDet.JunkShop[st.sel]
			exp := fmt.Sprintf("junk %d", jl.LineupID)
			st.startPrompt(fmt.Sprintf("Remove Junk listing #%d (%s)? Type '%s'", jl.LineupID, nonEmptyStr(jl.CustomName, fmt.Sprintf("pid=%d", jl.PartsID)), exp), exp, func(_ string) (string, string, error) {
				_, err := st.cli.DoJSON("POST", "/admin/v1/world/junk/delete", map[string]any{"lineup_id": jl.LineupID}, nil)
				return fmt.Sprintf("overedlink admin world junk delete %d --yes", jl.LineupID), fmt.Sprintf("Removed Junk listing #%d.", jl.LineupID), err
			})
		} else if st.tab == 3 && st.subView == 0 && st.sel < len(st.worldDet.Teams) {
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
		if st.tab == 3 && st.subView == 2 {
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
	case 'c': // Create atomic World JSON backup immediately (Overview or Logs/Backups tab)
		if st.tab == 0 || st.tab == 5 {
			var out struct {
				Path string `json:"path"`
			}
			_, err := st.cli.DoJSON("POST", "/admin/v1/backup", map[string]any{}, &out)
			st.lastCLICmd = "overedlink admin backup create"
			st.applyResult("World backup created: "+out.Path, err)
		}
	case 'C': // Create Full Verified Snapshot archive (.tar.gz)
		if st.tab == 0 || st.tab == 5 {
			st.runFullSnapshot()
		}
	case 'v': // Verify selected .tar.gz full snapshot (Logs/Backups -> Backups subview)
		if st.tab == 5 && st.subView == 0 && st.sel < len(st.backups) {
			bk := st.backups[st.sel]
			if !strings.HasSuffix(bk.Name, ".tar.gz") {
				st.statusMsg = "Only .tar.gz full snapshots have verification manifests."
				st.statusErr = true
				return false
			}
			var out struct {
				OK       bool             `json:"ok"`
				Manifest *backup.Manifest `json:"manifest"`
			}
			_, err := st.cli.WithTimeout(snapshotCallTimeout).DoJSON("POST", "/admin/v1/backup/verify", map[string]any{"name": bk.Name}, &out)
			st.lastCLICmd = "overedlink admin backup verify " + bk.Path
			if err != nil {
				st.applyResult("", err)
			} else if out.Manifest != nil {
				st.applyResult(fmt.Sprintf("VERIFIED %s: %d files, world=%v rpcn_db=%v keys=%v",
					bk.Name, len(out.Manifest.Files), out.Manifest.World, out.Manifest.RPCNDB, out.Manifest.Keys), nil)
			} else {
				st.applyResult("VERIFIED "+bk.Name, nil)
			}
		}
	case 'f': // Cycle log service filter
		if st.tab == 5 {
			order := []string{"", "relay", "world", "admin", "rpcn", "backup"}
			idx := 0
			for i, v := range order {
				if v == st.logFilter {
					idx = (i + 1) % len(order)
					break
				}
			}
			st.logFilter = order[idx]
			st.refresh()
			if st.subView == 1 && len(st.logs) > 0 {
				st.sel = len(st.logs) - 1
			}
		}
	case '/': // Search RPCN users
		if st.tab == 4 && st.health.RPCN.Available {
			st.startPromptDefault("Filter RPCN callsigns (empty = all)", "", st.rpcnQuery, func(in string) (string, string, error) {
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

func (st *tuiState) c(code, s string) string {
	if st.noColor {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// windowRange computes a clean scrolling [start, end) window around sel.
func windowRange(sel, total, avail int) (start, end int) {
	if total <= 0 || avail <= 0 {
		return 0, 0
	}
	if total <= avail {
		return 0, total
	}
	if sel < 0 {
		sel = 0
	}
	if sel >= total {
		sel = total - 1
	}
	start = sel - avail/2
	if start < 0 {
		start = 0
	}
	if start+avail > total {
		start = total - avail
	}
	return start, start + avail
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
	pad := cols - utf8.RuneCountInString(hdr) - utf8.RuneCountInString(right)
	if pad < 1 {
		pad = 1
	}
	b.WriteString(truncateANSI(st.c("1;38;5;208", hdr)+strings.Repeat(" ", pad)+st.c("36", right), cols) + "\r\n")

	// Tab strip
	var tabLine strings.Builder
	for i, name := range tabNames {
		if i == st.tab {
			tabLine.WriteString(st.c("1;30;48;5;208", " "+name+" "))
		} else {
			tabLine.WriteString(st.c("37", " "+name+" "))
		}
	}
	b.WriteString(truncateANSI(tabLine.String(), cols) + "\r\n")
	b.WriteString(st.c("38;5;240", strings.Repeat("─", cols)) + "\r\n")

	bodyRows := rows - 7
	var lines []string
	if st.showHelp {
		lines = []string{
			st.c("1;36", "KEYBOARD REFERENCE"),
			"  1..6 / Tab / Shift+Tab / ←→  Switch views",
			"  ↑↓ / j k / PgUp PgDn / g G   Move selection / scroll lists",
			"  s                            Cycle sub-views inside Relay / World / Conquest / Logs",
			"  r / Space                    Refresh now / Pause auto-refresh",
			"  Overview (1):                [m] Set MOTD  [M] Clear MOTD  [c] World Backup  [C] Full Snapshot",
			"  Relay (2):                   [s] Rooms/Pilots/Bans  [x] Close  [K] Kick  [b] Ban  [u] Unban",
			"  World (3) Schedule:          [a] All Bosses [o] Auto [b] Pin 1..5 [w] Weekend [p] Publish [x] AutoReset [d] Days [n/N] Season",
			"  World (3) @Welcome/Notices:  [m] Set MOTD (Page 1)  [M] Clear MOTD  [t] Broadcast Team News (1064)",
			"  World (3) Junk Shop:         [d] Remove listing  [X] Clear all listings",
			"  Conquest (4) Teams/Pilots:   [s] Teams/Pilots/Blocks  [d] Del Team  [e/$] Set Au  [t] Notice  [K] Kick",
			"  Conquest (4) Territories:    [A] Assign block -> team ID (0=NPC)  [R] Reset all blocks",
			"  RPCN (5):                    [/] Search  [b] Ban  [u] Unban  [d] Delete account",
			"  Logs/Backups (6):            [s] Backups/Logs  [c] World JSON  [C] Full .tar.gz  [v] Verify  [f] Filter",
			"  Prompt editing:              Enter confirm  Esc cancel  Ctrl+U clear  Paste supported",
			"  ? / Esc / q                  Close help / Quit cleanly",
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
		prefix := " INPUT: " + st.promptTitle + " > "
		if st.promptExpect != "" {
			prefix = " CONFIRM: " + st.promptTitle + " > "
		}
		avail := cols - utf8.RuneCountInString(prefix) - 2
		visBuf := st.promptBuf
		if avail > 4 && utf8.RuneCountInString(visBuf) > avail {
			rs := []rune(visBuf)
			visBuf = "…" + string(rs[len(rs)-(avail-1):])
		}
		b.WriteString(truncateANSI(st.c("1;33", sanitizeTUI(prefix))+sanitizeTUI(visBuf)+"_", cols) + "\r\n")
	} else {
		msgCol := "32"
		if st.statusErr {
			msgCol = "1;31"
		}
		b.WriteString(truncateANSI(" "+st.c(msgCol, sanitizeTUI(st.statusMsg)), cols) + "\r\n")
	}
	cliHint := st.lastCLICmd
	if cliHint == "" {
		cliHint = "CLI fallback: overedlink admin <status|rooms|pilots|world|motd|backup|rpcn|logs> [--json]"
	} else {
		cliHint = "CLI equiv: " + cliHint
	}
	b.WriteString(" " + st.c("36", truncatePlain(cliHint, cols-2)) + "\r\n")
	b.WriteString(truncateANSI(" "+st.c("2", "1-6 Tabs  ↑↓/jk Move  s Subview  m MOTD  r Refresh  Space Pause  ? Help  q Quit"), cols))
	return b.String()
}

func (st *tuiState) renderActiveTab(cols, maxRows int) []string {
	var out []string
	switch st.tab {
	case 0: // OVERVIEW
		out = append(out, st.c("1;36", "SERVICE HEALTH & OVERVIEW")+"  "+st.c("2", "[m] Set MOTD  [M] Clear  [c] World Bak  [C] Full Snap"))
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
			worldStatus := st.badge(true, "ONLINE", "OFF")
			if w.PersistDegraded {
				worldStatus = st.c("1;37;41", " PERSIST DEGRADED ")
			}
			out = append(out, fmt.Sprintf("  ACVSV World Mode   %s  epoch=%s  pilots=%d/%d  teams=%d  mercs=%d  sess=%d",
				worldStatus, sanitizeTUI(w.WorldEpoch), w.OnlinePilots, w.RegisteredPilots, w.Teams, w.ActiveMercenaries, w.ActiveSessions))
			if w.PersistDegraded {
				out = append(out, st.c("1;31", "  WARNING: World state.json persistence is DEGRADED (check disk space / permissions / logs)!"))
			}
			fpTxt := ""
			if fp := w.Flashpoint; fp != nil {
				if fp.FinaleActive {
					fpTxt = "  |  FINALE"
				} else if fp.AreaID != 0 {
					fpTxt = fmt.Sprintf("  |  FP %s %s", fp.Code, fp.Name)
				}
			}
			out = append(out, fmt.Sprintf("  Season & Conquest  %s%s  |  blocks=%d/%d (%d cont)  |  bosses=%d",
				w.Season.Name, fpTxt, claimed, total, cont, len(w.ActiveBosses)))
			cat := st.worldDet.Catalog
			catBadge := st.badge(cat.Loaded, "LOADED", "NONE")
			out = append(out, fmt.Sprintf("  Shop & Rewards     %s  parts=%d (+%d OW)  keys=%d  subq=%d  junk=%d  @Welcome=%dp",
				catBadge, cat.Parts, cat.RewardParts, cat.KeyItems, cat.SubQuests, len(st.worldDet.JunkShop), len(st.worldDet.WelcomePages)))
		} else {
			out = append(out, "  ACVSV World Mode   "+st.c("2", "DISABLED"))
		}
		if st.health.Disk.Available {
			snapInfo := ""
			if sn := st.health.Snapshots; sn != nil {
				if sn.LastError != "" {
					snapInfo = "  |  " + st.c("1;31", "SNAP ERR")
				} else if sn.LastSuccessUnix > 0 {
					snapInfo = fmt.Sprintf("  |  full snap: %s", fmtAgeUnix(sn.LastSuccessUnix))
				}
			}
			out = append(out, fmt.Sprintf("  Disk & Backups     %d MB free (%d%% used)  |  %d backups (last: %s)%s",
				st.health.Disk.FreeMB, st.health.Disk.UsedPct, st.health.BackupCount, fmtAgeUnix(st.health.LastBackupUnix), snapInfo))
		}
		out = append(out, fmt.Sprintf("  Data Directory     %s", sanitizeTUI(nonEmptyStr(st.health.DataDir, "(memory)"))))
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
			body := sanitizeTUI(a.Message)
			if a.Title != "" {
				body = sanitizeTUI(a.Title) + ": " + body
			}
			bridge := ""
			if st.worldOn {
				bridge = " [-> @Welcome P1]"
			}
			out = append(out, fmt.Sprintf("  MOTD Banner        %s %s%s", st.c(col, "["+strings.ToUpper(sanitizeTUI(a.Level))+"]"), body, st.c("2", bridge)))
		} else {
			out = append(out, "  MOTD Banner        "+st.c("2", "(none set — press [m] to publish to Web, Launcher & @Welcome)"))
		}
		out = append(out, "")
		out = append(out, st.c("1;36", "RECENT EVENTS"))
		if len(st.health.RecentEvents) == 0 {
			out = append(out, "  (no events recorded yet)")
		} else {
			rem := maxRows - len(out)
			if rem > 0 {
				evs := st.health.RecentEvents
				if len(evs) > rem {
					evs = evs[len(evs)-rem:]
				}
				for _, e := range evs {
					ts := time.Unix(e.TimeUnix, 0).UTC().Format("15:04:05")
					out = append(out, fmt.Sprintf("  %s [%-6s] %s", ts, strings.ToUpper(sanitizeTUI(e.Service)), sanitizeTUI(e.Message)))
				}
			}
		}

	case 1: // RELAY & ROOMS
		subLabels := []string{
			fmt.Sprintf("ROOMS (%d)", len(st.rooms)),
			fmt.Sprintf("PILOTS (%d)", len(st.pilots)),
			fmt.Sprintf("BANS (%d)", len(st.bans)),
		}
		out = append(out, fmt.Sprintf("%s  [s] %s  |  [x] Close  [K] Kick  [b] Ban  [u] Unban",
			st.c("1;36", "INDEPENDENT RELAY"), st.c("1;33", subLabels[st.subView])))
		avail := maxRows - len(out)
		switch st.subView {
		case 0:
			if len(st.rooms) == 0 {
				out = append(out, "  No open Independent rooms.")
			} else {
				s, e := windowRange(st.sel, len(st.rooms), avail)
				for i := s; i < e; i++ {
					r := st.rooms[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					safeMembers := make([]string, len(r.Members))
					for mi, m := range r.Members {
						safeMembers[mi] = sanitizeTUI(m)
					}
					out = append(out, fmt.Sprintf("%s#%-4d %-6s [%d/%d] owner=%-16s members=%s",
						prefix, r.ID, boolLabel(r.InMatch, "SORTIE", "LOBBY"), len(r.Members), r.MaxPlayers, sanitizeTUI(r.Owner), strings.Join(safeMembers, ",")))
				}
			}
		case 1:
			if len(st.pilots) == 0 {
				out = append(out, "  No pilots connected to relay.")
			} else {
				s, e := windowRange(st.sel, len(st.pilots), avail)
				for i := s; i < e; i++ {
					p := st.pilots[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					out = append(out, fmt.Sprintf("%sid=%-5d %-16s region=%-16s rooms=%v", prefix, p.ID, sanitizeTUI(p.Name), sanitizeTUI(p.Region), p.Rooms))
				}
			}
		default:
			if len(st.bans) == 0 {
				out = append(out, "  No callsigns banned on relay.")
			} else {
				s, e := windowRange(st.sel, len(st.bans), avail)
				for i := s; i < e; i++ {
					bn := st.bans[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					out = append(out, fmt.Sprintf("%s%-16s banned %s", prefix, sanitizeTUI(bn.Callsign), time.Unix(bn.BannedUnix, 0).UTC().Format("2006-01-02 15:04 UTC")))
				}
			}
		}

	case 2: // WORLD OPS (Schedule/Catalog | @Welcome/Notices | Junk Shop)
		subLabels := []string{
			"SCHEDULE & CATALOG",
			fmt.Sprintf("@WELCOME (%d) & NOTICES", len(st.worldDet.WelcomePages)),
			fmt.Sprintf("JUNK SHOP (%d)", len(st.worldDet.JunkShop)),
		}
		out = append(out, fmt.Sprintf("%s  [s] %s",
			st.c("1;36", "WORLD MODE OPS"), st.c("1;33", subLabels[st.subView])))
		if !st.worldSynced && st.worldErr != "" {
			out = append(out, st.c("1;31", "  World telemetry unreachable: "+sanitizeTUI(st.worldErr)))
			return out
		}
		if !st.worldOn {
			out = append(out, "  World Mode is disabled on this node (start overedlink serve with -world).")
			return out
		}
		if st.worldErr != "" {
			out = append(out, st.c("1;33", "  STALE WORLD FEED (last refresh failed): "+sanitizeTUI(st.worldErr)))
		}
		d := st.worldDet
		if d.Status.PersistDegraded || (st.health.World != nil && st.health.World.PersistDegraded) {
			out = append(out, st.c("1;37;41", " PERSIST DEGRADED ")+" "+st.c("1;31", "World state.json save failed — check disk space / permissions / Event Log!"))
		}
		switch st.subView {
		case 0: // SCHEDULE & CATALOG
			out = append(out, fmt.Sprintf("  Season     : %s (%dd, resets %s, auto_reset=%v)  |  Mercs=%d  Sess=%d",
				sanitizeTUI(d.Status.Season.Name), d.SeasonDays, time.Unix(d.Status.Season.EndUnix, 0).UTC().Format("2006-01-02 15:04Z"),
				d.AutoResetTerritories, d.Status.ActiveMercenaries, d.Status.ActiveSessions))
			if fp := d.Status.Flashpoint; fp != nil {
				if fp.FinaleActive {
					out = append(out, st.c("1;33", fmt.Sprintf("  Flashpoint : SEASON FINALE — ALL 8 SECTORS OPEN (resets %s)",
						time.Unix(fp.EndUnix, 0).UTC().Format("2006-01-02 15:04Z"))))
				} else if fp.AreaID != 0 {
					out = append(out, fmt.Sprintf("  Flashpoint : Wk %d/%d — %s %s (until %s)",
						fp.Week, fp.TotalWeeks, sanitizeTUI(fp.Code), sanitizeTUI(fp.Name), time.Unix(fp.EndUnix, 0).UTC().Format("2006-01-02 15:04Z")))
				}
			}
			out = append(out, fmt.Sprintf("  Gate/Game  : %s  |  %s", sanitizeTUI(d.GateAddr), sanitizeTUI(d.GameAddr)))
			cat := d.Catalog
			out = append(out, fmt.Sprintf("  Catalog    : %s  parts=%d  OW=%d  keys=%d  exp=%d  meta=%d  clears=%d  subq=%d  npc=%d  cannons=%d",
				st.badge(cat.Loaded, "LOADED", "NONE"), cat.Parts, cat.RewardParts, cat.KeyItems, cat.ExpansionTiers,
				cat.MetaAchievements, cat.MissionClears, cat.SubQuests, cat.NPCMercs, cat.DefenseCannons))
			ovStr := nonEmptyStr(d.BossOverride.Mode, "auto")
			if ovStr == "single" && d.BossOverride.BossID > 0 {
				ovStr = fmt.Sprintf("single (#%d)", d.BossOverride.BossID)
			}
			out = append(out, fmt.Sprintf("  Boss Flags : mode=%s  override=%s  rotate=%dh  weekend=%v  rpc1131=%v",
				sanitizeTUI(nonEmptyStr(d.Status.BossScheduleMode, "weekly")), sanitizeTUI(ovStr), d.BossRotateHours, d.AllBossWeekend, d.PublishBosses))
			out = append(out, st.c("2", "  Actions    : [a] All  [o] Auto  [b] Pin 1..5  [w] Weekend  [p] Publish  [x] AutoReset  [d] Days  [n/N] Season"))
			out = append(out, "")
			bossHdr := "ACTIVE WORLD BOSSES"
			if !d.PublishBosses {
				bossHdr += " (NOT PUBLISHED IN-GAME — rpc1131=false)"
			}
			out = append(out, st.c("1;33", bossHdr))
			if len(d.Status.ActiveBosses) == 0 {
				out = append(out, "  (none active)")
			}
			for _, b := range d.Status.ActiveBosses {
				loc := ""
				if b.AreaName != "" {
					loc = " (" + sanitizeTUI(b.AreaName) + ")"
				}
				out = append(out, fmt.Sprintf("  #%-4d %-13s%-21s until %s", b.ID, sanitizeTUI(b.Name), loc, time.Unix(b.EndUnix, 0).UTC().Format("2006-01-02 15:04Z")))
			}
			if len(d.Status.UpcomingBosses) > 0 {
				out = append(out, st.c("36", "UPCOMING"))
				for _, b := range d.Status.UpcomingBosses {
					loc := ""
					if b.AreaName != "" {
						loc = " (" + sanitizeTUI(b.AreaName) + ")"
					}
					out = append(out, fmt.Sprintf("  #%-4d %-13s%-21s starts %s", b.ID, sanitizeTUI(b.Name), loc, time.Unix(b.StartUnix, 0).UTC().Format("2006-01-02 15:04Z")))
				}
			}

		case 1: // @WELCOME & NOTICES
			out = append(out, st.c("2", "  Actions: [m] Set MOTD (-> @Welcome P1)  [M] Clear MOTD  [t] Send Team News (RPC 1064)"))
			out = append(out, st.c("2", "  Notice codes: 1011=New Shop Parts  1018=Team Rank Up  2003=Au Arrived  2004=Parts Arrived  1004/1005=Territory"))
			out = append(out, "")
			out = append(out, st.c("1;33", fmt.Sprintf("LIVE IN-GAME @WELCOME CAROUSEL (RPC 1093 — %d PAGE(S))", len(d.WelcomePages))))
			if len(d.WelcomePages) == 0 {
				out = append(out, "  (no pages)")
			} else {
				// Start from selected page (or 0) so all up to 8 pages remain inspectable even on 80x24 terminals.
				start := st.sel
				if start < 0 || start >= len(d.WelcomePages) {
					start = 0
				}
				for i := start; i < len(d.WelcomePages) && len(out) < maxRows; i++ {
					pg := d.WelcomePages[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					imgTag := ""
					if pg.ImageID > 0 {
						imgTag = fmt.Sprintf(" [PNG #%d]", pg.ImageID)
					}
					out = append(out, fmt.Sprintf("%s%s %s%s", prefix, st.c("1;36", fmt.Sprintf("Page %d/%d:", i+1, len(d.WelcomePages))), sanitizeTUI(pg.Title), st.c("33", imgTag)))
					bodyLines := strings.Split(strings.TrimSpace(pg.Body), "\n")
					maxBody := 3
					if maxRows < 18 {
						maxBody = 2
					}
					for j, bl := range bodyLines {
						if len(out) >= maxRows {
							break
						}
						if j >= maxBody {
							out = append(out, st.c("2", fmt.Sprintf("    ... (+%d more line(s))", len(bodyLines)-maxBody)))
							break
						}
						if strings.TrimSpace(bl) != "" {
							out = append(out, "    "+sanitizeTUI(bl))
						}
					}
				}
			}

		default: // JUNK SHOP (shop_id=2)
			out = append(out, st.c("2", "  Actions: [d] Remove selected listing  [X] Clear all Used/Junk Shop listings"))
			avail := maxRows - len(out)
			if len(d.JunkShop) == 0 {
				out = append(out, "  Used/Junk Shop pool is currently empty (player-sold Arm Units appear here).")
			} else {
				s, e := windowRange(st.sel, len(d.JunkShop), avail)
				for i := s; i < e; i++ {
					jl := d.JunkShop[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					cname := nonEmptyStr(jl.CustomName, "(stock)")
					creator := nonEmptyStr(jl.CreatorName, "-")
					out = append(out, fmt.Sprintf("%s#%-4d pid=%-4d %-18s %d/%d T%d  by=%-12s %7d Au  %s",
						prefix, jl.LineupID, jl.PartsID, truncatePlain(cname, 18),
						jl.CurGrow, jl.MaxGrow, jl.GrowType, truncatePlain(creator, 12), jl.Price, fmtAgeUnix(jl.ListedUnix)))
				}
			}
		}

	case 3: // TEAMS, PILOTS & CONQUEST
		subLabels := []string{
			fmt.Sprintf("TEAMS (%d)", len(st.worldDet.Teams)),
			fmt.Sprintf("PILOTS (%d)", len(st.worldDet.Pilots)),
			fmt.Sprintf("TERRITORIES (%d)", len(st.allBlocks())),
		}
		var hint string
		switch st.subView {
		case 0:
			hint = "[d] Delete Team  [R] Reset Map"
		case 1:
			hint = "[e/$] Set Au  [t] Send Notice  [K] Kick Session"
		default:
			hint = "[A] Assign Block  [R] Reset Map"
		}
		out = append(out, fmt.Sprintf("%s  [s] %s  |  %s",
			st.c("1;36", "CONQUEST & PILOTS"), st.c("1;33", subLabels[st.subView]), hint))
		if !st.worldSynced && st.worldErr != "" {
			out = append(out, st.c("1;31", "  World telemetry unreachable: "+sanitizeTUI(st.worldErr)))
			return out
		}
		if !st.worldOn {
			out = append(out, "  World Mode is disabled.")
			return out
		}
		if st.worldErr != "" {
			out = append(out, st.c("1;33", "  STALE WORLD FEED (last refresh failed): "+sanitizeTUI(st.worldErr)))
		}
		if st.worldDet.Status.PersistDegraded || (st.health.World != nil && st.health.World.PersistDegraded) {
			out = append(out, st.c("1;37;41", " PERSIST DEGRADED ")+" "+st.c("1;31", "World state.json save failed — changes may not persist!"))
		}
		avail := maxRows - len(out)
		switch st.subView {
		case 0: // TEAMS
			if len(st.worldDet.Teams) == 0 {
				out = append(out, "  No teams registered yet.")
			} else {
				s, e := windowRange(st.sel, len(st.worldDet.Teams), avail)
				for i := s; i < e; i++ {
					tm := st.worldDet.Teams[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					emb := ""
					if tm.HasEmblem {
						emb = " [EMB]"
					}
					out = append(out, fmt.Sprintf("%s#%-4d %-20s [%-6s] mem=%-2d blk=%-2d wins=%-3d%s",
						prefix, tm.ID, truncatePlain(tm.Name, 20), truncatePlain(tm.Tag, 6), len(tm.Members), tm.Blocks, tm.Wins, emb))
				}
			}
		case 1: // WORLD PILOTS
			if len(st.worldDet.Pilots) == 0 {
				out = append(out, "  No World Mode pilots registered yet.")
			} else {
				s, e := windowRange(st.sel, len(st.worldDet.Pilots), avail)
				for i := s; i < e; i++ {
					p := st.worldDet.Pilots[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					stateBadge := st.c("2", "off")
					if p.Online {
						stateBadge = st.c("1;32", "ON ")
					}
					tlabel := "-"
					if p.TeamID != 0 {
						tlabel = fmt.Sprintf("#%d %s", p.TeamID, p.TeamName)
					}
					out = append(out, fmt.Sprintf("%s#%-3d %s %-14s %-14s %9d Au  pts=%d(%dg) k=%d n=%d",
						prefix, p.ID, stateBadge, truncatePlain(p.OnlineID, 14), truncatePlain(tlabel, 14),
						p.Money, p.PartsCount, p.GrownParts, p.KeyItemsCount, p.NoticesCount))
				}
			}
		default: // TERRITORIES
			blocks := st.allBlocks()
			s, e := windowRange(st.sel, len(blocks), avail)
			for i := s; i < e; i++ {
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
			out = append(out, "  RPCN DB unavailable: "+sanitizeTUI(st.health.RPCN.Error))
			return out
		}
		out = append(out, fmt.Sprintf("  Total: %d  |  Verified: %d  |  Banned: %d  |  Filter: %q  |  Showing: %d",
			st.health.RPCN.Users, st.health.RPCN.Verified, st.health.RPCN.Banned, sanitizeTUI(st.rpcnQuery), len(st.rpcnUsers)))
		avail := maxRows - len(out)
		if len(st.rpcnUsers) == 0 {
			out = append(out, "  No matching RPCN accounts.")
		} else {
			s, e := windowRange(st.sel, len(st.rpcnUsers), avail)
			for i := s; i < e; i++ {
				u := st.rpcnUsers[i]
				prefix := "  "
				if i == st.sel {
					prefix = st.c("1;38;5;208", "> ")
				}
				out = append(out, fmt.Sprintf("%s%-18s verified=%-5v banned=%v", prefix, sanitizeTUI(u.Username), u.Verified, u.Banned))
			}
		}

	case 5: // BACKUPS & LOGS
		subLabels := []string{
			fmt.Sprintf("BACKUPS (%d)", len(st.backups)),
			fmt.Sprintf("EVENT LOG (%d)", len(st.logs)),
		}
		var hint string
		if st.subView == 0 {
			hint = "[c] World JSON  [C] Full .tar.gz  [v] Verify .tar.gz"
		} else {
			hint = fmt.Sprintf("[f] Filter (%s)", nonEmptyStr(st.logFilter, "ALL"))
		}
		out = append(out, fmt.Sprintf("%s  [s] %s  |  %s",
			st.c("1;36", "BACKUPS & EVENT LOG"), st.c("1;33", subLabels[st.subView]), hint))
		if st.subView == 0 {
			if sn := st.health.Snapshots; sn != nil {
				sched := "on-demand only"
				if sn.Scheduled {
					sched = fmt.Sprintf("every %s, next %s", time.Duration(sn.IntervalSec)*time.Second, fmtUntilUnix(sn.NextRunUnix))
				}
				out = append(out, fmt.Sprintf("  Full snapshots: %s  |  last good %s  |  rpcn_db=%v  keys=%v",
					sched, fmtAgeUnix(sn.LastSuccessUnix), sn.RPCNDB, sn.Keys))
				if sn.LastError != "" {
					out = append(out, st.c("1;31", "  SNAPSHOT FAILED: "+sanitizeTUI(sn.LastError)))
				} else if len(sn.LastWarnings) > 0 {
					out = append(out, st.c("1;33", "  SNAPSHOT INCOMPLETE: "+sanitizeTUI(sn.LastWarnings[0])))
				}
			}
			avail := maxRows - len(out)
			if len(st.backups) == 0 {
				out = append(out, "  No backups on disk yet. Press [c] (World JSON) or [C] (Full Snapshot).")
			} else {
				s, e := windowRange(st.sel, len(st.backups), avail)
				for i := s; i < e; i++ {
					bk := st.backups[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					kind := "WORLD "
					if strings.HasSuffix(bk.Name, ".tar.gz") {
						kind = "SNAP  "
					}
					out = append(out, fmt.Sprintf("%s%s %-36s %9d B  %s", prefix, kind, truncatePlain(bk.Name, 36), bk.SizeBytes, fmtAgeUnix(bk.ModifiedSec)))
				}
			}
		} else {
			avail := maxRows - len(out)
			if len(st.logs) == 0 {
				out = append(out, "  No events recorded for this filter.")
			} else {
				s, e := windowRange(st.sel, len(st.logs), avail)
				for i := s; i < e; i++ {
					ev := st.logs[i]
					prefix := "  "
					if i == st.sel {
						prefix = st.c("1;38;5;208", "> ")
					}
					ts := time.Unix(ev.TimeUnix, 0).UTC().Format("15:04:05")
					out = append(out, fmt.Sprintf("%s%s [%-6s] %-5s %s", prefix, ts, strings.ToUpper(sanitizeTUI(ev.Service)), strings.ToUpper(sanitizeTUI(ev.Level)), sanitizeTUI(ev.Message)))
				}
			}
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

// sanitizeTUI strips ANSI/OSC escape sequences and C0/C1 control characters
// from untrusted pilot/team/room/log strings before writing them to the TTY.
func sanitizeTUI(s string) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == 0x1b {
			i++
			if i < len(s) {
				switch s[i] {
				case '[': // CSI: ESC [ ... final byte 0x40..0x7E
					i++
					for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
						i++
					}
					if i < len(s) {
						i++
					}
				case ']': // OSC: ESC ] ... BEL or ST (ESC \)
					i++
					for i < len(s) {
						if s[i] == 0x07 {
							i++
							break
						}
						if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
							i += 2
							break
						}
						i++
					}
				default:
					i++
				}
			}
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if sz <= 0 {
			break
		}
		i += sz
		if r == '\t' || r == '\r' || r == '\n' {
			out.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

func truncatePlain(s string, maxRunes int) string {
	s = sanitizeTUI(s)
	if maxRunes <= 0 {
		return ""
	}
	rs := []rune(s)
	if len(rs) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(rs[:maxRunes])
	}
	return string(rs[:maxRunes-3]) + "..."
}

func truncateANSI(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	var out strings.Builder
	vis := 0
	inEsc := false
	sawColor := false
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == 0x1b {
			inEsc = true
			sawColor = true
			out.WriteByte(ch)
			i++
			continue
		}
		if inEsc {
			out.WriteByte(ch)
			if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') {
				inEsc = false
			}
			i++
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if sz <= 0 {
			break
		}
		if vis >= maxCols {
			if sawColor {
				out.WriteString("\x1b[0m")
			}
			break
		}
		out.WriteRune(r)
		vis++
		i += sz
	}
	return out.String()
}
