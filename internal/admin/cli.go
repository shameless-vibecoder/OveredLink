// SPDX-License-Identifier: MIT
package admin

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/backup"
	"github.com/shameless-vibecoder/OveredLink/internal/psnr"
	"github.com/shameless-vibecoder/OveredLink/internal/world"
)

// Stable machine exit codes for scripted administration.
const (
	ExitOK            = 0
	ExitError         = 1
	ExitUsage         = 2
	ExitNotFound      = 3
	ExitConfirmNeeded = 4
)

// CLIError carries an explicit process exit code.
type CLIError struct {
	Code int
	Msg  string
}

func (e *CLIError) Error() string { return e.Msg }

type cliOpts struct {
	socket  string
	addr    string
	tokFile string
	dataDir string
	asJSON  bool
	quiet   bool
	dryRun  bool
	yes     bool
	noColor bool
	noTUI   bool
	stdout  io.Writer
	stderr  io.Writer
}

// RunCLI executes `overedlink admin [flags] [command ...]` and returns a stable exit code.
func RunCLI(args []string) int {
	return RunCLIWithIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func RunCLIWithIO(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	err := runCLIInternal(args, stdin, stdout, stderr)
	if err == nil {
		return ExitOK
	}
	var ce *CLIError
	if errors.As(err, &ce) {
		if ce.Msg != "" {
			fmt.Fprintln(stderr, "overedlink admin:", ce.Msg)
		}
		return ce.Code
	}
	var ae *APIError
	if errors.As(err, &ae) {
		fmt.Fprintln(stderr, "overedlink admin:", ae.Msg)
		if ae.Status == 404 {
			return ExitNotFound
		}
		return ExitError
	}
	fmt.Fprintln(stderr, "overedlink admin:", err)
	return ExitError
}

func runCLIInternal(args []string, stdin *os.File, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := cliOpts{stdout: stdout, stderr: stderr}
	fs.StringVar(&opts.socket, "socket", "", "Admin Unix socket path (auto-discovered if omitted)")
	fs.StringVar(&opts.addr, "addr", "", "Admin loopback TCP address (e.g. 127.0.0.1:36102)")
	fs.StringVar(&opts.tokFile, "token-file", "", "Admin bearer token file path (for --addr)")
	fs.StringVar(&opts.dataDir, "data-dir", "", "Server data directory (for auto-discovering admin.sock / admin.token)")
	fs.BoolVar(&opts.asJSON, "json", false, "Output stable machine-readable JSON")
	fs.BoolVar(&opts.quiet, "quiet", false, "Suppress non-essential output")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "Preview destructive actions without applying them")
	fs.BoolVar(&opts.yes, "yes", false, "Confirm destructive actions non-interactively")
	fs.BoolVar(&opts.noColor, "no-color", os.Getenv("NO_COLOR") != "", "Disable ANSI colors")
	fs.BoolVar(&opts.noTUI, "no-tui", false, "Disable interactive TUI and print status instead")

	// Allow flags before OR after positional subcommand arguments for operator ergonomics.
	reordered := reorderFlagsFirst(args)
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printAdminUsage(stderr)
			return nil
		}
		return &CLIError{Code: ExitUsage, Msg: err.Error()}
	}
	rest := fs.Args()
	if len(rest) > 0 && (rest[0] == "help" || rest[0] == "-h" || rest[0] == "--help") {
		printAdminUsage(stdout)
		return nil
	}

	// Archive verification is a pure file check: it must work without a running server
	// (for example on the machine a snapshot is being restored to).
	if len(rest) >= 2 && (rest[0] == "backup" || rest[0] == "backups") && rest[1] == "verify" {
		return cmdBackupVerify(rest[2:], opts)
	}

	cli, err := NewClient(opts.socket, opts.addr, opts.tokFile, opts.dataDir)
	if err != nil {
		return &CLIError{Code: ExitError, Msg: err.Error()}
	}

	if len(rest) == 0 {
		outFile, ok := stdout.(*os.File)
		if !opts.noTUI && !opts.asJSON && ok && isTerminalFile(stdin) && isTerminalFile(outFile) {
			return RunTUI(cli, stdin, outFile, opts.noColor)
		}
		// Non-interactive pipe or --no-tui/--json -> cleanly print live status.
		return cmdStatus(cli, opts)
	}

	switch strings.ToLower(rest[0]) {
	case "tui":
		outFile, ok := stdout.(*os.File)
		if !ok || !isTerminalFile(stdin) || !isTerminalFile(outFile) {
			return &CLIError{Code: ExitUsage, Msg: "TUI requires an interactive terminal (use `overedlink admin status` in scripts)"}
		}
		return RunTUI(cli, stdin, outFile, opts.noColor)
	case "status", "health":
		return cmdStatus(cli, opts)
	case "rooms":
		return cmdRooms(cli, rest[1:], opts)
	case "pilots":
		return cmdPilots(cli, rest[1:], opts)
	case "world":
		return cmdWorld(cli, rest[1:], opts)
	case "backup", "backups":
		return cmdBackup(cli, rest[1:], opts)
	case "rpcn":
		return cmdRPCN(cli, rest[1:], opts)
	case "motd", "announce", "announcement":
		return cmdMotd(cli, rest[1:], opts)
	case "logs":
		return cmdLogs(cli, rest[1:], opts)
	default:
		printAdminUsage(stderr)
		return &CLIError{Code: ExitUsage, Msg: fmt.Sprintf("unknown admin command %q", rest[0])}
	}
}

func reorderFlagsFirst(args []string) []string {
	valueFlags := map[string]bool{
		"--socket": true, "-socket": true,
		"--addr": true, "-addr": true,
		"--token-file": true, "-token-file": true,
		"--data-dir": true, "-data-dir": true,
	}
	boolFlags := map[string]bool{
		"--json": true, "-json": true,
		"--quiet": true, "-quiet": true,
		"--dry-run": true, "-dry-run": true,
		"--yes": true, "-yes": true,
		"--no-color": true, "-no-color": true,
		"--no-tui": true, "-no-tui": true,
		"-h": true, "--help": true,
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if valueFlags[a] {
			flags = append(flags, a)
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else if strings.HasPrefix(a, "-") && strings.Contains(a, "=") {
			k := a[:strings.IndexByte(a, '=')]
			if valueFlags[k] || boolFlags[k] {
				flags = append(flags, a)
			} else {
				pos = append(pos, a)
			}
		} else if boolFlags[a] {
			flags = append(flags, a)
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func printAdminUsage(w io.Writer) {
	fmt.Fprintln(w, `OveredLink Server Administration (Interactive TUI + Scriptable CLI)

Usage:
  overedlink admin [flags]                         Launch interactive TUI (or print status on pipes)
  overedlink admin status                          Show live server health overview
  overedlink admin rooms list|close <id>           Manage Independent relay lobbies
  overedlink admin pilots list|kick|ban|unban|bans Manage relay pilots & bans
  overedlink admin world status                    Show World Mode details & catalog status
  overedlink admin world season advance [--reset-territories] [--expected-season <N>] | set-days <1..365> | auto-reset <on|off>
  overedlink admin world boss list | set <auto|all|3000..3004|1..5> | weekend <on|off> | publish <on|off>
  overedlink admin world pilots list | set-money <pilot|id> <au> | kick <pilot|id>
  overedlink admin world notices codes | send <all|pilot|id> <code:1000..2004>
  overedlink admin world welcome                   Preview live in-game @Welcome (RPC 1093) pages
  overedlink admin world junk list | delete <lineup_id> | clear
  overedlink admin world teams list | delete <team_id>
  overedlink admin world territories list | set <block_id> <team_id> | reset
  overedlink admin backup list | create [dest.json]   List backups / write a World state JSON now
  overedlink admin backup full                     Write a full verified snapshot archive now
  overedlink admin backup status                   Show the snapshot schedule and last result
  overedlink admin backup verify <file.tar.gz>     Check a snapshot archive (no server needed)
  overedlink admin rpcn stats | list [query] | ban <user> | unban <user> | delete <user>
  overedlink admin motd [show] | set [--level info|event|warn|maint] [--title ...] [--ttl 24h] [--url https://...] <msg> | clear
  overedlink admin logs [limit] [service]

Global Flags:
  --socket <path>     Admin Unix socket (auto-discovers admin.sock if omitted)
  --addr <host:port>  Admin loopback HTTP address (requires --token-file)
  --data-dir <dir>    Data directory for auto-discovery
  --json              Emit machine-readable JSON
  --dry-run           Preview destructive actions without modifying state
  --yes               Confirm destructive actions in scripts (exit 4 if omitted)
  --quiet             Minimal output
  --no-color          Disable ANSI styling (also respects NO_COLOR)
  --no-tui            Never launch interactive TUI

Exit codes: 0=ok, 1=error, 2=usage, 3=not found, 4=confirmation required`)
}

func emitResult(opts cliOpts, raw []byte, human func()) error {
	if opts.asJSON {
		_, err := fmt.Fprintln(opts.stdout, strings.TrimSpace(string(raw)))
		return err
	}
	if !opts.quiet && human != nil {
		human()
	}
	return nil
}

func emitDryRun(opts cliOpts, desc string) {
	if opts.asJSON {
		b, _ := json.Marshal(map[string]any{"dry_run": true, "action": desc})
		fmt.Fprintln(opts.stdout, string(b))
		return
	}
	fmt.Fprintf(opts.stdout, "[dry-run] Would %s.\n", desc)
}

func confirmDestructive(opts cliOpts, desc string) error {
	if opts.dryRun {
		if opts.asJSON {
			b, _ := json.Marshal(map[string]any{"dry_run": true, "action": desc})
			fmt.Fprintln(opts.stdout, string(b))
		} else {
			fmt.Fprintf(opts.stdout, "[DRY-RUN] Would execute: %s\n", desc)
		}
		return &CLIError{Code: ExitOK}
	}
	if !opts.yes {
		return &CLIError{
			Code: ExitConfirmNeeded,
			Msg:  fmt.Sprintf("destructive action (%s) requires --yes (or pass --dry-run to preview)", desc),
		}
	}
	return nil
}

func cmdStatus(cli *Client, opts cliOpts) error {
	var h HealthResponse
	raw, err := cli.DoJSON("GET", "/admin/v1/health", nil, &h)
	if err != nil {
		return err
	}
	return emitResult(opts, raw, func() {
		fmt.Fprintf(opts.stdout, "OVEREDLINK ADMIN // %s\n", cli.Target())
		if h.Relay != nil {
			fmt.Fprintf(opts.stdout, "  INDEPENDENT Relay : %s (%d online, %d rooms, %d sorties, up %s)\n",
				boolLabel(h.Relay.Listening, "ONLINE", "DISABLED"),
				h.Relay.OnlinePilots, h.Relay.OpenRooms, h.Relay.ActiveMatches, fmtDurationSec(h.Relay.UptimeSec))
			rpcnState := "STANDALONE"
			if h.Relay.RPCNConfigured {
				rpcnState = boolLabel(h.Relay.RPCNOnline, fmt.Sprintf("ONLINE (%d pilots)", h.Relay.RPCNPilots), "UNREACHABLE")
			}
			fmt.Fprintf(opts.stdout, "  OVERED RPCN       : %s\n", rpcnState)
		}
		if h.World != nil && h.World.Enabled {
			claimed, total := 0, 0
			if h.World.Conquest != nil {
				claimed, total = h.World.Conquest.ClaimedBlocks, h.World.Conquest.TotalBlocks
			}
			fmt.Fprintf(opts.stdout, "  ACVSV World Mode  : ONLINE (%d live / %d reg pilots, %d teams, %s, %d/%d blocks)\n",
				h.World.OnlinePilots, h.World.RegisteredPilots, h.World.Teams, h.World.Season.Name, claimed, total)
		} else {
			fmt.Fprintf(opts.stdout, "  ACVSV World Mode  : DISABLED\n")
		}
		if h.Disk.Available {
			fmt.Fprintf(opts.stdout, "  Storage & Backups : %d MB free (%d%% used) | %d backups (last: %s)\n",
				h.Disk.FreeMB, h.Disk.UsedPct, h.BackupCount, fmtAgeUnix(h.LastBackupUnix))
		}
		if h.RPCN.Configured {
			fmt.Fprintf(opts.stdout, "  RPCN Database     : %d accounts (%d verified, %d banned)\n",
				h.RPCN.Users, h.RPCN.Verified, h.RPCN.Banned)
		}
		if h.Announcement != nil {
			label := h.Announcement.Message
			if h.Announcement.Title != "" {
				label = h.Announcement.Title + " — " + label
			}
			exp := "no expiry"
			if h.Announcement.ExpiresUnix > 0 {
				exp = "expires " + time.Unix(h.Announcement.ExpiresUnix, 0).UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(opts.stdout, "  MOTD Banner       : [%s] %s (%s)\n",
				strings.ToUpper(h.Announcement.Level), label, exp)
		}
	})
}

func cmdRooms(cli *Client, args []string, opts cliOpts) error {
	if len(args) == 0 || args[0] == "list" {
		var resp struct {
			Rooms []psnr.AdminRoomView `json:"rooms"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/rooms", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if len(resp.Rooms) == 0 {
				fmt.Fprintln(opts.stdout, "No open Independent relay rooms.")
				return
			}
			for _, r := range resp.Rooms {
				state := "LOBBY"
				if r.InMatch {
					state = "SORTIE"
				}
				fmt.Fprintf(opts.stdout, "#%-4d %-6s [%d/%d] owner=%-16s members=%s\n",
					r.ID, state, len(r.Members), r.MaxPlayers, r.Owner, strings.Join(r.Members, ","))
			}
		})
	}
	if args[0] == "close" && len(args) >= 2 {
		id, err := strconv.ParseUint(args[1], 10, 64)
		if err != nil || id == 0 {
			return &CLIError{Code: ExitUsage, Msg: "provide a valid numeric room ID"}
		}
		if err := confirmDestructive(opts, fmt.Sprintf("close room #%d", id)); err != nil {
			if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
				return nil
			}
			return err
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/rooms/close", map[string]any{"id": id}, nil)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Closed room #%d.\n", id) })
	}
	return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin rooms list | close <id>"}
}

func cmdPilots(cli *Client, args []string, opts cliOpts) error {
	if len(args) == 0 || args[0] == "list" {
		var resp struct {
			Pilots []psnr.AdminPilotView `json:"pilots"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/pilots", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if len(resp.Pilots) == 0 {
				fmt.Fprintln(opts.stdout, "No pilots connected to Independent relay.")
				return
			}
			for _, p := range resp.Pilots {
				fmt.Fprintf(opts.stdout, "id=%-5d %-16s region=%-16s rooms=%v\n", p.ID, p.Name, p.Region, p.Rooms)
			}
		})
	}
	switch args[0] {
	case "kick":
		if len(args) < 2 {
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin pilots kick <callsign>"}
		}
		if err := confirmDestructive(opts, fmt.Sprintf("kick relay pilot %q", args[1])); err != nil {
			if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
				return nil
			}
			return err
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/pilots/kick", map[string]any{"name": args[1]}, nil)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Kicked pilot %q.\n", args[1]) })
	case "ban":
		if len(args) < 2 {
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin pilots ban <callsign>"}
		}
		if err := confirmDestructive(opts, fmt.Sprintf("ban relay callsign %q", args[1])); err != nil {
			if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
				return nil
			}
			return err
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/bans/add", map[string]any{"name": args[1]}, nil)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Banned callsign %q on relay.\n", args[1]) })
	case "unban":
		if len(args) < 2 {
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin pilots unban <callsign>"}
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/bans/remove", map[string]any{"name": args[1]}, nil)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Unbanned callsign %q.\n", args[1]) })
	case "bans":
		var resp struct {
			Bans []psnr.AdminBanEntry `json:"bans"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/bans", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if len(resp.Bans) == 0 {
				fmt.Fprintln(opts.stdout, "No banned callsigns on Independent relay.")
				return
			}
			for _, b := range resp.Bans {
				fmt.Fprintf(opts.stdout, "%-16s banned %s\n", b.Callsign, time.Unix(b.BannedUnix, 0).UTC().Format(time.RFC3339))
			}
		})
	default:
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin pilots list|kick|ban|unban|bans"}
	}
}

func cmdWorld(cli *Client, args []string, opts cliOpts) error {
	if len(args) == 0 || args[0] == "status" {
		var resp struct {
			Enabled bool                   `json:"enabled"`
			Detail  world.AdminWorldDetail `json:"detail"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/world", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if !resp.Enabled {
				fmt.Fprintln(opts.stdout, "World Mode is disabled on this server.")
				return
			}
			d := resp.Detail
			fmt.Fprintf(opts.stdout, "World Epoch : %s (Gate %s, Game %s)\n", d.Status.WorldEpoch, d.GateAddr, d.GameAddr)
			fmt.Fprintf(opts.stdout, "Season      : %s (%d days, resets %s, auto_reset=%v)\n",
				d.Status.Season.Name, d.SeasonDays, time.Unix(d.Status.Season.EndUnix, 0).UTC().Format("2006-01-02 15:04Z"), d.AutoResetTerritories)
			if fp := d.Status.Flashpoint; fp != nil {
				if fp.FinaleActive {
					fmt.Fprintf(opts.stdout, "Flashpoint  : SEASON FINALE (all 8 sectors open until %s)\n",
						time.Unix(fp.EndUnix, 0).UTC().Format("2006-01-02 15:04Z"))
				} else if fp.AreaID != 0 {
					fmt.Fprintf(opts.stdout, "Flashpoint  : Wk %d/%d — %s %s (until %s)\n",
						fp.Week, fp.TotalWeeks, fp.Code, fp.Name, time.Unix(fp.EndUnix, 0).UTC().Format("2006-01-02 15:04Z"))
				}
			}
			fmt.Fprintf(opts.stdout, "Population  : %d online / %d registered pilots, %d teams, %d mercenaries, %d sessions\n",
				d.Status.OnlinePilots, d.Status.RegisteredPilots, d.Status.Teams, d.Status.ActiveMercenaries, d.Status.ActiveSessions)
			fmt.Fprintf(opts.stdout, "Conquest    : %d / %d territory blocks claimed (%d contested)\n",
				d.Conquest.ClaimedBlocks, d.Conquest.TotalBlocks, d.Conquest.Contested)
			fmt.Fprintf(opts.stdout, "Bosses      : mode=%s override=%s rotate=%dh weekend_surge=%v publish_rpc1131=%v\n",
				nonEmptyStr(d.Status.BossScheduleMode, "weekly"), nonEmptyStr(d.BossOverride.Mode, "auto"),
				d.BossRotateHours, d.AllBossWeekend, d.PublishBosses)
			fmt.Fprintf(opts.stdout, "Shop Catalog: loaded=%v parts=%d (+%d OW) keys=%d exp=%d meta=%d clears=%d subquests=%d npc_mercs=%d cannons=%d\n",
				d.Catalog.Loaded, d.Catalog.Parts, d.Catalog.RewardParts, d.Catalog.KeyItems, d.Catalog.ExpansionTiers,
				d.Catalog.MetaAchievements, d.Catalog.MissionClears, d.Catalog.SubQuests, d.Catalog.NPCMercs, d.Catalog.DefenseCannons)
			fmt.Fprintf(opts.stdout, "Junk & News : %d Used/Junk Shop listing(s), %d active @Welcome page(s)\n",
				len(d.JunkShop), len(d.WelcomePages))
		})
	}
	switch args[0] {
	case "season":
		if len(args) < 2 {
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world season advance [--reset-territories] [--expected-season <N>] | set-days <N> | auto-reset <on|off>"}
		}
		if args[1] == "advance" {
			resetTerr := false
			var expectedSeason uint32
			for i := 2; i < len(args); i++ {
				a := args[i]
				if a == "--reset-territories" || a == "--reset-territories=true" || a == "--reset-territories=1" {
					resetTerr = true
				} else if a == "--expected-season" && i+1 < len(args) {
					i++
					n, err := strconv.ParseUint(args[i], 10, 32)
					if err != nil || n == 0 {
						return &CLIError{Code: ExitUsage, Msg: "--expected-season must be a positive integer"}
					}
					expectedSeason = uint32(n)
				} else if strings.HasPrefix(a, "--expected-season=") {
					v := strings.TrimPrefix(a, "--expected-season=")
					n, err := strconv.ParseUint(v, 10, 32)
					if err != nil || n == 0 {
						return &CLIError{Code: ExitUsage, Msg: "--expected-season must be a positive integer"}
					}
					expectedSeason = uint32(n)
				} else {
					return &CLIError{Code: ExitUsage, Msg: fmt.Sprintf("unknown season advance flag %q", a)}
				}
			}
			desc := fmt.Sprintf("advance season (reset_territories=%v)", resetTerr)
			if expectedSeason > 0 {
				desc = fmt.Sprintf("advance season from #%d (reset_territories=%v)", expectedSeason, resetTerr)
			}
			if err := confirmDestructive(opts, desc); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
			var out struct {
				Season      world.SeasonState `json:"season"`
				Backup      string            `json:"backup"`
				BackupError string            `json:"backup_error"`
			}
			payload := map[string]any{"reset_territories": resetTerr}
			if expectedSeason > 0 {
				payload["expected_season"] = expectedSeason
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/season/advance", payload, &out)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				if out.Backup != "" {
					fmt.Fprintf(opts.stdout, "Advanced to %s (pre-change backup: %s)\n", out.Season.Name, out.Backup)
				} else if out.BackupError != "" {
					fmt.Fprintf(opts.stdout, "Advanced to %s (WARNING: pre-change backup failed: %s)\n", out.Season.Name, out.BackupError)
				} else {
					fmt.Fprintf(opts.stdout, "Advanced to %s\n", out.Season.Name)
				}
			})
		}
		if args[1] == "set-days" && len(args) >= 3 {
			days, err := strconv.Atoi(args[2])
			if err != nil || days < 1 || days > 365 {
				return &CLIError{Code: ExitUsage, Msg: "days must be 1..365"}
			}
			if opts.dryRun {
				emitDryRun(opts, fmt.Sprintf("set season duration to %d days", days))
				return nil
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/season/days", map[string]any{"days": days}, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Season duration set to %d days.\n", days) })
		}
		if args[1] == "auto-reset" && len(args) >= 3 && (args[2] == "on" || args[2] == "off") {
			val := args[2] == "on"
			if opts.dryRun {
				emitDryRun(opts, fmt.Sprintf("set season auto-reset territories = %v", val))
				return nil
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/boss/flags", map[string]any{"auto_reset_territories": val}, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Set season auto-reset territories = %v.\n", val) })
		}
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world season advance [--reset-territories] [--expected-season <N>] | set-days <N> | auto-reset <on|off>"}
	case "boss", "bosses":
		if len(args) < 2 || args[1] == "list" {
			var resp struct {
				Enabled bool                   `json:"enabled"`
				Detail  world.AdminWorldDetail `json:"detail"`
			}
			raw, err := cli.DoJSON("GET", "/admin/v1/world", nil, &resp)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				fmt.Fprintf(opts.stdout, "Boss Mode: %s (override=%s, rotate=%dh) | Weekend All-Bosses: %v | Publish RPC 1131: %v\n",
					nonEmptyStr(resp.Detail.Status.BossScheduleMode, "weekly"), nonEmptyStr(resp.Detail.BossOverride.Mode, "auto"),
					resp.Detail.BossRotateHours, resp.Detail.AllBossWeekend, resp.Detail.PublishBosses)
				for _, b := range resp.Detail.Status.ActiveBosses {
					loc := ""
					if b.AreaName != "" {
						loc = " (" + b.AreaName + ")"
					}
					fmt.Fprintf(opts.stdout, "  ACTIVE  #%d %-14s%-22s until %s\n", b.ID, b.Name, loc, time.Unix(b.EndUnix, 0).UTC().Format("2006-01-02 15:04Z"))
				}
				for _, b := range resp.Detail.Status.UpcomingBosses {
					loc := ""
					if b.AreaName != "" {
						loc = " (" + b.AreaName + ")"
					}
					fmt.Fprintf(opts.stdout, "  NEXT    #%d %-14s%-22s starts %s\n", b.ID, b.Name, loc, time.Unix(b.StartUnix, 0).UTC().Format("2006-01-02 15:04Z"))
				}
			})
		}
		switch args[1] {
		case "set":
			if len(args) < 3 {
				return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world boss set <auto|all|3000..3004|1..5>"}
			}
			mode := strings.ToLower(args[2])
			var bossID uint32
			if mode != "auto" && mode != "all" {
				n, err := strconv.ParseUint(mode, 10, 32)
				if err != nil || n == 0 {
					return &CLIError{Code: ExitUsage, Msg: "expected auto, all, or boss ID (3000..3004 or slot 1..5)"}
				}
				mode = "single"
				bossID = uint32(n)
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/boss/override", map[string]any{"mode": mode, "boss_id": bossID}, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "World Boss override set to %s (id=%d).\n", mode, bossID) })
		case "weekend", "publish":
			if len(args) < 3 || (args[2] != "on" && args[2] != "off") {
				return &CLIError{Code: ExitUsage, Msg: fmt.Sprintf("usage: overedlink admin world boss %s <on|off>", args[1])}
			}
			val := args[2] == "on"
			payload := map[string]any{}
			if args[1] == "weekend" {
				payload["all_boss_weekend"] = val
			} else {
				payload["publish_bosses"] = val
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/boss/flags", payload, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Set boss %s = %v.\n", args[1], val) })
		default:
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world boss list | set <auto|all|3000..3004|1..5> | weekend <on|off> | publish <on|off>"}
		}
	case "teams":
		if len(args) < 2 || args[1] == "list" {
			var resp struct {
				Enabled bool                   `json:"enabled"`
				Detail  world.AdminWorldDetail `json:"detail"`
			}
			raw, err := cli.DoJSON("GET", "/admin/v1/world", nil, &resp)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				if len(resp.Detail.Teams) == 0 {
					fmt.Fprintln(opts.stdout, "No World Mode teams registered.")
					return
				}
				for _, tm := range resp.Detail.Teams {
					fmt.Fprintf(opts.stdout, "#%-4d %-20s [%-6s] members=%-2d blocks=%-2d wins=%d\n",
						tm.ID, tm.Name, tm.Tag, len(tm.Members), tm.Blocks, tm.Wins)
				}
			})
		}
		if args[1] == "delete" && len(args) >= 3 {
			id, err := strconv.ParseUint(args[2], 10, 32)
			if err != nil || id == 0 {
				return &CLIError{Code: ExitUsage, Msg: "provide a valid numeric team ID"}
			}
			if err := confirmDestructive(opts, fmt.Sprintf("delete team #%d and release its territories", id)); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/teams/delete", map[string]any{"id": id}, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Deleted team #%d.\n", id) })
		}
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world teams list | delete <team_id>"}
	case "territories":
		if len(args) < 2 || args[1] == "list" {
			var resp struct {
				Enabled bool                   `json:"enabled"`
				Detail  world.AdminWorldDetail `json:"detail"`
			}
			raw, err := cli.DoJSON("GET", "/admin/v1/world", nil, &resp)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				for _, a := range resp.Detail.Conquest.Areas {
					fmt.Fprintf(opts.stdout, "[%s] %-16s (%d/%d claimed)\n", a.Code, a.Name, a.ClaimedBlocks, a.TotalBlocks)
					for _, b := range a.Blocks {
						owner := "NPC"
						if b.OwnerTeamID != 0 {
							owner = fmt.Sprintf("#%d %s", b.OwnerTeamID, b.OwnerTeamName)
						}
						st := ""
						if b.Contested {
							st = " [CONTESTED]"
						}
						fmt.Fprintf(opts.stdout, "  block=%-3d %-22s owner=%-22s hp=%4d%s\n", b.ID, b.Name, owner, b.Durability, st)
					}
				}
			})
		}
		if args[1] == "set" && len(args) >= 4 {
			bid, err1 := strconv.ParseUint(args[2], 10, 32)
			tid, err2 := strconv.ParseUint(args[3], 10, 32)
			if err1 != nil || err2 != nil || bid == 0 {
				return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world territories set <block_id> <team_id|0>"}
			}
			if opts.dryRun {
				emitDryRun(opts, fmt.Sprintf("assign territory block #%d -> team #%d", bid, tid))
				return nil
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/territories/set", map[string]any{"block_id": bid, "team_id": tid}, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Assigned territory block #%d -> team #%d.\n", bid, tid) })
		}
		if args[1] == "reset" {
			if err := confirmDestructive(opts, "reset ALL Conquest territories to NPC control"); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/territories/reset", map[string]any{}, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintln(opts.stdout, "Reset all Conquest territories to NPC control.") })
		}
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world territories list | set <block_id> <team_id> | reset"}
	case "pilots":
		if len(args) < 2 || args[1] == "list" {
			var resp struct {
				Enabled bool                   `json:"enabled"`
				Detail  world.AdminWorldDetail `json:"detail"`
			}
			raw, err := cli.DoJSON("GET", "/admin/v1/world", nil, &resp)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				if len(resp.Detail.Pilots) == 0 {
					fmt.Fprintln(opts.stdout, "No World Mode pilots registered.")
					return
				}
				for _, p := range resp.Detail.Pilots {
					team := "-"
					if p.TeamID != 0 {
						team = fmt.Sprintf("#%d %s", p.TeamID, p.TeamName)
					}
					fmt.Fprintf(opts.stdout, "#%-4d %-3s %-16s team=%-18s %9d Au  parts=%d(%d grown) keys=%d cap=%d notices=%d\n",
						p.ID, boolLabel(p.Online, "ON", "off"), p.OnlineID, team, p.Money,
						p.PartsCount, p.GrownParts, p.KeyItemsCount, p.InventoryCap, p.NoticesCount)
				}
			})
		}
		switch args[1] {
		case "set-money", "money":
			if len(args) < 4 {
				return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world pilots set-money <pilot|id> <amount>"}
			}
			amt, err := strconv.ParseUint(args[3], 10, 64)
			if err != nil {
				return &CLIError{Code: ExitUsage, Msg: "amount must be a non-negative integer (0..999999999)"}
			}
			if err := confirmDestructive(opts, fmt.Sprintf("set World pilot %q balance to %d Au", args[2], amt)); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
			var out struct {
				Pilot world.AdminPilotInfo `json:"pilot"`
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/pilots/money", map[string]any{"pilot": args[2], "money": amt}, &out)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				fmt.Fprintf(opts.stdout, "Set World pilot %s (#%d) balance -> %d Au.\n", out.Pilot.OnlineID, out.Pilot.ID, out.Pilot.Money)
			})
		case "kick":
			if len(args) < 3 {
				return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world pilots kick <pilot|id>"}
			}
			if err := confirmDestructive(opts, fmt.Sprintf("kick active World session(s) for pilot %q", args[2])); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
			var out struct {
				Kicked int `json:"kicked"`
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/pilots/kick", map[string]any{"pilot": args[2]}, &out)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				fmt.Fprintf(opts.stdout, "Dropped %d active World session(s) for %q.\n", out.Kicked, args[2])
			})
		default:
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world pilots list | set-money <pilot|id> <au> | kick <pilot|id>"}
		}
	case "notices", "notice":
		if len(args) < 2 || args[1] == "codes" || args[1] == "list" {
			codes := world.RetailNoticeCodes()
			raw, _ := json.Marshal(map[string]any{"codes": codes})
			return emitResult(opts, raw, func() {
				fmt.Fprintln(opts.stdout, "Retail ACV Team News / @SystemMsg Notice Codes (RPC 1064):")
				for _, c := range codes {
					fmt.Fprintf(opts.stdout, "  %-5d %s\n", c.Code, c.Description)
				}
			})
		}
		if args[1] == "send" && len(args) >= 4 {
			target := strings.TrimSpace(args[2])
			code, err := strconv.ParseUint(args[3], 10, 32)
			if err != nil || code == 0 {
				return &CLIError{Code: ExitUsage, Msg: "provide a valid numeric retail notice code (run `overedlink admin world notices codes`)"}
			}
			if strings.EqualFold(target, "all") {
				if err := confirmDestructive(opts, fmt.Sprintf("broadcast Team News notice #%d to ALL registered World pilots", code)); err != nil {
					if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
						return nil
					}
					return err
				}
			} else if opts.dryRun {
				emitDryRun(opts, fmt.Sprintf("send Team News notice #%d to %q", code, target))
				return nil
			}
			var out struct {
				Delivered int `json:"delivered"`
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/notices/send", map[string]any{"pilot": target, "type": uint32(code)}, &out)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				fmt.Fprintf(opts.stdout, "Queued Team News notice #%d -> %s (%d pilot(s)).\n", code, target, out.Delivered)
			})
		}
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world notices codes | send <all|pilot|id> <code:1000..2004>"}
	case "welcome":
		var resp struct {
			Enabled bool                   `json:"enabled"`
			Detail  world.AdminWorldDetail `json:"detail"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/world", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if !resp.Enabled {
				fmt.Fprintln(opts.stdout, "World Mode is disabled on this server.")
				return
			}
			fmt.Fprintf(opts.stdout, "Active in-game @Welcome carousel (RPC 1093): %d page(s)\n", len(resp.Detail.WelcomePages))
			for i, pg := range resp.Detail.WelcomePages {
				img := ""
				if pg.ImageID > 0 {
					img = fmt.Sprintf(" [PNG #%d]", pg.ImageID)
				}
				fmt.Fprintf(opts.stdout, "\n--- Page %d: %s%s ---\n%s\n", i+1, pg.Title, img, pg.Body)
			}
		})
	case "junk", "junkshop":
		if len(args) < 2 || args[1] == "list" {
			var resp struct {
				Enabled bool                   `json:"enabled"`
				Detail  world.AdminWorldDetail `json:"detail"`
			}
			raw, err := cli.DoJSON("GET", "/admin/v1/world", nil, &resp)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() {
				if len(resp.Detail.JunkShop) == 0 {
					fmt.Fprintln(opts.stdout, "Used/Junk Shop pool is currently empty.")
					return
				}
				for _, jl := range resp.Detail.JunkShop {
					fmt.Fprintf(opts.stdout, "#%-4d pid=%-4d name=%-20q grow=%d/%d (T%d) creator=%-14s price=%7d Au  %s\n",
						jl.LineupID, jl.PartsID, nonEmptyStr(jl.CustomName, "(stock)"),
						jl.CurGrow, jl.MaxGrow, jl.GrowType, nonEmptyStr(jl.CreatorName, "-"),
						jl.Price, fmtAgeUnix(jl.ListedUnix))
				}
			})
		}
		switch args[1] {
		case "delete", "rm", "remove":
			if len(args) < 3 {
				return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world junk delete <lineup_id>"}
			}
			id, err := strconv.ParseUint(args[2], 10, 32)
			if err != nil || id == 0 {
				return &CLIError{Code: ExitUsage, Msg: "provide a valid numeric lineup ID"}
			}
			if err := confirmDestructive(opts, fmt.Sprintf("remove Used/Junk Shop listing #%d", id)); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/junk/delete", map[string]any{"lineup_id": uint32(id)}, nil)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Removed Used/Junk Shop listing #%d.\n", id) })
		case "clear":
			if err := confirmDestructive(opts, "clear ALL Used/Junk Shop listings"); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
			var out struct {
				Removed int `json:"removed"`
			}
			raw, err := cli.DoJSON("POST", "/admin/v1/world/junk/clear", map[string]any{}, &out)
			if err != nil {
				return err
			}
			return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Cleared Used/Junk Shop (%d listing(s) removed).\n", out.Removed) })
		default:
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world junk list | delete <lineup_id> | clear"}
		}
	default:
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin world status|season|boss|pilots|notices|welcome|junk|teams|territories"}
	}
}

func cmdBackup(cli *Client, args []string, opts cliOpts) error {
	if len(args) == 0 || args[0] == "list" {
		var resp struct {
			Backups []BackupEntry `json:"backups"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/backups", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if len(resp.Backups) == 0 {
				fmt.Fprintln(opts.stdout, "No backups created yet. Run `overedlink admin backup create`.")
				return
			}
			for _, b := range resp.Backups {
				fmt.Fprintf(opts.stdout, "%-32s %8d B  %s\n", b.Name, b.SizeBytes, time.Unix(b.ModifiedSec, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
			}
		})
	}
	if args[0] == "create" {
		dest := ""
		if len(args) >= 2 {
			dest = args[1]
		}
		var out struct {
			Path string `json:"path"`
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/backup", map[string]any{"dest": dest}, &out)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "Created backup: %s\n", out.Path) })
	}
	if args[0] == "full" || args[0] == "snapshot" {
		var out struct {
			Snapshot backup.Result `json:"snapshot"`
		}
		raw, err := cli.WithTimeout(snapshotCallTimeout).DoJSON("POST", "/admin/v1/backup/full", map[string]any{}, &out)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			r := out.Snapshot
			fmt.Fprintf(opts.stdout, "Created snapshot: %s (%d files, %d bytes, world=%v rpcn_db=%v keys=%v)\n",
				r.Path, r.Files, r.SizeBytes, r.World, r.RPCNDB, r.Keys)
			for _, w := range r.Warnings {
				fmt.Fprintf(opts.stdout, "WARNING: %s\n", w)
			}
			if len(r.Pruned) > 0 {
				fmt.Fprintf(opts.stdout, "Pruned %d old snapshot(s).\n", len(r.Pruned))
			}
		})
	}
	if args[0] == "status" {
		var resp struct {
			Snapshots *backup.Status `json:"snapshots"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/backups", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			st := resp.Snapshots
			if st == nil {
				fmt.Fprintln(opts.stdout, "Full snapshots are not available on this server.")
				return
			}
			if st.Scheduled {
				fmt.Fprintf(opts.stdout, "Schedule:   every %s, keep %d recent + %d weekly\n",
					time.Duration(st.IntervalSec)*time.Second, st.KeepRecent, st.KeepWeekly)
			} else {
				fmt.Fprintln(opts.stdout, "Schedule:   OFF (-backup-interval 0); on-demand only")
			}
			fmt.Fprintf(opts.stdout, "Directory:  %s\n", st.Dir)
			fmt.Fprintf(opts.stdout, "Contents:   world + relay data, rpcn_db=%v, keys=%v\n", st.RPCNDB, st.Keys)
			fmt.Fprintf(opts.stdout, "On disk:    %d snapshot(s), %d bytes\n", st.Count, st.TotalBytes)
			if st.LastSuccessUnix > 0 {
				fmt.Fprintf(opts.stdout, "Last good:  %s (%s)\n", st.LastName, time.Unix(st.LastSuccessUnix, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
			} else {
				fmt.Fprintln(opts.stdout, "Last good:  none yet")
			}
			for _, w := range st.LastWarnings {
				fmt.Fprintf(opts.stdout, "WARNING:    %s\n", w)
			}
			if st.LastError != "" {
				fmt.Fprintf(opts.stdout, "LAST ERROR: %s (%s)\n", st.LastError, time.Unix(st.LastErrorUnix, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
			}
			if st.NextRunUnix > 0 {
				fmt.Fprintf(opts.stdout, "Next run:   %s\n", time.Unix(st.NextRunUnix, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
			}
		})
	}
	return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin backup list | create [dest.json] | full | status | verify <file.tar.gz>"}
}

// snapshotCallTimeout bounds `admin backup full`: compression plus an online sqlite
// backup of a large database can take minutes.
const snapshotCallTimeout = 10 * time.Minute

// cmdBackupVerify checks one or more snapshot archives locally against their manifests.
func cmdBackupVerify(args []string, opts cliOpts) error {
	if len(args) == 0 {
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin backup verify <file.tar.gz>..."}
	}
	type verdict struct {
		Path     string           `json:"path"`
		OK       bool             `json:"ok"`
		Error    string           `json:"error,omitempty"`
		Manifest *backup.Manifest `json:"manifest,omitempty"`
	}
	var results []verdict
	failed := 0
	for _, p := range args {
		man, err := backup.Verify(p)
		v := verdict{Path: p, OK: err == nil, Manifest: man}
		if err != nil {
			v.Error = err.Error()
			failed++
		}
		results = append(results, v)
	}
	if opts.asJSON {
		b, _ := json.Marshal(map[string]any{"ok": failed == 0, "results": results})
		fmt.Fprintln(opts.stdout, string(b))
	} else {
		for _, v := range results {
			if !v.OK {
				fmt.Fprintf(opts.stdout, "FAILED  %s: %s\n", v.Path, v.Error)
				continue
			}
			if !opts.quiet {
				m := v.Manifest
				fmt.Fprintf(opts.stdout, "OK      %s: %d files, created %s, world=%v rpcn_db=%v keys=%v\n",
					v.Path, len(m.Files), m.Created, m.World, m.RPCNDB, m.Keys)
				for _, w := range m.Warnings {
					fmt.Fprintf(opts.stdout, "        WARNING (recorded at backup time): %s\n", w)
				}
			}
		}
	}
	if failed > 0 {
		return &CLIError{Code: ExitError}
	}
	return nil
}

func cmdRPCN(cli *Client, args []string, opts cliOpts) error {
	if len(args) == 0 || args[0] == "stats" {
		var st RPCNStats
		raw, err := cli.DoJSON("GET", "/admin/v1/rpcn/stats", nil, &st)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if !st.Configured {
				fmt.Fprintln(opts.stdout, "RPCN DB not configured on server (pass -rpcn-db /var/lib/rpcn/db/rpcn.db to overedlink serve).")
				return
			}
			if !st.Available {
				fmt.Fprintf(opts.stdout, "RPCN DB error (%s): %s\n", st.DBPath, st.Error)
				return
			}
			fmt.Fprintf(opts.stdout, "RPCN DB (%s): %d accounts (%d verified, %d banned)\n", st.DBPath, st.Users, st.Verified, st.Banned)
		})
	}
	switch args[0] {
	case "list", "search":
		q := ""
		if len(args) >= 2 {
			q = args[1]
		}
		var resp struct {
			Users []RPCNUserView `json:"users"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/rpcn/users?q="+url.QueryEscape(q), nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if len(resp.Users) == 0 {
				fmt.Fprintln(opts.stdout, "No matching RPCN accounts.")
				return
			}
			for _, u := range resp.Users {
				fmt.Fprintf(opts.stdout, "%-16s verified=%-5v banned=%v\n", u.Username, u.Verified, u.Banned)
			}
		})
	case "ban", "unban", "delete":
		if len(args) < 2 {
			return &CLIError{Code: ExitUsage, Msg: fmt.Sprintf("usage: overedlink admin rpcn %s <callsign>", args[0])}
		}
		if args[0] == "ban" || args[0] == "delete" {
			if err := confirmDestructive(opts, fmt.Sprintf("%s RPCN account %q", args[0], args[1])); err != nil {
				if ce, ok := err.(*CLIError); ok && ce.Code == ExitOK {
					return nil
				}
				return err
			}
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/rpcn/"+args[0], map[string]any{"username": args[1]}, nil)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() { fmt.Fprintf(opts.stdout, "RPCN %s applied to %q.\n", args[0], args[1]) })
	default:
		return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin rpcn stats | list [query] | ban|unban|delete <user>"}
	}
}

func cmdLogs(cli *Client, args []string, opts cliOpts) error {
	lim := 50
	svc := ""
	if len(args) >= 1 {
		if n, err := strconv.Atoi(args[0]); err == nil && n > 0 {
			lim = n
		} else {
			svc = args[0]
		}
	}
	if len(args) >= 2 && svc == "" {
		svc = args[1]
	}
	var resp struct {
		Entries []psnr.AdminLogEntry `json:"entries"`
	}
	raw, err := cli.DoJSON("GET", fmt.Sprintf("/admin/v1/logs?limit=%d&service=%s", lim, url.QueryEscape(svc)), nil, &resp)
	if err != nil {
		return err
	}
	return emitResult(opts, raw, func() {
		if len(resp.Entries) == 0 {
			fmt.Fprintln(opts.stdout, "No events recorded yet.")
			return
		}
		for _, e := range resp.Entries {
			ts := time.Unix(e.TimeUnix, 0).UTC().Format("15:04:05")
			fmt.Fprintf(opts.stdout, "%s [%-5s] %-5s %s\n", ts, strings.ToUpper(e.Service), strings.ToUpper(e.Level), e.Message)
		}
	})
}

func cmdMotd(cli *Client, args []string, opts cliOpts) error {
	if len(args) == 0 || args[0] == "show" || args[0] == "get" || args[0] == "status" {
		var resp struct {
			OK           bool               `json:"ok"`
			Active       bool               `json:"active"`
			Announcement *psnr.Announcement `json:"announcement"`
		}
		raw, err := cli.DoJSON("GET", "/admin/v1/motd", nil, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			if resp.Announcement == nil {
				fmt.Fprintln(opts.stdout, "No server MOTD banner set.")
				return
			}
			a := resp.Announcement
			state := "ACTIVE"
			if !resp.Active {
				state = "EXPIRED"
			}
			fmt.Fprintf(opts.stdout, "MOTD [%s] (%s, id=%s)\n", strings.ToUpper(a.Level), state, a.ID)
			if a.Title != "" {
				fmt.Fprintf(opts.stdout, "  Title  : %s\n", a.Title)
			}
			fmt.Fprintf(opts.stdout, "  Message: %s\n", a.Message)
			if a.URL != "" {
				fmt.Fprintf(opts.stdout, "  URL    : %s\n", a.URL)
			}
			if a.ExpiresUnix > 0 {
				fmt.Fprintf(opts.stdout, "  Expires: %s\n", time.Unix(a.ExpiresUnix, 0).UTC().Format(time.RFC3339))
			} else {
				fmt.Fprintln(opts.stdout, "  Expires: never")
			}
		})
	}

	sub := strings.ToLower(args[0])
	switch sub {
	case "set":
		fs := flag.NewFlagSet("motd set", flag.ContinueOnError)
		fs.SetOutput(opts.stderr)
		level := fs.String("level", "info", "Banner severity: info, event, warn, or maint")
		title := fs.String("title", "", "Optional short title (<=64 chars)")
		link := fs.String("url", "", "Optional http(s) link URL")
		ttlStr := fs.String("ttl", "", "Optional duration until expiry (e.g. 6h, 48h, 7d)")
		expiresStr := fs.String("expires", "", "Optional UTC expiry timestamp (RFC3339 or unix seconds)")
		if err := fs.Parse(args[1:]); err != nil {
			return &CLIError{Code: ExitUsage, Msg: err.Error()}
		}
		msg := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if msg == "" {
			return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin motd set [--level info|event|warn|maint] [--title ...] [--ttl 24h] [--url https://...] <message>"}
		}
		var ttlSec, expUnix int64
		if strings.TrimSpace(*ttlStr) != "" && strings.TrimSpace(*expiresStr) != "" {
			return &CLIError{Code: ExitUsage, Msg: "specify either --ttl or --expires, not both"}
		}
		if s := strings.TrimSpace(*ttlStr); s != "" {
			d, err := parseOperatorDuration(s)
			if err != nil || d <= 0 {
				return &CLIError{Code: ExitUsage, Msg: fmt.Sprintf("invalid --ttl %q (use e.g. 2h, 48h, 7d)", s)}
			}
			ttlSec = int64(d.Seconds())
		}
		if s := strings.TrimSpace(*expiresStr); s != "" {
			if u, err := strconv.ParseInt(s, 10, 64); err == nil && u > 0 {
				expUnix = u
			} else if t, err := time.Parse(time.RFC3339, s); err == nil {
				expUnix = t.UTC().Unix()
			} else {
				return &CLIError{Code: ExitUsage, Msg: fmt.Sprintf("invalid --expires %q (use RFC3339 or unix seconds)", s)}
			}
		}
		if opts.dryRun {
			emitDryRun(opts, fmt.Sprintf("set MOTD [%s]: %s", strings.ToUpper(*level), msg))
			return nil
		}
		var resp struct {
			OK           bool              `json:"ok"`
			Active       bool              `json:"active"`
			Announcement psnr.Announcement `json:"announcement"`
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/motd", map[string]any{
			"level":        *level,
			"title":        *title,
			"message":      msg,
			"url":          *link,
			"ttl_sec":      ttlSec,
			"expires_unix": expUnix,
		}, &resp)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() {
			a := resp.Announcement
			head := a.Message
			if a.Title != "" {
				head = a.Title + " — " + head
			}
			fmt.Fprintf(opts.stdout, "Published MOTD [%s] (id=%s): %s\n", strings.ToUpper(a.Level), a.ID, head)
		})

	case "clear", "delete", "off":
		if opts.dryRun {
			emitDryRun(opts, "clear server MOTD banner")
			return nil
		}
		raw, err := cli.DoJSON("POST", "/admin/v1/motd/clear", map[string]any{}, nil)
		if err != nil {
			return err
		}
		return emitResult(opts, raw, func() { fmt.Fprintln(opts.stdout, "Cleared server MOTD banner.") })
	}
	return &CLIError{Code: ExitUsage, Msg: "usage: overedlink admin motd [show] | set [--level info|event|warn|maint] [--title ...] [--ttl 24h] [--url https://...] <message> | clear"}
}

func parseOperatorDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n <= 0 {
			return 0, errors.New("bad day duration")
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func boolLabel(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}

func nonEmptyStr(s, fb string) string {
	if strings.TrimSpace(s) == "" {
		return fb
	}
	return s
}

func fmtDurationSec(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	if d > 0 {
		return fmt.Sprintf("%dd %dh", d, h)
	}
	if h > 0 {
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm %ds", m, sec%60)
}

func fmtAgeUnix(u int64) string {
	if u <= 0 {
		return "never"
	}
	age := time.Now().UTC().Unix() - u
	if age < 0 {
		age = 0
	}
	if age < 60 {
		return fmt.Sprintf("%ds ago", age)
	}
	if age < 3600 {
		return fmt.Sprintf("%dm ago", age/60)
	}
	if age < 86400 {
		return fmt.Sprintf("%dh ago", age/3600)
	}
	return fmt.Sprintf("%dd ago", age/86400)
}
