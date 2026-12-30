// SPDX-License-Identifier: MIT
// overedlink: Unified self-hostable server binary for OveredV / Armored Core.
//
// Subcommands:
//
//	overedlink [serve]      Run Independent Relay + Web UI/API + optional ACVSV World Server in one process
//	overedlink relay        Alias of serve with World Server disabled
//	overedlink world        Run standalone ACVSV World Server (TCP Gate + UDP Game)
//	overedlink admin        Interactive TUI (or scriptable CLI fallback) to administer the running server
//	overedlink mail-bridge  Run localhost ESMTP-to-Resend bridge for self-hosted RPCN
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/admin"
	"github.com/shameless-vibecoder/OveredLink/internal/backup"
	"github.com/shameless-vibecoder/OveredLink/internal/mailbridge"
	"github.com/shameless-vibecoder/OveredLink/internal/psnr"
	"github.com/shameless-vibecoder/OveredLink/internal/world"
	"github.com/shameless-vibecoder/OveredLink/internal/world/acvd"
	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(admin.RunCLI(os.Args[2:]))
	}
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "overedlink:", err)
		os.Exit(1)
	}
}

func dispatch(args []string) error {
	if len(args) == 0 {
		return runServe(nil, false)
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:], false)
	case "relay":
		return runServe(args[1:], true)
	case "world":
		return runWorldOnly(args[1:])
	case "mail-bridge":
		return mailbridge.RunFromEnv()
	case "-h", "--help", "help":
		printUsage()
		return nil
	default:
		if len(args[0]) > 0 && args[0][0] == '-' {
			return runServe(args, false)
		}
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `OveredLink — Unified Armored Core Multiplayer & World Server

Usage:
  overedlink [serve] [flags]      Run Independent Relay + Web Portal + optional World Server
  overedlink relay [flags]        Run Independent Relay + Web Portal only
  overedlink world [flags]        Run standalone ACVSV World Server
  overedlink admin [flags] [cmd]  Interactive admin TUI (or scriptable CLI fallback)
  overedlink mail-bridge          Run localhost ESMTP-to-Resend bridge (env-configured)

Run "overedlink serve -h", "overedlink world -h", or "overedlink admin --help" for full reference.`)
}

// worldLogBridge mirrors world.Server log lines to stderr and forwards them into
// the live admin/relay event log ring once the sink is attached.
type worldLogBridge struct {
	dst  io.Writer
	mu   sync.Mutex
	sink func(service, level, msg string)
	pend []string
}

func newWorldLogBridge(dst io.Writer) *worldLogBridge {
	return &worldLogBridge{dst: dst}
}

func (w *worldLogBridge) SetSink(fn func(service, level, msg string)) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.sink = fn
	buffered := w.pend
	w.pend = nil
	w.mu.Unlock()
	if fn != nil {
		for _, line := range buffered {
			fn("world", classifyWorldLogLevel(line), line)
		}
	}
}

func (w *worldLogBridge) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	raw := strings.TrimSpace(string(p))
	if raw == "" {
		return n, err
	}
	// Never forward verbose raw protobuf dumps (-world-verbose) into the admin event
	// ring, as they may contain team passwords or pilot credentials.
	firstLine := raw
	if nl := strings.IndexByte(raw, '\n'); nl >= 0 {
		firstLine = raw[:nl]
	}
	if strings.HasPrefix(stripWorldLogPrefix(strings.TrimSpace(firstLine)), "RPC ") && strings.Contains(raw, "\n") {
		return n, err
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		line = stripWorldLogPrefix(line)
		if len(line) > 300 {
			line = line[:297] + "..."
		}
		w.mu.Lock()
		fn := w.sink
		if fn == nil {
			if len(w.pend) < 64 {
				w.pend = append(w.pend, line)
			}
		}
		w.mu.Unlock()
		if fn != nil {
			fn("world", classifyWorldLogLevel(line), line)
		}
	}
	return n, err
}

func stripWorldLogPrefix(line string) string {
	// Strip standard log prefix ("world: YYYY/MM/DD HH:MM:SS ") so TUI timestamps don't duplicate.
	if idx := strings.Index(line, "world: "); idx == 0 {
		rest := strings.TrimPrefix(line, "world: ")
		if len(rest) > 20 && rest[4] == '/' && rest[7] == '/' && rest[10] == ' ' && rest[13] == ':' && rest[16] == ':' && rest[19] == ' ' {
			return strings.TrimSpace(rest[20:])
		}
		return rest
	}
	return line
}

func classifyWorldLogLevel(msg string) string {
	low := strings.ToLower(msg)
	if strings.Contains(low, "degraded") || strings.Contains(low, "failed") || strings.Contains(low, "error") {
		return "error"
	}
	if strings.Contains(low, "warn") || strings.Contains(low, "defer") || strings.Contains(low, "reject") || strings.Contains(low, "conflict") {
		return "warn"
	}
	return "info"
}

func runServe(args []string, relayOnlySubcmd bool) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfg := psnr.DefaultConfig()
	cfg.Name = "OveredLink"
	if rawUDP := strings.TrimSpace(os.Getenv("OVEREDLINK_UDP_PER_SECOND")); rawUDP != "" {
		if n, err := strconv.Atoi(rawUDP); err == nil && n > 0 {
			cfg.UDPPacketsPerSecond = n
		}
	}

	addr := fs.String("listen", ":36100", "Independent PSNR TCP/UDP listen address (empty disables relay)")
	httpAddr := fs.String("http", "127.0.0.1:36101", "Web UI & API HTTP listen address (empty disables)")
	cert := fs.String("tls-cert", "", "optional PEM certificate for PSNR control TLS")
	key := fs.String("tls-key", "", "optional PEM private key for PSNR control TLS")
	fs.StringVar(&cfg.Name, "server-name", "OveredLink", "public server name")
	fs.BoolVar(&cfg.RelayOnly, "relay-only", true, "publish IP-private synthetic relay endpoints")
	unranked := fs.Bool("unranked", true, "disable PSNR ranked leaderboards (alias of -independent)")
	independent := fs.Bool("independent", true, "Independent (no-account) relay mode (disables PSNR scores)")
	fs.StringVar(&cfg.DataDir, "data-dir", "data", "persistent data directory")
	fs.StringVar(&cfg.GeoIPCSV, "geoip-csv", "", "optional coarse region CSV (.csv or .csv.gz)")
	fs.StringVar(&cfg.WebDir, "web-dir", "", "override embedded web UI directory")
	fs.StringVar(&cfg.ClientReleaseAPI, "client-release-api", psnr.DefaultClientReleaseAPI, "GitHub releases/latest API URL for OveredV download button (empty or off disables upstream lookup)")
	fs.StringVar(&cfg.RPCNStatsURL, "rpcn-stats-url", "", "optional loopback RPCN stats URL")
	fs.StringVar(&cfg.RPCNPeersURL, "rpcn-peers-url", "", "optional loopback RPCN peer list URL for map")
	fs.StringVar(&cfg.RPCNPortalURL, "rpcn-portal-url", "", "optional loopback RPCN web-portal base URL for in-game coexistence (auto-derived from -rpcn-peers-url/-rpcn-stats-url)")
	fs.StringVar(&cfg.RPCNAddr, "rpcn-addr", "", "optional RPCN host:port for web Pilot Card & friends")
	fs.StringVar(&cfg.RPCNTLSName, "rpcn-tls-name", "", "optional TLS ServerName override when dialing -rpcn-addr")
	fs.StringVar(&cfg.TrustedProxyCIDRs, "trusted-proxy-cidr", "127.0.0.1/32,::1/128", "trusted reverse-proxy CIDRs")
	fs.IntVar(&cfg.MaxConnections, "max-connections", 512, "global TCP connection cap")
	fs.IntVar(&cfg.ConnectionsPerIP, "connections-per-ip", 32, "per-IP active connections and accepts/sec")
	fs.IntVar(&cfg.RequestsPerSecond, "requests-per-second", 60, "per-IP TCP/HTTP requests/sec")
	fs.IntVar(&cfg.UDPPacketsPerSecond, "udp-per-second", cfg.UDPPacketsPerSecond, "per-IP UDP packets/sec")
	matchFlag := fs.Uint("match-flag", uint(cfg.MatchFlag), "room flag mask indicating a live match")

	worldEnable := fs.Bool("world", false, "enable embedded ACVSV World Server in this process")
	worldGate := fs.String("world-gate", "127.0.0.1:50017", "ACVSV World TCP Gate listen address")
	worldGame := fs.String("world-game", "127.0.0.1:50018", "ACVSV World UDP Game listen address")
	worldAdvertise := fs.String("world-advertise", "127.0.0.1", "IPv4 address advertised in World Gate handoff")
	worldPublicHost := fs.String("world-public-host", "", "public hostname embedded in /api/world/rpcs3-patch (<= 25 chars; defaults to -rpcn-tls-name or non-loopback -world-advertise)")
	worldPublicPort := fs.Uint("world-public-port", 0, "optional public TCP port embedded in /api/world/rpcs3-patch (defaults to -world-gate port)")
	worldKeyDir := fs.String("world-key-dir", "", "RSA key directory (defaults to <data-dir>/world-keys)")
	worldSeasonDays := fs.Int("world-season-days", 60, "World Mode season duration in days (rolls over at 00:00Z)")
	worldBossHours := fs.Int("world-boss-hours", 168, "World Boss rotation interval in hours (168 = weekly Mon-Fri featured)")
	worldAllBossWeekend := fs.Bool("world-all-boss-weekend", true, "unlock all World Bosses on Sat/Sun UTC")
	worldAutoResetTerr := fs.Bool("world-auto-reset-territories", true, "automatically reset territories at 00:00Z season rollover (saves pre-reset backup)")
	worldPublishBosses := fs.Bool("world-publish-bosses", true, "send active World Boss list (IDs 3000..3004) on RPC 1131")
	worldShopCatalog := fs.String("world-shop-catalog", "", "optional path to World Mode shop_catalog.json (defaults to <data-dir>/world/shop_catalog.json if present)")
	worldTicketPubKey := fs.String("world-ticket-pubkey", "", "PEM ECDSA public key from RPCN (ticket_public.pem) to cryptographically verify World Mode tickets")
	worldTicketDigest := fs.String("world-ticket-digest", "", "RPCN ticket digest override (sha224, sha256, sha384, sha512; empty = auto from key size)")
	worldServiceID := fs.String("world-service-id", strings.Join(world.DefaultACVServiceIDs(), ","), "comma-separated PSN/RPCN service IDs allowed inside verified ACV World Mode tickets")
	ovrlServiceIDs := fs.String("ovrl-service-ids", strings.Join(world.DefaultOVRLServiceIDs(), ","), "comma-separated PSN/RPCN service IDs allowed on the shared OVRL v1 UDP relay (ACV + ACVD)")
	worldAllowUnverified := fs.Bool("world-allow-unverified-tickets", false, "DEV/LAN ONLY: allow non-loopback World Mode without a cryptographic TicketVerifier")
	worldVerbose := fs.Bool("world-verbose", false, "log World Mode RPC dumps (dev only; may include pilot IDs)")

	acvdWorldEnable := fs.Bool("acvd-world", false, "enable embedded ACVD World Server (Verdict War)")
	acvdWorldGate := fs.String("acvd-world-gate", "127.0.0.1:50011", "ACVD World TCP Login+Auth listen address")
	acvdWorldAuth := fs.String("acvd-world-auth", "", "optional separate ACVD World TCP Auth listen address (empty = multiplexed on -acvd-world-gate)")
	acvdWorldGame := fs.String("acvd-world-game", "127.0.0.1:50012", "ACVD World UDP Game listen address")
	acvdWorldAdvertise := fs.String("acvd-world-advertise", "", "IPv4 address advertised in ACVD World Gate handoff (defaults to -world-advertise)")
	acvdWorldPublicHost := fs.String("acvd-world-public-host", "", "public hostname embedded in /api/world/rpcs3-patch?title=acvd and Regulation CDN (<= 27 chars; defaults to vd.overed.link or -acvd-world-advertise)")
	acvdWorldPublicPort := fs.Uint("acvd-world-public-port", 0, "optional public TCP port embedded in ACVD /api/world/rpcs3-patch (defaults to -acvd-world-gate port)")
	acvdWorldKeyDir := fs.String("acvd-world-key-dir", "", "ACVD World RSA key directory (defaults to <data-dir>/world-acvd-keys)")
	acvdWorldRegulation := fs.String("acvd-world-regulation", "", "optional operator-provided ACVD regulation.bnd / REGU.DAT path (defaults to <data-dir>/world-acvd/regulation.bnd)")
	acvdWorldRegulationURL := fs.String("acvd-world-regulation-url", "", "optional public HTTP base URL for ACVD Regulation CDN manifest (defaults to http://<acvd-public-host>)")
	acvdWorldServiceID := fs.String("acvd-world-service-id", strings.Join(world.DefaultACVDServiceIDs(), ","), "comma-separated PSN/RPCN service IDs allowed inside verified ACVD World Mode tickets")

	ovrlAllowLegacyCookie := fs.Bool("ovrl-allow-legacy-cookie", false, "temporarily accept OVRL v1 tickets without the OVRL1 cookie domain prefix (migration only)")
	fs.BoolVar(&cfg.OVRLRequireRoomVerify, "ovrl-require-room-verify", false, "fail closed on OVRL room membership verification against loopback RPCN")

	adminDisable := fs.Bool("no-admin", false, "disable local OveredLink Admin API")
	adminSocket := fs.String("admin-socket", "", "Admin API Unix socket path (defaults to <data-dir>/admin.sock on Linux/macOS)")
	adminListen := fs.String("admin-listen", "", "optional loopback TCP Admin API address (e.g. 127.0.0.1:36102; default on Windows)")
	adminTokenFile := fs.String("admin-token-file", "", "Admin TCP bearer token file path (defaults to <data-dir>/admin.token)")
	rpcnDB := fs.String("rpcn-db", "", "optional path to self-hosted RPCN rpcn.db for admin account management and snapshots")

	backupInterval := fs.Duration("backup-interval", 24*time.Hour, "time between automatic verified snapshots of world/relay data (and -rpcn-db); 0 disables the schedule")
	backupDir := fs.String("backup-dir", "", "snapshot archive directory (defaults to <data-dir>/backups/auto)")
	backupKeep := fs.Int("backup-keep", 14, "number of most recent snapshots always kept")
	backupKeepWeekly := fs.Int("backup-keep-weekly", 8, "additionally keep the newest snapshot of this many ISO weeks")
	backupIncludeKeys := fs.Bool("backup-include-keys", false, "also archive the World Gate RSA key directory (snapshots then contain a private key)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg.Unranked = *unranked && *independent
	cfg.MatchFlag = uint32(*matchFlag)

	if (*cert == "") != (*key == "") {
		return fmt.Errorf("provide both -tls-cert and -tls-key")
	}
	if *cert != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			return fmt.Errorf("cannot load TLS certificate/key")
		}
		cfg.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	}

	keyDir := *worldKeyDir
	if keyDir == "" {
		keyDir = filepath.Join(cfg.DataDir, "world-keys")
	}
	acvdKeyDir := strings.TrimSpace(*acvdWorldKeyDir)
	if acvdKeyDir == "" {
		acvdKeyDir = filepath.Join(cfg.DataDir, "world-acvd-keys")
	}
	acvdRegPath := strings.TrimSpace(*acvdWorldRegulation)

	// Initialize shared ticket public key and OVRL v1 relay verifier independently of
	// embedded ACV World Mode so standalone relay or ACVD-only nodes still authenticate OVRL.
	var ticketPub *world.TicketPublicKey
	if *worldTicketPubKey != "" {
		var err error
		ticketPub, err = world.LoadTicketPublicKeyFile(*worldTicketPubKey)
		if err != nil {
			return fmt.Errorf("world ticket pubkey: %w", err)
		}
		allowedOVRL := parseCSVList(*ovrlServiceIDs)
		if len(allowedOVRL) == 0 {
			allowedOVRL = parseCSVList(*worldServiceID)
		}
		if len(allowedOVRL) == 0 {
			allowedOVRL = world.DefaultOVRLServiceIDs()
		}
		ovrlOpts := world.TicketVerifierOptions{
			Digest:            *worldTicketDigest,
			AllowedServiceIDs: allowedOVRL,
			MaxIssuedAge:      5 * time.Minute,
		}
		if !*ovrlAllowLegacyCookie {
			ovrlOpts.RequireCookiePrefix = []byte(world.OVRLTicketCookiePrefix)
		}
		ovrlVerifierSvc, err := world.NewRPCNTicketVerifierWithService(ticketPub, ovrlOpts)
		if err != nil {
			return fmt.Errorf("ovrl ticket verifier: %w", err)
		}
		cfg.RPCNRelayVerifierWithTitle = func(ticket, nonce []byte) (string, string, bool) {
			onlineID, svcID, ok := ovrlVerifierSvc(ticket, nonce)
			if !ok {
				return "", "", false
			}
			comID, mapped := world.ComIDForServiceID(svcID)
			if !mapped {
				return "", "", false
			}
			return onlineID, comID, true
		}
	}

	var acvdWS *acvd.Server
	var acvdWorldLog *worldLogBridge
	if *acvdWorldEnable && !relayOnlySubcmd {
		if _, _, err := net.SplitHostPort(*acvdWorldGate); err != nil {
			return fmt.Errorf("invalid -acvd-world-gate %q: %w", *acvdWorldGate, err)
		}
		if *acvdWorldAuth != "" {
			if _, _, err := net.SplitHostPort(*acvdWorldAuth); err != nil {
				return fmt.Errorf("invalid -acvd-world-auth %q: %w", *acvdWorldAuth, err)
			}
		}
		if _, _, err := net.SplitHostPort(*acvdWorldGame); err != nil {
			return fmt.Errorf("invalid -acvd-world-game %q: %w", *acvdWorldGame, err)
		}
		adv := strings.TrimSpace(*acvdWorldAdvertise)
		if adv == "" {
			adv = *worldAdvertise
		}
		if ip := net.ParseIP(adv); ip == nil || ip.To4() == nil || ip.IsUnspecified() {
			return fmt.Errorf("invalid -acvd-world-advertise %q: concrete IPv4 required", adv)
		}
		acvdPriv, err := world.LoadOrGenerateKey(acvdKeyDir)
		if err != nil {
			return fmt.Errorf("acvd world key init: %w", err)
		}
		acvdPubHost := strings.TrimSpace(*acvdWorldPublicHost)
		if acvdPubHost == "" {
			wh := strings.TrimSpace(*worldPublicHost)
			if strings.HasPrefix(strings.ToLower(wh), "v.") && len(wh) > 2 {
				acvdPubHost = "vd." + wh[2:]
			} else if strings.HasPrefix(strings.ToLower(cfg.RPCNTLSName), "v.") && len(cfg.RPCNTLSName) > 2 {
				acvdPubHost = "vd." + cfg.RPCNTLSName[2:]
			} else if adv != "" && adv != "127.0.0.1" && adv != "0.0.0.0" {
				acvdPubHost = adv
			}
		}
		if *acvdWorldPublicPort > 65535 {
			return fmt.Errorf("invalid -acvd-world-public-port %d (must be 0..65535)", *acvdWorldPublicPort)
		}
		regBaseURL := strings.TrimRight(strings.TrimSpace(*acvdWorldRegulationURL), "/")
		if regBaseURL == "" && acvdPubHost != "" {
			// Plain HTTP by default for retail PS3/RPCS3 cellHttp compatibility (contents_101.bin
			// and regulation.bnd are RSA-2048 X9.31 + AES-128-CBC + HMAC-SHA1 authenticated).
			regBaseURL = "http://" + acvdPubHost
		}
		acvdWorldLog = newWorldLogBridge(os.Stderr)
		acfg := acvd.Config{
			GateAddr:                *acvdWorldGate,
			AuthAddr:                *acvdWorldAuth,
			GameAddr:                *acvdWorldGame,
			AdvertiseIPv4:           adv,
			PrivateKey:              acvdPriv,
			DataDir:                 filepath.Join(cfg.DataDir, "world-acvd"),
			RegulationPath:          acvdRegPath,
			RegulationPublicBaseURL: regBaseURL,
			SeasonDays:              *worldSeasonDays,
			BossRotateHours:         *worldBossHours,
			AllBossesWeekend:        *worldAllBossWeekend,
			AutoResetTerritories:    *worldAutoResetTerr,
			AllowUnverifiedTickets:  *worldAllowUnverified,
			Verbose:                 *worldVerbose,
			Logger:                  log.New(acvdWorldLog, "acvd-world: ", log.LstdFlags),
		}
		if ticketPub != nil {
			allowedACVD := parseCSVList(*acvdWorldServiceID)
			if len(allowedACVD) == 0 {
				return fmt.Errorf("-acvd-world-service-id must be non-empty when -world-ticket-pubkey is set")
			}
			acvdVerifier, err := world.NewRPCNTicketVerifier(ticketPub, world.TicketVerifierOptions{
				Digest:             *worldTicketDigest,
				AllowedServiceIDs:  allowedACVD,
				RejectCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
			})
			if err != nil {
				return fmt.Errorf("acvd gate ticket verifier: %w", err)
			}
			acfg.TicketVerifierWithSession = acvdVerifier
		} else {
			fmt.Fprintln(os.Stderr, "WARNING: ACVD World Mode running WITHOUT cryptographic RPCN ticket verification (dev/LAN only)")
		}
		acvdWS, err = acvd.New(acfg)
		if err != nil {
			return fmt.Errorf("acvd world init: %w", err)
		}
		if err = acvdWS.Start(); err != nil {
			return fmt.Errorf("acvd world start: %w", err)
		}
		defer func() {
			if err := acvdWS.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "acvd world close error: %v\n", err)
			}
		}()

		acvdPubPath := filepath.Join(acvdKeyDir, "PublicKey.pem")
		if abs, err := filepath.Abs(acvdPubPath); err == nil {
			acvdPubPath = abs
		}
		fmt.Printf("OveredLink ACVD World ready: Gate %s, Game %s, advertising %s (PublicKey: %s)\n",
			acvdWS.GateAddr(), acvdWS.GameAddr(), acfg.AdvertiseIPv4, acvdPubPath)

		var acvdPubPort uint16
		if *acvdWorldPublicPort > 0 {
			acvdPubPort = uint16(*acvdWorldPublicPort)
		} else if _, pStr, err := net.SplitHostPort(acvdWS.GateAddr().String()); err == nil {
			if pNum, err := strconv.Atoi(pStr); err == nil && pNum > 0 && pNum <= 65535 {
				acvdPubPort = uint16(pNum)
			}
		}
		acvdPubPEM := acvdWS.PublicKeyPEM()
		acvdRegURL := ""
		if regBaseURL != "" {
			acvdRegURL = regBaseURL + acvd.RegulationManifestPath
		}
		if cfg.Worlds == nil {
			cfg.Worlds = make(map[string]psnr.WorldEndpointHooks)
		}
		cfg.Worlds[worldcore.TitleACVD] = psnr.WorldEndpointHooks{
			Title:         worldcore.TitleACVD,
			StatusFn:      func() any { return acvdWS.StatusSnapshot() },
			SeasonsFn:     func() any { return acvdWS.SeasonsSnapshot() },
			TerritoriesFn: func() any { return acvdWS.TerritoriesSnapshot() },
			PilotLookupFn: func(name string) any { return acvdWS.LookupPilotCard(name) },
			ResetPlayerFn: func(username string) (any, error) { return acvdWS.ResetPlayerForUpload(username) },
			RegulationDigestsFn: func() (uint32, [][20]byte) {
				if rh := acvdWS.RegulationHandler(); rh != nil {
					if snap, err := rh.Load(); err == nil && snap != nil {
						return snap.Version, append([][20]byte(nil), snap.DigestsSHA1...)
					}
				}
				return 0, nil
			},
			PubKeyPEM:  acvdPubPEM,
			PublicHost: acvdPubHost,
			GatePort:   acvdPubPort,
			PatchBuilder: func(h string, p uint16) (string, bool) {
				return acvd.BuildRPCS3WorldPatch(h, p, acvdRegURL, acvdPubPEM)
			},
			PatchFilename: "overedlink_acvd_world_patch.yml",
		}
		if acvdWS.RegulationHandler() != nil {
			cfg.RegulationHandler = acvdWS.RegulationHandler()
		}
	}

	var ws *world.Server
	var worldLog *worldLogBridge
	if *worldEnable && !relayOnlySubcmd {
		priv, err := world.LoadOrGenerateKey(keyDir)
		if err != nil {
			return fmt.Errorf("world key init: %w", err)
		}
		worldLog = newWorldLogBridge(os.Stderr)
		wcfg := world.Config{
			GateAddr:                *worldGate,
			GameAddr:                *worldGame,
			AdvertiseIPv4:           *worldAdvertise,
			PrivateKey:              priv,
			DataDir:                 filepath.Join(cfg.DataDir, "world"),
			SeasonDays:              *worldSeasonDays,
			BossRotateHours:         *worldBossHours,
			AllBossesWeekend:        *worldAllBossWeekend,
			AutoResetTerritories:    *worldAutoResetTerr,
			PublishBossMissions:     *worldPublishBosses,
			ShopCatalogPath:         *worldShopCatalog,
			MinArbitrationDuration:  15 * time.Second,
			MinNormalBattleInterval: 15 * time.Second,
			AllowUnverifiedTickets:  *worldAllowUnverified,
			Verbose:                 *worldVerbose,
			Logger:                  log.New(worldLog, "world: ", log.LstdFlags),
		}
		if ticketPub != nil {
			allowedWorld := parseCSVList(*worldServiceID)
			if len(allowedWorld) == 0 {
				return fmt.Errorf("world ticket verifier requires non-empty -world-service-id")
			}
			gateVerifier, err := world.NewRPCNTicketVerifier(ticketPub, world.TicketVerifierOptions{
				Digest:             *worldTicketDigest,
				AllowedServiceIDs:  allowedWorld,
				RejectCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
			})
			if err != nil {
				return fmt.Errorf("world gate ticket verifier: %w", err)
			}
			wcfg.TicketVerifierWithSession = gateVerifier
		} else {
			fmt.Fprintln(os.Stderr, "WARNING: World Mode running WITHOUT cryptographic RPCN ticket verification (dev/LAN only)")
		}
		ws, err = world.New(wcfg)
		if err != nil {
			return fmt.Errorf("world init: %w", err)
		}
		if err = ws.Start(); err != nil {
			return fmt.Errorf("world start: %w", err)
		}
		defer func() {
			if err := ws.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "world close error: %v\n", err)
			}
		}()

		pub := filepath.Join(keyDir, "PublicKey.pem")
		if abs, err := filepath.Abs(pub); err == nil {
			pub = abs
		}
		fmt.Printf("OveredLink World ready: Gate %s, Game %s, advertising %s (PublicKey: %s)\n",
			ws.GateAddr(), ws.GameAddr(), wcfg.AdvertiseIPv4, pub)

		cfg.WorldStatusFn = func() any { return ws.StatusSnapshot() }
		cfg.WorldSeasonsFn = func() any { return ws.SeasonsSnapshot() }
		cfg.WorldTerritoriesFn = func() any { return ws.TerritoriesSnapshot() }
		cfg.PilotLookupFn = func(name string) any { return ws.LookupPilotCard(name) }
		cfg.WorldResetPlayerFn = func(username string) (any, error) { return ws.ResetPlayerForUpload(username) }
		cfg.WorldPubKeyPEM = world.PublicKeyPEM(&priv.PublicKey)
		pubHost := strings.TrimSpace(*worldPublicHost)
		if pubHost == "" {
			if cfg.RPCNTLSName != "" && cfg.RPCNTLSName != "localhost" && cfg.RPCNTLSName != "127.0.0.1" {
				pubHost = cfg.RPCNTLSName
			} else if wcfg.AdvertiseIPv4 != "" && wcfg.AdvertiseIPv4 != "127.0.0.1" && wcfg.AdvertiseIPv4 != "0.0.0.0" {
				pubHost = wcfg.AdvertiseIPv4
			}
		}
		if *worldPublicPort < 0 || *worldPublicPort > 65535 {
			return fmt.Errorf("invalid -world-public-port %d (must be 0..65535)", *worldPublicPort)
		}
		var pubPort uint16
		if *worldPublicPort > 0 {
			pubPort = uint16(*worldPublicPort)
		} else if _, pStr, err := net.SplitHostPort(ws.GateAddr().String()); err == nil {
			if pNum, err := strconv.Atoi(pStr); err == nil && pNum > 0 && pNum <= 65535 {
				pubPort = uint16(pNum)
			}
		}
		cfg.WorldPublicHost = pubHost
		cfg.WorldGatePort = pubPort
		if cfg.Worlds == nil {
			cfg.Worlds = make(map[string]psnr.WorldEndpointHooks)
		}
		cfg.Worlds[worldcore.TitleACV] = psnr.WorldEndpointHooks{
			Title:         worldcore.TitleACV,
			StatusFn:      cfg.WorldStatusFn,
			SeasonsFn:     cfg.WorldSeasonsFn,
			TerritoriesFn: cfg.WorldTerritoriesFn,
			PilotLookupFn: cfg.PilotLookupFn,
			ResetPlayerFn: cfg.WorldResetPlayerFn,
			PubKeyPEM:     cfg.WorldPubKeyPEM,
			PublicHost:    pubHost,
			GatePort:      pubPort,
			PatchBuilder:  psnr.BuildRPCS3WorldPatch,
			PatchFilename: "overedlink_acv_world_patch.yml",
		}
		if pubHost != "" && pubPort != 0 {
			if _, ok := psnr.BuildRPCS3WorldPatch(pubHost, pubPort); !ok {
				fmt.Fprintf(os.Stderr, "WARNING: -world-public-host %q (port %d) is invalid or >25 chars; /api/world/rpcs3-patch will return 404\n", pubHost, pubPort)
			}
		}
	}

	s, err := psnr.New(cfg)
	if err != nil {
		return err
	}
	if worldLog != nil {
		worldLog.SetSink(s.RecordEvent)
	}
	if acvdWorldLog != nil {
		acvdWorldLog.SetSink(s.RecordEvent)
	}
	if acvdWS != nil {
		acvdWS.SetAnnouncementProvider(func() *acvd.AnnouncementBanner {
			ann := s.ActiveAnnouncement()
			if ann == nil {
				return nil
			}
			return &acvd.AnnouncementBanner{
				ID:          ann.ID,
				Level:       ann.Level,
				Title:       ann.Title,
				Message:     ann.Message,
				URL:         ann.URL,
				UpdatedUnix: ann.UpdatedUnix,
			}
		})
	}
	if ws != nil {
		ws.SetAnnouncementProvider(func() *world.AnnouncementBanner {
			ann := s.ActiveAnnouncement()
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
	}
	if *addr != "" {
		if err = s.Start(*addr); err != nil {
			return err
		}
		defer s.Close()
	}

	// Snapshot manager: scheduled when -backup-interval > 0, always available on demand
	// through `overedlink admin backup full`. Deferred Close runs before the World server
	// closes, so an in-flight snapshot always finishes against a live store. A server
	// run without a data directory has nothing on disk to snapshot.
	var bak *backup.Manager
	if cfg.DataDir != "" {
		bcfg := backup.Config{
			DataDir:     cfg.DataDir,
			KeyDir:      keyDir,
			Dir:         *backupDir,
			RPCNDBPath:  *rpcnDB,
			Interval:    *backupInterval,
			KeepRecent:  *backupKeep,
			KeepWeekly:  *backupKeepWeekly,
			IncludeKeys: *backupIncludeKeys,
			Log: func(level, msg string) {
				log.Printf("backup: [%s] %s", level, msg)
				s.RecordEvent("backup", level, msg)
			},
		}
		if ws != nil {
			bcfg.Quiesce = ws.QuiesceStore
		}
		acvdWorldDir := filepath.Join(cfg.DataDir, "world-acvd")
		if acvdWS != nil {
			bcfg.ExtraWorlds = append(bcfg.ExtraWorlds, backup.WorldSource{
				Title:          worldcore.TitleACVD,
				ArchivePrefix:  "world-acvd",
				Dir:            acvdWorldDir,
				KeyDir:         acvdKeyDir,
				RegulationPath: acvdRegPath,
				BlobDirs:       []string{"acdata", "emblems", "team_emblems", "unac", "missions", "land", "screenshots"},
				Quiesce: func(read func(flushErr error) error) error {
					var readErr error
					qErr := acvdWS.QuiesceStore(func() error {
						readErr = read(nil)
						return readErr
					})
					if readErr != nil {
						return readErr
					}
					return qErr
				},
			})
		} else if info, statErr := os.Stat(filepath.Join(acvdWorldDir, "state.json")); statErr == nil && info.Mode().IsRegular() {
			bcfg.ExtraWorlds = append(bcfg.ExtraWorlds, backup.WorldSource{
				Title:          worldcore.TitleACVD,
				ArchivePrefix:  "world-acvd",
				Dir:            acvdWorldDir,
				KeyDir:         acvdKeyDir,
				RegulationPath: acvdRegPath,
				BlobDirs:       []string{"acdata", "emblems", "team_emblems", "unac", "missions", "land", "screenshots"},
			})
		}
		bak, err = backup.New(bcfg)
		if err != nil {
			return err
		}
		bak.Start()
		defer bak.Close()
	}

	var admSrv *admin.Server
	if !*adminDisable {
		sockPath := *adminSocket
		tcpAddr := *adminListen
		tokFile := *adminTokenFile
		if runtime.GOOS == "windows" {
			if tcpAddr == "" {
				tcpAddr = "127.0.0.1:36102"
			}
			sockPath = ""
		} else if sockPath == "" && tcpAddr == "" {
			sockPath = filepath.Join(cfg.DataDir, "admin.sock")
		}
		if tcpAddr != "" && tokFile == "" {
			tokFile = filepath.Join(cfg.DataDir, "admin.token")
		}
		admWorlds := map[string]*world.Server{}
		if ws != nil {
			admWorlds[worldcore.TitleACV] = ws
		}
		var extraWorldStatus map[string]func() any
		if acvdWS != nil {
			extraWorldStatus = map[string]func() any{
				worldcore.TitleACVD: func() any { return acvdWS.StatusSnapshot() },
			}
		}
		admSrv, err = admin.NewServer(admin.Config{
			SocketPath:       sockPath,
			TCPAddr:          tcpAddr,
			TokenFile:        tokFile,
			DataDir:          cfg.DataDir,
			HTTPAddr:         *httpAddr,
			RPCNDBPath:       *rpcnDB,
			Relay:            s,
			World:            ws,
			Worlds:           admWorlds,
			ExtraWorldStatus: extraWorldStatus,
			Backups:          bak,
		})
		if err != nil {
			return fmt.Errorf("admin init: %w", err)
		}
		if err := admSrv.Start(); err != nil {
			return fmt.Errorf("admin start: %w", err)
		}
		if worldLog != nil {
			worldLog.SetSink(admSrv.RecordEvent)
		}
		if acvdWorldLog != nil {
			acvdWorldLog.SetSink(admSrv.RecordEvent)
		}
		defer admSrv.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	var hs *http.Server
	if *httpAddr != "" {
		hs = &http.Server{
			Addr:              *httpAddr,
			Handler:           s.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8192,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		go func() { errCh <- hs.ListenAndServe() }()
	}

	fmt.Printf("OveredLink ready (relay=%q http=%q world=%v acvd_world=%v; access logging disabled)\n", *addr, *httpAddr, ws != nil, acvdWS != nil)
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if hs != nil {
			hs.Close()
		}
		return fmt.Errorf("HTTP listener stopped: %w", err)
	}
	if hs != nil {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdown)
	}
	return nil
}

func runWorldOnly(args []string) error {
	fs := flag.NewFlagSet("world", flag.ContinueOnError)
	var cfg world.Config
	fs.StringVar(&cfg.GateAddr, "gate", "127.0.0.1:50017", "TCP Gate listen address")
	fs.StringVar(&cfg.GameAddr, "game", "127.0.0.1:50018", "UDP Game listen address")
	fs.StringVar(&cfg.AdvertiseIPv4, "advertise", "127.0.0.1", "IPv4 address advertised in Gate handoff")
	fs.StringVar(&cfg.AdvertiseIPv4, "advertise-ip", "127.0.0.1", "alias of -advertise")
	dir := fs.String("key-dir", "world-keys", "RSA key directory")
	fs.StringVar(&cfg.DataDir, "data-dir", "data/world", "persistent world state directory (empty = memory only)")
	fs.IntVar(&cfg.SeasonDays, "season-days", 60, "season duration in days (rolls over at 00:00Z)")
	fs.IntVar(&cfg.BossRotateHours, "boss-hours", 168, "World Boss rotation interval in hours (168 = weekly Mon-Fri featured)")
	fs.BoolVar(&cfg.AllBossesWeekend, "all-boss-weekend", true, "unlock all World Bosses on Sat/Sun UTC")
	fs.BoolVar(&cfg.AutoResetTerritories, "auto-reset-territories", true, "automatically reset territories at 00:00Z season rollover")
	fs.BoolVar(&cfg.PublishBossMissions, "publish-bosses", true, "send active World Boss list (IDs 3000..3004) on RPC 1131")
	fs.StringVar(&cfg.ShopCatalogPath, "shop-catalog", "", "optional path to shop_catalog.json (defaults to <data-dir>/shop_catalog.json if present)")
	ticketPubKey := fs.String("ticket-pubkey", "", "PEM ECDSA public key from RPCN (ticket_public.pem) to cryptographically verify tickets")
	ticketDigest := fs.String("ticket-digest", "", "RPCN ticket digest override (sha224, sha256, sha384, sha512; empty = auto)")
	serviceID := fs.String("service-id", strings.Join(world.DefaultACVServiceIDs(), ","), "comma-separated PSN/RPCN service IDs allowed inside verified tickets")
	fs.BoolVar(&cfg.AllowUnverifiedTickets, "allow-unverified-tickets", false, "DEV/LAN ONLY: allow non-loopback World Mode without a cryptographic TicketVerifier")
	fs.BoolVar(&cfg.Verbose, "verbose", false, "log RPC IDs and raw protobuf dumps (dev only)")
	adminDisable := fs.Bool("no-admin", false, "disable local Admin API")
	adminSocket := fs.String("admin-socket", "", "Admin API Unix socket path (defaults to <data-dir>/admin.sock on Linux/macOS)")
	adminListen := fs.String("admin-listen", "", "optional loopback TCP Admin API address (default on Windows)")
	adminTokenFile := fs.String("admin-token-file", "", "Admin TCP bearer token file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := world.LoadOrGenerateKey(*dir)
	if err != nil {
		return err
	}
	worldLog := newWorldLogBridge(os.Stderr)
	cfg.PrivateKey = key
	cfg.MinArbitrationDuration = 15 * time.Second
	cfg.MinNormalBattleInterval = 15 * time.Second
	cfg.Logger = log.New(worldLog, "world: ", log.LstdFlags)
	if *ticketPubKey != "" {
		allowedWorld := parseCSVList(*serviceID)
		if len(allowedWorld) == 0 {
			return fmt.Errorf("-service-id must be non-empty when -ticket-pubkey is set")
		}
		tpub, err := world.LoadTicketPublicKeyFile(*ticketPubKey)
		if err != nil {
			return fmt.Errorf("ticket pubkey: %w", err)
		}
		verifier, err := world.NewRPCNTicketVerifier(tpub, world.TicketVerifierOptions{
			Digest:             *ticketDigest,
			AllowedServiceIDs:  allowedWorld,
			RejectCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
		})
		if err != nil {
			return fmt.Errorf("ticket verifier: %w", err)
		}
		cfg.TicketVerifierWithSession = verifier
	} else if cfg.AllowUnverifiedTickets {
		fmt.Fprintln(os.Stderr, "WARNING: -allow-unverified-tickets enabled; do NOT expose World Mode publicly without -ticket-pubkey")
	}
	s, err := world.New(cfg)
	if err != nil {
		return err
	}
	if err = s.Start(); err != nil {
		return err
	}
	defer s.Close()

	if !*adminDisable {
		sockPath := *adminSocket
		tcpAddr := *adminListen
		tokFile := *adminTokenFile
		dataDir := cfg.DataDir
		if dataDir == "" {
			dataDir = "."
		}
		if runtime.GOOS == "windows" {
			if tcpAddr == "" {
				tcpAddr = "127.0.0.1:36102"
			}
			sockPath = ""
		} else if sockPath == "" && tcpAddr == "" {
			sockPath = filepath.Join(dataDir, "admin.sock")
		}
		if tcpAddr != "" && tokFile == "" {
			tokFile = filepath.Join(dataDir, "admin.token")
		}
		admSrv, err := admin.NewServer(admin.Config{
			SocketPath: sockPath,
			TCPAddr:    tcpAddr,
			TokenFile:  tokFile,
			DataDir:    dataDir,
			World:      s,
		})
		if err != nil {
			return fmt.Errorf("admin init: %w", err)
		}
		if err := admSrv.Start(); err != nil {
			return fmt.Errorf("admin start: %w", err)
		}
		if worldLog != nil {
			worldLog.SetSink(admSrv.RecordEvent)
		}
		defer admSrv.Close()
	}
	pub := filepath.Join(*dir, "PublicKey.pem")
	if abs, err := filepath.Abs(pub); err == nil {
		pub = abs
	}
	fmt.Printf("OveredLink World ready: Gate %s, Game %s, advertising %s\nPublic key: %s\n",
		s.GateAddr(), s.GameAddr(), cfg.AdvertiseIPv4, pub)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func parseCSVList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}
