// SPDX-License-Identifier: MIT
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/shameless-vibecoder/OveredLink/internal/world"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	var cfg world.Config
	flag.StringVar(&cfg.GateAddr, "gate", "127.0.0.1:50017", "TCP Gate listen address (loopback by default; pass :50017 for LAN/public)")
	flag.StringVar(&cfg.GameAddr, "game", "127.0.0.1:50018", "UDP Game listen address (loopback by default; pass :50018 for LAN/public)")
	flag.StringVar(&cfg.AdvertiseIPv4, "advertise", "127.0.0.1", "IPv4 address advertised in Gate handoff")
	flag.StringVar(&cfg.AdvertiseIPv4, "advertise-ip", "127.0.0.1", "alias of -advertise")
	dir := flag.String("key-dir", "world-keys", "RSA key directory (PublicKey.pem and PrivateKey.pem)")
	flag.StringVar(&cfg.DataDir, "data-dir", "data/world", "persistent world state directory (empty = memory only)")
	flag.IntVar(&cfg.SeasonDays, "season-days", 60, "season duration in days (rolls over at 00:00Z)")
	flag.IntVar(&cfg.BossRotateHours, "boss-hours", 168, "World Boss rotation interval in hours (168 = weekly Mon-Fri featured)")
	flag.BoolVar(&cfg.AllBossesWeekend, "all-boss-weekend", true, "unlock all World Bosses on Sat/Sun UTC")
	flag.BoolVar(&cfg.AutoResetTerritories, "auto-reset-territories", true, "automatically reset territories at 00:00Z season rollover")
	flag.BoolVar(&cfg.PublishBossMissions, "publish-bosses", true, "send active World Boss list (IDs 3000..3004) on RPC 1131")
	flag.StringVar(&cfg.ShopCatalogPath, "shop-catalog", "", "optional path to shop_catalog.json (defaults to <data-dir>/shop_catalog.json if present)")
	ticketPubKey := flag.String("ticket-pubkey", "", "PEM ECDSA public key from RPCN (ticket_public.pem) to cryptographically verify tickets")
	ticketDigest := flag.String("ticket-digest", "", "RPCN ticket digest override (sha224, sha256, sha384, sha512; empty = auto)")
	serviceID := flag.String("service-id", world.DefaultACVServiceID, "expected PSN/RPCN service ID inside verified tickets")
	flag.BoolVar(&cfg.AllowUnverifiedTickets, "allow-unverified-tickets", false, "DEV/LAN ONLY: allow non-loopback World Mode without a cryptographic TicketVerifier")
	flag.BoolVar(&cfg.Verbose, "verbose", false, "log RPC IDs and raw protobuf field dumps (may contain client identity data)")
	flag.Parse()
	key, e := world.LoadOrGenerateKey(*dir)
	if e != nil {
		return e
	}
	cfg.PrivateKey = key
	cfg.MinArbitrationDuration = 15 * time.Second
	cfg.MinNormalBattleInterval = 15 * time.Second
	cfg.Logger = log.New(os.Stderr, "world: ", log.LstdFlags)
	if *ticketPubKey != "" {
		if *serviceID == "" {
			return fmt.Errorf("ticket verifier requires non-empty -service-id")
		}
		tpub, err := world.LoadTicketPublicKeyFile(*ticketPubKey)
		if err != nil {
			return fmt.Errorf("ticket pubkey: %w", err)
		}
		verifier, err := world.NewRPCNTicketVerifier(tpub, world.TicketVerifierOptions{
			Digest:             *ticketDigest,
			ExpectedServiceID:  *serviceID,
			RejectCookiePrefix: []byte(world.OVRLTicketCookiePrefix),
		})
		if err != nil {
			return fmt.Errorf("ticket verifier: %w", err)
		}
		cfg.TicketVerifierWithSession = verifier
	} else {
		fmt.Fprintln(os.Stderr, "WARNING: World Server running WITHOUT cryptographic RPCN ticket verification (dev/LAN only)")
	}
	s, e := world.New(cfg)
	if e != nil {
		return e
	}
	if e = s.Start(); e != nil {
		return e
	}
	defer s.Close()
	pub := filepath.Join(*dir, "PublicKey.pem")
	if abs, e := filepath.Abs(pub); e == nil {
		pub = abs
	}
	fmt.Printf("OveredV World ready: Gate %s, Game %s, advertising %s\n", s.GateAddr(), s.GameAddr(), cfg.AdvertiseIPv4)
	fmt.Printf("Public key: %s\n", pub)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}
