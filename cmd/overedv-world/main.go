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
	flag.IntVar(&cfg.SeasonDays, "season-days", 30, "season duration in days")
	flag.IntVar(&cfg.BossRotateHours, "boss-hours", 48, "World Boss rotation interval in hours")
	flag.BoolVar(&cfg.AllBossesWeekend, "all-boss-weekend", true, "unlock all World Bosses on Sat/Sun UTC")
	flag.BoolVar(&cfg.PublishBossMissions, "publish-bosses", false, "send active World Boss list on RPC 1131")
	flag.BoolVar(&cfg.AllowUnverifiedTickets, "allow-unverified-tickets", false, "DEV/LAN ONLY: allow non-loopback World Mode without a cryptographic TicketVerifier")
	flag.BoolVar(&cfg.Verbose, "verbose", false, "log RPC IDs and raw protobuf field dumps (may contain client identity data)")
	flag.Parse()
	key, e := world.LoadOrGenerateKey(*dir)
	if e != nil {
		return e
	}
	cfg.PrivateKey = key
	cfg.Logger = log.New(os.Stderr, "world: ", log.LstdFlags)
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
