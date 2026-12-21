// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// Config configures a standalone or embedded OveredLink ACVSV World Server.
// When TicketVerifier is nil, ticket identities are parsed without signature
// verification (development/LAN mode); production servers should supply a
// cryptographic TicketVerifier bound to the deployment's RPCN server.
type Config struct {
	GateAddr, GameAddr, AdvertiseIPv4 string
	PrivateKey                        *rsa.PrivateKey
	DataDir                           string
	SeasonDays                        int
	BossRotateHours                   int
	AllBossesWeekend                  bool
	AutoResetTerritories              bool
	PublishBossMissions               bool
	BossCatalog                       []BossSpec
	ShopCatalogPath                   string
	ShopCatalog                       *ShopCatalog
	AnnouncementProvider              func() *AnnouncementBanner
	TicketVerifier                    func(ticket []byte) (onlineID string, ok bool)
	TicketVerifierWithSession         func(ticket, sessionKey []byte) (onlineID string, ok bool)
	RPCHandler                        worldcore.RPCHandler
	MinArbitrationDuration            time.Duration
	MinNormalBattleInterval           time.Duration
	AllowUnverifiedTickets            bool
	Verbose                           bool
	Logger                            *log.Logger
}

const (
	maxGateConnections       = 128
	maxGateConnsPerIP        = 8
	maxGateAcceptsPerMinIP   = 30
	maxGateRateLimitEntries  = 4096
	maxSessions              = 1024
	maxSessionsPerIP         = 32
	maxSessionsPerIdentity   = 2
	maxPlayers               = 4096
	maxTeams                 = 1024
	maxSearchTeamResults     = 128
	maxGateRecordSize        = 8192
	maxGateTicketSize        = 4096
	maxUDPDatagramSize       = 2048
	maxUDPPacketsPerSecSess  = 200
	maxBadCWCPerSecSess      = 100
	maxRPCsPerSecSession     = 120
	maxQueuedSessionRPCBytes = 2 << 20 // cap total buffered RPC payload bytes per session
	maxClientMessageSize     = 256 << 10
	maxPlayerFieldBytes      = 128
	maxACDataBytes           = 131072
	unboundSessionTTL        = 30 * time.Second
	idleSessionTTL           = 5 * time.Minute
	gateHandshakeTotalLimit  = 20 * time.Second
	gateFirstRecordLimit     = 5 * time.Second
	gateStageLimit           = 10 * time.Second
	gateRSAAcquireLimit      = 5 * time.Second
	maxPlayerMoney           = uint64(999_999_999) // ACV clamp (0x3B9AC9FF in func_001BE260 / func_00FF6AC0)
	maxMissionGrossReward    = uint64(2_000_000)   // bounds client-reported Story/Order/Boss gross payout
	maxMissionExpense        = uint64(2_000_000)   // bounds client-reported repair/ammo expenses
	defaultNormalReward      = uint64(5_000)       // fallback gross reward if BattleNormalInfo.F6 is omitted on a clear
)

type gateAcceptBucket struct {
	windowStart time.Time
	count       int
}

type session struct {
	id                 uint64
	key                []byte
	identity           string
	sourceIP           string
	conn               *FSDPConn
	peer               *net.UDPAddr
	lastSeen, lastSent time.Time
	udpWindowStart     time.Time
	udpWindowCount     int
	badCWCWindowStart  time.Time
	badCWCWindowCount  int
	rpcWindowStart     time.Time
	rpcWindowCount     int
	noncePrefix        [3]byte
	nonceCounter       uint64
	seenNonces         [4096][11]byte
	seenNonceSet       map[[11]byte]struct{}
	seenNonceCount     int
	seenNonceIdx       int
	rpcQueue           []RPC
	rpcQueueBytes      int
	rpcRunning         bool
	rpcClosing         bool
}

func (ss *session) hasClientNonce(nonce []byte) bool {
	if len(nonce) != 11 || ss.seenNonceSet == nil {
		return false
	}
	var cur [11]byte
	copy(cur[:], nonce)
	_, ok := ss.seenNonceSet[cur]
	return ok
}

func (ss *session) recordClientNonce(nonce []byte) bool {
	if len(nonce) != 11 {
		return false
	}
	if ss.seenNonceSet == nil {
		ss.seenNonceSet = make(map[[11]byte]struct{}, 64)
	}
	var cur [11]byte
	copy(cur[:], nonce)
	if _, exists := ss.seenNonceSet[cur]; exists {
		return false
	}
	if ss.seenNonceCount >= len(ss.seenNonces) {
		delete(ss.seenNonceSet, ss.seenNonces[ss.seenNonceIdx])
	}
	ss.seenNonces[ss.seenNonceIdx] = cur
	ss.seenNonceSet[cur] = struct{}{}
	ss.seenNonceIdx = (ss.seenNonceIdx + 1) % len(ss.seenNonces)
	if ss.seenNonceCount < len(ss.seenNonces) {
		ss.seenNonceCount++
	}
	return true
}

type player struct {
	info                UserInfo
	money               uint64
	moneySynced         bool
	lastMoneySyncTS     uint64
	emblem              []byte
	emblemUGC           uint64
	acData              []byte
	lastSeenUnix        int64
	items               []OwnedPart
	keyItems            []OwnedKeyItem
	garageThemeID       uint32
	garagePropsMask     uint64
	bonusInventorySlots uint32
	claimedRewards      map[string]bool
	notices             []PlayerNotice
	lastNormalSortieAt  time.Time
}
type Server struct {
	cfg                          Config
	mu                           sync.Mutex
	persistMu                    sync.Mutex
	flushMu                      sync.Mutex // serializes whole flush passes (persist loop vs snapshot quiesce)
	rolloverMu                   sync.Mutex // serializes transactional season rollover backup+advance
	stateGen                     uint64
	lastWrittenGen               uint64
	blobGen                      uint64
	territoryGen                 uint64
	quarantinedBlobs             uint64
	persistDirty                 bool
	pendingBlobs                 map[blobKey]blobWriteOp
	inflightBlobs                map[blobKey]blobWriteOp
	blobRetryCount               map[blobKey]int
	lastPersistErr               string
	lastRolloverBackupErr        string
	finalPersistErr              error
	persistWake                  chan struct{}
	persistStop                  chan struct{}
	pwFails                      map[pwFailKey]*pwFailBucket
	pwOpLimits                   map[uint32]*pwFailBucket
	mercMsgCooldown              map[mercMsgKey]time.Time
	store                        *worldStore
	worldEpoch                   string
	season                       SeasonState
	hallOfFame                   []SeasonRecord
	gate                         net.Listener
	game                         *net.UDPConn
	started, closed              bool
	connections                  map[net.Conn]string
	gateConnsByIP                map[string]int
	gateAcceptLimits             map[string]*gateAcceptBucket
	gateRSASem                   chan struct{}
	sessions                     map[uint64]*session
	sessionsByIP                 map[string]int
	players                      map[string]*player
	playersByID                  map[uint32]*player
	teams                        map[uint32]TeamInfo
	teamExtras                   map[uint32]*teamExtra
	ugcOwners                    map[uint64]uint32
	ugcMemBlobs                  map[uint64][]byte
	mercenaries                  map[uint32]*mercenaryListing
	mercProfiles                 map[uint32]*mercenaryProfile
	gameSessions                 map[uint64]*gameSession
	battleSessions               map[uint64]*battleSession
	matchingSessions             map[uint64]*matchingSession
	territories                  map[uint32]*TerritoryBlock
	landMemBlobs                 map[uint32][]byte
	arbitrations                 map[uint64]*arbitrationSession
	arbResults                   map[uint64]*arbitrationResultSlot
	normalSortieReceipts         map[normalSortieReceiptKey]*normalSortieReceipt
	gameSessionReceipts          map[gameSessionSortieKey]*normalSortieReceipt
	headlines                    []HeadlineEvent
	bossOverride                 BossOverride
	overrideAllBossesWeekend     *bool
	overridePublishBossMissions  *bool
	overrideAutoResetTerritories *bool
	overrideSeasonDays           *int
	shopCatalog                  *compiledShopCatalog
	junkPool                     []JunkListing
	nextPlayer, nextTeam         uint32
	nextUGC                      uint64
	nextHeadline                 uint64
	nextItemID                   uint64
	nextKeyItemSerial            uint64
	nextJunkLineupID             uint32
	nextNoticeID                 uint32
	ioWG                         sync.WaitGroup
	persistWG                    sync.WaitGroup
}

func New(cfg Config) (*Server, error) {
	if cfg.PrivateKey == nil || cfg.PrivateKey.N.BitLen() != 2048 {
		return nil, fmt.Errorf("RSA-2048 private key required")
	}
	if e := cfg.PrivateKey.Validate(); e != nil {
		return nil, e
	}
	cfg.PrivateKey.Precompute()
	if cfg.GateAddr == "" {
		cfg.GateAddr = "127.0.0.1:50017"
	}
	if cfg.GameAddr == "" {
		cfg.GameAddr = "127.0.0.1:50018"
	}
	if cfg.TicketVerifier == nil && cfg.TicketVerifierWithSession == nil && !cfg.AllowUnverifiedTickets &&
		(!isLoopbackListenAddr(cfg.GateAddr) || !isLoopbackListenAddr(cfg.GameAddr)) {
		return nil, fmt.Errorf("refusing to bind World Server publicly without TicketVerifier (bind loopback or set AllowUnverifiedTickets for private LAN/dev)")
	}
	if cfg.AdvertiseIPv4 == "" {
		cfg.AdvertiseIPv4 = "127.0.0.1"
	}
	if net.ParseIP(cfg.AdvertiseIPv4).To4() == nil || net.ParseIP(cfg.AdvertiseIPv4).IsUnspecified() {
		return nil, fmt.Errorf("advertise must be a concrete IPv4 address")
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	var rawCatalog *ShopCatalog
	if cfg.ShopCatalog != nil {
		rawCatalog = cfg.ShopCatalog
	} else {
		catPath := cfg.ShopCatalogPath
		explicit := catPath != ""
		if !explicit && cfg.DataDir != "" {
			catPath = filepath.Join(cfg.DataDir, "shop_catalog.json")
		}
		if catPath != "" {
			c, cerr := LoadShopCatalogFile(catPath)
			if cerr != nil {
				if explicit || !errors.Is(cerr, os.ErrNotExist) {
					return nil, fmt.Errorf("load world shop catalog %q: %w", catPath, cerr)
				}
			} else {
				rawCatalog = c
			}
		}
	}
	compiledCatalog, err := compileShopCatalog(rawCatalog)
	if err != nil {
		return nil, fmt.Errorf("invalid world shop catalog: %w", err)
	}
	if compiledCatalog.totalParts > 0 || compiledCatalog.totalKeyItems > 0 || compiledCatalog.totalRewardParts > 0 {
		cfg.Logger.Printf("shop catalog loaded: %d parts, %d reward parts, %d bullets, %d explodes, %d key items, %d expansion tiers, %d meta achievements, %d mission clears, %d subquests, %d NPC mercs, %d cannons",
			compiledCatalog.totalParts, compiledCatalog.totalRewardParts,
			len(compiledCatalog.bulletsByID), len(compiledCatalog.explodesByID),
			compiledCatalog.totalKeyItems,
			len(compiledCatalog.expTiers), len(compiledCatalog.metaByID), len(compiledCatalog.missionClearRew),
			len(compiledCatalog.subQuestRew), len(compiledCatalog.usableNPCMercs), len(compiledCatalog.availableCannons))
		if compiledCatalog.totalParts > 0 && len(compiledCatalog.bulletsByID) == 0 {
			cfg.Logger.Printf("WARNING: shop catalog has 0 bullet params (older schema); regenerate shop_catalog.json with scripts/extract_acv_shop_catalog.py so ACVItemData.F6/F7 populate weapon BulletParam/ExplodeParam")
		}
	} else if cfg.DataDir != "" {
		cfg.Logger.Printf("shop catalog not found in %s (shop will be empty until shop_catalog.json is generated)", cfg.DataDir)
	}
	st, err := openWorldStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	loaded, err := st.load()
	if err != nil {
		return nil, err
	}
	rsaSlots := runtime.NumCPU()
	if rsaSlots < 2 {
		rsaSlots = 2
	}
	srv := &Server{
		cfg:                  cfg,
		store:                st,
		shopCatalog:          compiledCatalog,
		worldEpoch:           newWorldEpoch(),
		season:               defaultSeason(time.Now().UTC(), cfg.SeasonDays),
		pendingBlobs:         make(map[blobKey]blobWriteOp),
		inflightBlobs:        make(map[blobKey]blobWriteOp),
		connections:          make(map[net.Conn]string),
		gateConnsByIP:        make(map[string]int),
		gateAcceptLimits:     make(map[string]*gateAcceptBucket),
		gateRSASem:           make(chan struct{}, rsaSlots),
		sessions:             make(map[uint64]*session),
		sessionsByIP:         make(map[string]int),
		players:              make(map[string]*player),
		playersByID:          make(map[uint32]*player),
		teams:                make(map[uint32]TeamInfo),
		teamExtras:           make(map[uint32]*teamExtra),
		ugcOwners:            make(map[uint64]uint32),
		ugcMemBlobs:          make(map[uint64][]byte),
		mercenaries:          make(map[uint32]*mercenaryListing),
		mercProfiles:         make(map[uint32]*mercenaryProfile),
		gameSessions:         make(map[uint64]*gameSession),
		battleSessions:       make(map[uint64]*battleSession),
		matchingSessions:     make(map[uint64]*matchingSession),
		territories:          make(map[uint32]*TerritoryBlock),
		landMemBlobs:         make(map[uint32][]byte),
		arbitrations:         make(map[uint64]*arbitrationSession),
		arbResults:           make(map[uint64]*arbitrationResultSlot),
		normalSortieReceipts: make(map[normalSortieReceiptKey]*normalSortieReceipt),
		gameSessionReceipts:  make(map[gameSessionSortieKey]*normalSortieReceipt),
		pwFails:              make(map[pwFailKey]*pwFailBucket),
		pwOpLimits:           make(map[uint32]*pwFailBucket),
		mercMsgCooldown:      make(map[mercMsgKey]time.Time),
	}
	if loaded != nil {
		srv.worldEpoch = loaded.WorldEpoch
		srv.nextPlayer = loaded.NextPlayer
		srv.nextTeam = loaded.NextTeam
		srv.nextUGC = loaded.NextUGC
		srv.nextHeadline = loaded.NextHeadline
		srv.nextItemID = loaded.NextItemID
		srv.nextKeyItemSerial = loaded.NextKeyItemSerial
		srv.nextJunkLineupID = loaded.NextJunkLineupID
		srv.nextNoticeID = loaded.NextNoticeID
		srv.season = loaded.Season
		srv.hallOfFame = append([]SeasonRecord(nil), loaded.HallOfFame...)
		srv.bossOverride = normalizeBossOverride(loaded.BossOverride, srv.bossCatalog())
		if loaded.AllBossesWeekend != nil {
			srv.overrideAllBossesWeekend = cloneBoolPtr(loaded.AllBossesWeekend)
			srv.cfg.AllBossesWeekend = *loaded.AllBossesWeekend
		}
		if loaded.PublishBossMissions != nil {
			srv.overridePublishBossMissions = cloneBoolPtr(loaded.PublishBossMissions)
			srv.cfg.PublishBossMissions = *loaded.PublishBossMissions
		}
		if loaded.AutoResetTerritories != nil {
			srv.overrideAutoResetTerritories = cloneBoolPtr(loaded.AutoResetTerritories)
			srv.cfg.AutoResetTerritories = *loaded.AutoResetTerritories
		}
		if loaded.SeasonDays != nil && *loaded.SeasonDays >= 1 && *loaded.SeasonDays <= 365 {
			srv.overrideSeasonDays = cloneIntPtr(loaded.SeasonDays)
			srv.cfg.SeasonDays = *loaded.SeasonDays
		}
		srv.headlines = append([]HeadlineEvent(nil), loaded.Headlines...)
		srv.junkPool = cloneJunkPool(loaded.JunkPool)
		repairedLegacyCats := false
		for i := range srv.junkPool {
			if !validPartCategory(srv.junkPool[i].Part.Category) {
				if mapped, ok := clientPartCatToServer(srv.junkPool[i].Part.Category); ok {
					srv.junkPool[i].Part.Category = mapped
					repairedLegacyCats = true
				}
			}
		}
		for k, pp := range loaded.Players {
			key := strings.ToLower(k)
			money := pp.Money
			if money == 0 && pp.Info.F11 > 0 {
				money = pp.Info.F11
			}
			money = clampMoney(money)
			info := normalizeUserInfo(pp.Info)
			info.F11 = money
			items := cloneOwnedParts(pp.Items)
			for i := range items {
				if !validPartCategory(items[i].Category) {
					if mapped, ok := clientPartCatToServer(items[i].Category); ok {
						items[i].Category = mapped
						repairedLegacyCats = true
					}
				}
			}
			p := &player{
				info:                info,
				money:               money,
				moneySynced:         pp.MoneySynced,
				lastMoneySyncTS:     pp.LastMoneySyncTS,
				emblemUGC:           pp.EmblemUGC,
				lastSeenUnix:        pp.LastSeenUnix,
				items:               items,
				keyItems:            cloneOwnedKeyItems(pp.KeyItems),
				garageThemeID:       pp.GarageThemeID,
				garagePropsMask:     pp.GaragePropsMask,
				bonusInventorySlots: pp.BonusInventorySlots,
				claimedRewards:      sliceToStringSet(pp.ClaimedRewards),
				notices:             clonePlayerNotices(pp.Notices),
				acData:              st.loadBlob("acdata", pp.Info.F1, maxACDataBytes),
				emblem:              st.loadBlob("emblems", pp.Info.F1, maxEmblemBytes),
			}
			srv.players[key] = p
			if p.info.F1 != 0 {
				srv.playersByID[p.info.F1] = p
			}
		}
		for id, tm := range loaded.Teams {
			if tm.F8 == 0 && len(tm.F7) > 0 {
				repairedLegacyCats = true
			}
			normTm := normalizeTeamInfo(tm)
			srv.teams[id] = normTm
			var ex teamExtra
			if lex, ok := loaded.TeamExtras[id]; ok {
				ex = *cloneTeamExtra(&lex)
			}
			// Auto-repair legacy teams that had a stray password hash left over
			// while in Closed/Screening/Free Enlistment mode (blocking RPC 1040/1015).
			if normTm.F16 != teamJoinPassword && (ex.PasswordHash != "" || ex.PasswordSalt != "") {
				ex.PasswordSalt = ""
				ex.PasswordHash = ""
				repairedLegacyCats = true
			}
			ex.emblem = st.loadBlob("team_emblems", id, maxEmblemBytes)
			if ex.EmblemUGC == 0 && tm.F6 != 0 {
				ex.EmblemUGC = tm.F6
			}
			srv.teamExtras[id] = &ex
		}
		for uid, owner := range loaded.UGCOwners {
			srv.ugcOwners[uid] = owner
		}
		for pid, mp := range loaded.MercProfiles {
			cp := cloneMercenaryProfile(&mp)
			// Migrate pre-fix profiles initialized to wire rank 1 (S) with 0 sorties -> 7 (F),
			// and clear any raw binary MercenaryData previously stored in Comment.
			if cp.Sorties == 0 && cp.Rank == 1 {
				cp.Rank = defaultMercenaryRank
				repairedLegacyCats = true
			}
			if cp.Comment != "" && (!utf8.ValidString(cp.Comment) || strings.ContainsRune(cp.Comment, 0)) {
				cp.Comment = ""
				repairedLegacyCats = true
			}
			srv.mercProfiles[pid] = cp
		}
		for bid, tb := range loaded.Territories {
			cp := tb
			// Arbitration locks are ephemeral in-memory state; clear any persisted lock
			// on restart so blocks are never stranded waiting for a dead arbitration.
			cp.LockedByTeamID = 0
			cp.LockedByArbKey = 0
			cp.LockExpiresUnix = 0
			srv.territories[bid] = &cp
			if cp.HasCustomDefense {
				if blob := st.loadBlob("land", bid, maxLandDataBytes); len(blob) > 0 {
					srv.landMemBlobs[bid] = blob
				}
			} else {
				// Clean up any stale orphan defense file left by an interrupted deletion.
				_ = st.deleteBlob("land", bid)
			}
		}
		if repairedLegacyCats {
			srv.stateGen++
			_ = srv.persistSnapshot(srv.snapshotPersistedStateLocked(), srv.stateGen)
		}
	}
	nowInit := time.Now().UTC()
	changed, migErr := srv.ensureTerritoriesInitializedLocked(nowInit)
	if migErr != nil {
		return nil, fmt.Errorf("world territory migration failed: %w", migErr)
	}
	if srv.season.Number == 0 || srv.season.EndUnix <= srv.season.StartUnix {
		srv.season = defaultSeason(nowInit, clampSeasonDays(srv.cfg.SeasonDays))
		changed = true
	}
	if srv.ensureSeasonCurrentTransactional(nowInit) {
		changed = true
	}
	if changed || (st != nil && loaded == nil) {
		srv.stateGen++
		if err := srv.persistSnapshot(srv.snapshotPersistedStateLocked(), srv.stateGen); err != nil {
			return nil, fmt.Errorf("world initial persist failed: %w", err)
		}
	}
	return srv, nil
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.closed {
		return fmt.Errorf("server already started or closed")
	}
	addr, e := net.ResolveUDPAddr("udp4", s.cfg.GameAddr)
	if e != nil {
		return e
	}
	game, e := net.ListenUDP("udp4", addr)
	if e != nil {
		return e
	}
	_ = game.SetReadBuffer(2 << 20)
	_ = game.SetWriteBuffer(2 << 20)
	gate, e := net.Listen("tcp4", s.cfg.GateAddr)
	if e != nil {
		game.Close()
		return e
	}
	s.game = game
	s.gate = gate
	s.started = true
	s.persistWake = make(chan struct{}, 1)
	s.persistStop = make(chan struct{})
	wakeCh := s.persistWake
	stopCh := s.persistStop
	s.ioWG.Add(2)
	s.persistWG.Add(1)
	go s.acceptLoop()
	go s.gameLoop()
	go s.persistLoop(wakeCh, stopCh)
	return nil
}
func (s *Server) GateAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gate == nil {
		return nil
	}
	return s.gate.Addr()
}
func (s *Server) GameAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.game == nil {
		return nil
	}
	return s.game.LocalAddr()
}
func (s *Server) Close() error {
	s.mu.Lock()
	var persistStop chan struct{}
	if !s.closed {
		s.closed = true
		if s.gate != nil {
			s.gate.Close()
		}
		if s.game != nil {
			s.game.Close()
		}
		for c := range s.connections {
			c.Close()
		}
		persistStop = s.persistStop
		s.persistStop = nil
	}
	s.mu.Unlock()
	// Wait for all Gate/Game I/O goroutines to finish before stopping persistLoop
	// so the final flush captures every accepted mutation with zero race.
	s.ioWG.Wait()
	if persistStop != nil {
		close(persistStop)
	}
	s.persistWG.Wait()
	s.mu.Lock()
	err := s.finalPersistErr
	s.mu.Unlock()
	return err
}
func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func (s *Server) allowGateAcceptLocked(ip string, now time.Time) bool {
	if ip == "" {
		return false
	}
	b := s.gateAcceptLimits[ip]
	if b == nil {
		if len(s.gateAcceptLimits) >= maxGateRateLimitEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range s.gateAcceptLimits {
				if now.Sub(v.windowStart) > 2*time.Minute {
					delete(s.gateAcceptLimits, k)
					continue
				}
				if oldestKey == "" || v.windowStart.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.windowStart
				}
			}
			// Never fail closed when full: evict oldest entry.
			if len(s.gateAcceptLimits) >= maxGateRateLimitEntries && oldestKey != "" {
				delete(s.gateAcceptLimits, oldestKey)
			}
		}
		b = &gateAcceptBucket{windowStart: now}
		s.gateAcceptLimits[ip] = b
	}
	if now.Sub(b.windowStart) >= time.Minute {
		b.windowStart = now
		b.count = 0
	}
	if b.count >= maxGateAcceptsPerMinIP {
		return false
	}
	b.count++
	return true
}

func (s *Server) acquireGateRSA(deadline time.Time) bool {
	rem := time.Until(deadline)
	if rem <= 0 {
		return false
	}
	if rem > gateRSAAcquireLimit {
		rem = gateRSAAcquireLimit
	}
	timer := time.NewTimer(rem)
	defer timer.Stop()
	select {
	case s.gateRSASem <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func (s *Server) releaseGateRSA() {
	<-s.gateRSASem
}

func (s *Server) acceptLoop() {
	defer s.ioWG.Done()
	for {
		c, e := s.gate.Accept()
		if e != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(e, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		ip := remoteIP(c.RemoteAddr())
		now := time.Now()
		s.mu.Lock()
		if s.closed || len(s.connections) >= maxGateConnections || s.gateConnsByIP[ip] >= maxGateConnsPerIP || !s.allowGateAcceptLocked(ip, now) {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.connections[c] = ip
		s.gateConnsByIP[ip]++
		s.ioWG.Add(1)
		s.mu.Unlock()
		go s.serveGate(c, ip)
	}
}

type GateRecord struct {
	AssemblyID           uint32
	Command, Correlation uint32
	Parameter            uint64
	Body                 []byte
}

func ReadGateRecord(r io.Reader) (GateRecord, error) {
	return readGateRecordLimit(r, MaxMessageSize)
}

func readGateRecordLimit(r io.Reader, maxTotal int) (GateRecord, error) {
	var asm fragmentAssembly
	for {
		var size [2]byte
		if _, e := io.ReadFull(r, size[:]); e != nil {
			return GateRecord{}, e
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 || n > maxTotal+12 {
			return GateRecord{}, fmt.Errorf("invalid gate fragment length")
		}
		b := make([]byte, n)
		if _, e := io.ReadFull(r, b); e != nil {
			return GateRecord{}, e
		}
		asmID := binary.BigEndian.Uint32(b)
		if total := binary.BigEndian.Uint32(b[4:]); total > uint32(maxTotal) {
			return GateRecord{}, fmt.Errorf("gate message too large")
		}
		msg, e := asm.add(b)
		if e != nil {
			return GateRecord{}, fmt.Errorf("invalid gate fragment: %w", e)
		}
		if msg == nil {
			continue
		}
		if len(msg) < 16 {
			return GateRecord{}, fmt.Errorf("short gate envelope")
		}
		return GateRecord{
			AssemblyID:  asmID,
			Command:     binary.BigEndian.Uint32(msg),
			Correlation: binary.BigEndian.Uint32(msg[4:]),
			Parameter:   binary.BigEndian.Uint64(msg[8:]),
			Body:        msg[16:],
		}, nil
	}
}
func WriteGateRecord(w io.Writer, r GateRecord) error {
	if len(r.Body) > 65535-28 {
		return fmt.Errorf("gate body too large")
	}
	total := 16 + len(r.Body)
	asmID := r.AssemblyID
	if asmID == 0 {
		asmID = 1
	}
	b := make([]byte, 30, 30+len(r.Body))
	binary.BigEndian.PutUint16(b[0:], uint16(12+total))
	binary.BigEndian.PutUint32(b[2:], asmID)
	binary.BigEndian.PutUint32(b[6:], uint32(total))
	binary.BigEndian.PutUint16(b[10:], 0)
	binary.BigEndian.PutUint16(b[12:], uint16(total))
	binary.BigEndian.PutUint32(b[14:], r.Command)
	binary.BigEndian.PutUint32(b[18:], r.Correlation)
	binary.BigEndian.PutUint64(b[22:], r.Parameter)
	b = append(b, r.Body...)
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func cleanIdentity(b []byte) string {
	return worldcore.CleanIdentity(b)
}

// TicketOnlineID reads the online-ID member of the PSN/RPCN ticket body TLV.
// Unknown ticket formats yield "", leaving the session unbound until the
// authenticated Game SYN supplies the NP ID.
func TicketOnlineID(ticket []byte) string {
	if len(ticket) < 12 || uint64(binary.BigEndian.Uint32(ticket[4:])) != uint64(len(ticket)-8) {
		return ""
	}
	b := ticket[8:]
	for len(b) >= 4 {
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if n > len(b) {
			return ""
		}
		section := b[:n]
		b = b[n:]
		if typ != 0x3000 {
			continue
		}
		for index := 0; len(section) >= 4; index++ {
			t, l := binary.BigEndian.Uint16(section), int(binary.BigEndian.Uint16(section[2:]))
			section = section[4:]
			if l > len(section) {
				return ""
			}
			value := section[:l]
			section = section[l:]
			if index == 5 && t == 4 {
				return cleanIdentity(value)
			}
		}
	}
	return ""
}
func (s *Server) serveGate(c net.Conn, ip string) {
	defer s.ioWG.Done()
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Logger.Printf("gate handler panic recovered: %v", r)
		}
		c.Close()
		s.mu.Lock()
		delete(s.connections, c)
		if n := s.gateConnsByIP[ip] - 1; n <= 0 {
			delete(s.gateConnsByIP, ip)
		} else {
			s.gateConnsByIP[ip] = n
		}
		s.mu.Unlock()
	}()
	if s.cfg.Verbose {
		s.cfg.Logger.Printf("gate connected")
	}
	hardDeadline := time.Now().Add(gateHandshakeTotalLimit)
	var identity string
	var key []byte
	var replyAsm uint32
	stage := 0
	rsaBlock := s.cfg.PrivateKey.Size()
	for {
		stageLimit := gateStageLimit
		if stage == 0 {
			stageLimit = gateFirstRecordLimit
		}
		dl := time.Now().Add(stageLimit)
		if dl.After(hardDeadline) {
			dl = hardDeadline
		}
		_ = c.SetDeadline(dl)
		r, e := readGateRecordLimit(c, maxGateRecordSize)
		if e != nil {
			if s.cfg.Verbose && !errors.Is(e, io.EOF) {
				s.cfg.Logger.Printf("gate read error at stage %d: %v", stage, e)
			}
			return
		}
		if s.cfg.Verbose {
			s.cfg.Logger.Printf("gate cmd=%d corr=%d param=0x%x body=%dB stage=%d", r.Command, r.Correlation, r.Parameter, len(r.Body), stage)
		}
		var body []byte
		switch r.Command {
		case 2:
			if stage != 0 || len(r.Body) == 0 || len(r.Body) > 2*rsaBlock {
				return
			}
			var req GetServiceStatus
			ok := func() bool {
				if !s.acquireGateRSA(hardDeadline) {
					return false
				}
				defer s.releaseGateRSA()
				pt, err := DecryptOAEP(s.cfg.PrivateKey, r.Body)
				if err != nil {
					if s.cfg.Verbose {
						s.cfg.Logger.Printf("gate cmd=2 OAEP decrypt failed: %v", err)
					}
					return false
				}
				if req.UnmarshalBinary(pt) != nil {
					if s.cfg.Verbose {
						s.cfg.Logger.Printf("gate cmd=2 proto decode failed")
					}
					return false
				}
				// f2 has no established meaning in the wire inventory, so it must
				// not bind the session identity: an empty or unrelated value would
				// otherwise reject the NP ID carried by a valid Game SYN.
				// GetServiceStatusResponse::IsInitialized() (0x01758580) requires both
				// F1 (status) and F2 (message string; non-nil empty slice emits tag 2).
				encoded, _ := (GetServiceStatusResponse{F1: 2, F2: []byte{}}).MarshalBinary()
				body, e = EncryptX931(s.cfg.PrivateKey, encoded)
				return true
			}()
			if !ok {
				return
			}
			if s.cfg.Verbose && e == nil {
				s.cfg.Logger.Printf("gate cmd=2 ok (f1=%d f2=%q f4=%d) -> status=2 (%dB)", req.F1, string(req.F2), req.F4, len(body))
			}
			stage = 1
		case 1:
			if stage != 1 || len(r.Body) != rsaBlock {
				return
			}
			var hdrCopy [8]byte
			ok := func() bool {
				if !s.acquireGateRSA(hardDeadline) {
					return false
				}
				defer s.releaseGateRSA()
				pt, err := DecryptOAEP(s.cfg.PrivateKey, r.Body)
				if err != nil || len(pt) != 16 {
					if s.cfg.Verbose {
						s.cfg.Logger.Printf("gate cmd=1 OAEP decrypt failed (len=%d err=%v)", len(pt), err)
					}
					return false
				}
				copy(hdrCopy[:], pt[:8])
				key = make([]byte, 16)
				copy(key, pt[8:])
				// Reject client key-exchange halves colliding with the OVRL domain tag.
				if bytes.HasPrefix(key, []byte(OVRLTicketCookiePrefix)) {
					return false
				}
				if _, e = rand.Read(key[8:]); e != nil {
					return false
				}
				body, e = EncryptX931(s.cfg.PrivateKey, key)
				return true
			}()
			if !ok {
				return
			}
			if s.cfg.Verbose && e == nil {
				s.cfg.Logger.Printf("gate cmd=1 key-exchange ok (hdr=0x%x) -> %dB X9.31", hdrCopy[:], len(body))
			}
			stage = 2
		case 3:
			if stage != 2 || len(r.Body) == 0 || len(r.Body) > maxGateTicketSize {
				return
			}
			if s.cfg.TicketVerifierWithSession != nil {
				id, ok := s.cfg.TicketVerifierWithSession(r.Body, key)
				id = cleanIdentity([]byte(id))
				if !ok || id == "" {
					if s.cfg.Verbose {
						s.cfg.Logger.Printf("gate cmd=3 cryptographic ticket verification failed")
					}
					return
				}
				identity = id
			} else if s.cfg.TicketVerifier != nil {
				id, ok := s.cfg.TicketVerifier(r.Body)
				id = cleanIdentity([]byte(id))
				if !ok || id == "" {
					if s.cfg.Verbose {
						s.cfg.Logger.Printf("gate cmd=3 ticket verification failed")
					}
					return
				}
				identity = id
			} else if id := TicketOnlineID(r.Body); id != "" {
				identity = id
			}
			body, e = s.registerSession(key, identity, ip)
			if s.cfg.Verbose && e == nil {
				s.cfg.Logger.Printf("gate cmd=3 handoff issued (ticket=%dB identity=%q)", len(r.Body), identity)
			}
			stage = 3
		default:
			return
		}
		if e != nil {
			return
		}
		replyAsm++
		r.AssemblyID = replyAsm
		// ACV's Gate dispatcher (0x018C1B08) routes server responses via the
		// handler registered under Command=0 (0x0186AD40 -> 0x018C2EB8).
		r.Command = 0
		r.Body = OKResponse(body)
		if WriteGateRecord(c, r) != nil {
			return
		}
		if stage == 3 {
			return
		}
	}
}
func (s *Server) deleteSessionLocked(id uint64, ss *session) {
	delete(s.sessions, id)
	if ss != nil && ss.sourceIP != "" {
		if n := s.sessionsByIP[ss.sourceIP] - 1; n <= 0 {
			delete(s.sessionsByIP, ss.sourceIP)
		} else {
			s.sessionsByIP[ss.sourceIP] = n
		}
	}
	if ss != nil && ss.identity != "" {
		// Clean up ephemeral listings/sessions only if this pilot has no other live session.
		hasOther := false
		for _, other := range s.sessions {
			if other != nil && strings.EqualFold(other.identity, ss.identity) {
				hasOther = true
				break
			}
		}
		if !hasOther {
			if p := s.lookupPlayer(ss.identity); p != nil {
				s.cleanupPlayerEphemeralLocked(p.info.F1)
				s.cleanupPlayerConquestLocked(p.info.F1)
			}
		}
	}
}
func (s *Server) registerSession(key []byte, identity, ip string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fmt.Errorf("server closed")
	}
	// Cap sessions per identity to prevent one account across many IPs from exhausting
	// global session capacity; evict the oldest session for this identity (unbound first).
	if identity != "" {
		for {
			var count int
			var oldestID uint64
			var oldest *session
			for id, cur := range s.sessions {
				if cur != nil && strings.EqualFold(cur.identity, identity) {
					count++
					if oldest == nil || (cur.peer == nil && oldest.peer != nil) ||
						((cur.peer == nil) == (oldest.peer == nil) && cur.lastSeen.Before(oldest.lastSeen)) {
						oldestID = id
						oldest = cur
					}
				}
			}
			if count < maxSessionsPerIdentity || oldest == nil {
				break
			}
			s.deleteSessionLocked(oldestID, oldest)
		}
	}
	if len(s.sessions) >= maxSessions || (ip != "" && s.sessionsByIP[ip] >= maxSessionsPerIP) {
		return nil, fmt.Errorf("session capacity reached")
	}
	var random [13]byte
	var id uint64
	for {
		if _, e := rand.Read(random[:]); e != nil {
			return nil, e
		}
		id = binary.BigEndian.Uint64(random[:])
		if _, ok := s.sessions[id]; id != 0 && !ok {
			break
		}
	}
	now := time.Now()
	conn := NewFSDPConn(binary.BigEndian.Uint16(random[8:]) & 4095)
	conn.SetMaxInboundSize(maxClientMessageSize)
	ss := &session{
		id:       id,
		key:      bytes.Clone(key),
		identity: identity,
		sourceIP: ip,
		conn:     conn,
		lastSeen: now,
		lastSent: now,
	}
	copy(ss.noncePrefix[:], random[10:])
	s.sessions[id] = ss
	if ip != "" {
		s.sessionsByIP[ip]++
	}
	out := make([]byte, 48)
	binary.BigEndian.PutUint64(out, id)
	copy(out[8:12], net.ParseIP(s.cfg.AdvertiseIPv4).To4())
	binary.BigEndian.PutUint16(out[12:], uint16(s.game.LocalAddr().(*net.UDPAddr).Port))
	for i, v := range []uint32{65536, 65536, 16384, 16384, 128, 300000, 25000, 12} {
		binary.BigEndian.PutUint32(out[16+i*4:], v)
	}
	return out, nil
}
func (s *Server) sendPackets(ss *session, packets []FSDPPacket) {
	s.sendPacketsTo(ss, ss.peer, packets, true)
}

func (s *Server) sendPacketsTo(ss *session, dst *net.UDPAddr, packets []FSDPPacket, updateLastSent bool) {
	if dst == nil {
		return
	}
	for _, p := range packets {
		raw, e := p.MarshalBinary()
		if e != nil {
			continue
		}
		var nonce [11]byte
		copy(nonce[:3], ss.noncePrefix[:])
		ss.nonceCounter++
		binary.BigEndian.PutUint64(nonce[3:], ss.nonceCounter)
		payload, e := SealServerPacket(ss.key, nonce[:], raw)
		if e != nil {
			continue
		}
		if _, e = s.game.WriteToUDP(payload, dst); e == nil && updateLastSent {
			ss.lastSent = time.Now()
		}
	}
}
func (s *Server) gameLoop() {
	defer s.ioWG.Done()
	buf := make([]byte, maxUDPDatagramSize+1)
	lastSessionSweep := time.Now()
	for {
		_ = s.game.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, peer, e := s.game.ReadFromUDP(buf)
		now := time.Now()
		if e == nil {
			if n >= 36 && n <= maxUDPDatagramSize && peer != nil && peer.IP != nil {
				sid := binary.BigEndian.Uint64(buf[:8])
				s.mu.Lock()
				if s.closed {
					s.mu.Unlock()
					return
				}
				// Unknown session IDs drop immediately with zero per-IP map allocation.
				if s.sessions[sid] != nil {
					s.safeHandleDatagram(buf[:n], peer)
				}
				s.mu.Unlock()
			}
		} else if errors.Is(e, net.ErrClosed) {
			return
		} else if ne, ok := e.(net.Error); !ok || !ne.Timeout() {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			s.cfg.Logger.Printf("game UDP read error: %v", e)
			time.Sleep(50 * time.Millisecond)
		}
		if now.Sub(lastSessionSweep) < 100*time.Millisecond {
			continue
		}
		lastSessionSweep = now
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		s.safeSweepLocked(now)
		s.mu.Unlock()
	}
}

func (s *Server) safeSweepLocked(now time.Time) {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Logger.Printf("game sweep panic recovered: %v", r)
		}
	}()
	for id, ss := range s.sessions {
		ttl := idleSessionTTL
		if ss.peer == nil {
			ttl = unboundSessionTTL
		}
		if now.Sub(ss.lastSeen) > ttl {
			if ss.rpcRunning {
				ss.rpcClosing = true
			} else {
				s.deleteSessionLocked(id, ss)
			}
			continue
		}
		packets, closed := ss.conn.Tick(now)
		if closed {
			if ss.rpcRunning {
				ss.rpcClosing = true
			} else {
				s.deleteSessionLocked(id, ss)
			}
			continue
		}
		s.sendPackets(ss, packets)
		if ss.peer != nil && now.Sub(ss.lastSent) > 25*time.Second {
			if hb, ok := ss.conn.Keepalive(); ok {
				s.sendPackets(ss, []FSDPPacket{hb})
			}
		}
	}
	s.sweepExpiredMercenariesLocked(now.UTC())
	s.sweepExpiredSessionsLocked(now.UTC())
	s.sweepConquestLocked(now.UTC())
}

func (s *Server) safeHandleDatagram(b []byte, peer *net.UDPAddr) {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Logger.Printf("game datagram panic recovered: %v", r)
		}
	}()
	s.handleDatagram(b, peer)
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

func cloneUDPAddrWorld(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ip := make(net.IP, len(a.IP))
	copy(ip, a.IP)
	return &net.UDPAddr{IP: ip, Port: a.Port, Zone: a.Zone}
}

// Called only under s.mu; UDP work and all application mutations are serialized.
func (s *Server) handleDatagram(b []byte, peer *net.UDPAddr) {
	if len(b) < 36 || len(b) > maxUDPDatagramSize {
		return
	}
	id := binary.BigEndian.Uint64(b)
	ss := s.sessions[id]
	if ss == nil {
		return
	}
	now := time.Now()
	// Bound invalid-ciphertext CPU work separately so an observer knowing the plaintext
	// session ID cannot exhaust the victim's authenticated UDP packet quota.
	if ss.badCWCWindowStart.IsZero() || now.Sub(ss.badCWCWindowStart) >= time.Second {
		ss.badCWCWindowStart = now
		ss.badCWCWindowCount = 0
	}
	if ss.badCWCWindowCount >= maxBadCWCPerSecSess && (ss.peer == nil || !peer.IP.Equal(ss.peer.IP)) {
		return
	}
	_, flag, np, raw, e := OpenClientPacket(ss.key, b)
	if e != nil {
		ss.badCWCWindowCount++
		if s.cfg.Verbose {
			s.cfg.Logger.Printf("game CWC open failed (len=%d): %v", len(b), e)
		}
		return
	}
	// Charge the session UDP rate quota only AFTER cryptographic CWC authentication passes.
	if ss.udpWindowStart.IsZero() || now.Sub(ss.udpWindowStart) >= time.Second {
		ss.udpWindowStart = now
		ss.udpWindowCount = 0
	}
	if ss.udpWindowCount >= maxUDPPacketsPerSecSess {
		return
	}
	ss.udpWindowCount++
	p, e := ParseFSDP(raw)
	if e != nil {
		if s.cfg.Verbose {
			s.cfg.Logger.Printf("game FSDP parse failed (len=%d hex=%x): %v", len(raw), raw[:min(len(raw), 32)], e)
		}
		return
	}
	// Check nonce freshness WITHOUT consuming it yet so a cross-IP packet arriving
	// before the 3s silence window does not burn its own nonce before retry.
	freshNonce := !ss.hasClientNonce(b[8:19])
	roaming := false
	if ss.peer == nil {
		if flag == 0 || (p.Type != SYN && p.Type != SYNACK) {
			if s.cfg.Verbose {
				s.cfg.Logger.Printf("game unbound packet ignored (flag=%d type=0x%02x)", flag, p.Type)
			}
			return
		}
		identity := cleanIdentity(np)
		// Only a ticket-derived identity is binding; online IDs compare
		// case-insensitively.
		if identity == "" || (ss.identity != "" && !strings.EqualFold(identity, ss.identity)) {
			if s.cfg.Verbose {
				s.cfg.Logger.Printf("game identity mismatch (syn=%q bound=%q)", identity, ss.identity)
			}
			return
		}
		if ss.identity == "" {
			ss.identity = identity
		}
		ss.peer = cloneUDPAddrWorld(peer)
		if s.cfg.Verbose {
			s.cfg.Logger.Printf("game UDP session bound (identity=%q syn_seq=%d)", ss.identity, p.Seq)
		}
	} else if !sameUDPAddr(ss.peer, peer) {
		// Disallowing SYN and FIN prevents replayed handshakes or mismatched-port
		// teardown packets from hijacking or closing an active session.
		if p.Type == SYN || p.Type == SYNACK || p.Type == FIN || p.Type == FINACK {
			return
		}
		if flag != 0 && !strings.EqualFold(cleanIdentity(np), ss.identity) {
			return
		}
		crossIP := !peer.IP.Equal(ss.peer.IP)
		if crossIP {
			if !freshNonce || now.Sub(ss.lastSeen) < 3*time.Second {
				return
			}
		} else if !freshNonce && now.Sub(ss.lastSeen) < 2*time.Second {
			// Same-IP NAT port rebinds may carry verbatim CWC retransmits (non-fresh
			// nonce) when the previous NAT mapping expired; require >=2s silence on
			// the old port so same-IP captures cannot hijack an active port.
			return
		}
		// Cross-IP roam requires a strictly advancing sequenced Data/Continuation packet
		// (never a Heartbeat or ACK), eliminating historical capture replay hijack while
		// still letting a live client roam on its next RPC after >=3s idle.
		if !ss.conn.IsPlausibleRoamPacket(p, crossIP) {
			return
		}
		roaming = true
	}
	if flag != 0 && !strings.EqualFold(cleanIdentity(np), ss.identity) {
		return
	}
	ss.recordClientNonce(b[8:19])
	// Handle may report a dropped record alongside ACKs and decoded requests.
	// Same-peer verbatim retransmits pass cleanly through Handle, which is idempotent by FSDP seq.
	out, requests, closed, e := ss.conn.Handle(p)
	if e != nil {
		if s.cfg.Verbose {
			s.cfg.Logger.Printf("invalid FSDP packet, record or state (type=0x%02x seq=%d ack=%d len=%d hex=%x): %v",
				p.Type, p.Seq, p.Ack, len(p.Payload), p.Payload[:min(len(p.Payload), 64)], e)
		}
		// Never migrate ss.peer on a packet that FSDP rejected.
		if roaming {
			return
		}
	}
	if roaming {
		ss.peer = cloneUDPAddrWorld(peer)
	}
	ss.lastSeen = now
	s.sendPackets(ss, out)
	if len(requests) == 0 {
		if closed {
			if ss.rpcRunning {
				ss.rpcClosing = true
			} else {
				s.deleteSessionLocked(id, ss)
			}
		}
		return
	}
	// Decouple slow RPCs (PBKDF2, disk reads) from the single UDP gameLoop goroutine
	// via a per-session serialized queue so other players' ACKs/RPCs never stall.
	if s.started && !s.closed {
		const maxQueuedSessionRPCs = maxRPCsPerSecSession
		for _, req := range requests {
			reqBytes := len(req.Body) + 64
			if len(ss.rpcQueue) < maxQueuedSessionRPCs && ss.rpcQueueBytes+reqBytes <= maxQueuedSessionRPCBytes {
				ss.rpcQueue = append(ss.rpcQueue, req)
				ss.rpcQueueBytes += reqBytes
			} else {
				// Never silently drop an already-ACKed RPC; fail fast with rpcError so
				// the client never hangs waiting for a reply to this correlation ID.
				if fallback, fe := ss.conn.SendRPC(RPC{ID: 0, Correlation: req.Correlation, Body: rpcError()}); fe == nil {
					s.sendPackets(ss, fallback)
				}
			}
		}
		if closed {
			ss.rpcClosing = true
		}
		if !ss.rpcRunning && len(ss.rpcQueue) > 0 {
			ss.rpcRunning = true
			s.ioWG.Add(1)
			go s.drainSessionRPCs(ss)
		} else if closed && !ss.rpcRunning {
			s.deleteSessionLocked(id, ss)
		}
		return
	}
	s.processSessionRPCsLocked(ss, requests, closed)
}

func (s *Server) runQueuedSessionRPC(ss *session, req RPC) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Logger.Printf("session RPC worker panic recovered (rpc=%d): %v", req.ID, r)
		}
	}()
	if s.sessions[ss.id] != ss {
		return
	}
	s.processSessionRPCsLocked(ss, []RPC{req}, false)
}

func (s *Server) drainSessionRPCs(ss *session) {
	defer s.ioWG.Done()
	for {
		s.mu.Lock()
		if s.sessions[ss.id] != ss {
			ss.rpcQueue = nil
			ss.rpcQueueBytes = 0
			ss.rpcRunning = false
			s.mu.Unlock()
			return
		}
		if len(ss.rpcQueue) == 0 {
			closing := ss.rpcClosing || s.closed
			ss.rpcQueueBytes = 0
			ss.rpcRunning = false
			if closing {
				s.deleteSessionLocked(ss.id, ss)
			}
			s.mu.Unlock()
			return
		}
		req := ss.rpcQueue[0]
		ss.rpcQueue = ss.rpcQueue[1:]
		ss.rpcQueueBytes -= len(req.Body) + 64
		if ss.rpcQueueBytes < 0 {
			ss.rpcQueueBytes = 0
		}
		s.mu.Unlock()
		s.runQueuedSessionRPC(ss, req)
	}
}

func (s *Server) processSessionRPCsLocked(ss *session, requests []RPC, closed bool) {
	for _, req := range requests {
		nowRPC := time.Now()
		if ss.rpcWindowStart.IsZero() || nowRPC.Sub(ss.rpcWindowStart) >= time.Second {
			ss.rpcWindowStart = nowRPC
			ss.rpcWindowCount = 0
		}
		ss.rpcWindowCount++
		var reply []byte
		var disconnect bool
		if ss.rpcWindowCount > maxRPCsPerSecSession {
			reply = rpcError()
		} else if s.cfg.RPCHandler != nil {
			view := worldcore.SessionView{
				SessionID: ss.id,
				Identity:  ss.identity,
				Remote:    cloneUDPAddrWorld(ss.peer),
			}
			reply, disconnect = s.callRPCHandlerUnlocked(s.cfg.RPCHandler, view, req)
		} else {
			reply, disconnect = s.dispatch(ss, req)
		}
		if len(reply) >= 8 {
			resCode := binary.BigEndian.Uint32(reply[0:4])
			detailCode := binary.BigEndian.Uint32(reply[4:8])
			if resCode != 0 && !(req.ID == 1001 && detailCode == rpcErrUserNotFound) {
				s.cfg.Logger.Printf("RPC %d returned error (result=%d detail=%d)", req.ID, resCode, detailCode)
			}
		}
		// Re-check session liveness after dispatch (disk persistence / PBKDF2 releases s.mu).
		if s.closed || s.sessions[ss.id] != ss {
			return
		}
		// ACV's Game RPC dispatcher (0x018C3CD0) routes server responses via the
		// handler registered under ID=0 (0x0186AD40 -> 0x018C5A00); non-zero IDs
		// (0x387..0x38A) are reserved for server-initiated pushes.
		packets, e := ss.conn.SendRPC(RPC{ID: 0, Correlation: req.Correlation, Body: reply})
		if e != nil {
			s.cfg.Logger.Printf("SendRPC failed for RPC %d: %v", req.ID, e)
			if fallback, fe := ss.conn.SendRPC(RPC{ID: 0, Correlation: req.Correlation, Body: rpcError()}); fe == nil {
				s.sendPackets(ss, fallback)
			}
		} else {
			s.sendPackets(ss, packets)
		}
		if disconnect {
			closed = true
		}
	}
	if closed {
		s.deleteSessionLocked(ss.id, ss)
	}
}

func (s *Server) callRPCHandlerUnlocked(h worldcore.RPCHandler, view worldcore.SessionView, req RPC) ([]byte, bool) {
	s.mu.Unlock()
	defer s.mu.Lock()
	return h.HandleRPC(view, req)
}
func marshalOK(m any) []byte {
	b, e := MarshalProto(m)
	if e != nil {
		return rpcError()
	}
	return OKResponse(b)
}

const (
	rpcErrUserNotFound     uint32 = 0x1C // ACV GetUserInfo not-found detail code (0x009821CC / 0x00982144)
	rpcErrSeasonReset      uint32 = 0x20 // ACV Conquest season reset in progress (0x0100D8C0 FMG 31200)
	rpcErrTerritoryChanged uint32 = 0x21 // ACV Conquest territory ownership changed (0x0100D8C0 FMG 31202)
	rpcErrNotFound         uint32 = 0x23 // ACV registration not found (0x0097CFF4 FMG 32002)
	rpcErrAlreadyExists    uint32 = 0x24 // ACV registration already exists (0x0097CFF4 FMG 32003)
)

func rpcError() []byte { return rpcErrorCode(1, 0) }
func rpcErrorCode(result, detail uint32) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint32(b[0:4], result)
	binary.BigEndian.PutUint32(b[4:8], detail)
	return b
}
func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}
func dateTimeFrom(t time.Time) DateTime {
	t = t.UTC()
	return DateTime{
		F1: uint32(t.Year()),
		F2: uint32(t.Month()),
		F3: uint32(t.Day()),
		F4: uint32(t.Hour()),
		F5: uint32(t.Minute()),
		F6: uint32(t.Second()),
		F7: uint32(t.Nanosecond() / 1000000),
	}
}
func nowDateTime() DateTime { return dateTimeFrom(time.Now()) }
func clampMoney(v uint64) uint64 {
	if v > maxPlayerMoney {
		return maxPlayerMoney
	}
	return v
}
func clampMoneySigned(v int64) uint64 {
	if v <= 0 {
		return 0
	}
	if uint64(v) > maxPlayerMoney {
		return maxPlayerMoney
	}
	return uint64(v)
}
func setPlayerMoneyLocked(p *player, amount uint64) uint64 {
	c := clampMoney(amount)
	p.money = c
	p.info.F11 = c
	return c
}
func addPlayerMoneyLocked(p *player, delta int64) uint64 {
	cur := int64(clampMoney(p.money))
	return setPlayerMoneyLocked(p, clampMoneySigned(cur+delta))
}
func playerUserInfoLocked(p *player) UserInfo {
	u := normalizeUserInfo(p.info)
	u.F11 = clampMoney(p.money)
	return u
}
func normalizeUserInfo(u UserInfo) UserInfo {
	// UserInfo::IsInitialized (0x01758668, mask 0x3FFF) requires all 14 fields.
	u.F2 = nonNilBytes(u.F2)
	u.F4 = nonNilBytes(u.F4)
	u.F5 = nonNilBytes(u.F5)
	u.F12 = nonNilBytes(u.F12)
	return u
}
func normalizeUpdateDateInfo(u UpdateDateInfo) UpdateDateInfo {
	// UpdateDateInfo::IsInitialized (0x017636F4, mask 0x1F) requires all 5 fields.
	u.F2 = nonNilBytes(u.F2)
	u.F3 = nonNilBytes(u.F3)
	u.F5 = nonNilBytes(u.F5)
	return u
}
func normalizeTeamInfo(t TeamInfo) TeamInfo {
	// TeamInfo::IsInitialized (0x017BDD48, mask 0x3FFFFFEF) requires all 29 singular fields.
	t.F3 = nonNilBytes(t.F3)
	t.F4 = nonNilBytes(t.F4)
	// TeamInfo.F8 is leaderPlayerID (func_00F52B18); repair legacy teams where F8 was 0.
	if t.F8 == 0 && len(t.F7) > 0 {
		leaderID := t.F7[0].F1
		for _, m := range t.F7 {
			if m.F2 == 1 {
				leaderID = m.F1
				break
			}
		}
		t.F8 = leaderID
	}
	t.F17 = nonNilBytes(t.F17)
	if t.F32 == 0 {
		t.F32 = defaultTeamLevelFloor(t.F22 + 1)
	}
	t.F27 = nonNilBytes(t.F27)
	t.F33 = normalizeUpdateDateInfo(t.F33)
	t.F34 = normalizeUpdateDateInfo(t.F34)
	t.F35 = nonNilBytes(t.F35)
	// ACV gates Extra Mission sorties on TeamInfo.F36 (Team Rating 0..3) >= mission.+0x43
	// (1 for Raijin/Type D No. 5, 2 for St. Elmo/L.L.L./Exusia; 0x00580F84, 0x0090A9C4).
	// Keep a minimum rating of 2 so teams on small community servers can launch all 5 bosses.
	if t.F36 < 2 {
		t.F36 = 2
	}
	t.F38 = normalizeUpdateDateInfo(t.F38)
	return t
}
func (s *Server) lookupPlayer(identity string) *player {
	return s.players[strings.ToLower(identity)]
}
func (s *Server) getOrCreatePlayer(identity string) *player {
	key := strings.ToLower(identity)
	if p := s.players[key]; p != nil {
		p.lastSeenUnix = time.Now().UTC().Unix()
		return p
	}
	if len(s.players) >= maxPlayers {
		return nil
	}
	prevNext := s.nextPlayer
	s.nextPlayer++
	p := &player{
		info:         normalizeUserInfo(UserInfo{F1: s.nextPlayer, F2: []byte(identity), F4: []byte(identity)}),
		lastSeenUnix: time.Now().UTC().Unix(),
	}
	s.players[key] = p
	s.playersByID[p.info.F1] = p
	if err := s.persistStateWhileUnlocking(); err != nil {
		delete(s.players, key)
		delete(s.playersByID, p.info.F1)
		s.nextPlayer = prevNext
		return nil
	}
	return p
}
func trimField(b []byte, limit int) []byte {
	if len(b) > limit {
		b = b[:limit]
	}
	return nonNilBytes(bytes.Clone(b))
}
func (s *Server) dispatch(ss *session, r RPC) ([]byte, bool) {
	if s.cfg.Verbose {
		s.cfg.Logger.Printf("RPC %d\n%s", r.ID, DumpProto(r.Body))
	}
	decode := func(m any) bool { return UnmarshalProto(r.Body, m) == nil }
	switch r.ID {
	case 902:
		var q WaitForUserLogin
		if !decode(&q) {
			return rpcError(), false
		}
		return OKResponse(nil), false
	case 1095:
		var q GetServerDateTime
		if !decode(&q) {
			return rpcError(), false
		}
		return marshalOK(ServerTime{F1: nowDateTime()}), false
	case 1103:
		var q ServerPing
		if !decode(&q) {
			return rpcError(), false
		}
		return marshalOK(q), false
	case 1136:
		var q RequestCheckValidPlayer
		if !decode(&q) {
			return rpcError(), false
		}
		return OKResponse(nil), false
	case 1001:
		var q GetUserInfo
		if !decode(&q) {
			return rpcError(), false
		}
		id := ss.identity
		if len(q.F1) > 0 {
			id = cleanIdentity(q.F1)
			if id == "" {
				return rpcError(), false
			}
		}
		// Keep RPC 1001 strictly read-only. Returning detail 0x1C (USER_NOT_FOUND)
		// for unregistered pilots lets ACV enter its authentic offline-to-online
		// registration flow (1073 -> 1145 -> 1144 -> 1109) and carry local Au,
		// parts, and story progress over instead of treating the player as an
		// existing empty server profile and overwriting GPROG.DAT.
		p := s.lookupPlayer(id)
		if p == nil {
			return rpcErrorCode(1, rpcErrUserNotFound), false
		}
		return marshalOK(playerUserInfoLocked(p)), false
	case 1002:
		var q GetUserInfoByPlayerID
		if !decode(&q) {
			return rpcError(), false
		}
		if p := s.playersByID[q.F1]; p != nil {
			return marshalOK(playerUserInfoLocked(p)), false
		}
		return marshalOK(normalizeUserInfo(UserInfo{})), false
	case 1003:
		var q CreateUserInfo
		if !decode(&q) {
			return rpcError(), false
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false
		}
		prevF4, prevF5 := p.info.F4, p.info.F5
		if len(q.F2) > 0 {
			p.info.F4 = trimField(q.F2, maxPlayerFieldBytes)
		}
		if len(q.F3) > 0 {
			p.info.F5 = trimField(q.F3, maxPlayerFieldBytes)
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			p.info.F4, p.info.F5 = prevF4, prevF5
			return rpcError(), false
		}
		return marshalOK(playerUserInfoLocked(p)), false
	case 1004:
		var q ModifyUserInfo
		if !decode(&q) {
			return rpcError(), false
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false
		}
		prevF4, prevF5 := p.info.F4, p.info.F5
		if len(q.F2) > 0 {
			p.info.F4 = trimField(q.F2, maxPlayerFieldBytes)
		}
		if len(q.F3) > 0 {
			p.info.F5 = trimField(q.F3, maxPlayerFieldBytes)
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			p.info.F4, p.info.F5 = prevF4, prevF5
			return rpcError(), false
		}
		return marshalOK(playerUserInfoLocked(p)), false
	case 1073:
		var q RequestRegisterPlayer
		if !decode(&q) {
			return rpcError(), false
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil {
			return rpcError(), false
		}
		prevF4, prevF5 := p.info.F4, p.info.F5
		if len(q.F2) > 0 {
			p.info.F4 = trimField(q.F2, maxPlayerFieldBytes)
		}
		if len(q.F3) > 0 {
			p.info.F5 = trimField(q.F3, maxPlayerFieldBytes)
		}
		if err := s.persistStateWhileUnlocking(); err != nil {
			p.info.F4, p.info.F5 = prevF4, prevF5
			return rpcError(), false
		}
		return marshalOK(playerUserInfoLocked(p)), false
	case 1067:
		var q RequestCheckRegulationData
		if !decode(&q) {
			return rpcError(), false
		}
		// RegulationCheckResult::IsInitialized (0x0175864C, mask 0x7) requires F1..F3.
		return marshalOK(RegulationCheckResult{F1: false, F2: 0, F3: 0}), false
	case 1145:
		var q RequestSyncMoney
		if !decode(&q) {
			return rpcError(), false
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false
		}
		// Idempotency: if the client retries the same non-zero save sync timestamp,
		// return the authoritative balance without re-applying any delta.
		if q.F2 != 0 && q.F2 == p.lastMoneySyncTS {
			return marshalOK(SyncMoneyResult{F1: p.money}), false
		}
		// In BLUS30516 (func_001C50DC), F2 is the save sync timestamp (GPROG+0x1D028),
		// F3 is Offline Au (GPROG+0x27768), and F4 is Online Au (GPROG+0x074F0).
		// On first migration from Offline -> World Mode, F3 holds the pilot's real
		// local Au while F4 may still hold the new-game default (100000) or 0.
		// On subsequent returns after offline play, F3 - F4 is the offline net delta.
		target := clampMoney(p.money)
		markSynced := p.moneySynced
		if q.F3 == 0 && q.F4 == 0 {
			// Empty sync packet: preserve existing server balance.
		} else if !p.moneySynced {
			cand := q.F3
			if cand == 0 && q.F4 > 0 {
				cand = q.F4
			}
			cand = clampMoney(cand)
			if target == 0 {
				target = cand
			} else if q.F4 == target && q.F3 > 0 {
				target = clampMoney(q.F3)
			} else if cand > target {
				// Covers both recovery from legacy UserInfo.F11=0 (where GPROG+0x074F0
				// was wiped to 0 while p.money already held 100000) and carrying over
				// higher offline earnings without ever doubling or losing Au.
				target = cand
			}
			if q.F3 > 0 || q.F2 != 0 {
				markSynced = true
			}
		} else {
			if q.F4 > 0 {
				delta := int64(clampMoney(q.F3)) - int64(clampMoney(q.F4))
				target = clampMoneySigned(int64(target) + delta)
			} else if q.F3 > 0 {
				if c := clampMoney(q.F3); c > target {
					target = c
				}
			}
		}
		prevMoney, prevF11 := p.money, p.info.F11
		prevSynced, prevTS := p.moneySynced, p.lastMoneySyncTS
		changed := target != p.money || p.info.F11 != target || markSynced != p.moneySynced || (q.F2 != 0 && q.F2 != p.lastMoneySyncTS)
		if changed {
			setPlayerMoneyLocked(p, target)
			p.moneySynced = markSynced
			if q.F2 != 0 {
				p.lastMoneySyncTS = q.F2
			}
			if err := s.persistStateWhileUnlocking(); err != nil {
				p.money, p.info.F11 = prevMoney, prevF11
				p.moneySynced, p.lastMoneySyncTS = prevSynced, prevTS
				return rpcError(), false
			}
		}
		return marshalOK(SyncMoneyResult{F1: p.money}), false
	case 1006:
		var q CreateTeam
		if !decode(&q) {
			return rpcError(), false
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || p.info.F3 != 0 || len(s.teams) >= maxTeams || !validTeamJoinMode(q.F7) {
			return rpcError(), false
		}
		joinMode := q.F7
		var pwSalt, pwHash string
		if len(q.F8) > 0 && joinMode != teamJoinApproval {
			if joinMode == teamJoinClosed || joinMode == teamJoinAuto {
				joinMode = teamJoinPassword
			}
			if !s.allowTeamPasswordOpLocked(p.info.F1, time.Now().UTC()) {
				return rpcError(), false
			}
			rawPw := trimField(q.F8, maxPlayerFieldBytes)
			wasRegistered := ss.id != 0 && s.sessions[ss.id] == ss
			func() {
				s.mu.Unlock()
				defer s.mu.Lock()
				pwSalt, pwHash = hashTeamPassword(rawPw)
			}()
			if s.closed || (wasRegistered && s.sessions[ss.id] != ss) {
				return rpcError(), false
			}
			p = s.lookupPlayer(ss.identity)
			if p == nil || p.info.F3 != 0 || len(s.teams) >= maxTeams {
				return rpcError(), false
			}
		}
		prevNextTeam := s.nextTeam
		s.nextTeam++
		now := nowDateTime()
		team := normalizeTeamInfo(TeamInfo{
			F1: s.nextTeam,
			F3: trimField(q.F3, maxPlayerFieldBytes),
			F4: trimField(q.F4, maxPlayerFieldBytes),
			// TeamInfo.F8 is leaderPlayerID (func_00F52B18); TeamMemberInfo.F2 is Player Rank.
			F7:  []TeamMemberInfo{{F1: p.info.F1, F2: 0, F3: 0}},
			F8:  p.info.F1,
			F9:  q.F9,
			F10: q.F10,
			F11: q.F11,
			F14: q.F14,
			F15: q.F15,
			F16: joinMode,
			F18: q.F18,
			F20: q.F20,
			F24: q.F22,
			F31: 0,
			F32: s.teamLevelThresholdLocked(1),
			F33: UpdateDateInfo{F4: now},
			F34: UpdateDateInfo{F4: now},
			F38: UpdateDateInfo{F4: now},
		})
		s.teams[team.F1] = team
		if pwHash != "" {
			s.teamExtras[team.F1] = &teamExtra{PasswordSalt: pwSalt, PasswordHash: pwHash}
		}
		p.info.F3 = team.F1
		if err := s.persistStateWhileUnlocking(); err != nil {
			delete(s.teams, team.F1)
			delete(s.teamExtras, team.F1)
			p.info.F3 = 0
			s.nextTeam = prevNextTeam
			return rpcError(), false
		}
		// CreateTeam callback (0x0188BC68) parses the updated creator UserInfo.
		return marshalOK(playerUserInfoLocked(p)), false
	case 1005:
		var q GetTeamInfo
		if !decode(&q) {
			return rpcError(), false
		}
		// ACVRequestMessage.GetTeamInfo (func_016FB3C0): F1=teamID, F2=playerID.
		id := q.F1
		if id == 0 {
			if p := s.lookupPlayer(ss.identity); p != nil {
				id = p.info.F3
			}
		}
		return marshalOK(normalizeTeamInfo(s.teams[id])), false
	case 1019:
		var q RequestSearchTeamIDList
		if !decode(&q) {
			return rpcError(), false
		}
		return marshalOK(SearchTeamIDList{F1: s.filterTeamIDsLocked(q)}), false
	case 1043:
		var q RequestGetWorldIDList
		if !decode(&q) {
			return rpcError(), false
		}
		return marshalOK(WorldIDList{F1: []uint32{defaultConquestWorldID}}), false
	case 1044:
		var q RequestGetWorldInfo
		if !decode(&q) {
			return rpcError(), false
		}
		// WorldInfo::IsInitialized (0x01785A9C, mask 0xFF) requires F1..F8
		// including nested DateTime submessages F2, F3, and F6.
		worldID := q.F1
		if worldID == 0 {
			worldID = defaultConquestWorldID
		}
		now := time.Now().UTC()
		if s.seasonRolloverDueLocked(now) {
			func() {
				s.mu.Unlock()
				defer s.mu.Lock()
				_ = s.ensureSeasonCurrentTransactional(now)
			}()
		} else if s.ensureSeasonCurrentLocked(now) {
			_ = s.persistStateWhileUnlocking()
		}
		// ACV WorldInfo (RPC 1044, func_00FE68D8 / func_00FE6BC0) requires F2 <= F3 <= F6:
		//   F2 = CountdownStart (triggers AP-freeze dialog 31310 while F2 < now < F3)
		//   F3 = SeasonEnd / ResetStart (displayed by @ServerResetTime in final 72h)
		//   F6 = ResetEnd / NextSeasonStart (blocks Conquest while F3 < now < F6)
		// Violating F6 < F3 triggers ACV's fallback (ServerNowLocal - 1 year).
		// Setting F2 = F3 = F6 = seasonEnd gives instant 00:00Z rollover with zero
		// lockout while showing the real local reset timestamp during the final 72h.
		seasonEndDT := dateTimeFrom(time.Unix(s.season.EndUnix, 0).UTC())
		return marshalOK(WorldInfo{
			F1: worldID,
			F2: seasonEndDT,
			F3: seasonEndDT,
			F4: false,
			F5: false,
			F6: seasonEndDT,
			F7: false,
			F8: s.season.Number,
		}), false
	case 1054:
		var q RequestGetPlayerEmblem
		if !decode(&q) {
			return rpcError(), false
		}
		p := s.playersByID[q.F1]
		if p == nil && q.F1 == 0 {
			p = s.lookupPlayer(ss.identity)
		}
		if p == nil {
			return marshalOK(PlayerEmblem{F1: []byte{}}), false
		}
		// PlayerEmblem::IsInitialized (0x017587A8, mask 0x7) requires F1..F3.
		return marshalOK(PlayerEmblem{F1: nonNilBytes(p.emblem), F2: p.emblemUGC, F3: false}), false
	case 1074: // RequestGetACData (func_01750708: F1=callerPlayerID, F2=targetPlayerID)
		var q RequestGetACData
		if !decode(&q) {
			return rpcError(), false
		}
		pid := q.F2
		if pid == 0 {
			pid = q.F1
		}
		p := s.playersByID[pid]
		if p == nil && pid == 0 {
			p = s.lookupPlayer(ss.identity)
		}
		if p == nil {
			return marshalOK(ACData{F1: []byte{}}), false
		}
		// ACData::IsInitialized (0x01758640, mask 0x1) requires F1.
		return marshalOK(ACData{F1: nonNilBytes(p.acData)}), false
	case 1075:
		var q RequestRegisterACData
		if !decode(&q) || len(q.F2) > maxACDataBytes {
			return rpcError(), false
		}
		p := s.getOrCreatePlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return rpcError(), false
		}
		prevAC := p.acData
		p.acData = bytes.Clone(q.F2)
		if err := s.persistBlobWhileUnlocking("acdata", p.info.F1, p.acData); err != nil {
			p.acData = prevAC
			return rpcError(), false
		}
		return OKResponse(nil), false
	case 1147:
		// DLCStatusList (IsInitialized 0x0175BEA8 accepts empty body; 0 PSN Store tickets).
		return OKResponse(nil), false
	case 1146:
		var q RequestGetDLCStatus
		if !decode(&q) {
			return rpcError(), false
		}
		// DLCStatus::IsInitialized (0x01758754, mask 0x1F) requires F1..F5.
		return marshalOK(DLCStatus{}), false
	case 1153:
		var q RequestGetDLCAdditionalInfo
		if !decode(&q) {
			return rpcError(), false
		}
		// DLCAdditionalInfo::IsInitialized (0x01758624, mask 0xF) requires F1..F4.
		return marshalOK(DLCAdditionalInfo{}), false
	case 1131:
		var q RequestGetAvailableBossMissionList
		if !decode(&q) {
			return rpcError(), false
		}
		return marshalOK(AvailableBossMissionList{F1: s.activeBossProtoListLocked(time.Now().UTC())}), false
	case 1162:
		return OKResponse(nil), true
	default:
		if resp, disc, handled := s.dispatchNotices(ss, r, time.Now().UTC()); handled {
			return resp, disc
		}
		if resp, disc, handled := s.dispatchShop(ss, r); handled {
			return resp, disc
		}
		if resp, disc, handled := s.dispatchTeamAndEmblem(ss, r); handled {
			return resp, disc
		}
		if resp, disc, handled := s.dispatchMercenary(ss, r); handled {
			return resp, disc
		}
		if resp, disc, handled := s.dispatchSessions(ss, r); handled {
			return resp, disc
		}
		if resp, disc, handled := s.dispatchConquest(ss, r); handled {
			return resp, disc
		}
		if !s.cfg.Verbose {
			s.cfg.Logger.Printf("unknown RPC %d", r.ID)
		}
		return OKResponse(nil), false
	}
}

// Live packet field dumps are never persisted by this package.
