// SPDX-License-Identifier: MIT
package acvd

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// AnnouncementBanner mirrors the operator MOTD banner bridged into ACVD @Welcome.
type AnnouncementBanner struct {
	ID          string
	Level       string
	Title       string
	Message     string
	URL         string
	UpdatedUnix int64
}

// Config configures an embedded or standalone OveredLink ACVD World Server (Verdict War).
type Config struct {
	GateAddr                  string // TCP Login+Auth listener (default 127.0.0.1:50011)
	AuthAddr                  string // Optional separate TCP Auth listener (empty = multiplexed on GateAddr)
	GameAddr                  string // UDP Game listener (default 127.0.0.1:50012)
	AdvertiseIPv4             string // Public IPv4 advertised in Gate/Auth handoffs
	PrivateKey                *rsa.PrivateKey
	DataDir                   string // Persistent directory (<data-dir>/world-acvd)
	RegulationPath            string // Optional regulation.bnd / REGU.DAT path (defaults to <DataDir>/regulation.bnd)
	RegulationPublicBaseURL   string // e.g. "https://vd.overed.link"
	ShopCatalogPath           string // Optional shop_catalog.json path (defaults to <DataDir>/shop_catalog.json if present)
	SeasonDays                int
	BossRotateHours           int
	AllBossesWeekend          bool
	AutoResetTerritories      bool
	MatchFallbackSeconds      int // Seconds before solo/unmatched Prepare falls back to retail PvE/Boss sortie (default 10)
	AnnouncementProvider      func() *AnnouncementBanner
	TicketVerifier            func(ticket []byte) (onlineID string, ok bool)
	TicketVerifierWithSession func(ticket, sessionKey []byte) (onlineID string, ok bool)
	AllowUnverifiedTickets    bool
	Verbose                   bool
	Logger                    *log.Logger
}

const (
	maxSessions              = 1024
	maxSessionsPerIP         = 32
	maxSessionsPerIdentity   = 2
	maxPlayers               = 4096
	maxTeams                 = 1024
	maxUDPPacketsPerSecSess  = 600
	maxBadCWCPerSecSess      = 100
	maxRPCsPerSecSession     = 240
	maxQueuedSessionRPCBytes = 2 << 20
	maxBlobBytes             = 256 << 10
	unboundSessionTTL        = 30 * time.Second
	idleSessionTTL           = 5 * time.Minute
	maxPlayerMoney           = uint64(999_999_999)
	defaultStarterMoney      = uint64(100_000)
	defaultInventoryCapacity = uint32(1200)
	maxOutboundRetransmit    = 256
)

type gateAcceptBucket struct {
	windowStart time.Time
	count       int
}

type udpOutbound struct {
	pkt     ReliablePacket
	sent    time.Time
	retries int
}

type gameSession struct {
	token             [8]byte
	key               []byte // 16-byte CWC gameKey
	onlineID          string
	playerID          uint32
	sourceIP          string
	peer              *net.UDPAddr
	established       bool
	serverSeq         uint16
	remoteSeq         uint16
	remoteSeqInit     bool
	fragCounter       uint16
	reassembler       *Reassembler
	outbound          map[uint16]*udpOutbound
	outboundOrder     []uint16
	lastSeen          time.Time
	lastSent          time.Time
	udpWindowStart    time.Time
	udpWindowCount    int
	badCWCWindowStart time.Time
	badCWCWindowCount int
	rpcWindowStart    time.Time
	rpcWindowCount    int
	noncePrefix       [3]byte
	nonceCounter      uint64
	seenNonces        [4096][11]byte
	seenNonceSet      map[[11]byte]struct{}
	seenNonceCount    int
	seenNonceIdx      int
	rpcQueue          []GameMessage
	rpcQueueBytes     int
	rpcRunning        bool
	rpcClosing        bool
	welcomeRead       bool
	teamSessionID     uint64
	prepareID         uint64
}

func (gs *gameSession) nextNonce() []byte {
	gs.nonceCounter++
	var n [11]byte
	copy(n[0:3], gs.noncePrefix[:])
	binary.BigEndian.PutUint64(n[3:11], gs.nonceCounter)
	return n[:]
}

func (gs *gameSession) recordClientNonce(iv [11]byte) bool {
	if gs.seenNonceSet == nil {
		gs.seenNonceSet = make(map[[11]byte]struct{}, 64)
	}
	if _, exists := gs.seenNonceSet[iv]; exists {
		return false
	}
	if gs.seenNonceCount >= len(gs.seenNonces) {
		delete(gs.seenNonceSet, gs.seenNonces[gs.seenNonceIdx])
	}
	gs.seenNonces[gs.seenNonceIdx] = iv
	gs.seenNonceSet[iv] = struct{}{}
	gs.seenNonceIdx = (gs.seenNonceIdx + 1) % len(gs.seenNonces)
	if gs.seenNonceCount < len(gs.seenNonces) {
		gs.seenNonceCount++
	}
	return true
}

func (gs *gameSession) hasClientNonce(iv [11]byte) bool {
	if gs.seenNonceSet == nil {
		return false
	}
	_, ok := gs.seenNonceSet[iv]
	return ok
}

// --- Persistent Verdict War Domain Models ---

type PlayerRecord struct {
	PlayerID        uint32            `json:"player_id"`
	OnlineID        string            `json:"online_id"`
	PilotName       string            `json:"pilot_name"`
	Comment         string            `json:"comment,omitempty"`
	TeamID          uint32            `json:"team_id"`
	FactionID       uint32            `json:"faction_id"`
	Money           uint64            `json:"money"`
	MoneySynced     bool              `json:"money_synced,omitempty"`
	PlayerRank      uint32            `json:"player_rank"`
	PlayerExp       uint32            `json:"player_exp,omitempty"`
	TitleID         uint32            `json:"title_id"`
	RegionID        uint32            `json:"region_id"`
	EmblemUGC       uint64            `json:"emblem_ugc,omitempty"`
	GarageThemeID   uint32            `json:"garage_theme_id,omitempty"`
	GaragePropsMask uint64            `json:"garage_props_mask,omitempty"`
	InventoryCap    uint32            `json:"inventory_cap"`
	MercActive      bool              `json:"merc_active,omitempty"`
	MercFee         uint32            `json:"merc_fee,omitempty"`
	MercComment     string            `json:"merc_comment,omitempty"`
	MercWins        uint32            `json:"merc_wins,omitempty"`
	MercMatches     uint32            `json:"merc_matches,omitempty"`
	MercRecentPay   []uint64          `json:"merc_recent_pay,omitempty"`
	MercRegUnix     int64             `json:"merc_reg_unix,omitempty"`
	Wins            uint32            `json:"wins,omitempty"`
	Losses          uint32            `json:"losses,omitempty"`
	BossDefeats     uint32            `json:"boss_defeats,omitempty"`
	BossDefeatsByID map[uint32]uint32 `json:"boss_defeats_by_id,omitempty"`
	Score           uint32            `json:"score,omitempty"`
	UnacSlots       []uint32          `json:"unac_slots,omitempty"`
	OwnedParts      []OwnedPartRecord `json:"owned_parts,omitempty"`
	OwnedKeyItems   []KeyItemRecord   `json:"owned_key_items,omitempty"`
	Notices         []NoticeRecord    `json:"notices,omitempty"`
	LastSeenUnix    int64             `json:"last_seen_unix"`
}

type OwnedPartRecord struct {
	ItemID   uint64 `json:"item_id"`
	Category uint32 `json:"category"`
	PartID   uint32 `json:"part_id"`
	TuneType int32  `json:"tune_type,omitempty"`
	Count    uint32 `json:"count"`
	Name     string `json:"name,omitempty"`
}

type KeyItemRecord struct {
	Category uint32 `json:"category"`
	KeyID    uint32 `json:"key_id"`
	Serial   uint64 `json:"serial"`
}

type NoticeRecord struct {
	ID       uint32 `json:"id"`
	Type     uint32 `json:"type"`
	SenderID uint32 `json:"sender_id"`
	Body     string `json:"body"`
	TimeUnix int64  `json:"time_unix"`
}

type TeamRecord struct {
	TeamID       uint32            `json:"team_id"`
	LeaderID     uint32            `json:"leader_id"`
	Name         string            `json:"name"`
	Comment      string            `json:"comment,omitempty"`
	Tag          string            `json:"tag,omitempty"`
	JoinType     uint32            `json:"join_type"`
	PlayStyle    uint32            `json:"play_style"`
	RegionID     uint32            `json:"region_id"`
	LanguageID   uint32            `json:"language_id"`
	FactionID    uint32            `json:"faction_id"`
	TeamLevel    uint32            `json:"team_level"`
	TeamPoints   uint32            `json:"team_points"`
	Wins         uint32            `json:"wins"`
	Losses       uint32            `json:"losses"`
	Recruiting   uint32            `json:"recruiting"`
	AreaID       uint32            `json:"area_id"`
	EmblemUGC    uint64            `json:"emblem_ugc,omitempty"`
	PasswordHash string            `json:"password_hash,omitempty"`
	PasswordHint string            `json:"password_hint,omitempty"`
	ColorMain    uint32            `json:"color_main"`
	ColorSub     uint32            `json:"color_sub"`
	Members      []uint32          `json:"members"`
	MemberRoles  map[uint32]uint32 `json:"member_roles,omitempty"`
	Comments     map[uint32]string `json:"comments,omitempty"`
	CreatedUnix  int64             `json:"created_unix"`
	UpdatedUnix  int64             `json:"updated_unix"`
}

type AreaState struct {
	ID                 uint32 `json:"id"`
	Code               string `json:"code"`
	Name               string `json:"name"`
	ControllingFaction uint32 `json:"controlling_faction"`
	Power              int32  `json:"power"`
	FrontlineBase      uint32 `json:"frontline_base,omitempty"` // 1..8 (8 = Tower / V DAY)
	BaseAP             int32  `json:"base_ap,omitempty"`        // 0..1000 per base
	VDayDeadlineUnix   int64  `json:"vday_deadline_unix,omitempty"`
	SiriusPoints       uint32 `json:"sirius_points"`
	VenidePoints       uint32 `json:"venide_points"`
	EvergreenPoints    uint32 `json:"evergreen_points"`
	BattlesWon         uint32 `json:"battles_won"`
	UpdatedUnix        int64  `json:"updated_unix"`
}

type SeasonState struct {
	Number       uint32 `json:"number"`
	StartUnix    int64  `json:"start_unix"`
	EndUnix      int64  `json:"end_unix"`
	GraceEndUnix int64  `json:"grace_end_unix,omitempty"` // 24h post-season free-boss grace period
	Phase        uint32 `json:"phase"`                    // 1 = active war, 2 = post-season grace period
}

// PilotStanding is a public, privacy-safe pilot leaderboard entry for Verdict War
// and archived 60-day season snapshots.
type PilotStanding struct {
	Rank        int    `json:"rank"`
	Pilot       string `json:"pilot"`
	TeamName    string `json:"team_name,omitempty"`
	TeamTag     string `json:"team_tag,omitempty"`
	Faction     string `json:"faction,omitempty"`
	PlayerRank  uint32 `json:"player_rank,omitempty"`
	Score       uint32 `json:"score,omitempty"`
	Wins        uint32 `json:"wins,omitempty"`
	BossDefeats uint32 `json:"boss_defeats,omitempty"`
	MercWins    uint32 `json:"merc_wins,omitempty"`
}

type SeasonArchive struct {
	Number            uint32          `json:"number"`
	Name              string          `json:"name,omitempty"`
	StartUnix         int64           `json:"start_unix"`
	EndUnix           int64           `json:"end_unix"`
	WinnerFaction     uint32          `json:"winner_faction"`
	WinnerFactionName string          `json:"winner_faction_name,omitempty"`
	TotalAreas        int             `json:"total_areas,omitempty"`
	SiriusAreas       int             `json:"sirius_areas"`
	VenideAreas       int             `json:"venide_areas"`
	EvergreenAreas    int             `json:"evergreen_areas"`
	BattlesFought     uint64          `json:"battles_fought,omitempty"`
	TopTeam           string          `json:"top_team,omitempty"`
	TopTeamTag        string          `json:"top_team_tag,omitempty"`
	TeamCount         int             `json:"team_count,omitempty"`
	PilotCount        int             `json:"pilot_count,omitempty"`
	TopTeams          []TopTeamView   `json:"top_teams,omitempty"`
	TopPilots         []PilotStanding `json:"top_pilots,omitempty"`
}

func cloneSeasonArchives(src []SeasonArchive) []SeasonArchive {
	if len(src) == 0 {
		return nil
	}
	out := make([]SeasonArchive, len(src))
	for i, a := range src {
		out[i] = a
		if len(a.TopTeams) > 0 {
			out[i].TopTeams = append([]TopTeamView(nil), a.TopTeams...)
		}
		if len(a.TopPilots) > 0 {
			out[i].TopPilots = append([]PilotStanding(nil), a.TopPilots...)
		}
	}
	return out
}

type TeamSession struct {
	SessionID   uint64
	TeamID      uint32
	HostID      uint32
	HostOnline  string
	RoomArchive []byte
	State       int32
	Members     map[uint32]string // playerID -> onlineID
	UpdatedAt   time.Time
}

type PrepareTicket struct {
	PrepareID         uint64
	TeamID            uint32
	FactionID         uint32
	HostID            uint32
	AreaID            uint32
	MissionID         uint32
	SortieKind        uint32 // 0=normal, 1=special/boss
	IsSpecial         bool
	Dispatched        bool
	MatchedPrepareID  uint64
	OpponentHostID    uint32
	OpponentTeamID    uint32
	OpponentFactionID uint32
	IsPvE             bool
	Negotiating       bool
	CreatedAt         time.Time
}

type Server struct {
	cfg Config
	log *log.Logger

	mu             sync.Mutex
	persistMu      sync.Mutex
	flushMu        sync.Mutex
	stateGen       uint64
	lastWrittenGen uint64
	persistDirty   bool
	lastPersistErr string
	pendingBlobs   map[blobKey]blobWriteOp
	persistWake    chan struct{}
	persistStop    chan struct{}

	store      *acvdStore
	regulation *RegulationService

	gateLn  net.Listener
	authLn  net.Listener
	gameUDP *net.UDPConn
	started bool
	closed  bool

	gateConns        map[net.Conn]string
	gateConnsByIP    map[string]int
	gateAcceptLimits map[string]*gateAcceptBucket
	gateRSASem       chan struct{}

	sessionsByToken map[[8]byte]*gameSession
	sessionsByID    map[uint32]*gameSession
	sessionsByIP    map[string]int

	players     map[string]*PlayerRecord // lowercase onlineID -> player
	playersByID map[uint32]*PlayerRecord
	teams       map[uint32]*TeamRecord
	areas       map[uint32]*AreaState
	season      SeasonState
	hallOfFame  []SeasonArchive
	headlines   []HeadLineNews

	teamSessions map[uint64]*TeamSession
	prepares     map[uint64]*PrepareTicket
	memBlobs     map[blobKey][]byte
	ugcOwners    map[uint64]uint32
	shopCatalog  *ShopCatalog

	nextPlayerID uint32
	nextTeamID   uint32
	nextUGCID    uint64
	nextItemID   uint64
	nextKeySer   uint64
	nextNoticeID uint32
	nextSessID   uint64
	nextPrepID   uint64

	ioWG      sync.WaitGroup
	persistWG sync.WaitGroup
}

func New(cfg Config) (*Server, error) {
	if cfg.PrivateKey == nil || cfg.PrivateKey.N.BitLen() != 2048 {
		return nil, errors.New("acvd: RSA-2048 private key required")
	}
	if err := cfg.PrivateKey.Validate(); err != nil {
		return nil, err
	}
	cfg.PrivateKey.Precompute()
	if cfg.GateAddr == "" {
		cfg.GateAddr = "127.0.0.1:50011"
	}
	if cfg.GameAddr == "" {
		cfg.GameAddr = "127.0.0.1:50012"
	}
	if cfg.AdvertiseIPv4 == "" {
		cfg.AdvertiseIPv4 = "127.0.0.1"
	}
	if cfg.SeasonDays <= 0 || cfg.SeasonDays > 365 {
		cfg.SeasonDays = 60
	}
	if cfg.BossRotateHours <= 0 {
		cfg.BossRotateHours = 168
	}
	if cfg.MatchFallbackSeconds <= 0 {
		cfg.MatchFallbackSeconds = 10
	}

	// Refuse non-loopback Gate/Game bind without cryptographic ticket verification unless explicitly overridden.
	if cfg.TicketVerifier == nil && cfg.TicketVerifierWithSession == nil && !cfg.AllowUnverifiedTickets {
		if !isLoopbackAddr(cfg.GateAddr) || !isLoopbackAddr(cfg.GameAddr) || (cfg.AuthAddr != "" && !isLoopbackAddr(cfg.AuthAddr)) {
			return nil, errors.New("acvd: refusing non-loopback bind without cryptographic TicketVerifier (pass -world-ticket-pubkey or dev-only -world-allow-unverified-tickets)")
		}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stderr, "acvd-world: ", log.LstdFlags)
	}

	s := &Server{
		cfg:              cfg,
		log:              logger,
		pendingBlobs:     make(map[blobKey]blobWriteOp),
		persistWake:      make(chan struct{}, 1),
		persistStop:      make(chan struct{}),
		gateConns:        make(map[net.Conn]string),
		gateConnsByIP:    make(map[string]int),
		gateAcceptLimits: make(map[string]*gateAcceptBucket),
		gateRSASem:       make(chan struct{}, 16),
		sessionsByToken:  make(map[[8]byte]*gameSession),
		sessionsByID:     make(map[uint32]*gameSession),
		sessionsByIP:     make(map[string]int),
		players:          make(map[string]*PlayerRecord),
		playersByID:      make(map[uint32]*PlayerRecord),
		teams:            make(map[uint32]*TeamRecord),
		areas:            make(map[uint32]*AreaState),
		teamSessions:     make(map[uint64]*TeamSession),
		prepares:         make(map[uint64]*PrepareTicket),
		memBlobs:         make(map[blobKey][]byte),
		ugcOwners:        make(map[uint64]uint32),
		nextPlayerID:     1,
		nextTeamID:       1,
		nextUGCID:        1000,
		nextItemID:       10000,
		nextKeySer:       1,
		nextNoticeID:     1,
		nextSessID:       100,
		nextPrepID:       100,
	}

	s.initDefaultWorldLocked(time.Now().UTC())

	if cfg.DataDir != "" {
		st, err := openACVDStore(cfg.DataDir)
		if err != nil {
			return nil, err
		}
		s.store = st
		if err := s.loadStateFromStore(); err != nil {
			return nil, err
		}
	}

	regPath := strings.TrimSpace(cfg.RegulationPath)
	if regPath == "" && cfg.DataDir != "" {
		regPath = filepath.Join(cfg.DataDir, "regulation.bnd")
	}
	if regPath != "" {
		s.regulation = NewRegulationService(regPath, cfg.PrivateKey, cfg.RegulationPublicBaseURL)
	}

	shopPath := strings.TrimSpace(cfg.ShopCatalogPath)
	explicitShopPath := shopPath != ""
	if shopPath == "" && cfg.DataDir != "" {
		candidate := filepath.Join(cfg.DataDir, "shop_catalog.json")
		if _, err := os.Stat(candidate); err == nil {
			shopPath = candidate
		}
	}
	if shopPath != "" {
		cat, err := LoadShopCatalog(shopPath)
		if err != nil {
			if explicitShopPath {
				return nil, fmt.Errorf("acvd: load shop catalog: %w", err)
			}
			logger.Printf("acvd: ignoring invalid shop catalog %s: %v", shopPath, err)
		} else {
			s.shopCatalog = cat
			logger.Printf("acvd: loaded shop catalog %s (%d parts, %d key items)", shopPath, len(cat.Parts), len(cat.KeyItems))
		}
	}

	return s, nil
}

func (s *Server) initDefaultWorldLocked(now time.Time) {
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if s.season.Number == 0 {
		s.season = SeasonState{
			Number:    1,
			StartUnix: dayStart.Unix(),
			EndUnix:   dayStart.AddDate(0, 0, s.cfg.SeasonDays).Unix(),
			Phase:     1,
		}
	}
	for _, spec := range DefaultVerdictAreas {
		if a, ok := s.areas[spec.ID]; !ok {
			s.areas[spec.ID] = &AreaState{
				ID:                 spec.ID,
				Code:               spec.Code,
				Name:               spec.Name,
				ControllingFaction: spec.DefaultFaction,
				FrontlineBase:      1,
				BaseAP:             1000,
				Power:              1000,
				UpdatedUnix:        now.Unix(),
			}
		} else {
			a.Code = spec.Code
			a.Name = spec.Name
			if a.FrontlineBase == 0 || a.FrontlineBase > 8 {
				a.FrontlineBase = 1
			}
			if a.BaseAP == 0 && a.Power > 0 {
				a.BaseAP = 1000
			}
		}
	}
	if len(s.headlines) == 0 {
		// worldnewsparam.bin [1] = War Start.
		s.headlines = append(s.headlines, HeadLineNews{
			F1:   1,
			F2:   s.season.Number,
			Time: DateTimeFromTime(now.UTC()),
		})
	}
}

// RegulationHandler returns the HTTP handler serving /regulation/contents_101.bin and /regulation/regulation.bnd.
func (s *Server) RegulationHandler() *RegulationService {
	return s.regulation
}

// SetAnnouncementProvider dynamically attaches or updates the operator MOTD banner source.
func (s *Server) SetAnnouncementProvider(fn func() *AnnouncementBanner) {
	s.mu.Lock()
	s.cfg.AnnouncementProvider = fn
	s.mu.Unlock()
}

// PublicKeyPEM returns this ACVD server's PKCS#1 RSA-2048 public key PEM.
func (s *Server) PublicKeyPEM() []byte {
	if s == nil || s.cfg.PrivateKey == nil {
		return nil
	}
	return worldcore.PublicKeyPEM(&s.cfg.PrivateKey.PublicKey)
}

func (s *Server) GateAddr() net.Addr {
	if s.gateLn == nil {
		return nil
	}
	return s.gateLn.Addr()
}

func (s *Server) GameAddr() net.Addr {
	if s.gameUDP == nil {
		return nil
	}
	return s.gameUDP.LocalAddr()
}

func (s *Server) authPort() uint16 {
	if s.authLn != nil {
		if ta, ok := s.authLn.Addr().(*net.TCPAddr); ok {
			return uint16(ta.Port)
		}
	}
	if s.gateLn != nil {
		if ta, ok := s.gateLn.Addr().(*net.TCPAddr); ok {
			return uint16(ta.Port)
		}
	}
	return 0
}

func (s *Server) gamePort() uint16 {
	if s.gameUDP != nil {
		if ua, ok := s.gameUDP.LocalAddr().(*net.UDPAddr); ok {
			return uint16(ua.Port)
		}
	}
	return 0
}

func (s *Server) Start() error {
	s.mu.Lock()
	if s.started || s.closed {
		s.mu.Unlock()
		return errors.New("acvd: server already started or closed")
	}
	gateLn, err := net.Listen("tcp", s.cfg.GateAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("acvd gate listen %s: %w", s.cfg.GateAddr, err)
	}
	var authLn net.Listener
	if s.cfg.AuthAddr != "" {
		authLn, err = net.Listen("tcp", s.cfg.AuthAddr)
		if err != nil {
			_ = gateLn.Close()
			s.mu.Unlock()
			return fmt.Errorf("acvd auth listen %s: %w", s.cfg.AuthAddr, err)
		}
	}
	uaddr, err := net.ResolveUDPAddr("udp", s.cfg.GameAddr)
	if err != nil {
		_ = gateLn.Close()
		if authLn != nil {
			_ = authLn.Close()
		}
		s.mu.Unlock()
		return fmt.Errorf("acvd game resolve %s: %w", s.cfg.GameAddr, err)
	}
	gameUDP, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		_ = gateLn.Close()
		if authLn != nil {
			_ = authLn.Close()
		}
		s.mu.Unlock()
		return fmt.Errorf("acvd game listen %s: %w", s.cfg.GameAddr, err)
	}
	_ = gameUDP.SetReadBuffer(2 << 20)
	_ = gameUDP.SetWriteBuffer(2 << 20)
	s.gateLn = gateLn
	s.authLn = authLn
	s.gameUDP = gameUDP
	s.started = true
	s.ioWG.Add(3) // gate, gameLoop, tickLoop
	if authLn != nil {
		s.ioWG.Add(1)
	}
	if s.store != nil {
		s.persistWG.Add(1)
		go s.persistLoop()
	}
	s.mu.Unlock()

	go s.serveGateListener(gateLn)
	if authLn != nil {
		go s.serveGateListener(authLn)
	}
	go s.gameLoop()
	go s.tickLoop()
	return nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	gateLn := s.gateLn
	authLn := s.authLn
	gameUDP := s.gameUDP
	for c := range s.gateConns {
		_ = c.Close()
	}
	for _, gs := range s.sessionsByToken {
		gs.rpcClosing = true
	}
	s.mu.Unlock()

	if gateLn != nil {
		_ = gateLn.Close()
	}
	if authLn != nil {
		_ = authLn.Close()
	}
	if gameUDP != nil {
		_ = gameUDP.Close()
	}
	s.ioWG.Wait()

	if s.store != nil {
		close(s.persistStop)
		s.persistWG.Wait()
		if err := s.flushNow(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) registerGameSession(onlineID string, gameKey []byte, ip string) ([8]byte, error) {
	var tok [8]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return tok, err
	}
	var pfx [3]byte
	_, _ = rand.Read(pfx[:])
	var seqBuf [2]byte
	_, _ = rand.Read(seqBuf[:])
	initSeq := binary.BigEndian.Uint16(seqBuf[:]) & 4095

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return tok, errors.New("acvd: server closed")
	}
	if len(s.sessionsByToken) >= maxSessions || s.sessionsByIP[ip] >= maxSessionsPerIP {
		return tok, errors.New("acvd: session limit reached")
	}

	// Enforce per-identity concurrent session cap by evicting oldest duplicate.
	lowID := strings.ToLower(onlineID)
	var dupes []*gameSession
	for _, existing := range s.sessionsByToken {
		if strings.ToLower(existing.onlineID) == lowID {
			dupes = append(dupes, existing)
		}
	}
	if len(dupes) >= maxSessionsPerIdentity {
		sort.Slice(dupes, func(i, j int) bool { return dupes[i].lastSeen.Before(dupes[j].lastSeen) })
		for _, old := range dupes[:len(dupes)-maxSessionsPerIdentity+1] {
			s.evictSessionLocked(old)
		}
	}

	p := s.ensurePlayerLocked(onlineID)
	now := time.Now()
	gs := &gameSession{
		token:       tok,
		key:         append([]byte(nil), gameKey...),
		onlineID:    onlineID,
		playerID:    p.PlayerID,
		sourceIP:    ip,
		serverSeq:   initSeq,
		reassembler: NewReassembler(),
		outbound:    make(map[uint16]*udpOutbound),
		lastSeen:    now,
		lastSent:    now,
		noncePrefix: pfx,
	}
	s.sessionsByToken[tok] = gs
	s.sessionsByID[p.PlayerID] = gs
	s.sessionsByIP[ip]++
	return tok, nil
}

func (s *Server) evictSessionLocked(gs *gameSession) {
	if gs == nil {
		return
	}
	delete(s.sessionsByToken, gs.token)
	if cur, ok := s.sessionsByID[gs.playerID]; ok && cur == gs {
		delete(s.sessionsByID, gs.playerID)
	}
	if s.sessionsByIP[gs.sourceIP] <= 1 {
		delete(s.sessionsByIP, gs.sourceIP)
	} else {
		s.sessionsByIP[gs.sourceIP]--
	}
	gs.rpcClosing = true
	if gs.teamSessionID != 0 {
		s.leaveTeamSessionLocked(gs.playerID, gs.teamSessionID)
		gs.teamSessionID = 0
	}
	if gs.prepareID != 0 {
		delete(s.prepares, gs.prepareID)
		gs.prepareID = 0
	}
}

func (s *Server) gameLoop() {
	defer s.ioWG.Done()
	buf := make([]byte, UDPMaxDatagramSize)
	for {
		n, peer, err := s.gameUDP.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 37 {
			continue
		}
		var tok [8]byte
		copy(tok[:], buf[0:8])
		now := time.Now()

		s.mu.Lock()
		gs, ok := s.sessionsByToken[tok]
		if !ok {
			s.mu.Unlock()
			continue
		}
		if now.Sub(gs.udpWindowStart) >= time.Second {
			gs.udpWindowStart = now
			gs.udpWindowCount = 0
		}
		gs.udpWindowCount++
		if gs.udpWindowCount > maxUDPPacketsPerSecSess {
			s.mu.Unlock()
			continue
		}
		key := gs.key
		s.mu.Unlock()

		_, iv, _, pt, err := OpenClientUDPDatagram(key, buf[:n])
		if err != nil {
			if s.cfg.Verbose && s.log != nil {
				s.log.Printf("udp cwc open err from %v (len=%d): %v", peer, n, err)
			}
			s.mu.Lock()
			if cur, exists := s.sessionsByToken[tok]; exists && cur == gs {
				if now.Sub(gs.badCWCWindowStart) >= time.Second {
					gs.badCWCWindowStart = now
					gs.badCWCWindowCount = 0
				}
				gs.badCWCWindowCount++
			}
			s.mu.Unlock()
			continue
		}

		pkt, err := DecodeReliablePacket(pt)
		if err != nil {
			if s.cfg.Verbose && s.log != nil {
				preview := pt
				if len(preview) > 24 {
					preview = preview[:24]
				}
				s.log.Printf("udp decode reliable err from %v (pt_len=%d head=%x): %v", peer, len(pt), preview, err)
			}
			continue
		}

		s.mu.Lock()
		if cur, exists := s.sessionsByToken[tok]; !exists || cur != gs {
			s.mu.Unlock()
			continue
		}
		if !gs.recordClientNonce(iv) {
			s.mu.Unlock()
			continue
		}
		// Allow replay-safe NAT port/IP roaming for authenticated post-SYN packets.
		if gs.peer == nil || !gs.peer.IP.Equal(peer.IP) || gs.peer.Port != peer.Port {
			gs.peer = &net.UDPAddr{IP: append(net.IP(nil), peer.IP...), Port: peer.Port, Zone: peer.Zone}
		}
		gs.lastSeen = now

		var toSend []ReliablePacket
		var readyMsg *GameMessage
		var closedSess bool

		switch pkt.Opcode {
		case OpSYN:
			if s.cfg.Verbose && s.log != nil {
				s.log.Printf("udp SYN (%s) seq=%d payload=%x", gs.onlineID, pkt.LocalSeq, pkt.Payload)
			}
			gs.remoteSeq = pkt.LocalSeq
			gs.remoteSeqInit = true
			gs.established = true
			synPayload := []byte{0x12, 0x10, 0x03, 0x01, 0, 0, 0x3F, 0xFF}
			if len(pkt.Payload) == 8 && pkt.Payload[0] == 0x12 && pkt.Payload[1] == 0x10 {
				synPayload[2] = pkt.Payload[2]
				synPayload[3] = pkt.Payload[3]
			}
			synAck := ReliablePacket{
				LocalSeq:  gs.serverSeq,
				RemoteSeq: gs.remoteSeq,
				Opcode:    OpSYNACK,
				Window:    0xFF,
				Payload:   synPayload,
			}
			gs.queueOutboundLocked(synAck, now)
			gs.serverSeq = (gs.serverSeq + 1) & 4095
			toSend = append(toSend, synAck)

		case OpACK, OpSYNACK:
			gs.ackOutboundLocked(pkt.RemoteSeq)

		case OpRetransmit:
			gs.ackOutboundLocked(pkt.RemoteSeq)
			nextSeq := (pkt.RemoteSeq + 1) & 4095
			if ob, found := gs.outbound[nextSeq]; found {
				ob.pkt.RemoteSeq = gs.remoteSeq
				ob.sent = now
				ob.retries++
				toSend = append(toSend, ob.pkt)
			}

		case OpHBT:
			gs.ackOutboundLocked(pkt.RemoteSeq)
			toSend = append(toSend, ReliablePacket{
				LocalSeq:  gs.serverSeq,
				RemoteSeq: gs.remoteSeq,
				Opcode:    OpACK,
				Window:    0xFF,
			})

		case OpFIN, OpFINACK:
			finAck := ReliablePacket{
				LocalSeq:  gs.serverSeq,
				RemoteSeq: pkt.LocalSeq,
				Opcode:    OpFINACK,
				Window:    0xFF,
			}
			toSend = append(toSend, finAck)
			closedSess = true

		case OpRST:
			closedSess = true

		case OpDAT, OpDATACK:
			gs.ackOutboundLocked(pkt.RemoteSeq)
			if !gs.established {
				gs.established = true
			}
			// Accept new or duplicate sequence numbers; advance cumulative remoteSeq monotonically.
			if !gs.remoteSeqInit || seqDist12(pkt.LocalSeq, gs.remoteSeq) < 2048 {
				if !gs.remoteSeqInit || pkt.LocalSeq != gs.remoteSeq {
					gs.remoteSeq = pkt.LocalSeq
					gs.remoteSeqInit = true
					m, rerr := gs.reassembler.Add(pkt.Payload, now)
					if rerr != nil && s.cfg.Verbose {
						s.log.Printf("fragment error (%s): %v", gs.onlineID, rerr)
					} else if m != nil {
						readyMsg = m
					}
				}
			}
			// Always ACK incoming DAT/DAT_ACK promptly.
			toSend = append(toSend, ReliablePacket{
				LocalSeq:  gs.serverSeq,
				RemoteSeq: gs.remoteSeq,
				Opcode:    OpACK,
				Window:    0xFF,
			})
		}

		// Enqueue completed RPC onto session worker (non-blocking gameLoop!).
		if readyMsg != nil && !gs.rpcClosing {
			if now.Sub(gs.rpcWindowStart) >= time.Second {
				gs.rpcWindowStart = now
				gs.rpcWindowCount = 0
			}
			gs.rpcWindowCount++
			if gs.rpcWindowCount <= maxRPCsPerSecSession && gs.rpcQueueBytes+len(readyMsg.Payload) <= maxQueuedSessionRPCBytes {
				gs.rpcQueue = append(gs.rpcQueue, *readyMsg)
				gs.rpcQueueBytes += len(readyMsg.Payload)
				if !gs.rpcRunning {
					gs.rpcRunning = true
					s.ioWG.Add(1)
					go s.runSessionRPCWorker(gs)
				}
			}
		}

		peerCopy := gs.peer
		var wireDatagrams [][]byte
		for _, outPkt := range toSend {
			if raw, err := EncodeReliablePacket(outPkt); err == nil {
				if dg, err := worldcore.SealServerPacket(gs.key, gs.nextNonce(), raw); err == nil {
					wireDatagrams = append(wireDatagrams, dg)
					gs.lastSent = now
				}
			}
		}
		if closedSess {
			s.evictSessionLocked(gs)
		}
		s.mu.Unlock()

		if peerCopy != nil {
			for _, dg := range wireDatagrams {
				_, _ = s.gameUDP.WriteToUDP(dg, peerCopy)
			}
		}
	}
}

func (gs *gameSession) queueOutboundLocked(pkt ReliablePacket, now time.Time) {
	if len(gs.outboundOrder) >= maxOutboundRetransmit {
		oldest := gs.outboundOrder[0]
		gs.outboundOrder = gs.outboundOrder[1:]
		delete(gs.outbound, oldest)
	}
	gs.outbound[pkt.LocalSeq] = &udpOutbound{pkt: pkt, sent: now}
	gs.outboundOrder = append(gs.outboundOrder, pkt.LocalSeq)
}

func (gs *gameSession) ackOutboundLocked(ack uint16) {
	if len(gs.outboundOrder) == 0 {
		return
	}
	keep := gs.outboundOrder[:0]
	for _, seq := range gs.outboundOrder {
		if seqDist12(ack, seq) < 2048 {
			delete(gs.outbound, seq)
		} else {
			keep = append(keep, seq)
		}
	}
	gs.outboundOrder = keep
}

func (s *Server) runSessionRPCWorker(gs *gameSession) {
	defer s.ioWG.Done()
	for {
		s.mu.Lock()
		if gs.rpcClosing || len(gs.rpcQueue) == 0 {
			gs.rpcRunning = false
			s.mu.Unlock()
			return
		}
		req := gs.rpcQueue[0]
		gs.rpcQueue = gs.rpcQueue[1:]
		gs.rpcQueueBytes -= len(req.Payload)
		s.mu.Unlock()

		replyPayload, errCode, errDetail := s.dispatchRPC(gs, req)
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("rpc (%s) type=0x%04x idx=%x req=%dB -> reply=%dB err=%d/%d", gs.onlineID, req.MsgType, req.MsgIndex, len(req.Payload), len(replyPayload), errCode, errDetail)
		}
		s.sendGameReply(gs, req, replyPayload, errCode, errDetail)
	}
}

func (s *Server) sendGameReply(gs *gameSession, req GameMessage, payload []byte, errResult, errDetail uint32) {
	s.mu.Lock()
	if cur, ok := s.sessionsByToken[gs.token]; !ok || cur != gs || gs.peer == nil {
		s.mu.Unlock()
		return
	}
	gs.fragCounter++
	frags, err := EncodeGameReplyFragments(GameMessage{
		MsgIndex:      req.MsgIndex,
		Payload:       payload,
		PacketCounter: gs.fragCounter,
	}, errResult, errDetail, UDPMaxReplyFragBody)
	if err != nil {
		s.mu.Unlock()
		return
	}
	now := time.Now()
	peer := gs.peer
	wire := make([][]byte, 0, len(frags))
	for _, frag := range frags {
		pkt := ReliablePacket{
			LocalSeq:  gs.serverSeq,
			RemoteSeq: gs.remoteSeq,
			Opcode:    OpDATACK,
			Window:    0xFF,
			Payload:   frag,
		}
		gs.queueOutboundLocked(pkt, now)
		gs.serverSeq = (gs.serverSeq + 1) & 4095
		if raw, err := EncodeReliablePacket(pkt); err == nil {
			if dg, err := worldcore.SealServerPacket(gs.key, gs.nextNonce(), raw); err == nil {
				wire = append(wire, dg)
				gs.lastSent = now
			}
		}
	}
	s.mu.Unlock()

	for _, dg := range wire {
		_, _ = s.gameUDP.WriteToUDP(dg, peer)
	}
}

// SendTypedPush delivers a typed 0x0320 server push to an online player over reliable UDP.
func (s *Server) SendTypedPush(playerID uint32, subtype uint32, protoPayload []byte) bool {
	s.mu.Lock()
	gs, ok := s.sessionsByID[playerID]
	if !ok || gs == nil || gs.peer == nil || !gs.established {
		s.mu.Unlock()
		return false
	}
	gs.fragCounter++
	frags, err := EncodeTypedPushFragments(gs.fragCounter, subtype, protoPayload, UDPMaxReplyFragBody)
	if err != nil {
		s.mu.Unlock()
		return false
	}
	now := time.Now()
	peer := gs.peer
	wire := make([][]byte, 0, len(frags))
	for _, frag := range frags {
		pkt := ReliablePacket{
			LocalSeq:  gs.serverSeq,
			RemoteSeq: gs.remoteSeq,
			Opcode:    OpDATACK,
			Window:    0xFF,
			Payload:   frag,
		}
		gs.queueOutboundLocked(pkt, now)
		gs.serverSeq = (gs.serverSeq + 1) & 4095
		if raw, err := EncodeReliablePacket(pkt); err == nil {
			if dg, err := worldcore.SealServerPacket(gs.key, gs.nextNonce(), raw); err == nil {
				wire = append(wire, dg)
				gs.lastSent = now
			}
		}
	}
	s.mu.Unlock()

	for _, dg := range wire {
		_, _ = s.gameUDP.WriteToUDP(dg, peer)
	}
	return true
}

func (s *Server) tickLoop() {
	defer s.ioWG.Done()
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		type outgoing struct {
			peer *net.UDPAddr
			data []byte
		}
		var sends []outgoing

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		// Autonomous 60-day Verdict War season rollover at 00:00Z.
		s.checkSeasonRolloverLocked(now.UTC())

		var evict []*gameSession
		for _, gs := range s.sessionsByToken {
			ttl := idleSessionTTL
			if !gs.established {
				ttl = unboundSessionTTL
			}
			if now.Sub(gs.lastSeen) > ttl {
				evict = append(evict, gs)
				continue
			}
			if gs.peer == nil {
				continue
			}
			// Retransmit unacked reliable outbound packets up to 10 times.
			for _, seq := range gs.outboundOrder {
				ob := gs.outbound[seq]
				if ob == nil {
					continue
				}
				if now.Sub(ob.sent) >= time.Second {
					if ob.retries >= 10 {
						evict = append(evict, gs)
						break
					}
					ob.retries++
					ob.sent = now
					ob.pkt.RemoteSeq = gs.remoteSeq
					if raw, err := EncodeReliablePacket(ob.pkt); err == nil {
						if dg, err := worldcore.SealServerPacket(gs.key, gs.nextNonce(), raw); err == nil {
							sends = append(sends, outgoing{peer: gs.peer, data: dg})
							gs.lastSent = now
						}
					}
				}
			}
			// Periodic heartbeat every 15s on established idle sessions.
			if gs.established && now.Sub(gs.lastSent) >= 15*time.Second {
				hbt := ReliablePacket{LocalSeq: gs.serverSeq, RemoteSeq: gs.remoteSeq, Opcode: OpHBT, Window: 0xFF}
				if raw, err := EncodeReliablePacket(hbt); err == nil {
					if dg, err := worldcore.SealServerPacket(gs.key, gs.nextNonce(), raw); err == nil {
						sends = append(sends, outgoing{peer: gs.peer, data: dg})
						gs.lastSent = now
					}
				}
			}
		}
		for _, gs := range evict {
			s.evictSessionLocked(gs)
		}
		// Expire stale matchmaking prepares (>15m).
		for pid, prep := range s.prepares {
			if now.Sub(prep.CreatedAt) > 15*time.Minute {
				delete(s.prepares, pid)
			}
		}
		matchPushes := s.matchmakePreparesLocked(now)
		s.mu.Unlock()

		for _, send := range sends {
			_, _ = s.gameUDP.WriteToUDP(send.data, send.peer)
		}
		for _, mp := range matchPushes {
			s.SendTypedPush(mp.playerID, PushSubtypeMatchingResult, mp.body)
		}
	}
}

type queuedPush struct {
	playerID uint32
	body     []byte
}

func (s *Server) appendHeadlineLocked(kind, f2, f3, f4, f5 uint32, now time.Time) {
	s.headlines = append(s.headlines, HeadLineNews{
		F1:   kind,
		F2:   f2,
		F3:   f3,
		F4:   f4,
		F5:   f5,
		Time: DateTimeFromTime(now.UTC()),
	})
	if len(s.headlines) > 32 {
		s.headlines = s.headlines[len(s.headlines)-32:]
	}
	s.markDirtyLocked()
}

func (s *Server) sessionRecipientsLocked(hostID uint32) []uint32 {
	out := []uint32{hostID}
	if gs, ok := s.sessionsByID[hostID]; ok && gs.teamSessionID != 0 {
		if ts, ok := s.teamSessions[gs.teamSessionID]; ok {
			for pid := range ts.Members {
				if pid != hostID {
					out = append(out, pid)
				}
			}
		}
	}
	return out
}

func areaSpecByID(areaID uint32) AreaSpec {
	for _, spec := range DefaultVerdictAreas {
		if spec.ID == areaID {
			return spec
		}
	}
	return DefaultVerdictAreas[0]
}

// matchmakePreparesLocked pairs opposing human PrepareTickets or falls back to
// retail's low-population PvE / World Boss sortie after MatchFallbackSeconds.
func (s *Server) matchmakePreparesLocked(now time.Time) []queuedPush {
	var waiting []*PrepareTicket
	for _, p := range s.prepares {
		if !p.Dispatched {
			waiting = append(waiting, p)
		}
	}
	if len(waiting) == 0 {
		return nil
	}
	sort.Slice(waiting, func(i, j int) bool {
		return waiting[i].CreatedAt.Before(waiting[j].CreatedAt)
	})

	var pushes []queuedPush
	// Pass 1: PvP match between opposing teams/factions on the same area (or any area if unspecified).
	for i := 0; i < len(waiting); i++ {
		a := waiting[i]
		if a.Dispatched {
			continue
		}
		for j := i + 1; j < len(waiting); j++ {
			b := waiting[j]
			if b.Dispatched || a.HostID == b.HostID {
				continue
			}
			if a.TeamID != 0 && a.TeamID == b.TeamID {
				continue
			}
			if a.AreaID != 0 && b.AreaID != 0 && a.AreaID != b.AreaID {
				continue
			}
			areaID := a.AreaID
			if areaID == 0 {
				areaID = b.AreaID
			}
			if areaID == 0 {
				areaID = 1
			}
			spec := areaSpecByID(areaID)
			baseIdx := 0
			if st := s.areas[areaID]; st != nil && st.FrontlineBase >= 1 && st.FrontlineBase <= 8 {
				baseIdx = int(st.FrontlineBase - 1)
			}
			missionID := spec.FrontlineMissions[baseIdx]
			if a.IsSpecial || b.IsSpecial {
				missionID = spec.CustomMission
			}

			a.Dispatched, b.Dispatched = true, true
			a.MatchedPrepareID, b.MatchedPrepareID = b.PrepareID, a.PrepareID
			a.OpponentHostID, b.OpponentHostID = b.HostID, a.HostID
			a.OpponentTeamID, b.OpponentTeamID = b.TeamID, a.TeamID
			a.OpponentFactionID, b.OpponentFactionID = b.FactionID, a.FactionID
			a.MissionID, b.MissionID = missionID, missionID

			matchType := uint32(1)
			if a.IsSpecial || b.IsSpecial {
				matchType = 2
			}
			oppFacB := b.FactionID
			if oppFacB < 1 || oppFacB > 3 {
				oppFacB = 1
			}
			oppFacA := a.FactionID
			if oppFacA < 1 || oppFacA > 3 {
				oppFacA = 1
			}
			bodyA := marshalPB(PushMatchingResult{
				MatchID:           a.PrepareID,
				OpponentPrepareID: b.PrepareID,
				IsHost:            true,
				MatchType:         matchType,
				AttackSide:        1,
				MissionID:         missionID,
				OpponentTeamID:    b.TeamID,
				OpponentFaction:   oppFacB,
				HasHumanOpponent:  true,
			})
			bodyB := marshalPB(PushMatchingResult{
				MatchID:           b.PrepareID,
				OpponentPrepareID: a.PrepareID,
				IsHost:            false,
				MatchType:         matchType,
				AttackSide:        2,
				MissionID:         missionID,
				OpponentTeamID:    a.TeamID,
				OpponentFaction:   oppFacA,
				HasHumanOpponent:  true,
			})
			for _, pid := range s.sessionRecipientsLocked(a.HostID) {
				pushes = append(pushes, queuedPush{playerID: pid, body: bodyA})
			}
			for _, pid := range s.sessionRecipientsLocked(b.HostID) {
				pushes = append(pushes, queuedPush{playerID: pid, body: bodyB})
			}
			break
		}
	}

	// Pass 2: Low-population PvE / World Boss fallback after MatchFallbackSeconds.
	fallback := time.Duration(s.cfg.MatchFallbackSeconds) * time.Second
	for _, a := range waiting {
		if a.Dispatched || now.Sub(a.CreatedAt) < fallback {
			continue
		}
		areaID := a.AreaID
		if areaID == 0 || areaID > 7 {
			areaID = 1
		}
		spec := areaSpecByID(areaID)
		isBoss := a.IsSpecial || s.season.Phase == 2
		missionID := a.MissionID
		if missionID < 3000 || missionID >= 4000 {
			if isBoss {
				missionID = spec.BossMission
			} else {
				missionID = spec.PreMission
			}
		}
		matchType := uint32(6) // Normal Sortie Sub-Mission PvE (0x01DF53BC: has_opponent=0, auto-PreMission)
		oppKind := uint32(5)   // AI / Sub-Mission Force (0xFAB in loc_00F38A20)
		if isBoss {
			matchType = 4 // Special / World Boss PvE (0x01DF53AC: has_opponent=0, explicit BossMission)
			oppKind = 6   // Boss / Special Force (0xFAC in loc_00F38A20)
		}
		a.Dispatched = true
		a.IsPvE = true
		a.MissionID = missionID
		body := marshalPB(PushMatchingResult{
			MatchID:           a.PrepareID,
			OpponentPrepareID: 0,
			IsHost:            true,
			MatchType:         matchType,
			AttackSide:        1,
			MissionID:         missionID,
			OpponentTeamID:    0,
			OpponentFaction:   oppKind,
			HasHumanOpponent:  false,
		})
		for _, pid := range s.sessionRecipientsLocked(a.HostID) {
			pushes = append(pushes, queuedPush{playerID: pid, body: body})
		}
	}
	return pushes
}

func (s *Server) checkSeasonRolloverLocked(now time.Time) {
	if s.season.EndUnix <= 0 {
		return
	}
	// Check if 2 of 3 factions are eliminated (retail early season victory).
	counts := [4]int{}
	facScore := [4]int64{}
	var battlesFought uint64
	for _, a := range s.areas {
		if a == nil {
			continue
		}
		battlesFought += uint64(a.BattlesWon)
		facScore[1] += int64(a.SiriusPoints)
		facScore[2] += int64(a.VenidePoints)
		facScore[3] += int64(a.EvergreenPoints)
		if a.ControllingFaction >= 1 && a.ControllingFaction <= 3 {
			counts[a.ControllingFaction]++
			facScore[a.ControllingFaction] += int64(a.Power)
		}
	}
	aliveFactions := 0
	for fid := 1; fid <= 3; fid++ {
		if counts[fid] > 0 {
			aliveFactions++
		}
	}

	// Phase 1 -> Phase 2 (24h post-season free-boss grace period).
	if s.season.Phase <= 1 && (now.Unix() >= s.season.EndUnix || aliveFactions <= 1) {
		winner := FactionSirius
		best := counts[1]
		bestScore := facScore[1]
		for _, fid := range []uint32{FactionVenide, FactionEvergreen} {
			if counts[fid] > best || (counts[fid] == best && facScore[fid] > bestScore) {
				winner = fid
				best = counts[fid]
				bestScore = facScore[fid]
			}
		}
		topTeams := s.topTeamsLocked(5)
		topTeamName := ""
		topTeamTag := ""
		if len(topTeams) > 0 {
			topTeamName = topTeams[0].Name
			topTeamTag = topTeams[0].Tag
		}
		s.hallOfFame = append(s.hallOfFame, SeasonArchive{
			Number:            s.season.Number,
			Name:              fmt.Sprintf("Verdict War Season %d", s.season.Number),
			StartUnix:         s.season.StartUnix,
			EndUnix:           now.Unix(),
			WinnerFaction:     winner,
			WinnerFactionName: FactionName(winner),
			TotalAreas:        len(DefaultVerdictAreas),
			SiriusAreas:       counts[1],
			VenideAreas:       counts[2],
			EvergreenAreas:    counts[3],
			BattlesFought:     battlesFought,
			TopTeam:           topTeamName,
			TopTeamTag:        topTeamTag,
			TeamCount:         len(s.teams),
			PilotCount:        len(s.players),
			TopTeams:          topTeams,
			TopPilots:         s.topPilotsLocked(10),
		})
		if len(s.hallOfFame) > 64 {
			s.hallOfFame = s.hallOfFame[len(s.hallOfFame)-64:]
		}
		// worldnewsparam.bin: 2=Sirius Victory, 3=Venide Victory, 4=EGF Victory.
		s.appendHeadlineLocked(1+winner, s.season.Number, winner, uint32(counts[winner]), 0, now)
		s.season.Phase = 2
		s.season.GraceEndUnix = now.Add(24 * time.Hour).Unix()
		s.markDirtyLocked()
		return
	}

	// Phase 2 -> New Season (Phase 1) once grace period completes.
	if s.season.Phase == 2 && s.season.GraceEndUnix > 0 && now.Unix() >= s.season.GraceEndUnix {
		// Weakest faction from prior season receives the 3rd starting area (retail comeback rule).
		weakest := FactionVenide
		minAreas := counts[FactionVenide]
		for _, fid := range []uint32{FactionSirius, FactionEvergreen} {
			if counts[fid] < minAreas {
				weakest = fid
				minAreas = counts[fid]
			}
		}
		dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		s.season = SeasonState{
			Number:    s.season.Number + 1,
			StartUnix: dayStart.Unix(),
			EndUnix:   dayStart.AddDate(0, 0, s.cfg.SeasonDays).Unix(),
			Phase:     1,
		}
		// Reset seasonal stats while keeping persistent inventory/money/UNACs/Rank.
		for _, p := range s.playersByID {
			p.Wins = 0
			p.Losses = 0
			p.Score = 0
			p.BossDefeats = 0
			p.BossDefeatsByID = nil
			p.MercWins = 0
			p.MercMatches = 0
			p.MercRecentPay = nil
		}
		for _, t := range s.teams {
			t.Wins = 0
			t.Losses = 0
			t.TeamPoints = 0
		}
		if s.cfg.AutoResetTerritories {
			for _, spec := range DefaultVerdictAreas {
				fac := spec.DefaultFaction
				if spec.ID == 7 {
					fac = weakest
				}
				s.areas[spec.ID] = &AreaState{
					ID:                 spec.ID,
					Code:               spec.Code,
					Name:               spec.Name,
					ControllingFaction: fac,
					FrontlineBase:      1,
					BaseAP:             1000,
					Power:              1000,
					UpdatedUnix:        now.Unix(),
				}
			}
		}
		// worldnewsparam.bin [1] = War Start.
		s.appendHeadlineLocked(1, s.season.Number, 0, 0, 0, now)
		s.markDirtyLocked()
	}
}

func (s *Server) ensurePlayerLocked(onlineID string) *PlayerRecord {
	low := strings.ToLower(onlineID)
	if p, ok := s.players[low]; ok {
		p.LastSeenUnix = time.Now().Unix()
		return p
	}
	if len(s.players) >= maxPlayers {
		// Return ephemeral non-stored record if full.
		return &PlayerRecord{OnlineID: onlineID, PilotName: onlineID, Money: defaultStarterMoney, InventoryCap: defaultInventoryCapacity}
	}
	pid := s.nextPlayerID
	s.nextPlayerID++
	p := &PlayerRecord{
		PlayerID:     pid,
		OnlineID:     onlineID,
		PilotName:    onlineID,
		Money:        defaultStarterMoney,
		InventoryCap: defaultInventoryCapacity,
		PlayerRank:   1,
		RegionID:     1,
		LastSeenUnix: time.Now().Unix(),
	}
	s.players[low] = p
	s.playersByID[pid] = p
	s.markDirtyLocked()
	return p
}

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return h
}

func isLoopbackAddr(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		h = addr
	}
	h = strings.Trim(strings.TrimSpace(h), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// --- Portal & Admin Snapshots ---

type ActiveBossView struct {
	ID        uint32 `json:"id"`
	Name      string `json:"name"`
	AreaID    uint32 `json:"area_id"`
	AreaName  string `json:"area_name"`
	StartUnix int64  `json:"start_unix"`
	EndUnix   int64  `json:"end_unix"`
	Active    bool   `json:"active"`
}

type WorldSeasonView struct {
	Number       uint32 `json:"number"`
	Name         string `json:"name"`
	StartUnix    int64  `json:"start_unix"`
	EndUnix      int64  `json:"end_unix"`
	Phase        uint32 `json:"phase,omitempty"`
	GraceEndUnix int64  `json:"grace_end_unix,omitempty"`
}

type TopTeamView struct {
	TeamID  uint32 `json:"team_id"`
	Name    string `json:"name"`
	Tag     string `json:"tag,omitempty"`
	Faction string `json:"faction,omitempty"`
	Members int    `json:"members"`
	Points  uint32 `json:"points"`
	Wins    uint32 `json:"wins"`
}

type WorldStatus struct {
	Enabled           bool                 `json:"enabled"`
	Title             string               `json:"title"`
	Season            WorldSeasonView      `json:"season"`
	SeasonNumber      uint32               `json:"season_number"`
	SeasonPhase       uint32               `json:"season_phase,omitempty"`
	GraceEndUnix      int64                `json:"grace_end_unix,omitempty"`
	SeasonStartUnix   int64                `json:"season_start_unix"`
	SeasonEndUnix     int64                `json:"season_end_unix"`
	SeasonDays        int                  `json:"season_days"`
	OnlinePilots      int                  `json:"online_pilots"`
	ActiveSessions    int                  `json:"active_sessions"`
	RegisteredPilots  int                  `json:"registered_pilots"`
	Teams             int                  `json:"teams"`
	RegisteredTeams   int                  `json:"registered_teams"`
	ActiveMercenaries int                  `json:"active_mercenaries"`
	BossCatalogCount  int                  `json:"boss_catalog_count"`
	PublishBosses     bool                 `json:"publish_bosses"`
	BossScheduleMode  string               `json:"boss_schedule_mode"`
	ActiveBosses      []ActiveBossView     `json:"active_bosses"`
	UpcomingBosses    []ActiveBossView     `json:"upcoming_bosses"`
	BossCatalog       []ActiveBossView     `json:"boss_catalog,omitempty"`
	TopTeams          []TopTeamView        `json:"top_teams,omitempty"`
	TopPilots         []PilotStanding      `json:"top_pilots,omitempty"`
	HallOfFame        []SeasonArchive      `json:"hall_of_fame,omitempty"`
	AllBossWeekend    bool                 `json:"all_boss_weekend"`
	RegulationVersion uint32               `json:"regulation_version,omitempty"`
	Conquest          *TerritoriesSnapshot `json:"conquest,omitempty"`
	PersistDegraded   bool                 `json:"persist_degraded,omitempty"`
}

// SeasonPortalSnapshot is exported to /api/world/seasons?title=acvd for read-only
// 60-day Verdict War season archives, Special Sortie rotation, and standings.
type SeasonPortalSnapshot struct {
	Enabled              bool             `json:"enabled"`
	Title                string           `json:"title"`
	Season               WorldSeasonView  `json:"season"`
	SeasonDays           int              `json:"season_days"`
	AutoResetTerritories bool             `json:"auto_reset_territories"`
	PublishBosses        bool             `json:"publish_bosses"`
	AllBossWeekend       bool             `json:"all_boss_weekend"`
	RegulationVersion    uint32           `json:"regulation_version,omitempty"`
	BossCatalogCount     int              `json:"boss_catalog_count"`
	BossScheduleMode     string           `json:"boss_schedule_mode,omitempty"`
	ActiveBosses         []ActiveBossView `json:"active_bosses"`
	UpcomingBosses       []ActiveBossView `json:"upcoming_bosses"`
	BossCatalog          []ActiveBossView `json:"boss_catalog,omitempty"`
	TopTeams             []TopTeamView    `json:"top_teams"`
	TopPilots            []PilotStanding  `json:"top_pilots"`
	Archives             []SeasonArchive  `json:"archives"`
}

func makeSpecialBossView(b BossSpec, startUnix, endUnix int64, active bool) ActiveBossView {
	return ActiveBossView{
		ID:        b.ID,
		Name:      b.Name,
		AreaID:    b.AreaID,
		AreaName:  b.AreaName,
		StartUnix: startUnix,
		EndUnix:   endUnix,
		Active:    active,
	}
}

func acvdUTCMidnight(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func acvdFinaleSeconds(startUnix, endUnix int64) int64 {
	total := endUnix - startUnix
	if total >= 14*86400 {
		return 4 * 86400
	}
	if total >= 5*86400 {
		return 86400
	}
	return 0
}

func (s *Server) specialBossScheduleLocked(now time.Time) (active []ActiveBossView, upcoming []ActiveBossView, mode string) {
	catalog := DefaultSpecialBosses
	if len(catalog) == 0 {
		return nil, nil, ""
	}
	utc := now.UTC()
	hours := s.cfg.BossRotateHours
	if hours <= 0 {
		hours = 168
	}
	if hours > 720 {
		hours = 720
	}
	slotSec := int64(hours) * 3600
	const mondayEpochUnix = int64(4 * 86400) // 1970-01-05T00:00:00Z (Monday)

	var slotStart, slotEnd, slotIdx int64
	if hours == 168 {
		daysSinceMon := (int(utc.Weekday()) + 6) % 7 // Mon=0..Sun=6
		monStart := acvdUTCMidnight(utc).AddDate(0, 0, -daysSinceMon)
		slotStart = monStart.Unix()
		slotEnd = monStart.AddDate(0, 0, 7).Unix()
		slotIdx = (slotStart - mondayEpochUnix) / (7 * 86400)
	} else {
		slotIdx = utc.Unix() / slotSec
		slotStart = slotIdx * slotSec
		slotEnd = slotStart + slotSec
	}

	// 1. Phase 2 post-season 24h free-boss grace period: all Special Sorties unlocked.
	if s.season.Phase == 2 {
		gStart := s.season.EndUnix
		gEnd := s.season.GraceEndUnix
		if gEnd <= utc.Unix() {
			gEnd = slotEnd
		}
		if gStart <= 0 || gStart >= gEnd {
			gStart = utc.Unix()
		}
		for _, b := range catalog {
			active = append(active, makeSpecialBossView(b, gStart, gEnd, true))
		}
		return active, nil, "post_season_grace"
	}

	// 2. End-of-season Finale All-Boss Surge (final 4 days of a >=14d campaign).
	if finSec := acvdFinaleSeconds(s.season.StartUnix, s.season.EndUnix); finSec > 0 {
		finStart := s.season.EndUnix - finSec
		if utc.Unix() >= finStart && utc.Unix() < s.season.EndUnix {
			for _, b := range catalog {
				active = append(active, makeSpecialBossView(b, finStart, s.season.EndUnix, true))
			}
			return active, nil, "finale"
		}
	}

	// 3. Weekend All-Boss Surge (Sat-Sun 00:00Z -> Mon 00:00Z).
	wd := utc.Weekday()
	if s.cfg.AllBossesWeekend && (wd == time.Saturday || wd == time.Sunday) {
		satStart := acvdUTCMidnight(utc)
		if wd == time.Sunday {
			satStart = satStart.AddDate(0, 0, -1)
		}
		monNext := satStart.AddDate(0, 0, 2)
		for _, b := range catalog {
			active = append(active, makeSpecialBossView(b, satStart.Unix(), monNext.Unix(), true))
		}
		var nextIdx int
		var nextEnd int64
		if hours == 168 {
			nextWeekIdx := (monNext.Unix() - mondayEpochUnix) / (7 * 86400)
			nextIdx = int(nextWeekIdx % int64(len(catalog)))
			nextEnd = monNext.AddDate(0, 0, 5).Unix()
		} else {
			nextSlot := monNext.Unix() / slotSec
			nextIdx = int(nextSlot % int64(len(catalog)))
			nextEnd = (nextSlot + 1) * slotSec
		}
		if nextIdx < 0 {
			nextIdx += len(catalog)
		}
		upcoming = append(upcoming, makeSpecialBossView(catalog[nextIdx], monNext.Unix(), nextEnd, false))
		return active, upcoming, "weekend_surge"
	}

	// 4. Normal rotation (Mon-Fri single featured boss for 168h, or custom interval).
	idx := int(slotIdx % int64(len(catalog)))
	if idx < 0 {
		idx += len(catalog)
	}
	cur := catalog[idx]
	activeEnd := slotEnd
	nextStart := slotEnd
	nextEnd := slotEnd + slotSec
	schedMode := "rotating"
	if hours == 168 {
		schedMode = "weekly"
		monStart := time.Unix(slotStart, 0).UTC()
		if s.cfg.AllBossesWeekend {
			activeEnd = monStart.AddDate(0, 0, 5).Unix()
			nextStart = monStart.AddDate(0, 0, 7).Unix()
			nextEnd = monStart.AddDate(0, 0, 12).Unix()
		}
	}
	if finSec := acvdFinaleSeconds(s.season.StartUnix, s.season.EndUnix); finSec > 0 {
		finStart := s.season.EndUnix - finSec
		if finStart > slotStart && finStart < activeEnd {
			activeEnd = finStart
		}
	}
	active = append(active, makeSpecialBossView(cur, slotStart, activeEnd, true))
	if len(catalog) > 1 {
		next := catalog[(idx+1)%len(catalog)]
		upcoming = append(upcoming, makeSpecialBossView(next, nextStart, nextEnd, false))
	}
	return active, upcoming, schedMode
}

func (s *Server) activeBossesLocked(now time.Time) []ActiveBossView {
	active, _, _ := s.specialBossScheduleLocked(now)
	return active
}

func (s *Server) bossCatalogViewsLocked(active []ActiveBossView) []ActiveBossView {
	activeSet := make(map[uint32]ActiveBossView, len(active))
	for _, a := range active {
		activeSet[a.ID] = a
	}
	out := make([]ActiveBossView, 0, len(DefaultSpecialBosses))
	for _, b := range DefaultSpecialBosses {
		if aw, ok := activeSet[b.ID]; ok {
			out = append(out, aw)
		} else {
			out = append(out, makeSpecialBossView(b, 0, 0, false))
		}
	}
	return out
}

func (s *Server) topTeamsLocked(limit int) []TopTeamView {
	teamList := make([]*TeamRecord, 0, len(s.teams))
	for _, t := range s.teams {
		if t != nil {
			teamList = append(teamList, t)
		}
	}
	sort.Slice(teamList, func(i, j int) bool {
		if teamList[i].TeamPoints != teamList[j].TeamPoints {
			return teamList[i].TeamPoints > teamList[j].TeamPoints
		}
		if teamList[i].Wins != teamList[j].Wins {
			return teamList[i].Wins > teamList[j].Wins
		}
		if len(teamList[i].Members) != len(teamList[j].Members) {
			return len(teamList[i].Members) > len(teamList[j].Members)
		}
		return teamList[i].TeamID < teamList[j].TeamID
	})
	if limit > 0 && len(teamList) > limit {
		teamList = teamList[:limit]
	}
	out := make([]TopTeamView, 0, len(teamList))
	for _, t := range teamList {
		out = append(out, TopTeamView{
			TeamID:  t.TeamID,
			Name:    t.Name,
			Tag:     t.Tag,
			Faction: FactionName(t.FactionID),
			Members: len(t.Members),
			Points:  t.TeamPoints,
			Wins:    t.Wins,
		})
	}
	return out
}

func (s *Server) topPilotsLocked(limit int) []PilotStanding {
	type cand struct {
		entry   PilotStanding
		lowName string
	}
	cands := make([]cand, 0, len(s.players))
	for _, p := range s.players {
		if p == nil {
			continue
		}
		name := strings.TrimSpace(p.PilotName)
		if name == "" {
			name = strings.TrimSpace(p.OnlineID)
		}
		if name == "" {
			continue
		}
		var teamName, teamTag string
		if p.TeamID != 0 {
			if t, ok := s.teams[p.TeamID]; ok && t != nil {
				teamName = t.Name
				teamTag = t.Tag
			}
		}
		var facName string
		if p.FactionID >= 1 && p.FactionID <= 3 {
			facName = FactionName(p.FactionID)
		}
		cands = append(cands, cand{
			entry: PilotStanding{
				Pilot:       name,
				TeamName:    teamName,
				TeamTag:     teamTag,
				Faction:     facName,
				PlayerRank:  p.PlayerRank,
				Score:       p.Score,
				Wins:        p.Wins,
				BossDefeats: p.BossDefeats,
				MercWins:    p.MercWins,
			},
			lowName: strings.ToLower(name),
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i].entry, cands[j].entry
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Wins != b.Wins {
			return a.Wins > b.Wins
		}
		if a.BossDefeats != b.BossDefeats {
			return a.BossDefeats > b.BossDefeats
		}
		if a.MercWins != b.MercWins {
			return a.MercWins > b.MercWins
		}
		if a.PlayerRank != b.PlayerRank {
			return a.PlayerRank > b.PlayerRank
		}
		return cands[i].lowName < cands[j].lowName
	})
	if limit > 0 && len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]PilotStanding, len(cands))
	for i := range cands {
		out[i] = cands[i].entry
		out[i].Rank = i + 1
	}
	return out
}

func (s *Server) StatusSnapshot() WorldStatus {
	var regVer uint32
	if s.regulation != nil {
		if snap, err := s.regulation.Load(); err == nil {
			regVer = snap.Version
		}
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkSeasonRolloverLocked(now)
	mercs := 0
	for _, p := range s.players {
		if p.MercActive {
			mercs++
		}
	}
	activeBosses, upcomingBosses, bMode := s.specialBossScheduleLocked(now)
	if upcomingBosses == nil {
		upcomingBosses = []ActiveBossView{}
	}
	bossCat := s.bossCatalogViewsLocked(activeBosses)
	topTeams := s.topTeamsLocked(10)
	topPilots := s.topPilotsLocked(10)
	terr := s.territoriesSnapshotLocked()
	return WorldStatus{
		Enabled: true,
		Title:   worldcore.TitleACVD,
		Season: WorldSeasonView{
			Number:       s.season.Number,
			Name:         fmt.Sprintf("Verdict War Season %d", s.season.Number),
			StartUnix:    s.season.StartUnix,
			EndUnix:      s.season.EndUnix,
			Phase:        s.season.Phase,
			GraceEndUnix: s.season.GraceEndUnix,
		},
		SeasonNumber:      s.season.Number,
		SeasonPhase:       s.season.Phase,
		GraceEndUnix:      s.season.GraceEndUnix,
		SeasonStartUnix:   s.season.StartUnix,
		SeasonEndUnix:     s.season.EndUnix,
		SeasonDays:        s.cfg.SeasonDays,
		OnlinePilots:      len(s.sessionsByID),
		ActiveSessions:    len(s.sessionsByToken),
		RegisteredPilots:  len(s.players),
		Teams:             len(s.teams),
		RegisteredTeams:   len(s.teams),
		ActiveMercenaries: mercs,
		BossCatalogCount:  len(DefaultSpecialBosses),
		PublishBosses:     true,
		BossScheduleMode:  bMode,
		ActiveBosses:      activeBosses,
		UpcomingBosses:    upcomingBosses,
		BossCatalog:       bossCat,
		TopTeams:          topTeams,
		TopPilots:         topPilots,
		HallOfFame:        cloneSeasonArchives(s.hallOfFame),
		AllBossWeekend:    s.cfg.AllBossesWeekend,
		RegulationVersion: regVer,
		Conquest:          &terr,
		PersistDegraded:   s.lastPersistErr != "",
	}
}

// SeasonsSnapshot returns a read-only 60-day Verdict War season archive,
// Special Sortie rotation schedule, and standings summary for /api/world/seasons?title=acvd.
func (s *Server) SeasonsSnapshot() SeasonPortalSnapshot {
	var regVer uint32
	if s.regulation != nil {
		if snap, err := s.regulation.Load(); err == nil {
			regVer = snap.Version
		}
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkSeasonRolloverLocked(now)
	activeBosses, upcomingBosses, bMode := s.specialBossScheduleLocked(now)
	if activeBosses == nil {
		activeBosses = []ActiveBossView{}
	}
	if upcomingBosses == nil {
		upcomingBosses = []ActiveBossView{}
	}
	bossCat := s.bossCatalogViewsLocked(activeBosses)
	topTeams := s.topTeamsLocked(10)
	if topTeams == nil {
		topTeams = []TopTeamView{}
	}
	topPilots := s.topPilotsLocked(10)
	if topPilots == nil {
		topPilots = []PilotStanding{}
	}
	archives := cloneSeasonArchives(s.hallOfFame)
	if archives == nil {
		archives = []SeasonArchive{}
	}
	return SeasonPortalSnapshot{
		Enabled: true,
		Title:   worldcore.TitleACVD,
		Season: WorldSeasonView{
			Number:       s.season.Number,
			Name:         fmt.Sprintf("Verdict War Season %d", s.season.Number),
			StartUnix:    s.season.StartUnix,
			EndUnix:      s.season.EndUnix,
			Phase:        s.season.Phase,
			GraceEndUnix: s.season.GraceEndUnix,
		},
		SeasonDays:           s.cfg.SeasonDays,
		AutoResetTerritories: s.cfg.AutoResetTerritories,
		PublishBosses:        true,
		AllBossWeekend:       s.cfg.AllBossesWeekend,
		RegulationVersion:    regVer,
		BossCatalogCount:     len(DefaultSpecialBosses),
		BossScheduleMode:     bMode,
		ActiveBosses:         activeBosses,
		UpcomingBosses:       upcomingBosses,
		BossCatalog:          bossCat,
		TopTeams:             topTeams,
		TopPilots:            topPilots,
		Archives:             archives,
	}
}

type AreaView struct {
	AreaState
	FactionName string `json:"faction_name"`
}

type TerritoriesSnapshot struct {
	Enabled        bool       `json:"enabled"`
	Title          string     `json:"title"`
	SeasonNumber   uint32     `json:"season_number"`
	TotalBlocks    int        `json:"total_blocks"`
	ClaimedBlocks  int        `json:"claimed_blocks"`
	SiriusAreas    int        `json:"sirius_areas"`
	VenideAreas    int        `json:"venide_areas"`
	EvergreenAreas int        `json:"evergreen_areas"`
	Areas          []AreaView `json:"areas"`
}

func (s *Server) territoriesSnapshotLocked() TerritoriesSnapshot {
	out := TerritoriesSnapshot{
		Enabled:       true,
		Title:         worldcore.TitleACVD,
		SeasonNumber:  s.season.Number,
		TotalBlocks:   len(DefaultVerdictAreas),
		ClaimedBlocks: len(DefaultVerdictAreas),
		Areas:         make([]AreaView, 0, len(s.areas)),
	}
	for _, spec := range DefaultVerdictAreas {
		if a, ok := s.areas[spec.ID]; ok {
			out.Areas = append(out.Areas, AreaView{
				AreaState:   *a,
				FactionName: FactionName(a.ControllingFaction),
			})
			switch a.ControllingFaction {
			case FactionSirius:
				out.SiriusAreas++
			case FactionVenide:
				out.VenideAreas++
			case FactionEvergreen:
				out.EvergreenAreas++
			}
		}
	}
	return out
}

func (s *Server) TerritoriesSnapshot() TerritoriesSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.territoriesSnapshotLocked()
}

func (s *Server) LookupPilotCard(name string) any {
	clean := strings.TrimSpace(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	online := false
	for _, gs := range s.sessionsByToken {
		if gs != nil && (gs.established || gs.peer != nil) && strings.EqualFold(gs.onlineID, clean) {
			online = true
			break
		}
	}
	p, ok := s.players[strings.ToLower(clean)]
	if !ok {
		return map[string]any{
			"found":  false,
			"title":  worldcore.TitleACVD,
			"pilot":  clean,
			"online": online,
		}
	}
	if gs, hasSess := s.sessionsByID[p.PlayerID]; hasSess && gs != nil && (gs.established || gs.peer != nil) {
		online = true
	}
	teamName := ""
	teamTag := ""
	if p.TeamID != 0 {
		if t, ok := s.teams[p.TeamID]; ok {
			teamName = t.Name
			teamTag = t.Tag
		}
	}
	pilotDisp := p.PilotName
	if pilotDisp == "" {
		pilotDisp = p.OnlineID
	}
	return map[string]any{
		"found":          true,
		"title":          worldcore.TitleACVD,
		"pilot":          pilotDisp,
		"online_id":      p.OnlineID,
		"pilot_name":     p.PilotName,
		"faction_id":     p.FactionID,
		"faction_name":   FactionName(p.FactionID),
		"team_id":        p.TeamID,
		"team_name":      teamName,
		"team_tag":       teamTag,
		"online":         online,
		"wins":           p.Wins,
		"losses":         p.Losses,
		"boss_defeats":   p.BossDefeats,
		"last_seen_unix": p.LastSeenUnix,
	}
}

// ResetPlayerForUpload clears a player's server-side save/team state so their client
// can cleanly re-upload local ACVD save data via Force Upload.
func (s *Server) ResetPlayerForUpload(username string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	low := strings.ToLower(strings.TrimSpace(username))
	p, ok := s.players[low]
	if !ok {
		return map[string]any{"existed": false, "reset": false, "reason": "not_registered"}, nil
	}
	backupTaken := false
	if s.cfg.DataDir != "" {
		bakDir := filepath.Join(s.cfg.DataDir, "backups")
		if err := os.MkdirAll(bakDir, 0o700); err != nil {
			return nil, fmt.Errorf("failed creating ACVD pre-reset backup dir: %w", err)
		}
		snapBytes, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("failed encoding ACVD pre-reset backup: %w", err)
		}
		bakFile := filepath.Join(bakDir, fmt.Sprintf("pre_reset_%d_%d.json", p.PlayerID, time.Now().Unix()))
		if err := os.WriteFile(bakFile, snapBytes, 0o600); err != nil {
			return nil, fmt.Errorf("failed writing ACVD pre-reset backup: %w", err)
		}
		backupTaken = true
	}
	prevMoney := p.Money
	prevParts := len(p.OwnedParts)
	prevTeam := ""
	if p.TeamID != 0 {
		if tm, ok := s.teams[p.TeamID]; ok && tm != nil {
			prevTeam = tm.Name
		}
		s.removePlayerFromTeamLocked(p.PlayerID, p.TeamID)
	}
	p.FactionID = FactionNone
	p.Money = defaultStarterMoney
	p.MoneySynced = false
	p.OwnedParts = nil
	p.OwnedKeyItems = nil
	p.UnacSlots = nil
	s.queueDeleteBlobLocked("acdata", fmt.Sprintf("%d.bin", p.PlayerID))
	s.queueDeleteBlobLocked("missions", fmt.Sprintf("%d.bin", p.PlayerID))
	s.markDirtyLocked()
	return map[string]any{
		"existed":          true,
		"reset":            true,
		"backup_taken":     backupTaken,
		"online_id":        p.OnlineID,
		"prev_money":       prevMoney,
		"prev_parts_count": prevParts,
		"prev_team_name":   prevTeam,
	}, nil
}

// QuiesceStore flushes all pending state and blobs atomically and runs fn under flushMu
// so internal/backup takes consistent snapshots of <data-dir>/world-acvd.
func (s *Server) QuiesceStore(fn func() error) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	if err := s.flushUnlocked(); err != nil {
		return err
	}
	if fn != nil {
		return fn()
	}
	return nil
}

func (s *Server) PersistDegraded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastPersistErr != ""
}

// Ensure bytes is referenced cleanly even when unused directly in server.go.
var _ = bytes.Equal
