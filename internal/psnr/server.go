// SPDX-License-Identifier: MIT
package psnr

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// WorldEndpointHooks binds one title's World Mode HTTP endpoints (status,
// territories, pilot card lookup, upload reset, Gate public key, and optional
// RPCS3 game patch) into the shared portal without cross-title bleed.
type WorldEndpointHooks struct {
	Title               string
	StatusFn            func() any
	SeasonsFn           func() any
	TerritoriesFn       func() any
	PilotLookupFn       func(name string) any
	ResetPlayerFn       func(username string) (any, error)
	RegulationDigestsFn func() (version uint32, digests [][20]byte)
	PubKeyPEM           []byte
	PublicHost          string
	GatePort            uint16
	PatchBuilder        func(host string, port uint16) (string, bool)
	PatchFilename       string
}

type Config struct {
	Name                            string
	RelayOnly                       bool
	Unranked                        bool
	DataDir                         string
	GeoIPCSV                        string
	WebDir                          string
	ClientReleaseAPI                string
	RPCNStatsURL                    string
	RPCNPeersURL                    string
	RPCNPortalURL                   string
	RPCNAddr                        string
	RPCNTLSName                     string
	RPCNInsecureTLS                 bool
	RPCNRelayVerifier               func(ticket, nonce []byte) (onlineID string, ok bool)
	RPCNRelayVerifierWithTitle      func(ticket, nonce []byte) (onlineID, comID string, ok bool)
	RPCNRoomMemberVerifier          func(ctx context.Context, roomID uint64, npid string) bool
	RPCNRoomMemberVerifierWithTitle func(ctx context.Context, comID string, roomID uint64, npid string) bool
	OVRLRequireRoomVerify           bool
	TrustedProxyCIDRs               string
	WorldStatusFn                   func() any
	WorldSeasonsFn                  func() any
	WorldTerritoriesFn              func() any
	PilotLookupFn                   func(name string) any
	WorldResetPlayerFn              func(username string) (any, error)
	WorldPubKeyPEM                  []byte
	WorldPublicHost                 string
	WorldGatePort                   uint16
	Worlds                          map[string]WorldEndpointHooks
	RegulationHandler               http.Handler
	TLSConfig                       *tls.Config
	IdleTimeout                     time.Duration
	MaxConnections                  int
	ConnectionsPerIP                int
	RequestsPerSecond               int
	UDPPacketsPerSecond             int
	MatchFlag                       uint32
}

func DefaultConfig() Config {
	return Config{Name: "OveredV", RelayOnly: true, IdleTimeout: 90 * time.Second, MaxConnections: 512, ConnectionsPerIP: 32, RequestsPerSecond: 60, UDPPacketsPerSecond: 6000, MatchFlag: 0x40000001}
}

const (
	psnrMaxUDPPktsPerSecClient  = 3000
	psnrMaxUDPBytesPerSecClient = 2 << 20
)

type client struct {
	conn         net.Conn
	queued       atomic.Int64
	key          [32]byte
	stop         chan struct{}
	out          chan []byte
	id, token    uint32
	title, name  string
	ip           net.IP
	port         uint16
	udp          *net.UDPAddr
	udpRateAt    time.Time
	udpRatePkts  int
	udpRateBytes int
	bcastAt      time.Time
	bcastBytes   int
	inviteAt     time.Time
	inviteCount  int
	region       location
	rooms        map[uint64]uint16
}

func (c *client) allowUDP(now time.Time, nbytes int) bool {
	if c.udpRateAt.IsZero() || now.Sub(c.udpRateAt) >= time.Second {
		c.udpRateAt = now
		c.udpRatePkts = 0
		c.udpRateBytes = 0
	}
	if c.udpRatePkts >= psnrMaxUDPPktsPerSecClient || c.udpRateBytes+nbytes > psnrMaxUDPBytesPerSecClient {
		return false
	}
	c.udpRatePkts++
	c.udpRateBytes += nbytes
	return true
}

type room struct {
	id          uint64
	title       string
	owner       uint16
	max         byte
	flags       uint32
	ext, in     []byte
	ruleset     *CompetitiveRuleset
	members     map[uint16]*client
	data        map[uint16][]byte
	memberTeam  map[uint16]byte
	memberGroup map[uint16]byte
	memberFlags map[uint16]uint32
}
type bucket struct {
	at             time.Time
	conn, req, udp int
	active         int
}
type stream struct {
	id, from, to uint32
	room         uint64
	conn         net.Conn
	req          uint32
	accepted     chan net.Conn
	acceptReq    uint32
	claimed      bool
	finished     chan struct{}
	cancel       chan struct{}
	cancelOnce   sync.Once
}
type Server struct {
	cfg                   Config
	mu                    sync.Mutex
	users                 map[uint32]*client
	rooms                 map[uint64]*room
	scores                map[string]*board
	streams               map[uint32]*stream
	sockets               map[net.Conn]bool
	limits                map[[32]byte]*bucket
	lastLimitSweep        time.Time
	bannedNames           map[string]int64
	eventLog              []AdminLogEntry
	salt                  [32]byte
	geo                   []geoBlock
	geoLocs               []location
	geoDisjoint           bool
	rpcnMu                sync.Mutex
	rpcnCached            *rpcnStats
	rpcnCachedAt          time.Time
	rpcnPeersCached       []net.IP
	rpcnPeersAt           time.Time
	rpcnScoresCached      map[string]rpcnScoreCacheEntry
	releaseMu             sync.Mutex
	releaseCached         clientReleaseInfo
	releaseCachedAt       time.Time
	releaseFailedAt       time.Time
	releaseWait           chan struct{}
	rpcnWeb               *rpcnWebStore
	ovrl                  *ovrlRelay
	ovrlPacketsRelayed    atomic.Uint64
	ovrlRateDrops         atomic.Uint64
	psnrUDPPacketsRelayed atomic.Uint64
	psnrUDPRateDrops      atomic.Uint64
	trustedProxies        []*net.IPNet
	httpMu                sync.Mutex
	httpLimits            map[[32]byte]*bucket
	lastHTTPSweep         time.Time
	announcement          *Announcement
	nextUser              uint32
	nextRoom              uint64
	nextStream            uint32
	start                 time.Time
	listener              net.Listener
	udp                   packetConn
	ovrlRegCh             chan ovrlRegJob
	ovrlBindCh            chan ovrlRegJob
	ovrlRegStop           chan struct{}
	closing               bool
	wg                    sync.WaitGroup
}

func New(cfg Config) (*Server, error) {
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 90 * time.Second
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 512
	}
	if cfg.ConnectionsPerIP <= 0 {
		cfg.ConnectionsPerIP = 32
	}
	if cfg.RequestsPerSecond <= 0 {
		cfg.RequestsPerSecond = 60
	}
	if cfg.UDPPacketsPerSecond <= 0 {
		cfg.UDPPacketsPerSecond = 6000
	}
	worlds := make(map[string]WorldEndpointHooks, len(cfg.Worlds)+1)
	for rawTitle, h := range cfg.Worlds {
		norm, ok := worldcore.NormalizeTitle(rawTitle)
		if !ok || norm == "" {
			return nil, errors.New("invalid world title in psnr.Config.Worlds")
		}
		h.Title = norm
		if norm == worldcore.TitleACV {
			if h.PatchBuilder == nil {
				h.PatchBuilder = BuildRPCS3WorldPatch
			}
			if h.PatchFilename == "" {
				h.PatchFilename = "overedlink_acv_world_patch.yml"
			}
		}
		worlds[norm] = h
	}
	if _, hasACV := worlds[worldcore.TitleACV]; !hasACV {
		if cfg.WorldStatusFn != nil || cfg.WorldSeasonsFn != nil || cfg.WorldTerritoriesFn != nil || cfg.PilotLookupFn != nil ||
			cfg.WorldResetPlayerFn != nil || len(cfg.WorldPubKeyPEM) > 0 ||
			cfg.WorldPublicHost != "" || cfg.WorldGatePort != 0 {
			worlds[worldcore.TitleACV] = WorldEndpointHooks{
				Title:         worldcore.TitleACV,
				StatusFn:      cfg.WorldStatusFn,
				SeasonsFn:     cfg.WorldSeasonsFn,
				TerritoriesFn: cfg.WorldTerritoriesFn,
				PilotLookupFn: cfg.PilotLookupFn,
				ResetPlayerFn: cfg.WorldResetPlayerFn,
				PubKeyPEM:     cfg.WorldPubKeyPEM,
				PublicHost:    cfg.WorldPublicHost,
				GatePort:      cfg.WorldGatePort,
				PatchBuilder:  BuildRPCS3WorldPatch,
				PatchFilename: "overedlink_acv_world_patch.yml",
			}
		}
	}
	cfg.Worlds = worlds
	s := &Server{cfg: cfg, users: make(map[uint32]*client), rooms: make(map[uint64]*room), scores: make(map[string]*board), streams: make(map[uint32]*stream), sockets: make(map[net.Conn]bool), limits: make(map[[32]byte]*bucket), httpLimits: make(map[[32]byte]*bucket), bannedNames: make(map[string]int64), rpcnWeb: newRPCNWebStore(), ovrl: newOVRLState(), start: time.Now()}
	s.trustedProxies = parseTrustedProxies(cfg.TrustedProxyCIDRs)
	if _, err := rand.Read(s.salt[:]); err != nil {
		return nil, err
	}
	var err error
	if cfg.GeoIPCSV != "" {
		s.geo, s.geoLocs, s.geoDisjoint, err = loadGeo(cfg.GeoIPCSV)
		if err != nil {
			return nil, errors.New("invalid GeoIP CSV")
		}
	}
	if cfg.DataDir != "" {
		if err = os.MkdirAll(cfg.DataDir, 0700); err != nil {
			return nil, errors.New("cannot create data directory")
		}
		if err = s.loadScores(); err != nil {
			return nil, err
		}
		if err = s.loadBans(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("cannot load bans.json")
		}
		if err = s.loadAnnouncement(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("cannot load announcement.json")
		}
	}
	s.RecordEvent("relay", "info", "OveredLink relay initialized")
	return s, nil
}
func (s *Server) key(ip net.IP) [32]byte {
	h := hmac.New(sha256.New, s.salt[:])
	if v4 := ip.To4(); v4 != nil {
		h.Write([]byte(v4.String()))
	} else if v16 := ip.To16(); v16 != nil {
		// Mask IPv6 addresses to /64 so rotating within a single /64 prefix
		// cannot bypass per-IP auth/HTTP/relay rate limits.
		h.Write([]byte(v16.Mask(net.CIDRMask(64, 128)).String()))
	} else {
		h.Write([]byte(ip.String()))
	}
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// Limit entries are keyed by process-random HMAC, bounded and expire after inactivity.
// When full, inactive oldest entries are evicted instead of failing closed.
func (s *Server) allow(k [32]byte, kind byte) bool {
	now := time.Now()
	b := s.limits[k]
	if b == nil {
		if len(s.limits) >= 4096 {
			var oldestKey [32]byte
			var oldestAt time.Time
			hasOldest := false
			for key, v := range s.limits {
				if v.active == 0 && now.Sub(v.at) > time.Minute {
					delete(s.limits, key)
					continue
				}
				if v.active == 0 && (!hasOldest || v.at.Before(oldestAt)) {
					oldestKey = key
					oldestAt = v.at
					hasOldest = true
				}
			}
			if len(s.limits) >= 4096 {
				if !hasOldest {
					return false
				}
				delete(s.limits, oldestKey)
			}
		}
		b = &bucket{at: now}
		s.limits[k] = b
	}
	if now.Sub(b.at) >= time.Second {
		b.at = now
		b.conn = 0
		b.req = 0
		b.udp = 0
	}
	switch kind {
	case 'c':
		b.conn++
		return b.conn <= s.cfg.ConnectionsPerIP && b.active < s.cfg.ConnectionsPerIP
	case 'r':
		b.req++
		return b.req <= s.cfg.RequestsPerSecond
	default:
		b.udp++
		return b.udp <= s.cfg.UDPPacketsPerSecond
	}
}
func (s *Server) Start(addr string) error {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return errors.New("TCP bind failed")
	}
	a := l.Addr().(*net.TCPAddr)
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: a.IP, Port: a.Port})
	if err != nil {
		l.Close()
		return errors.New("UDP bind failed")
	}
	_ = u.SetReadBuffer(4 << 20)
	_ = u.SetWriteBuffer(4 << 20)
	return s.startTransports(l, u)
}

// packetConn keeps the protocol independent of OS transport for deterministic tests.
type packetConn interface {
	ReadFromUDP([]byte) (int, *net.UDPAddr, error)
	WriteToUDP([]byte, *net.UDPAddr) (int, error)
	Close() error
}

func (s *Server) startTransports(l net.Listener, u packetConn) error {
	s.mu.Lock()
	if s.listener != nil || s.closing {
		s.mu.Unlock()
		l.Close()
		u.Close()
		return errors.New("server already started or closed")
	}
	s.listener = l
	s.udp = u
	s.ovrlRegCh = make(chan ovrlRegJob, ovrlRegQueueSize)
	s.ovrlBindCh = make(chan ovrlRegJob, ovrlBindQueueSize)
	s.ovrlRegStop = make(chan struct{})
	regCh := s.ovrlRegCh
	bindCh := s.ovrlBindCh
	regStop := s.ovrlRegStop
	s.ovrl.mu.Lock()
	s.ovrl.closing = false
	s.ovrl.udp = u
	s.ovrl.regCh = regCh
	s.ovrl.bindCh = bindCh
	s.ovrl.mu.Unlock()
	s.wg.Add(2 + ovrlRegWorkers + ovrlBindWorkers)
	s.mu.Unlock()
	go s.acceptLoop()
	go s.udpLoop()
	for i := 0; i < ovrlRegWorkers; i++ {
		go s.ovrlRegWorker(regCh, regStop)
	}
	for i := 0; i < ovrlBindWorkers; i++ {
		go s.ovrlRegWorker(bindCh, regStop)
	}
	return nil
}
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}
func (s *Server) Close() error {
	s.mu.Lock()
	wasClosing := s.closing
	s.closing = true
	s.ovrl.mu.Lock()
	s.ovrl.closing = true
	s.ovrl.mu.Unlock()
	if s.listener != nil {
		s.listener.Close()
	}
	if s.udp != nil {
		s.udp.Close()
	}
	if !wasClosing && s.ovrlRegStop != nil {
		close(s.ovrlRegStop)
	}
	for _, st := range s.streams {
		st.abort()
	}
	for c := range s.sockets {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}
func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		ip := c.RemoteAddr().(*net.TCPAddr).IP
		k := s.key(ip)
		s.mu.Lock()
		if s.closing || len(s.sockets) >= s.cfg.MaxConnections || !s.allow(k, 'c') {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.limits[k].active++
		s.sockets[c] = true
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() {
				c.Close()
				s.mu.Lock()
				delete(s.sockets, c)
				if b := s.limits[k]; b != nil && b.active > 0 {
					b.active--
				}
				s.mu.Unlock()
			}()
			s.serve(c, k)
		}()
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (s *Server) serve(raw net.Conn, k [32]byte) {
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(raw, 1024)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	var c net.Conn = bufferedConn{raw, br}
	secure := first[0] == 0x16
	if secure {
		if s.cfg.TLSConfig == nil {
			return
		}
		tc := tls.Server(c, s.cfg.TLSConfig)
		if tc.Handshake() != nil {
			return
		}
		c = tc
	}
	t, req, p, err := readRequest(c)
	if err != nil {
		return
	}
	s.mu.Lock()
	allowed := s.allow(k, 'r')
	s.mu.Unlock()
	if !allowed {
		writeAll(c, frame(Error, req, code(ELimit)))
		return
	}
	if t == StreamConnect || t == StreamAccept {
		s.streamLeg(c, k, t, req, p)
		return
	}
	if s.cfg.TLSConfig != nil && !secure {
		writeAll(c, frame(Error, req, code(ERefused)))
		return
	}
	cl := &client{conn: c, out: make(chan []byte, 512), stop: make(chan struct{}), key: k, region: s.locate(raw.RemoteAddr().(*net.TCPAddr).IP), rooms: make(map[uint64]uint16)}
	if !s.cfg.RelayOnly {
		cl.ip = raw.RemoteAddr().(*net.TCPAddr).IP
	}
	if t != Hello {
		writeAll(c, frame(Error, req, code(ENoHello)))
		return
	}
	s.mu.Lock()
	errCode := s.hello(cl, p)
	if errCode == 0 {
		var ack enc
		ack.n32(cl.id)
		ack.raw(s.endpointIP(cl))
		ack.n32(cl.token)
		ack.b(1)
		s.send(cl, HelloAck, req, ack)
	}
	s.mu.Unlock()
	if errCode != 0 {
		writeAll(c, frame(Error, req, code(errCode)))
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case b := <-cl.out:
				cl.queued.Add(-int64(len(b)))
				c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if writeAll(c, b) != nil {
					c.Close()
					return
				}
			case <-cl.stop:
				for {
					select {
					case b := <-cl.out:
						cl.queued.Add(-int64(len(b)))
						c.SetWriteDeadline(time.Now().Add(5 * time.Second))
						if writeAll(c, b) != nil {
							return
						}
					default:
						return
					}
				}
			}
		}
	}()
	// Drain bounded queued replies before closing (including final rate-limit errors).
	defer func() {
		s.mu.Lock()
		s.depart(cl)
		delete(s.users, cl.id)
		s.mu.Unlock()
		close(cl.stop)
		<-done
		c.Close()
	}()
	for {
		c.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		t, req, p, err = readRequest(c)
		if err != nil {
			return
		}
		s.mu.Lock()
		if !s.allow(k, 'r') {
			s.send(cl, Error, req, code(ELimit))
			s.mu.Unlock()
			return
		}
		s.request(cl, t, req, p)
		s.mu.Unlock()
	}
}
