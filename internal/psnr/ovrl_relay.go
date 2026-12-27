// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OVRL v1: Cryptographically authenticated UDP P2P relay fallback for RPCN
// (OVERED / World Mode) rooms, multiplexed on OveredLink's existing UDP port
// (:36100) alongside PSNR packets.
//
// Design & security invariants:
//   - Zero amplification: invalid/unauthenticated packets produce zero bytes;
//     REG_ACK (30 B) is ~10x smaller than REG (~323 B); BIND_ACK is 1:1 (23 B);
//     server->client DATA (30 B hdr) is 8 B smaller than client->server (38 B).
//   - Cryptographic auth: REG verifies an ECDSA-signed RPCN ticket bound to the
//     client's 16-byte random nonce via cfg.RPCNRelayVerifier.
//   - Strict room isolation: DATA is forwarded ONLY when both sender and target
//     are actively bound to the exact same room_id.
//   - Seamless NAT roaming: valid session_token on BIND/DATA refreshes the
//     sender's live UDP address automatically.
//   - Privacy: no user IPs or pilot names are ever logged.

const (
	ovrlVersion byte = 1

	ovrlTypeReg     byte = 0x01
	ovrlTypeRegAck  byte = 0x81
	ovrlTypeBind    byte = 0x02
	ovrlTypeBindAck byte = 0x82
	ovrlTypeData    byte = 0x03

	ovrlBindKeepalive byte = 0
	ovrlBindJoin      byte = 1
	ovrlBindLeave     byte = 2

	ovrlRegHeaderLen        = 32 // "OVRL"(4) | ver(1) | type(1) | room(8) | nonce(16) | tlen(2)
	ovrlRegAckLen           = 30 // "OVRL"(4) | ver(1) | type(1) | token(8) | nonce(16)
	ovrlBindLen             = 23 // "OVRL"(4) | ver(1) | type(1) | token(8) | op(1) | room(8)
	ovrlDataInHdrLen        = 38 // "OVRL"(4) | ver(1) | type(1) | token(8) | room(8) | dst_npid(16)
	ovrlDataOutHdrLen       = 30 // "OVRL"(4) | ver(1) | type(1) | room(8) | src_npid(16)
	ovrlMaxPayloadLen       = 1460
	ovrlMaxTicketLen        = 1468
	ovrlMaxSessions         = 2048
	ovrlMaxRoomsPerSes      = 8
	ovrlRegPerSecPerIP      = 20
	ovrlGlobalRegPerSec     = 100
	ovrlRegWorkers          = 2
	ovrlRegQueueSize        = 64
	ovrlBindWorkers         = 2
	ovrlBindQueueSize       = 64
	ovrlMaxPendingBindsSes  = 2
	ovrlUsedNonceMax        = 65536
	ovrlUsedNonceTTL        = 11 * time.Minute
	ovrlMaxBindsPerSecSes   = 32
	ovrlMaxPktsPerSecSes    = 3000
	ovrlMaxBytesPerSecSes   = 2 << 20
	ovrlMaxBytesPerSecPair  = 512 << 10
	ovrlSessionTTL          = 5 * time.Minute
	ovrlSweepInterval       = 15 * time.Second
	ovrlRoomCacheTTL        = 30 * time.Second
	ovrlRoomNegCacheTTL     = 5 * time.Second
	ovrlRoomCacheMax        = 8192
	ovrlRoomLeaseRenewAfter = 45 * time.Second
	ovrlRoomLeaseTTL        = 75 * time.Second
	ovrlDefaultComID        = "NPWR03050_00"

	ovrlJobReg       byte = 1
	ovrlJobBindJoin  byte = 2
	ovrlJobBindRenew byte = 3
)

type ovrlRegJob struct {
	kind    byte
	token   uint64
	roomID  uint64
	opGen   uint64
	udpGen  uint64
	nonce   [16]byte
	ticket  []byte
	comID   string
	npid    string
	npidKey string
	addr    *net.UDPAddr
}

type ovrlPilotKey struct {
	comID   string
	npidKey string
}

type ovrlMemberKey struct {
	comID   string
	roomID  uint64
	npidKey string
}

type ovrlPairBucket struct {
	windowStart time.Time
	bytes       int
}

type ovrlSession struct {
	token        uint64
	comID        string // verified NP communication ID (e.g. NPWR03050_00 or NPWR04749_00)
	npid         string // canonical original-case online ID (<=16 ASCII)
	npidKey      string // strings.ToLower(npid)
	regNonce     [16]byte
	udp          *net.UDPAddr
	udpGen       uint64
	rooms        map[uint64]time.Time
	roomOpGen    map[uint64]uint64
	pendingBinds int
	lastSeen     time.Time
	bindWindow   time.Time
	bindPkts     int
	rateWindow   time.Time
	ratePkts     int
	rateBytes    int
	pairBuckets  map[string]*ovrlPairBucket
}

func (ses *ovrlSession) roomGen(roomID uint64) uint64 {
	if ses.roomOpGen == nil {
		return 0
	}
	return ses.roomOpGen[roomID]
}

func (ses *ovrlSession) bumpRoomGen(roomID uint64) {
	if ses.roomOpGen == nil {
		ses.roomOpGen = make(map[uint64]uint64, 4)
	}
	// Bound map size if a peer churns many room IDs; preserve entries for active rooms.
	if len(ses.roomOpGen) >= ovrlMaxRoomsPerSes*4 && ses.pendingBinds == 0 {
		for rid := range ses.roomOpGen {
			if _, active := ses.rooms[rid]; !active {
				delete(ses.roomOpGen, rid)
			}
		}
	}
	ses.roomOpGen[roomID]++
}

func (ses *ovrlSession) updateUDP(addr *net.UDPAddr) {
	if ses.udp == nil || !ses.udp.IP.Equal(addr.IP) || ses.udp.Port != addr.Port {
		ses.udp = cloneUDPAddr(addr)
		ses.udpGen++
	}
}

type ovrlRegBucket struct {
	windowStart time.Time
	count       int
}

type ovrlRelay struct {
	mu              sync.Mutex
	closing         bool
	udp             packetConn
	regCh           chan ovrlRegJob
	bindCh          chan ovrlRegJob
	sessions        map[uint64]*ovrlSession
	byNPID          map[ovrlPilotKey]*ovrlSession
	regLimits       map[[32]byte]*ovrlRegBucket
	usedRegNonces   map[[32]byte]time.Time
	roomMemberCache map[ovrlMemberKey]time.Time
	roomNegCache    map[ovrlMemberKey]time.Time
	globalRegWindow time.Time
	globalRegCount  int
	lastSweep       time.Time
}

type ovrlState = ovrlRelay

func newOVRLState() *ovrlRelay {
	return &ovrlRelay{
		sessions:        make(map[uint64]*ovrlSession),
		byNPID:          make(map[ovrlPilotKey]*ovrlSession),
		regLimits:       make(map[[32]byte]*ovrlRegBucket),
		usedRegNonces:   make(map[[32]byte]time.Time),
		roomMemberCache: make(map[ovrlMemberKey]time.Time),
		roomNegCache:    make(map[ovrlMemberKey]time.Time),
	}
}

func (s *Server) ovrlUDPConnLocked() packetConn {
	if s.ovrl.udp != nil {
		return s.ovrl.udp
	}
	return s.udp
}

func cleanOVRLComID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) != 12 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return ""
		}
	}
	return s
}

func ovrlRegNonceDigest(comID, npidKey string, nonce [16]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("ovrl-reg-v1:"))
	h.Write([]byte(comID))
	h.Write([]byte{0})
	h.Write([]byte(npidKey))
	h.Write([]byte{0})
	h.Write(nonce[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func sameOVRLUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

func cleanOVRLNPID(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	if len(b) == 0 || len(b) > 16 {
		return ""
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return ""
		}
	}
	return string(b)
}

func nonZeroNonce(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc != 0
}

func randomOVRLToken(existing map[uint64]*ovrlSession) (uint64, bool) {
	var b [8]byte
	for i := 0; i < 8; i++ {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, false
		}
		tok := binary.BigEndian.Uint64(b[:])
		if tok != 0 && existing[tok] == nil {
			return tok, true
		}
	}
	return 0, false
}

func (st *ovrlState) allowRegLocked(k [32]byte, now time.Time) bool {
	if st.globalRegWindow.IsZero() || now.Sub(st.globalRegWindow) >= time.Second {
		st.globalRegWindow = now
		st.globalRegCount = 0
	}
	if st.globalRegCount >= ovrlGlobalRegPerSec {
		return false
	}
	b := st.regLimits[k]
	if b == nil {
		if len(st.regLimits) >= 4096 {
			var oldestKey [32]byte
			var oldestAt time.Time
			hasOldest := false
			for key, v := range st.regLimits {
				if now.Sub(v.windowStart) > time.Minute {
					delete(st.regLimits, key)
					continue
				}
				if !hasOldest || v.windowStart.Before(oldestAt) {
					oldestKey = key
					oldestAt = v.windowStart
					hasOldest = true
				}
			}
			// Never fail closed on spoofed-IP table saturation: evict oldest bucket.
			if len(st.regLimits) >= 4096 && hasOldest {
				delete(st.regLimits, oldestKey)
			}
		}
		b = &ovrlRegBucket{windowStart: now}
		st.regLimits[k] = b
	}
	if now.Sub(b.windowStart) >= time.Second {
		b.windowStart = now
		b.count = 0
	}
	if b.count >= ovrlRegPerSecPerIP {
		return false
	}
	b.count++
	st.globalRegCount++
	return true
}

// recordUsedRegNonceLocked retains consumed REG digests through ovrlUsedNonceTTL.
// Never evicts an unexpired digest; returns false if the cache is full of live digests.
func (st *ovrlState) recordUsedRegNonceLocked(digest [32]byte, now time.Time) bool {
	if len(st.usedRegNonces) >= ovrlUsedNonceMax {
		for k, ts := range st.usedRegNonces {
			if now.Sub(ts) > ovrlUsedNonceTTL {
				delete(st.usedRegNonces, k)
			}
		}
		if len(st.usedRegNonces) >= ovrlUsedNonceMax {
			return false
		}
	}
	st.usedRegNonces[digest] = now
	return true
}

func (st *ovrlState) sweepLocked(now time.Time) {
	if !st.lastSweep.IsZero() && now.Sub(st.lastSweep) < ovrlSweepInterval {
		return
	}
	st.lastSweep = now
	for tok, ses := range st.sessions {
		if now.Sub(ses.lastSeen) > ovrlSessionTTL {
			delete(st.sessions, tok)
			pk := ovrlPilotKey{comID: ses.comID, npidKey: ses.npidKey}
			if st.byNPID[pk] == ses {
				delete(st.byNPID, pk)
			}
		}
	}
	for k, b := range st.regLimits {
		if now.Sub(b.windowStart) > time.Minute {
			delete(st.regLimits, k)
		}
	}
	for k, ts := range st.usedRegNonces {
		if now.Sub(ts) > ovrlUsedNonceTTL {
			delete(st.usedRegNonces, k)
		}
	}
	for k, ts := range st.roomMemberCache {
		if now.Sub(ts) > ovrlRoomCacheTTL {
			delete(st.roomMemberCache, k)
		}
	}
	for k, ts := range st.roomNegCache {
		if now.Sub(ts) > ovrlRoomNegCacheTTL {
			delete(st.roomNegCache, k)
		}
	}
}

func (st *ovrlState) isCachedRoomMemberLocked(comID string, roomID uint64, npidKey string, now time.Time) bool {
	ts, ok := st.roomMemberCache[ovrlMemberKey{comID: comID, roomID: roomID, npidKey: npidKey}]
	return ok && now.Sub(ts) <= ovrlRoomCacheTTL
}

func (st *ovrlState) isNegCachedRoomMemberLocked(comID string, roomID uint64, npidKey string, now time.Time) bool {
	ts, ok := st.roomNegCache[ovrlMemberKey{comID: comID, roomID: roomID, npidKey: npidKey}]
	return ok && now.Sub(ts) <= ovrlRoomNegCacheTTL
}

func (st *ovrlState) cacheRoomMemberLocked(comID string, roomID uint64, npidKey string, now time.Time) {
	key := ovrlMemberKey{comID: comID, roomID: roomID, npidKey: npidKey}
	delete(st.roomNegCache, key)
	if len(st.roomMemberCache) >= ovrlRoomCacheMax {
		var oldestKey ovrlMemberKey
		var oldestAt time.Time
		hasOldest := false
		for k, ts := range st.roomMemberCache {
			if now.Sub(ts) > ovrlRoomCacheTTL {
				delete(st.roomMemberCache, k)
				continue
			}
			if !hasOldest || ts.Before(oldestAt) {
				oldestKey = k
				oldestAt = ts
				hasOldest = true
			}
		}
		if len(st.roomMemberCache) >= ovrlRoomCacheMax && hasOldest {
			delete(st.roomMemberCache, oldestKey)
		}
	}
	st.roomMemberCache[key] = now
}

func (st *ovrlState) cacheRoomMemberNegLocked(comID string, roomID uint64, npidKey string, now time.Time) {
	key := ovrlMemberKey{comID: comID, roomID: roomID, npidKey: npidKey}
	delete(st.roomMemberCache, key)
	if len(st.roomNegCache) >= ovrlRoomCacheMax {
		for k, ts := range st.roomNegCache {
			if now.Sub(ts) > ovrlRoomNegCacheTTL {
				delete(st.roomNegCache, k)
			}
		}
		if len(st.roomNegCache) >= ovrlRoomCacheMax {
			for k := range st.roomNegCache {
				delete(st.roomNegCache, k)
				break
			}
		}
	}
	st.roomNegCache[key] = now
}

func (s *Server) hasOVRLVerifier() bool {
	return s.cfg.RPCNRelayVerifierWithTitle != nil || s.cfg.RPCNRelayVerifier != nil
}

func (s *Server) verifyOVRLTicket(ticket, nonce []byte) (npid, comID string, ok bool) {
	if s.cfg.RPCNRelayVerifierWithTitle != nil {
		rawID, rawCom, valid := s.cfg.RPCNRelayVerifierWithTitle(ticket, nonce)
		if !valid {
			return "", "", false
		}
		id := cleanOVRLNPID([]byte(rawID))
		cid := cleanOVRLComID(rawCom)
		if id == "" || cid == "" {
			return "", "", false
		}
		return id, cid, true
	}
	if s.cfg.RPCNRelayVerifier != nil {
		rawID, valid := s.cfg.RPCNRelayVerifier(ticket, nonce)
		if !valid {
			return "", "", false
		}
		id := cleanOVRLNPID([]byte(rawID))
		if id == "" {
			return "", "", false
		}
		return id, ovrlDefaultComID, true
	}
	return "", "", false
}

func (s *Server) hasOVRLRoomVerify() bool {
	return s.cfg.RPCNRoomMemberVerifierWithTitle != nil || s.cfg.RPCNRoomMemberVerifier != nil || s.cfg.OVRLRequireRoomVerify || s.rpcnPortalBaseURL() != ""
}

// verifyOVRLRoomMember returns (allowed, authoritative). Only authoritative=true
// decisions should be cached in roomMemberCache/roomNegCache.
func (s *Server) verifyOVRLRoomMember(ctx context.Context, comID string, roomID uint64, npid string) (bool, bool) {
	cid := cleanOVRLComID(comID)
	if cid == "" {
		cid = ovrlDefaultComID
	}
	if roomID == 0 || npid == "" {
		return false, true
	}
	if s.cfg.RPCNRoomMemberVerifierWithTitle != nil {
		return s.cfg.RPCNRoomMemberVerifierWithTitle(ctx, cid, roomID, npid), true
	}
	if s.cfg.RPCNRoomMemberVerifier != nil {
		return s.cfg.RPCNRoomMemberVerifier(ctx, roomID, npid), true
	}
	portal := s.rpcnPortalBaseURL()
	if portal == "" {
		return !s.cfg.OVRLRequireRoomVerify, false
	}
	statBase := strings.TrimSuffix(portal, "/web")
	endpoint := fmt.Sprintf("%s/room_member?room_id=%d&npid=%s&com_id=%s",
		statBase, roomID, url.QueryEscape(npid), url.QueryEscape(cid))
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return !s.cfg.OVRLRequireRoomVerify, false
	}
	resp, err := rpcnPortalHTTPClient.Do(req)
	if err != nil {
		return !s.cfg.OVRLRequireRoomVerify, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return !s.cfg.OVRLRequireRoomVerify, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		// Unpatched upstream rpcn returns 200 empty body on unknown GET paths.
		return !s.cfg.OVRLRequireRoomVerify, false
	}
	var parsed struct {
		Member *bool `json:"member"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Member == nil {
		return !s.cfg.OVRLRequireRoomVerify, false
	}
	return *parsed.Member, true
}

// allowRoam permits seamless same-IP symmetric NAT port rebinds while blocking
// cross-IP bearer-token hijacking; a client changing WAN IP re-registers via REG.
func (ses *ovrlSession) allowRoam(addr *net.UDPAddr, _ time.Time) bool {
	if ses.udp == nil {
		return true
	}
	return ses.udp.IP.Equal(addr.IP)
}

func (ses *ovrlSession) allowBind(now time.Time) bool {
	if ses.bindWindow.IsZero() || now.Sub(ses.bindWindow) >= time.Second {
		ses.bindWindow = now
		ses.bindPkts = 0
	}
	if ses.bindPkts >= ovrlMaxBindsPerSecSes {
		return false
	}
	ses.bindPkts++
	return true
}

func (ses *ovrlSession) allowTraffic(now time.Time, nbytes int, dstKey string) bool {
	if ses.rateWindow.IsZero() || now.Sub(ses.rateWindow) >= time.Second {
		ses.rateWindow = now
		ses.ratePkts = 0
		ses.rateBytes = 0
	}
	if ses.ratePkts >= ovrlMaxPktsPerSecSes || ses.rateBytes+nbytes > ovrlMaxBytesPerSecSes {
		return false
	}
	if dstKey != "" {
		if ses.pairBuckets == nil {
			ses.pairBuckets = make(map[string]*ovrlPairBucket)
		}
		pb := ses.pairBuckets[dstKey]
		if pb == nil {
			if len(ses.pairBuckets) >= 32 {
				for k, v := range ses.pairBuckets {
					if now.Sub(v.windowStart) > 5*time.Second {
						delete(ses.pairBuckets, k)
					}
				}
				if len(ses.pairBuckets) >= 32 {
					for k := range ses.pairBuckets {
						delete(ses.pairBuckets, k)
						break
					}
				}
			}
			pb = &ovrlPairBucket{windowStart: now}
			ses.pairBuckets[dstKey] = pb
		}
		if now.Sub(pb.windowStart) >= time.Second {
			pb.windowStart = now
			pb.bytes = 0
		}
		if pb.bytes+nbytes > ovrlMaxBytesPerSecPair {
			return false
		}
		pb.bytes += nbytes
	}
	ses.ratePkts++
	ses.rateBytes += nbytes
	return true
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ip := make(net.IP, len(a.IP))
	copy(ip, a.IP)
	return &net.UDPAddr{IP: ip, Port: a.Port, Zone: a.Zone}
}

func (ses *ovrlSession) joinRoom(roomID uint64, now time.Time) {
	if roomID == 0 {
		return
	}
	if _, exists := ses.rooms[roomID]; !exists && len(ses.rooms) >= ovrlMaxRoomsPerSes {
		var oldestID uint64
		var oldestAt time.Time
		for rid, ts := range ses.rooms {
			if oldestID == 0 || ts.Before(oldestAt) {
				oldestID = rid
				oldestAt = ts
			}
		}
		if oldestID != 0 {
			delete(ses.rooms, oldestID)
		}
	}
	ses.rooms[roomID] = now
}

func (s *Server) ovrlRegWorker(ch <-chan ovrlRegJob, stop <-chan struct{}) {
	defer s.wg.Done()
	for {
		select {
		case <-stop:
			return
		case job := <-ch:
			switch job.kind {
			case ovrlJobBindJoin, ovrlJobBindRenew:
				s.processOVRLBindJoin(job)
			default:
				s.processOVRLReg(job)
			}
		}
	}
}

func (s *Server) processOVRLBindJoin(job ovrlRegJob) {
	allowed, authoritative := s.verifyOVRLRoomMember(context.Background(), job.comID, job.roomID, job.npid)
	now := time.Now()
	var udpConn packetConn
	sendAck := false

	s.ovrl.mu.Lock()
	ses := s.ovrl.sessions[job.token]
	if ses != nil && ses.pendingBinds > 0 {
		ses.pendingBinds--
	}
	udpConn = s.ovrlUDPConnLocked()
	if s.ovrl.closing || udpConn == nil {
		s.ovrl.mu.Unlock()
		return
	}
	if authoritative {
		if allowed {
			s.ovrl.cacheRoomMemberLocked(job.comID, job.roomID, job.npidKey, now)
		} else {
			s.ovrl.cacheRoomMemberNegLocked(job.comID, job.roomID, job.npidKey, now)
		}
	}
	if ses == nil || ses.npidKey != job.npidKey || ses.comID != job.comID {
		s.ovrl.mu.Unlock()
		return
	}
	// If a LEAVE arrived for THIS room while verification was in flight, never resurrect it.
	if ses.roomGen(job.roomID) != job.opGen {
		s.ovrl.mu.Unlock()
		return
	}
	if !allowed {
		delete(ses.rooms, job.roomID)
		s.ovrl.mu.Unlock()
		return
	}
	ackAddr := job.addr
	if ses.udpGen == job.udpGen {
		if ses.allowRoam(job.addr, now) {
			ses.updateUDP(job.addr)
			ses.lastSeen = now
		}
	} else if ses.udp != nil {
		// A newer packet already updated ses.udp while RPCN verification was in flight;
		// preserve the fresher NAT-rebound endpoint instead of reverting to job.addr.
		ackAddr = cloneUDPAddr(ses.udp)
	}
	ses.joinRoom(job.roomID, now)
	sendAck = (job.kind == ovrlJobBindJoin)
	s.ovrl.mu.Unlock()

	if sendAck {
		if ap, ok := udpAddrPort(ackAddr); ok {
			var ack [ovrlBindLen]byte
			copy(ack[0:4], "OVRL")
			ack[4] = ovrlVersion
			ack[5] = ovrlTypeBindAck
			binary.BigEndian.PutUint64(ack[6:14], job.token)
			ack[14] = ovrlBindJoin
			binary.BigEndian.PutUint64(ack[15:23], job.roomID)
			_, _ = writeUDPAddrPort(udpConn, ack[:], ap)
		}
	}
}

func (s *Server) processOVRLReg(job ovrlRegJob) {
	// Run cryptographic ECDSA ticket verification outside s.ovrl.mu and off udpLoop.
	npid, comID, ok := s.verifyOVRLTicket(job.ticket, job.nonce[:])
	if !ok || npid == "" || comID == "" {
		return
	}
	npidKey := strings.ToLower(npid)
	pilotKey := ovrlPilotKey{comID: comID, npidKey: npidKey}
	digest := ovrlRegNonceDigest(comID, npidKey, job.nonce)
	roomAllowed := false
	roomAuth := false
	if job.roomID != 0 {
		if !s.hasOVRLRoomVerify() {
			roomAllowed = true
		} else {
			roomAllowed, roomAuth = s.verifyOVRLRoomMember(context.Background(), comID, job.roomID, npid)
		}
	}
	now := time.Now()

	var tok uint64
	var udpConn packetConn

	s.ovrl.mu.Lock()
	udpConn = s.ovrlUDPConnLocked()
	if s.ovrl.closing || udpConn == nil {
		s.ovrl.mu.Unlock()
		return
	}
	s.ovrl.sweepLocked(now)
	if job.roomID != 0 && roomAuth {
		if roomAllowed {
			s.ovrl.cacheRoomMemberLocked(comID, job.roomID, npidKey, now)
		} else {
			s.ovrl.cacheRoomMemberNegLocked(comID, job.roomID, npidKey, now)
		}
	}

	// Idempotent retry for same endpoint + same nonce; reject replay from any other address.
	if prev := s.ovrl.byNPID[pilotKey]; prev != nil && prev.regNonce == job.nonce {
		if !sameOVRLUDPAddr(prev.udp, job.addr) {
			s.ovrl.mu.Unlock()
			return
		}
		prev.lastSeen = now
		if job.roomID != 0 && roomAllowed {
			prev.joinRoom(job.roomID, now)
		}
		tok = prev.token
		s.ovrl.mu.Unlock()
	} else {
		if seenAt, used := s.ovrl.usedRegNonces[digest]; used && now.Sub(seenAt) <= ovrlUsedNonceTTL {
			s.ovrl.mu.Unlock()
			return
		}
		prev := s.ovrl.byNPID[pilotKey]
		// Check session capacity and replay-cache capacity BEFORE deleting prev so a failed
		// REG at capacity never wipes an existing pilot's active session.
		if prev == nil && len(s.ovrl.sessions) >= ovrlMaxSessions {
			s.ovrl.mu.Unlock()
			return
		}
		var okTok bool
		tok, okTok = randomOVRLToken(s.ovrl.sessions)
		if !okTok {
			s.ovrl.mu.Unlock()
			return
		}
		if !s.ovrl.recordUsedRegNonceLocked(digest, now) {
			s.ovrl.mu.Unlock()
			return
		}
		if prev != nil {
			delete(s.ovrl.sessions, prev.token)
			delete(s.ovrl.byNPID, pilotKey)
		}
		ses := &ovrlSession{
			token:    tok,
			comID:    comID,
			npid:     npid,
			npidKey:  npidKey,
			regNonce: job.nonce,
			udp:      cloneUDPAddr(job.addr),
			rooms:    make(map[uint64]time.Time),
			lastSeen: now,
		}
		if job.roomID != 0 && roomAllowed {
			ses.joinRoom(job.roomID, now)
		}
		s.ovrl.sessions[tok] = ses
		s.ovrl.byNPID[pilotKey] = ses
		s.ovrl.mu.Unlock()
	}

	if ap, ok := udpAddrPort(job.addr); ok {
		var ack [ovrlRegAckLen]byte
		copy(ack[0:4], "OVRL")
		ack[4] = ovrlVersion
		ack[5] = ovrlTypeRegAck
		binary.BigEndian.PutUint64(ack[6:14], tok)
		copy(ack[14:30], job.nonce[:])
		_, _ = writeUDPAddrPort(udpConn, ack[:], ap)
	}
}

func (s *Server) handleOVRL(p []byte, addr *net.UDPAddr) {
	if len(p) < 6 || p[4] != ovrlVersion || addr == nil || addr.IP == nil {
		return
	}
	now := time.Now()

	switch p[5] {
	case ovrlTypeReg:
		if len(p) < ovrlRegHeaderLen+12 || !s.hasOVRLVerifier() {
			return
		}
		roomID := binary.BigEndian.Uint64(p[6:14])
		nonce := p[14:30]
		if !nonZeroNonce(nonce) {
			return
		}
		tlen := int(binary.BigEndian.Uint16(p[30:32]))
		if tlen < 12 || tlen > ovrlMaxTicketLen || ovrlRegHeaderLen+tlen != len(p) {
			return
		}
		k := s.key(addr.IP)

		s.ovrl.mu.Lock()
		if s.ovrl.closing {
			s.ovrl.mu.Unlock()
			return
		}
		if !s.ovrl.allowRegLocked(k, now) {
			s.ovrl.mu.Unlock()
			s.ovrlRateDrops.Add(1)
			return
		}
		regCh := s.ovrl.regCh
		s.ovrl.mu.Unlock()

		var job ovrlRegJob
		job.kind = ovrlJobReg
		job.roomID = roomID
		copy(job.nonce[:], nonce)
		job.ticket = append([]byte(nil), p[32:32+tlen]...)
		job.addr = cloneUDPAddr(addr)

		if regCh != nil {
			select {
			case regCh <- job:
			default:
				// Queue full under flood; drop without stalling udpLoop.
				s.ovrlRateDrops.Add(1)
			}
			return
		}
		s.processOVRLReg(job)

	case ovrlTypeBind:
		if len(p) != ovrlBindLen {
			return
		}
		tok := binary.BigEndian.Uint64(p[6:14])
		op := p[14]
		roomID := binary.BigEndian.Uint64(p[15:23])
		if tok == 0 || (op != ovrlBindKeepalive && op != ovrlBindJoin && op != ovrlBindLeave) {
			return
		}

		needAsyncVerify := false
		var bindJob ovrlRegJob
		var bindCh chan ovrlRegJob
		var udpConn packetConn
		verifyActive := s.hasOVRLRoomVerify()

		s.ovrl.mu.Lock()
		udpConn = s.ovrlUDPConnLocked()
		if s.ovrl.closing || udpConn == nil {
			s.ovrl.mu.Unlock()
			return
		}
		s.ovrl.sweepLocked(now)
		// Authenticate token BEFORE rate-limiting so unknown packets never allocate limiter state.
		// Exempt BIND control traffic from the data traffic limiter with its own dedicated control budget.
		ses := s.ovrl.sessions[tok]
		if ses == nil {
			s.ovrl.mu.Unlock()
			return
		}
		if !ses.allowBind(now) {
			s.ovrl.mu.Unlock()
			s.ovrlRateDrops.Add(1)
			return
		}
		if !ses.allowRoam(addr, now) {
			s.ovrl.mu.Unlock()
			return
		}
		ses.updateUDP(addr)
		ses.lastSeen = now
		switch op {
		case ovrlBindJoin:
			if roomID != 0 {
				if verifyActive && s.ovrl.isNegCachedRoomMemberLocked(ses.comID, roomID, ses.npidKey, now) {
					s.ovrl.mu.Unlock()
					return
				}
				joinedAt, alreadyIn := ses.rooms[roomID]
				needVerify := verifyActive && ((!alreadyIn || now.Sub(joinedAt) >= ovrlRoomLeaseRenewAfter) && !s.ovrl.isCachedRoomMemberLocked(ses.comID, roomID, ses.npidKey, now))
				if needVerify {
					if ses.pendingBinds >= ovrlMaxPendingBindsSes {
						s.ovrl.mu.Unlock()
						return
					}
					ses.pendingBinds++
					needAsyncVerify = true
					bindCh = s.ovrl.bindCh
					bindJob = ovrlRegJob{
						kind:    ovrlJobBindJoin,
						token:   tok,
						roomID:  roomID,
						opGen:   ses.roomGen(roomID),
						udpGen:  ses.udpGen,
						comID:   ses.comID,
						npid:    ses.npid,
						npidKey: ses.npidKey,
						addr:    cloneUDPAddr(addr),
					}
				} else {
					ses.joinRoom(roomID, now)
				}
			}
		case ovrlBindLeave:
			ses.bumpRoomGen(roomID)
			delete(ses.rooms, roomID)
		case ovrlBindKeepalive:
			// Proactively renew room membership leases before expiry when verification is active.
			if verifyActive && ses.pendingBinds < ovrlMaxPendingBindsSes {
				for rid, joinedAt := range ses.rooms {
					if now.Sub(joinedAt) >= ovrlRoomLeaseRenewAfter {
						if s.ovrl.isCachedRoomMemberLocked(ses.comID, rid, ses.npidKey, now) {
							ses.rooms[rid] = now
						} else {
							ses.pendingBinds++
							needAsyncVerify = true
							bindCh = s.ovrl.bindCh
							bindJob = ovrlRegJob{
								kind:    ovrlJobBindRenew,
								token:   tok,
								roomID:  rid,
								opGen:   ses.roomGen(rid),
								udpGen:  ses.udpGen,
								comID:   ses.comID,
								npid:    ses.npid,
								npidKey: ses.npidKey,
								addr:    cloneUDPAddr(addr),
							}
							break
						}
					}
				}
			}
		}
		s.ovrl.mu.Unlock()

		if needAsyncVerify {
			if bindCh != nil {
				select {
				case bindCh <- bindJob:
				default:
					s.ovrl.mu.Lock()
					if cur := s.ovrl.sessions[tok]; cur != nil && cur.pendingBinds > 0 {
						cur.pendingBinds--
					}
					s.ovrl.mu.Unlock()
				}
			} else {
				s.processOVRLBindJoin(bindJob)
			}
			if bindJob.kind == ovrlJobBindJoin {
				return
			}
		}

		if ap, ok := udpAddrPort(addr); ok {
			var ack [ovrlBindLen]byte
			copy(ack[0:4], "OVRL")
			ack[4] = ovrlVersion
			ack[5] = ovrlTypeBindAck
			binary.BigEndian.PutUint64(ack[6:14], tok)
			ack[14] = op
			binary.BigEndian.PutUint64(ack[15:23], roomID)
			_, _ = writeUDPAddrPort(udpConn, ack[:], ap)
		}

	case ovrlTypeData:
		if len(p) <= ovrlDataInHdrLen {
			return
		}
		payload := p[ovrlDataInHdrLen:]
		if len(payload) > ovrlMaxPayloadLen {
			return
		}
		tok := binary.BigEndian.Uint64(p[6:14])
		roomID := binary.BigEndian.Uint64(p[14:22])
		dstNPID := cleanOVRLNPID(p[22:38])
		if tok == 0 || roomID == 0 || dstNPID == "" {
			return
		}
		dstKey := strings.ToLower(dstNPID)
		verifyActive := s.hasOVRLRoomVerify()

		var dstAP netip.AddrPort
		hasDst := false
		var srcNPIDBuf [16]byte
		var udpConn packetConn

		s.ovrl.mu.Lock()
		udpConn = s.ovrlUDPConnLocked()
		if s.ovrl.closing || udpConn == nil {
			s.ovrl.mu.Unlock()
			return
		}
		s.ovrl.sweepLocked(now)
		sender := s.ovrl.sessions[tok]
		if sender == nil {
			s.ovrl.mu.Unlock()
			return
		}
		if !sender.allowTraffic(now, len(payload), dstKey) {
			s.ovrl.mu.Unlock()
			s.ovrlRateDrops.Add(1)
			return
		}
		if !sender.allowRoam(addr, now) {
			s.ovrl.mu.Unlock()
			return
		}
		sender.updateUDP(addr)
		sender.lastSeen = now
		joinedAt, inRoom := sender.rooms[roomID]
		if !inRoom {
			s.ovrl.mu.Unlock()
			return
		}
		if verifyActive && now.Sub(joinedAt) > ovrlRoomLeaseTTL {
			delete(sender.rooms, roomID)
			s.ovrl.mu.Unlock()
			return
		}
		dst := s.ovrl.byNPID[ovrlPilotKey{comID: sender.comID, npidKey: dstKey}]
		if dst != nil && dst != sender && dst.comID == sender.comID && dst.udp != nil {
			if dstJoinedAt, dstInRoom := dst.rooms[roomID]; dstInRoom {
				if !verifyActive || now.Sub(dstJoinedAt) <= ovrlRoomLeaseTTL {
					if ap, ok := udpAddrPort(dst.udp); ok {
						dstAP = ap
						copy(srcNPIDBuf[:], sender.npid)
						hasDst = true
					}
				}
			}
		}
		s.ovrl.mu.Unlock()

		if !hasDst {
			return
		}
		var out [ovrlDataOutHdrLen + ovrlMaxPayloadLen]byte
		copy(out[0:4], "OVRL")
		out[4] = ovrlVersion
		out[5] = ovrlTypeData
		binary.BigEndian.PutUint64(out[6:14], roomID)
		copy(out[14:30], srcNPIDBuf[:])
		copy(out[ovrlDataOutHdrLen:], payload)
		if _, err := writeUDPAddrPort(udpConn, out[:ovrlDataOutHdrLen+len(payload)], dstAP); err == nil {
			s.ovrlPacketsRelayed.Add(1)
		}
	}
}
