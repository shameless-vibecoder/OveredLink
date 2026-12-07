// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"strings"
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

	ovrlRegHeaderLen   = 32 // "OVRL"(4) | ver(1) | type(1) | room(8) | nonce(16) | tlen(2)
	ovrlRegAckLen      = 30 // "OVRL"(4) | ver(1) | type(1) | token(8) | nonce(16)
	ovrlBindLen        = 23 // "OVRL"(4) | ver(1) | type(1) | token(8) | op(1) | room(8)
	ovrlDataInHdrLen   = 38 // "OVRL"(4) | ver(1) | type(1) | token(8) | room(8) | dst_npid(16)
	ovrlDataOutHdrLen  = 30 // "OVRL"(4) | ver(1) | type(1) | room(8) | src_npid(16)
	ovrlMaxPayloadLen  = 1460
	ovrlMaxTicketLen   = 1468
	ovrlMaxSessions    = 2048
	ovrlMaxRoomsPerSes = 8
	ovrlRegPerSecPerIP = 20
	ovrlSessionTTL     = 5 * time.Minute
	ovrlSweepInterval  = 15 * time.Second
)

type ovrlSession struct {
	token    uint64
	npid     string // canonical original-case online ID (<=16 ASCII)
	npidKey  string // strings.ToLower(npid)
	udp      *net.UDPAddr
	rooms    map[uint64]time.Time
	lastSeen time.Time
}

type ovrlRegBucket struct {
	windowStart time.Time
	count       int
}

type ovrlState struct {
	sessions  map[uint64]*ovrlSession
	byNPID    map[string]*ovrlSession
	regLimits map[[32]byte]*ovrlRegBucket
	lastSweep time.Time
}

func newOVRLState() *ovrlState {
	return &ovrlState{
		sessions:  make(map[uint64]*ovrlSession),
		byNPID:    make(map[string]*ovrlSession),
		regLimits: make(map[[32]byte]*ovrlRegBucket),
	}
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
	b := st.regLimits[k]
	if b == nil {
		if len(st.regLimits) >= 4096 {
			for key, v := range st.regLimits {
				if now.Sub(v.windowStart) > time.Minute {
					delete(st.regLimits, key)
				}
			}
			if len(st.regLimits) >= 4096 {
				return false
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
	return true
}

func (st *ovrlState) sweepLocked(now time.Time) {
	if !st.lastSweep.IsZero() && now.Sub(st.lastSweep) < ovrlSweepInterval && len(st.sessions) < ovrlMaxSessions {
		return
	}
	st.lastSweep = now
	for tok, ses := range st.sessions {
		if now.Sub(ses.lastSeen) > ovrlSessionTTL {
			delete(st.sessions, tok)
			if st.byNPID[ses.npidKey] == ses {
				delete(st.byNPID, ses.npidKey)
			}
		}
	}
	for k, b := range st.regLimits {
		if now.Sub(b.windowStart) > time.Minute {
			delete(st.regLimits, k)
		}
	}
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

func (s *Server) handleOVRL(p []byte, addr *net.UDPAddr) {
	if len(p) < 6 || p[4] != ovrlVersion || addr == nil || addr.IP == nil {
		return
	}
	now := time.Now()
	k := s.key(addr.IP)

	switch p[5] {
	case ovrlTypeReg:
		if len(p) < ovrlRegHeaderLen+12 || s.cfg.RPCNRelayVerifier == nil {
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
		ticket := p[32 : 32+tlen]

		s.mu.Lock()
		if !s.allow(k, 'u') || !s.ovrl.allowRegLocked(k, now) {
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()

		// Run cryptographic ECDSA ticket verification outside s.mu.
		rawID, ok := s.cfg.RPCNRelayVerifier(ticket, nonce)
		npid := cleanOVRLNPID([]byte(rawID))
		if !ok || npid == "" {
			return
		}
		npidKey := strings.ToLower(npid)

		s.mu.Lock()
		s.ovrl.sweepLocked(now)
		if prev := s.ovrl.byNPID[npidKey]; prev != nil {
			delete(s.ovrl.sessions, prev.token)
			delete(s.ovrl.byNPID, npidKey)
		}
		if len(s.ovrl.sessions) >= ovrlMaxSessions {
			s.mu.Unlock()
			return
		}
		tok, okTok := randomOVRLToken(s.ovrl.sessions)
		if !okTok {
			s.mu.Unlock()
			return
		}
		ses := &ovrlSession{
			token:    tok,
			npid:     npid,
			npidKey:  npidKey,
			udp:      cloneUDPAddr(addr),
			rooms:    make(map[uint64]time.Time),
			lastSeen: now,
		}
		if roomID != 0 {
			ses.joinRoom(roomID, now)
		}
		s.ovrl.sessions[tok] = ses
		s.ovrl.byNPID[npidKey] = ses
		s.mu.Unlock()

		var ack [ovrlRegAckLen]byte
		copy(ack[0:4], "OVRL")
		ack[4] = ovrlVersion
		ack[5] = ovrlTypeRegAck
		binary.BigEndian.PutUint64(ack[6:14], tok)
		copy(ack[14:30], nonce)
		_, _ = s.udp.WriteToUDP(ack[:], addr)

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

		s.mu.Lock()
		if !s.allow(k, 'u') {
			s.mu.Unlock()
			return
		}
		s.ovrl.sweepLocked(now)
		ses := s.ovrl.sessions[tok]
		if ses == nil {
			s.mu.Unlock()
			return
		}
		if ses.udp == nil || !ses.udp.IP.Equal(addr.IP) || ses.udp.Port != addr.Port {
			ses.udp = cloneUDPAddr(addr)
		}
		ses.lastSeen = now
		switch op {
		case ovrlBindJoin:
			ses.joinRoom(roomID, now)
		case ovrlBindLeave:
			delete(ses.rooms, roomID)
		}
		s.mu.Unlock()

		var ack [ovrlBindLen]byte
		copy(ack[0:4], "OVRL")
		ack[4] = ovrlVersion
		ack[5] = ovrlTypeBindAck
		binary.BigEndian.PutUint64(ack[6:14], tok)
		ack[14] = op
		binary.BigEndian.PutUint64(ack[15:23], roomID)
		_, _ = s.udp.WriteToUDP(ack[:], addr)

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

		var dstAddr *net.UDPAddr
		var srcNPID string

		s.mu.Lock()
		if !s.allow(k, 'u') {
			s.mu.Unlock()
			return
		}
		s.ovrl.sweepLocked(now)
		sender := s.ovrl.sessions[tok]
		if sender == nil {
			s.mu.Unlock()
			return
		}
		if sender.udp == nil || !sender.udp.IP.Equal(addr.IP) || sender.udp.Port != addr.Port {
			sender.udp = cloneUDPAddr(addr)
		}
		sender.lastSeen = now
		if _, inRoom := sender.rooms[roomID]; !inRoom {
			s.mu.Unlock()
			return
		}
		dst := s.ovrl.byNPID[dstKey]
		if dst != nil && dst != sender && dst.udp != nil {
			if _, dstInRoom := dst.rooms[roomID]; dstInRoom {
				dstAddr = cloneUDPAddr(dst.udp)
				srcNPID = sender.npid
			}
		}
		s.mu.Unlock()

		if dstAddr == nil {
			return
		}
		var out [ovrlDataOutHdrLen + ovrlMaxPayloadLen]byte
		copy(out[0:4], "OVRL")
		out[4] = ovrlVersion
		out[5] = ovrlTypeData
		binary.BigEndian.PutUint64(out[6:14], roomID)
		copy(out[14:30], srcNPID)
		copy(out[ovrlDataOutHdrLen:], payload)
		_, _ = s.udp.WriteToUDP(out[:ovrlDataOutHdrLen+len(payload)], dstAddr)
	}
}
