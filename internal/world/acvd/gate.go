// SPDX-License-Identifier: MIT
package acvd

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

const (
	maxGateConnections      = 128
	maxGateConnsPerIP       = 8
	maxGateAcceptsPerMinIP  = 30
	maxGateRateLimitEntries = 4096
	gateFirstReadLimit      = 5 * time.Second
	gateStageLimit          = 10 * time.Second
	gateTotalLimit          = 20 * time.Second
	gateRSAAcquireLimit     = 5 * time.Second
)

// gateConn wraps one FRPG2 TCP connection's send counter and helper I/O.
type gateConn struct {
	conn        net.Conn
	sendCounter uint16
	authKey     []byte // 16-byte CWC key negotiated in msg_type=6 (used for Auth TCP & Game UDP)
	challenge   []byte // 16-byte ticket challenge (clientNonce[0:8] || serverRand[0:8]) from msg_type=1
}

func (g *gateConn) readMessage(timeout time.Duration, decryptWithCWC bool) (TCPMessage, error) {
	_ = g.conn.SetReadDeadline(time.Now().Add(timeout))
	pkt, err := ReadTCPPacket(g.conn, MaxTCPPacketSize)
	if err != nil {
		return TCPMessage{}, err
	}
	msg, err := DecodeTCPMessage(pkt.Payload)
	if err != nil {
		return TCPMessage{}, err
	}
	if decryptWithCWC && len(msg.Payload) > 0 {
		if len(g.authKey) != 16 {
			return TCPMessage{}, worldcore.ErrPacket
		}
		pt, err := worldcore.OpenServerPacket(g.authKey, msg.Payload)
		if err != nil {
			return TCPMessage{}, err
		}
		msg.Payload = pt
	}
	return msg, nil
}

func (g *gateConn) sendReply(msgIndex uint32, payload []byte, respHdr *[4]uint32, encryptWithCWC bool) error {
	wirePayload := payload
	if encryptWithCWC && len(payload) > 0 {
		if len(g.authKey) != 16 {
			return worldcore.ErrPacket
		}
		var iv [11]byte
		if _, err := rand.Read(iv[:]); err != nil {
			return err
		}
		enc, err := worldcore.SealServerPacket(g.authKey, iv[:], payload)
		if err != nil {
			return err
		}
		wirePayload = enc
	}
	rawMsg := EncodeTCPMessage(TCPMessage{
		MsgType:    TCPMsgReply,
		MsgIndex:   msgIndex,
		RespHeader: respHdr,
		Payload:    wirePayload,
	})
	g.sendCounter++
	frame, err := EncodeTCPPacket(TCPPacket{
		SendCounter: g.sendCounter,
		Payload:     rawMsg,
	})
	if err != nil {
		return err
	}
	_ = g.conn.SetWriteDeadline(time.Now().Add(gateStageLimit))
	_, err = g.conn.Write(frame)
	return err
}

// advertisedIPv4ForRoute selects a reachable IPv4 endpoint for the connecting TCP peer
// so local loopback/LAN clients do not stall behind routers without NAT hairpinning.
func advertisedIPv4ForRoute(configured string, peerAddr, localAddr net.Addr) net.IP {
	if tcpPeer, ok := peerAddr.(*net.TCPAddr); ok && tcpPeer.IP != nil {
		if ip4 := tcpPeer.IP.To4(); ip4 != nil {
			if ip4.IsLoopback() {
				return net.IP{127, 0, 0, 1}
			}
			if ip4.IsPrivate() {
				if tcpLocal, ok := localAddr.(*net.TCPAddr); ok && tcpLocal.IP != nil {
					if lip4 := tcpLocal.IP.To4(); lip4 != nil && !lip4.IsUnspecified() {
						return lip4
					}
				}
			}
		}
	}
	if ip := net.ParseIP(strings.TrimSpace(configured)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4
		}
	}
	return net.IP{127, 0, 0, 1}
}

func (s *Server) serveGateListener(ln net.Listener) {
	defer s.ioWG.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ip := remoteIP(c.RemoteAddr())
		s.mu.Lock()
		if s.closed || len(s.gateConns) >= maxGateConnections ||
			s.gateConnsByIP[ip] >= maxGateConnsPerIP ||
			!s.allowGateAcceptLocked(ip, time.Now()) {
			s.mu.Unlock()
			_ = c.Close()
			continue
		}
		s.gateConns[c] = ip
		s.gateConnsByIP[ip]++
		s.ioWG.Add(1)
		s.mu.Unlock()
		go s.handleGateConn(c, ip)
	}
}

func (s *Server) allowGateAcceptLocked(ip string, now time.Time) bool {
	if ip == "" {
		return false
	}
	if b, ok := s.gateAcceptLimits[ip]; ok {
		if now.Sub(b.windowStart) >= time.Minute {
			b.windowStart = now
			b.count = 1
			return true
		}
		if b.count >= maxGateAcceptsPerMinIP {
			return false
		}
		b.count++
		return true
	}
	if len(s.gateAcceptLimits) >= maxGateRateLimitEntries {
		for k, b := range s.gateAcceptLimits {
			if now.Sub(b.windowStart) >= time.Minute {
				delete(s.gateAcceptLimits, k)
			}
		}
		if len(s.gateAcceptLimits) >= maxGateRateLimitEntries {
			return false
		}
	}
	s.gateAcceptLimits[ip] = &gateAcceptBucket{windowStart: now, count: 1}
	return true
}

func (s *Server) acquireGateRSA() (func(), bool) {
	t := time.NewTimer(gateRSAAcquireLimit)
	defer t.Stop()
	select {
	case s.gateRSASem <- struct{}{}:
		return func() { <-s.gateRSASem }, true
	case <-t.C:
		return nil, false
	}
}

func (s *Server) handleGateConn(c net.Conn, ip string) {
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		if prevIP, ok := s.gateConns[c]; ok {
			delete(s.gateConns, c)
			if s.gateConnsByIP[prevIP] <= 1 {
				delete(s.gateConnsByIP, prevIP)
			} else {
				s.gateConnsByIP[prevIP]--
			}
		}
		s.mu.Unlock()
		s.ioWG.Done()
	}()

	_ = c.SetDeadline(time.Now().Add(gateTotalLimit))
	gc := &gateConn{conn: c}

	// First packet on the TCP port unambiguously selects Login (msg_type=5) vs Auth (msg_type=6).
	first, err := gc.readMessage(gateFirstReadLimit, false)
	if err != nil {
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("gate tcp first read err (%s): %v", ip, err)
		}
		return
	}
	if s.cfg.Verbose && s.log != nil {
		s.log.Printf("gate tcp first msg (%s): type=%d idx=%d len=%d", ip, first.MsgType, first.MsgIndex, len(first.Payload))
	}

	switch first.MsgType {
	case TCPMsgQueryLoginServer:
		if !s.handleLoginQuery(gc, first) {
			return
		}
		// Retail BLUS31194 (loc_019C3EB8) reuses the existing Login TCP socket for
		// Auth (msg_type=6 -> 2 -> 1 -> 3) whenever the returned IP:port matches the
		// current peer. Keep the socket open so multiplexed :50011 works seamlessly,
		// while separate-port clients cleanly EOF after reading the Login reply.
		next, err := gc.readMessage(gateStageLimit, false)
		if err != nil {
			return
		}
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("gate tcp reused-conn next msg (%s): type=%d idx=%d len=%d", ip, next.MsgType, next.MsgIndex, len(next.Payload))
		}
		if next.MsgType == TCPMsgHandshake {
			s.handleAuthSession(gc, next, ip)
		}
	case TCPMsgHandshake:
		s.handleAuthSession(gc, first, ip)
	default:
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("gate tcp unexpected msg_type=%d", first.MsgType)
		}
		return
	}
}

// handleLoginQuery processes msg_type=5 (RequestQueryLoginServerInfo) on the Login TCP stage
// and returns the RSA-X9.31 signed Auth server IPv4 + port (which defaults to the same TCP
// port so deployments only need :50011/tcp and :50012/udp).
func (s *Server) handleLoginQuery(gc *gateConn, msg TCPMessage) bool {
	release, ok := s.acquireGateRSA()
	if !ok {
		return false
	}
	pt, err := worldcore.DecryptOAEP(s.cfg.PrivateKey, msg.Payload)
	release()
	if err != nil {
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("gate login oaep decrypt err (len=%d): %v", len(msg.Payload), err)
		}
		return false
	}
	// Validate protobuf structure (F1=id, F2=lang, F3=version) but accept any valid request.
	if _, err := worldcore.ParseProto(pt); err != nil {
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("gate login proto err: %v hex=%x", err, pt)
		}
		return false
	}

	advIP := advertisedIPv4ForRoute(s.cfg.AdvertiseIPv4, gc.conn.RemoteAddr(), gc.conn.LocalAddr())
	authPort := s.authPort()
	if authPort == 0 {
		return false
	}
	if s.cfg.Verbose && s.log != nil {
		s.log.Printf("gate login query OK -> advertising auth %s:%d", advIP.String(), authPort)
	}
	advIP4 := advIP.To4()
	if advIP4 == nil {
		return false
	}
	var w worldcore.ProtoWriter
	w.Varint(1, uint64(authPort))
	w.Varint(2, uint64(binary.BigEndian.Uint32(advIP4)))
	w.Varint(3, 0)

	release, ok = s.acquireGateRSA()
	if !ok {
		return false
	}
	signed, err := worldcore.EncryptX931(s.cfg.PrivateKey, []byte(w))
	release()
	if err != nil {
		return false
	}
	return gc.sendReply(msg.MsgIndex, signed, nil, false) == nil
}

// handleAuthSession runs ACVD's 4-step Auth TCP stage:
//  1. msg_type=6: RSA-OAEP RequestHandshake(F1=16B authKey) -> empty ack
//  2. msg_type=2: CWC GetServiceStatus -> CWC GetServiceStatusResponse
//  3. msg_type=1: CWC 16B client random -> CWC 16B gameKey
//  4. msg_type=3: CWC PSN/RPCN ticket -> CWC 56B Frpg2GameServerInfo
func (s *Server) handleAuthSession(gc *gateConn, first TCPMessage, ip string) {
	// Step 1: decrypt msg_type=6 (RequestHandshake with 16-byte auth CWC key).
	release, ok := s.acquireGateRSA()
	if !ok {
		return
	}
	pt, err := worldcore.DecryptOAEP(s.cfg.PrivateKey, first.Payload)
	release()
	if err != nil {
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("auth handshake oaep err (len=%d): %v", len(first.Payload), err)
		}
		return
	}
	authKey, err := extractHandshakeKey(pt)
	if err != nil {
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("auth handshake key extract err: %v hex=%x", err, pt)
		}
		return
	}
	gc.authKey = authKey
	if s.cfg.Verbose && s.log != nil {
		s.log.Printf("auth handshake OK (key=%dB)", len(authKey))
	}
	if err := gc.sendReply(first.MsgIndex, nil, nil, false); err != nil {
		return
	}

	// Process subsequent encrypted Auth messages (msg_type 2, 1, 3 in client order).
	for steps := 0; steps < 8; steps++ {
		msg, err := gc.readMessage(gateStageLimit, true)
		if err != nil {
			if !errors.Is(err, io.EOF) && s.cfg.Verbose && s.log != nil {
				s.log.Printf("auth tcp read error: %v", err)
			}
			return
		}
		if s.cfg.Verbose && s.log != nil {
			s.log.Printf("auth tcp msg type=%d idx=%d pt_len=%d", msg.MsgType, msg.MsgIndex, len(msg.Payload))
		}
		switch msg.MsgType {
		case TCPMsgServiceStatus:
			// GetServiceStatusResponse: F1=2 (service online, verified from BLUS31194 loc_019C399C),
			// F2=msg(""), F3=false, F4=0.
			var w worldcore.ProtoWriter
			w.Varint(1, 2)
			w.String(2, "")
			w.Bool(3, false)
			w.Int32(4, 0)
			if err := gc.sendReply(msg.MsgIndex, []byte(w), nil, true); err != nil {
				return
			}

		case TCPMsgKeyExchange:
			// BLUS31194 loc_019C4E00 sends 16 bytes: [cfg+0x78 (8B)] || [clientNonce (8B)]
			// and loc_019C3A34 verifies reply[0:8] == clientNonce (self+0x58), then embeds
			// the 16-byte reply into the 33-byte PSN/RPCN ticket cookie sent in msg_type=3.
			if len(msg.Payload) < 16 {
				return
			}
			challenge := make([]byte, 16)
			copy(challenge[0:8], msg.Payload[8:16])
			if _, err := rand.Read(challenge[8:16]); err != nil {
				return
			}
			gc.challenge = challenge
			if err := gc.sendReply(msg.MsgIndex, challenge, nil, true); err != nil {
				return
			}

		case TCPMsgTicketAuth:
			if len(gc.challenge) != 16 || len(gc.authKey) != 16 {
				return
			}
			onlineID, ok := s.verifyAuthTicket(msg.Payload, gc.challenge)
			if !ok || onlineID == "" {
				if s.cfg.Verbose && s.log != nil {
					preview := msg.Payload
					if len(preview) > 24 {
						preview = preview[:24]
					}
					s.log.Printf("auth ticket rejected (len=%d head=%x)", len(msg.Payload), preview)
				}
				errHdr := [4]uint32{1, 1, 0, 0}
				_ = gc.sendReply(msg.MsgIndex, nil, &errHdr, false)
				return
			}
			// BLUS31194 loc_019C366C (0x019C3710) configures UDP Game CWC with self+0x60
			// (the 16-byte challenge returned in msg_type=1, NOT the TCP authKey from msg_type=6).
			token, err := s.registerGameSession(onlineID, gc.challenge, ip)
			if err != nil {
				return
			}
			advIP := advertisedIPv4ForRoute(s.cfg.AdvertiseIPv4, gc.conn.RemoteAddr(), gc.conn.LocalAddr())
			udpPort := s.gamePort()
			if udpPort == 0 {
				return
			}
			info, err := EncodeGameServerInfo(token, advIP, udpPort)
			if err != nil {
				return
			}
			if s.cfg.Verbose && s.log != nil {
				s.log.Printf("auth ticket OK (%s) -> handoff UDP %s:%d token=%x", onlineID, advIP.String(), udpPort, token)
			}
			_ = gc.sendReply(msg.MsgIndex, info, nil, true)
			return

		default:
			return
		}
	}
}

func extractHandshakeKey(pt []byte) ([]byte, error) {
	if len(pt) == 16 {
		return append([]byte(nil), pt...), nil
	}
	fields, err := worldcore.ParseProto(pt)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		if f.Number == 1 && f.Wire == 2 && len(f.Bytes) == 16 {
			return append([]byte(nil), f.Bytes...), nil
		}
	}
	return nil, fmt.Errorf("%w: RequestHandshake missing 16-byte key", ErrFrame)
}

func (s *Server) verifyAuthTicket(raw []byte, gameKey []byte) (string, bool) {
	if len(raw) == 0 || len(raw) > worldcore.MaxGateTicketSize {
		return "", false
	}
	// Retail ACVD sends raw PSN/RPCN ticket bytes (starting with 0x21 0x01 or 0x31 0x01)
	// or wrapped in a length/protobuf prefix. Locate the ticket TLV header safely.
	ticket := extractRawTicketBytes(raw)
	if len(ticket) == 0 {
		return "", false
	}
	if s.cfg.TicketVerifierWithSession != nil {
		return s.cfg.TicketVerifierWithSession(ticket, gameKey)
	}
	if s.cfg.TicketVerifier != nil {
		return s.cfg.TicketVerifier(ticket)
	}
	// Dev/LAN fallback (only allowed on loopback or with AllowUnverifiedTickets=true).
	return parseUnverifiedTicketIdentity(ticket)
}

func looksLikeNPTicket(b []byte) bool {
	if len(b) < 12 || len(b) > worldcore.MaxGateTicketSize {
		return false
	}
	verNibble := b[0] >> 4
	if verNibble != 2 && verNibble != 3 {
		return false
	}
	return uint64(binary.BigEndian.Uint32(b[4:8])) == uint64(len(b)-8)
}

func extractRawTicketBytes(raw []byte) []byte {
	if looksLikeNPTicket(raw) {
		return raw
	}
	// Check if wrapped in a protobuf bytes field (e.g. F1=ticket).
	if fields, err := worldcore.ParseProto(raw); err == nil {
		for _, f := range fields {
			if f.Wire == 2 && looksLikeNPTicket(f.Bytes) {
				return f.Bytes
			}
		}
	}
	return nil
}

// parseUnverifiedTicketIdentity extracts the PSN/RPCN Online ID from an unverified
// Sony NP v2.1/v3.0 ticket TLV (strictly for dev/loopback testing).
func parseUnverifiedTicketIdentity(ticket []byte) (string, bool) {
	// Sony NP ticket: 8-byte header, then TLV sections:
	// section tag(2B) + len(2B): section 0x3000 contains sequential TLV items;
	// item index 5 (tag 0x0004 string) is the 32-byte NUL-padded Online ID.
	if len(ticket) < 12 {
		return "", false
	}
	off := 8
	for off+4 <= len(ticket) {
		secTag := binary.BigEndian.Uint16(ticket[off : off+2])
		secLen := int(binary.BigEndian.Uint16(ticket[off+2 : off+4]))
		off += 4
		if off+secLen > len(ticket) {
			return "", false
		}
		if secTag == 0x3000 {
			body := ticket[off : off+secLen]
			pos, idx := 0, 0
			for pos+4 <= len(body) {
				itemTag := binary.BigEndian.Uint16(body[pos : pos+2])
				itemLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
				pos += 4
				if pos+itemLen > len(body) {
					return "", false
				}
				if idx == 5 && itemTag == 0x0004 {
					id := worldcore.CleanIdentity(body[pos : pos+itemLen])
					return id, id != ""
				}
				pos += itemLen
				idx++
			}
		}
		off += secLen
	}
	return "", false
}
