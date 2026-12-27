// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	maxStreamsPerUser = 20
	maxStreamsGlobal  = 512
)

func udpAddrPort(a *net.UDPAddr) (netip.AddrPort, bool) {
	if a == nil {
		return netip.AddrPort{}, false
	}
	if ip4 := a.IP.To4(); ip4 != nil {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]}), uint16(a.Port)), true
	}
	ap := a.AddrPort()
	return ap, ap.IsValid()
}

func writeUDPAddrPort(conn packetConn, b []byte, ap netip.AddrPort) (int, error) {
	if uc, ok := conn.(*net.UDPConn); ok {
		return uc.WriteToUDPAddrPort(b, ap)
	}
	// Copy before interface dispatch on in-memory test transports so caller stack buffers never escape.
	cp := make([]byte, len(b))
	copy(cp, b)
	return conn.WriteToUDP(cp, net.UDPAddrFromAddrPort(ap))
}

func (s *Server) udpLoop() {
	defer s.wg.Done()
	var buf [1501]byte
	for {
		n, addr, err := s.udp.ReadFromUDP(buf[:])
		if err != nil {
			return
		}
		if n > 1500 || n < 6 {
			continue
		}
		if bytes.Equal(buf[:4], []byte("OVRL")) {
			s.handleOVRL(buf[:n], addr)
			continue
		}
		s.handleUDP(buf[:n], addr)
	}
}

func (s *Server) handleUDP(p []byte, addr *net.UDPAddr) {
	n := len(p)
	if n < 13 || n > 1500 || addr == nil || !bytes.Equal(p[:4], []byte("PSNR")) {
		return
	}
	now := time.Now()

	var out [1509]byte
	outLen := 0
	isRelay := false
	var dstAP netip.AddrPort
	var udpConn packetConn

	s.mu.Lock()
	if s.closing || s.udp == nil {
		s.mu.Unlock()
		return
	}
	udpConn = s.udp
	// Authenticate (id, token, same IP key as TCP) BEFORE accounting rate limits
	// so spoofed-source UDP never allocates s.limits entries or crowds out TCP accept.
	c := s.users[u32(p[5:])]
	if c == nil || c.token != u32(p[9:]) {
		s.mu.Unlock()
		return
	}
	k := c.key
	if c.udp == nil || !c.udp.IP.Equal(addr.IP) {
		if s.key(addr.IP) != k {
			s.mu.Unlock()
			return
		}
	}
	isProbe := p[4] == 1 && n == 17
	if (!isProbe && !c.allowUDP(now, n)) || !s.allow(k, 'u') {
		s.mu.Unlock()
		s.psnrUDPRateDrops.Add(1)
		return
	}
	switch p[4] {
	case 1:
		if n == 17 {
			if c.udp == nil || !sameOVRLUDPAddr(c.udp, addr) {
				c.udp = cloneUDPAddr(addr)
			}
			if ap, ok := udpAddrPort(addr); ok {
				copy(out[0:4], "PSNR")
				out[4] = 0x81
				s.writeEndpointIP(out[5:9], c)
				binary.BigEndian.PutUint16(out[9:11], s.endpointPort(c))
				outLen = 11
				dstAP = ap
			}
		}
	case 3:
		if n >= 17 {
			// Authenticated (id, token, same IP key as TCP): learn or refresh the UDP
			// source endpoint so initial handshakes before PROBE and NAT rebinds work.
			if c.udp == nil || !sameOVRLUDPAddr(c.udp, addr) {
				c.udp = cloneUDPAddr(addr)
			}
			to := s.users[u32(p[13:])]
			if s.shared(c, to) != 0 && to.udp != nil {
				if ap, ok := udpAddrPort(to.udp); ok {
					copy(out[0:4], "PSNR")
					out[4] = 3
					binary.BigEndian.PutUint32(out[5:9], c.id)
					payloadLen := copy(out[9:], p[17:])
					outLen = 9 + payloadLen
					dstAP = ap
					isRelay = true
				}
			}
		}
	}
	s.mu.Unlock()

	if outLen > 0 {
		if _, err := writeUDPAddrPort(udpConn, out[:outLen], dstAP); err == nil && isRelay {
			s.psnrUDPPacketsRelayed.Add(1)
		}
	}
}
func (s *Server) streamLeg(c net.Conn, k [32]byte, t byte, req uint32, p []byte) {
	fail := func(n uint32) { writeAll(c, frame(Error, req, code(n))) }
	if (t == StreamConnect && len(p) != 14) || (t == StreamAccept && len(p) != 12) {
		fail(EBadRequest)
		return
	}
	s.mu.Lock()
	user := s.users[u32(p)]
	var wantTok [4]byte
	if user != nil {
		binary.BigEndian.PutUint32(wantTok[:], user.token)
	}
	tokMatch := user != nil && subtle.ConstantTimeCompare(wantTok[:], p[4:8]) == 1
	ipMatch := user != nil && subtle.ConstantTimeCompare(user.key[:], k[:]) == 1
	if !tokMatch || !ipMatch {
		s.mu.Unlock()
		fail(ENoHello)
		return
	}
	if t == StreamAccept {
		st := s.streams[u32(p[8:])]
		if st == nil || st.to != user.id || st.claimed || !sharesRoom(s.users[st.from], user, st.room) {
			s.mu.Unlock()
			fail(ENotFound)
			return
		}
		st.claimed = true
		st.acceptReq = req
		st.accepted <- c
		s.mu.Unlock()
		<-st.finished
		return
	}
	to := s.users[u32(p[8:])]
	rid := s.shared(user, to)
	if rid == 0 {
		s.mu.Unlock()
		fail(ENotInRoom)
		return
	}
	count := 0
	for _, v := range s.streams {
		if v.from == user.id || v.to == user.id {
			count++
		}
	}
	if count >= maxStreamsPerUser || len(s.streams) >= maxStreamsGlobal {
		s.mu.Unlock()
		fail(ELimit)
		return
	}
	s.nextStream++
	st := &stream{id: s.nextStream, from: user.id, to: to.id, room: rid, conn: c, req: req, accepted: make(chan net.Conn, 1), finished: make(chan struct{}), cancel: make(chan struct{})}
	s.streams[st.id] = st
	var offer enc
	offer.n32(st.id)
	offer.n32(user.id)
	offer.n16(u16(p[12:]))
	s.send(to, StreamOffer, 0, offer)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.streams, st.id)
		select {
		case other := <-st.accepted:
			other.Close()
		default:
		}
		close(st.finished)
		s.mu.Unlock()
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case other := <-st.accepted:
		defer other.Close()
		s.mu.Lock()
		valid := !s.closing && sharesRoom(s.users[st.from], s.users[st.to], rid)
		s.mu.Unlock()
		if !valid {
			fail(ENotInRoom)
			return
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		other.SetDeadline(time.Now().Add(5 * time.Second))
		if writeAll(c, frame(StreamReady, req, nil)) != nil || writeAll(other, frame(StreamReady, st.acceptReq, nil)) != nil {
			return
		}
		c.SetDeadline(time.Time{})
		other.SetDeadline(time.Time{})
		// Fixed buffers bound memory per stream; idle I/O expires, shutdown closes both legs.
		done := make(chan struct{})
		go func() {
			io.CopyBuffer(idleConn{other}, idleConn{c}, make([]byte, 4096))
			other.Close()
			c.Close()
			close(done)
		}()
		io.CopyBuffer(idleConn{c}, idleConn{other}, make([]byte, 4096))
		c.Close()
		other.Close()
		<-done
	case <-st.cancel:
		return
	case <-timer.C:
		fail(ENoRelay)
	}
}

type idleConn struct{ net.Conn }

func (c idleConn) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(90 * time.Second))
	return c.Conn.Read(b)
}
func (c idleConn) Write(b []byte) (int, error) {
	c.SetWriteDeadline(time.Now().Add(90 * time.Second))
	return c.Conn.Write(b)
}

func (st *stream) abort() { st.cancelOnce.Do(func() { close(st.cancel) }); st.conn.Close() }
