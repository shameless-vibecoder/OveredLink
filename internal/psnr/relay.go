// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"net"
	"time"
)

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
		if n < 13 || !bytes.Equal(buf[:4], []byte("PSNR")) {
			continue
		}
		p := buf[:n]
		k := s.key(addr.IP)
		s.mu.Lock()
		// Authenticate (id, token, same IP key as TCP) BEFORE accounting rate limits
		// so spoofed-source UDP never allocates s.limits entries or crowds out TCP accept.
		c := s.users[u32(p[5:])]
		if c == nil || c.token != u32(p[9:]) || k != c.key {
			s.mu.Unlock()
			continue
		}
		if !s.allow(k, 'u') {
			s.mu.Unlock()
			continue
		}
		switch p[4] {
		case 1:
			if n == 17 {
				c.udp = addr
				var e enc
				e.raw([]byte("PSNR"))
				e.b(0x81)
				e.raw(s.endpointIP(c))
				e.n16(s.endpointPort(c))
				s.udp.WriteToUDP(e, addr)
			}
		case 3:
			if n >= 17 {
				// Authenticated (id, token, same IP key as TCP): learn or refresh the UDP
				// source endpoint so initial handshakes before PROBE and NAT rebinds work.
				if c.udp == nil || c.udp.String() != addr.String() {
					c.udp = addr
				}
				to := s.users[u32(p[13:])]
				if s.shared(c, to) != 0 && to.udp != nil {
					var e enc
					e.raw([]byte("PSNR"))
					e.b(3)
					e.n32(c.id)
					e.raw(p[17:])
					s.udp.WriteToUDP(e, to.udp)
				}
			}
		}
		s.mu.Unlock()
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
	if count >= 8 || len(s.streams) >= 128 {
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
