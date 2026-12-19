// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	SYN             byte = 0x02
	SYNACK          byte = 0x32
	AccountingACK   byte = 0x03
	ACK             byte = 0x31
	Heartbeat       byte = 0x05
	Data            byte = 0x04
	DataACK         byte = 0x34
	Continuation    byte = 0x08
	ContinuationACK byte = 0x38
	FIN             byte = 0x06
	FINACK          byte = 0x36
	Reset           byte = 0x07
	MaxMessageSize       = 1 << 20
	receiveCapacity      = 16384
)

var errFSDP = errors.New("invalid FSDP packet or state")

type FSDPPacket struct {
	Seq, Ack     uint16
	Type, Window byte
	Payload      []byte
}

func (p FSDPPacket) MarshalBinary() ([]byte, error) {
	if p.Seq > 4095 || p.Ack > 4095 || !validType(p.Type) {
		return nil, errFSDP
	}
	b := []byte{0xf5, 2, byte(p.Seq), byte(p.Seq>>8)<<4 | byte(p.Ack>>8), byte(p.Ack), p.Type, p.Window}
	return append(b, p.Payload...), nil
}
func validType(t byte) bool {
	switch t {
	case SYN, SYNACK, AccountingACK, ACK, Heartbeat, Data, DataACK, Continuation, ContinuationACK, FIN, FINACK, Reset:
		return true
	}
	return false
}
func ParseFSDP(b []byte) (FSDPPacket, error) {
	if len(b) < 7 || b[0] != 0xf5 || b[1] != 2 || !validType(b[5]) {
		return FSDPPacket{}, errFSDP
	}
	p := FSDPPacket{Seq: uint16(b[2]) | uint16(b[3]>>4)<<8, Ack: uint16(b[4]) | uint16(b[3]&15)<<8, Type: b[5], Window: b[6], Payload: bytes.Clone(b[7:])}
	switch p.Type {
	case SYN, SYNACK:
		// Bytes 0..1 are the fixed FSDP SYN magic (0x12, 0x10); bytes 2..3 carry
		// the platform/product pair verified by ACV (0x012D24CC: 0x03, 0x01 on PS3 US).
		if len(p.Payload) != 8 || p.Payload[0] != 0x12 || p.Payload[1] != 0x10 {
			return FSDPPacket{}, errFSDP
		}
	case AccountingACK:
		if len(p.Payload) != 8 {
			return FSDPPacket{}, errFSDP
		}
	case ACK, Heartbeat, FIN, FINACK, Reset:
		if len(p.Payload) != 0 {
			return FSDPPacket{}, errFSDP
		}
	}
	return p, nil
}
func SYNPayloadWithHeader(platform, product byte, capacity uint32) []byte {
	b := []byte{0x12, 0x10, platform, product, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[4:], capacity-1)
	return b
}
func SYNPayload(capacity uint32) []byte {
	return SYNPayloadWithHeader(0x03, 0x01, capacity)
}
func seqDistance(a, b uint16) uint16 { return (a - b) & 4095 }

type RPC struct {
	ID, Correlation uint32
	Body            []byte
}

func EncodeRPC(r RPC) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b, r.ID)
	binary.BigEndian.PutUint32(b[4:], r.Correlation)
	return append(b, EncodeBody(r.Body)...)
}
func DecodeRPC(b []byte) (RPC, error) {
	return DecodeRPCMax(b, MaxMessageSize)
}

func DecodeRPCMax(b []byte, maxSize int) (RPC, error) {
	if len(b) < 9 {
		return RPC{}, fmt.Errorf("%w: rpc too short (%d)", errFSDP, len(b))
	}
	body, e := DecodeBodyMax(b[8:], maxSize)
	return RPC{binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:]), body}, e
}
func OKResponse(body []byte) []byte { return append(make([]byte, 16), body...) }
func ResponseBody(b []byte) ([]byte, error) {
	if len(b) < 16 || binary.BigEndian.Uint32(b) != 0 {
		return nil, errFSDP
	}
	n := uint64(binary.BigEndian.Uint32(b[12:])) + 16
	if n > uint64(len(b)) {
		return nil, errFSDP
	}
	return b[n:], nil
}
func EncodeBody(raw []byte) []byte {
	if len(raw) >= 3072 {
		var buf bytes.Buffer
		w, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
		_, _ = w.Write(raw)
		_ = w.Close()
		if buf.Len()+5 < len(raw)+1 {
			out := make([]byte, 5)
			out[0] = 1
			binary.BigEndian.PutUint32(out[1:], uint32(len(raw)))
			return append(out, buf.Bytes()...)
		}
	}
	return append([]byte{0}, raw...)
}
func DecodeBody(b []byte) ([]byte, error) {
	return DecodeBodyMax(b, MaxMessageSize)
}

func DecodeBodyMax(b []byte, maxSize int) ([]byte, error) {
	if maxSize <= 0 || maxSize > MaxMessageSize {
		maxSize = MaxMessageSize
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty rpc body", errFSDP)
	}
	if b[0] == 0 {
		if len(b)-1 > maxSize {
			return nil, fmt.Errorf("%w: uncompressed body too large (%d > %d)", errFSDP, len(b)-1, maxSize)
		}
		return bytes.Clone(b[1:]), nil
	}
	if len(b) < 5 || binary.BigEndian.Uint32(b[1:]) > uint32(maxSize) {
		return nil, fmt.Errorf("%w: compressed header invalid (flag=0x%02x len=%d max=%d hdr=%x)", errFSDP, b[0], len(b), maxSize, b[:min(len(b), 12)])
	}
	n := int(binary.BigEndian.Uint32(b[1:]))
	r, e := zlib.NewReader(bytes.NewReader(b[5:]))
	if e != nil {
		return nil, fmt.Errorf("%w: zlib open (flag=0x%02x want=%d hdr=%x): %v", errFSDP, b[0], n, b[:min(len(b), 16)], e)
	}
	defer r.Close()
	// Grow output incrementally so a tiny packet claiming MaxMessageSize cannot
	// force an upfront 1 MiB allocation before inflation validates the stream.
	// ACV's outbound compressor (func_018BCE7C) calls ZlibOutputStream::Flush()
	// (Z_SYNC_FLUSH, terminating in 00 00 ff ff) and snapshots the compressed
	// length BEFORE calling Close(), omitting the BFINAL=1 marker and 4-byte
	// Adler-32 trailer. Accept io.ErrUnexpectedEOF only when the compressed
	// stream ends with that sync-flush marker; standard Z_FINISH streams must
	// still pass full EOF + Adler-32 validation.
	syncFlushed := len(b) >= 9 && bytes.Equal(b[len(b)-4:], []byte{0x00, 0x00, 0xff, 0xff})
	var out bytes.Buffer
	out.Grow(min(n, 4096))
	var chunk [4096]byte
	var tailErr error
	for out.Len() < n {
		need := min(len(chunk), n-out.Len())
		k, readErr := r.Read(chunk[:need])
		if k > 0 {
			out.Write(chunk[:k])
		}
		if readErr != nil {
			if out.Len() == n && (errors.Is(readErr, io.EOF) || (syncFlushed && errors.Is(readErr, io.ErrUnexpectedEOF))) {
				tailErr = readErr
				break
			}
			return nil, fmt.Errorf("%w: zlib read (got=%d want=%d): %v", errFSDP, out.Len(), n, readErr)
		}
	}
	if tailErr == nil {
		var extra [1]byte
		k, err := r.Read(extra[:])
		if k > 0 || (err != nil && !errors.Is(err, io.EOF) && !(syncFlushed && errors.Is(err, io.ErrUnexpectedEOF))) {
			return nil, fmt.Errorf("%w: zlib tail (extra=%d): %v", errFSDP, k, err)
		}
	}
	if out.Bytes() == nil {
		return []byte{}, nil
	}
	return out.Bytes(), nil
}

type fragmentAssembly struct {
	id, total uint32
	next      uint16
	data      []byte
	active    bool
}

func (a *fragmentAssembly) addLimit(b []byte, maxTotal int) ([]byte, error) {
	if len(b) < 12 {
		return nil, fmt.Errorf("%w: fragment too short (%d)", errFSDP, len(b))
	}
	id, total := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
	idx, n := binary.BigEndian.Uint16(b[8:]), int(binary.BigEndian.Uint16(b[10:]))
	if n != len(b)-12 || total > uint32(maxTotal) || total == 0 || n == 0 {
		return nil, fmt.Errorf("%w: bad fragment header (id=%d total=%d idx=%d n=%d len=%d)", errFSDP, id, total, idx, n, len(b))
	}
	if !a.active {
		if idx != 0 {
			return nil, fmt.Errorf("%w: unexpected fragment idx=%d (id=%d total=%d)", errFSDP, idx, id, total)
		}
		*a = fragmentAssembly{id: id, total: total, active: true}
	}
	if a.id != id || a.total != total || a.next != idx || len(a.data)+n > int(total) {
		return nil, fmt.Errorf("%w: fragment mismatch (have id=%d total=%d next=%d len=%d, got id=%d total=%d idx=%d n=%d)",
			errFSDP, a.id, a.total, a.next, len(a.data), id, total, idx, n)
	}
	a.data = append(a.data, b[12:]...)
	a.next++
	if len(a.data) == int(total) {
		out := a.data
		*a = fragmentAssembly{}
		return out, nil
	}
	return nil, nil
}

func (a *fragmentAssembly) add(b []byte) ([]byte, error) {
	return a.addLimit(b, MaxMessageSize)
}
func EncodeFragment(id, total uint32, index uint16, payload []byte) ([]byte, error) {
	if len(payload) > 65535 || total > MaxMessageSize || uint32(len(payload)) > total {
		return nil, errFSDP
	}
	b := make([]byte, 12)
	binary.BigEndian.PutUint32(b, id)
	binary.BigEndian.PutUint32(b[4:], total)
	binary.BigEndian.PutUint16(b[8:], index)
	binary.BigEndian.PutUint16(b[10:], uint16(len(payload)))
	return append(b, payload...), nil
}

type pendingPacket struct {
	packet  FSDPPacket
	sent    time.Time
	retries int
}

// FSDPConn owns one ordered byte stream. All public methods are safe concurrently.
// Sequence space is bounded to less than its 2048-packet half range.
type FSDPConn struct {
	mu                  sync.Mutex
	initial, send, recv uint16
	state               byte // 0 waiting SYN, 1 waiting ACK, 2 established, 3 closed
	peerCapacity        uint64
	peerWindow          byte
	peerWinAck          uint16
	peerWinSeq          uint16
	peerWinSet          bool
	reorder             map[uint16]FSDPPacket
	reorderBytes        int
	record              []byte
	inflateWindowStart  time.Time
	inflateWindowBytes  int
	assembly            fragmentAssembly
	pending             []pendingPacket
	queued              []FSDPPacket
	lastProbe           time.Time
	assemblyID          uint32
	maxInboundSize      int
}

func NewFSDPConn(initial uint16) *FSDPConn {
	return &FSDPConn{initial: initial & 4095, send: initial & 4095, reorder: make(map[uint16]FSDPPacket), maxInboundSize: MaxMessageSize}
}

func (c *FSDPConn) SetMaxInboundSize(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n > 0 && n <= MaxMessageSize {
		c.maxInboundSize = n
	}
}
func (c *FSDPConn) packet(t byte, payload []byte) FSDPPacket {
	available := max(0, receiveCapacity-c.reorderBytes)
	return FSDPPacket{Seq: c.send, Ack: c.recv, Type: t, Window: byte(available * 255 / receiveCapacity), Payload: payload}
}
func (c *FSDPConn) ackPending(ack uint16) {
	// Reject acknowledgments beyond the highest sequence actually transmitted.
	if len(c.pending) == 0 {
		return
	}
	d := seqDistance(ack, c.pending[0].packet.Seq)
	if d >= 2048 {
		return
	}
	last := c.pending[len(c.pending)-1].packet.Seq
	if seqDistance(ack, last) > 0 && seqDistance(ack, last) < 2048 {
		return
	}
	n := 0
	for n < len(c.pending) && seqDistance(ack, c.pending[n].packet.Seq) < 2048 {
		n++
	}
	c.pending = c.pending[n:]
}
func (c *FSDPConn) flush(now time.Time) []FSDPPacket {
	var out []FSDPPacket
	used := 0
	for _, p := range c.pending {
		used += len(p.packet.Payload)
	}
	limit := int(c.peerCapacity * uint64(c.peerWindow) / 255)
	for len(c.queued) > 0 && len(c.pending) < 1024 {
		// One packet may exceed a small but open window when nothing is in
		// flight; otherwise a peer capacity below the packet size stalls forever.
		if used+len(c.queued[0].Payload) > limit && (used > 0 || c.peerWindow == 0) {
			break
		}
		// Stamp sequence, cumulative ACK and window at transmission time.
		p := c.packet(c.queued[0].Type, c.queued[0].Payload)
		c.queued = c.queued[1:]
		c.send = (c.send + 1) & 4095
		c.pending = append(c.pending, pendingPacket{packet: p, sent: now})
		out = append(out, p)
		used += len(p.Payload)
	}
	return out
}

// Handle consumes one inbound packet. A malformed application record does not
// desynchronize the stream: it is dropped and reported through err while out
// and rpcs still carry the ACK and every request that did decode.
func (c *FSDPConn) Handle(p FSDPPacket) (out []FSDPPacket, rpcs []RPC, closed bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.state == 3 {
		return nil, nil, true, nil
	}
	if p.Type == Reset {
		c.state = 3
		return nil, nil, true, nil
	}
	if p.Type == SYN || p.Type == SYNACK {
		if len(p.Payload) != 8 || p.Payload[0] != 0x12 || p.Payload[1] != 0x10 {
			return nil, nil, false, errFSDP
		}
		if c.state != 0 {
			if p.Seq == c.recv && c.state == 1 && len(c.pending) > 0 {
				return []FSDPPacket{c.pending[0].packet}, nil, false, nil
			}
			return nil, nil, false, errFSDP
		}
		c.peerCapacity = uint64(binary.BigEndian.Uint32(p.Payload[4:])) + 1
		c.peerWindow = p.Window
		c.peerWinAck = p.Ack
		c.peerWinSeq = p.Seq
		c.peerWinSet = true
		c.recv = p.Seq
		syn := c.packet(SYNACK, SYNPayloadWithHeader(p.Payload[2], p.Payload[3], receiveCapacity))
		c.pending = append(c.pending, pendingPacket{packet: syn, sent: now})
		c.send = (c.send + 1) & 4095
		c.state = 1
		return []FSDPPacket{syn}, nil, false, nil
	}
	if c.state == 0 {
		return nil, nil, false, errFSDP
	}
	if p.Type >= 0x30 || p.Type == AccountingACK || (p.Type == Heartbeat && c.state == 2) {
		c.ackPending(p.Ack)
		if c.state == 1 && p.Ack == c.initial {
			c.state = 2
		}
	}
	if p.Type == ACK || p.Type == AccountingACK {
		if seqDistance(c.send, p.Ack) <= 1024 {
			if !c.peerWinSet || seqDistance(p.Ack, c.peerWinAck) < 2048 {
				c.peerWindow = p.Window
				c.peerWinAck = p.Ack
				c.peerWinSet = true
			}
		}
		return c.flush(now), nil, false, nil
	}
	if p.Type == Heartbeat {
		if seqDistance(c.send, p.Ack) <= 1024 {
			if !c.peerWinSet || seqDistance(p.Ack, c.peerWinAck) < 2048 {
				c.peerWindow = p.Window
				c.peerWinAck = p.Ack
				c.peerWinSet = true
			}
		}
		// A heartbeat can reopen the peer window or carry a fresh cumulative ACK.
		return append([]FSDPPacket{c.packet(ACK, nil)}, c.flush(now)...), nil, false, nil
	}
	if c.state != 2 {
		return nil, nil, false, errFSDP
	}
	distance := seqDistance(p.Seq, c.recv)
	if distance == 0 || distance >= 2048 {
		// Stale/duplicate sequenced packet: only update peerWindow if p.Ack is live
		// and does not regress past a newer acknowledged window update.
		if seqDistance(c.send, p.Ack) <= 1024 && (!c.peerWinSet || seqDistance(p.Ack, c.peerWinAck) < 2048) &&
			(p.Window > c.peerWindow || p.Type >= 0x30) {
			c.peerWindow = p.Window
			c.peerWinAck = p.Ack
			c.peerWinSet = true
		}
		return append([]FSDPPacket{c.packet(ACK, nil)}, c.flush(now)...), nil, false, nil
	}
	if distance > 64 || (distance > 1 && c.reorderBytes+len(p.Payload) > receiveCapacity) {
		return append([]FSDPPacket{c.packet(ACK, nil)}, c.flush(now)...), nil, false, nil
	}
	// Never let an older out-of-order sequenced packet regress peerWindow after a
	// higher-numbered packet already advertised an updated window.
	if !c.peerWinSet || seqDistance(p.Seq, c.peerWinSeq) < 2048 {
		c.peerWindow = p.Window
		c.peerWinSeq = p.Seq
		if seqDistance(c.send, p.Ack) <= 1024 && (!c.peerWinSet || seqDistance(p.Ack, c.peerWinAck) < 2048) {
			c.peerWinAck = p.Ack
		}
		c.peerWinSet = true
	}
	if _, ok := c.reorder[p.Seq]; !ok {
		p.Payload = bytes.Clone(p.Payload)
		c.reorder[p.Seq] = p
		c.reorderBytes += len(p.Payload)
	}
	for {
		next := (c.recv + 1) & 4095
		q, ok := c.reorder[next]
		if !ok {
			break
		}
		delete(c.reorder, next)
		c.reorderBytes -= len(q.Payload)
		c.recv = next
		switch q.Type {
		case FIN, FINACK:
			c.state = 3
			out = append(out, c.packet(FINACK, nil))
			return out, rpcs, true, err
		case Data, DataACK, Continuation, ContinuationACK:
			maxIn := c.maxInboundSize
			if maxIn <= 0 || maxIn > MaxMessageSize {
				maxIn = MaxMessageSize
			}
			if len(c.record)+len(q.Payload) > maxIn+12 {
				c.record = nil
				c.assembly = fragmentAssembly{}
				err = errFSDP
				continue
			}
			c.record = append(c.record, q.Payload...)
			if q.Type == Continuation || q.Type == ContinuationACK {
				continue
			}
			record := c.record
			c.record = nil
			assembled, e := c.assembly.addLimit(record, maxIn)
			if e != nil {
				c.assembly = fragmentAssembly{}
				err = e
				continue
			}
			if assembled != nil {
				// Enforce per-session inflated-byte budget (2 MiB/s) when inbound cap is configured
				// so repeated tiny zlib bombs cannot CPU-starve the server lock.
				if c.maxInboundSize > 0 && c.maxInboundSize < MaxMessageSize && len(assembled) >= 13 && assembled[8] != 0 {
					wantBytes := int(binary.BigEndian.Uint32(assembled[9:13]))
					if wantBytes > maxIn {
						err = errFSDP
						continue
					}
					if c.inflateWindowStart.IsZero() || now.Sub(c.inflateWindowStart) >= time.Second {
						c.inflateWindowStart = now
						c.inflateWindowBytes = 0
					}
					const maxInflateBytesPerSec = 2 << 20
					if c.inflateWindowBytes+wantBytes > maxInflateBytesPerSec {
						err = errFSDP
						continue
					}
					c.inflateWindowBytes += wantBytes
				}
				r, e := DecodeRPCMax(assembled, maxIn)
				if e != nil {
					err = e
					continue
				}
				rpcs = append(rpcs, r)
			}
		default:
			err = errFSDP
		}
	}
	out = append(out, c.packet(ACK, nil))
	out = append(out, c.flush(now)...)
	return out, rpcs, false, err
}

// Keepalive returns a heartbeat carrying the live sequence state, or false
// while the stream is not established.
func (c *FSDPConn) Keepalive() (FSDPPacket, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != 2 {
		return FSDPPacket{}, false
	}
	return c.packet(Heartbeat, nil), true
}

// IsPlausibleRoamPacket checks whether p matches the live FSDP sequence window.
// Cross-IP roaming requires a strictly advancing sequenced Data/Continuation packet
// (1..64 ahead of c.recv), so historical Heartbeats/ACKs/old Data captures can never
// hijack an idle session even after CWC nonces age out of the replay ring.
// Same-IP NAT port rebinds also permit d==0 retransmissions and live-Ack Heartbeats/ACKs.
func (c *FSDPConn) IsPlausibleRoamPacket(p FSDPPacket, crossIP bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != 2 {
		return false
	}
	switch p.Type {
	case Data, DataACK, Continuation, ContinuationACK:
		d := seqDistance(p.Seq, c.recv)
		if crossIP {
			if d == 0 || d > 64 {
				return false
			}
		} else if d > 64 {
			return false
		}
		return seqDistance(c.send, p.Ack) <= 1024
	case ACK, AccountingACK, Heartbeat:
		if crossIP {
			return false
		}
		return seqDistance(c.send, p.Ack) <= 1024
	default:
		return false
	}
}

// AvailableSendSlots returns how many more FSDP packets can currently be enqueued
// without hitting the 1024-packet outbound queue limit.
func (c *FSDPConn) AvailableSendSlots() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != 2 {
		return 0
	}
	avail := 1024 - (len(c.queued) + len(c.pending))
	if avail < 0 {
		return 0
	}
	return avail
}

func (c *FSDPConn) SendRPC(r RPC) ([]FSDPPacket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != 2 {
		return nil, errFSDP
	}
	raw := EncodeRPC(r)
	if len(raw) > MaxMessageSize {
		return nil, errFSDP
	}
	c.assemblyID++
	var packets []FSDPPacket
	for offset, index := 0, uint16(0); offset < len(raw); index++ {
		n := min(65535, len(raw)-offset)
		record, e := EncodeFragment(c.assemblyID, uint32(len(raw)), index, raw[offset:offset+n])
		if e != nil {
			return nil, e
		}
		offset += n
		for len(record) > 0 {
			n := min(1024, len(record))
			t := ContinuationACK
			if n == len(record) {
				t = DataACK
			}
			packets = append(packets, c.packet(t, bytes.Clone(record[:n])))
			record = record[n:]
		}
	}
	if len(c.queued)+len(c.pending)+len(packets) > 1024 {
		return nil, errors.New("FSDP send queue full")
	}
	c.queued = append(c.queued, packets...)
	return c.flush(time.Now()), nil
}

// Tick retries unacknowledged sequenced packets. The server also expires idle sessions.
func (c *FSDPConn) Tick(now time.Time) ([]FSDPPacket, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == 3 {
		return nil, true
	}
	var out []FSDPPacket
	for i := range c.pending {
		p := &c.pending[i]
		if now.Sub(p.sent) >= time.Second {
			if p.retries >= 12 {
				c.state = 3
				return nil, true
			}
			p.retries++
			p.sent = now
			p.packet.Ack = c.recv
			out = append(out, p.packet)
		}
	}
	if c.state == 2 && len(c.queued) > 0 {
		out = append(out, c.flush(now)...)
		// If queued packets remain blocked with nothing in flight (e.g., lost peer
		// window-reopen ACK), probe with a Heartbeat once per second so the peer
		// re-advertises its current window instead of timing out the active RPC.
		if len(c.queued) > 0 && len(c.pending) == 0 && (c.lastProbe.IsZero() || now.Sub(c.lastProbe) >= time.Second) {
			c.lastProbe = now
			out = append(out, c.packet(Heartbeat, nil))
		}
	}
	return out, false
}
