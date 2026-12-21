// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"math/rand"
	"testing"
	"time"
)

// fsdpPeer is a minimal, independently written client half of the stream. seq
// is the last sequence number it sent and ack the last in-order server
// sequence it received; both are inclusive.
type fsdpPeer struct {
	seq     uint16
	ack     uint16
	nextID  uint32
	records int
	partial []byte
	asm     fragmentAssembly
}

// noise returns deterministic incompressible bytes.
func noise(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(1)).Read(b)
	return b
}

func isData(t byte) bool {
	return t == Data || t == DataACK || t == Continuation || t == ContinuationACK
}

func (p *fsdpPeer) syn() FSDPPacket {
	return FSDPPacket{Seq: p.seq, Type: SYN, Window: 255, Payload: SYNPayload(16384)}
}

func (p *fsdpPeer) ackPacket() FSDPPacket {
	return FSDPPacket{Seq: p.seq, Ack: p.ack, Type: ACK, Window: 255}
}

// frames splits one record into sequenced packets of at most 1024 bytes.
func (p *fsdpPeer) frames(record []byte) []FSDPPacket {
	var out []FSDPPacket
	for len(record) > 0 {
		n := min(1024, len(record))
		typ := ContinuationACK
		if n == len(record) {
			typ = DataACK
		}
		p.seq = (p.seq + 1) & 4095
		out = append(out, FSDPPacket{Seq: p.seq, Ack: p.ack, Type: typ, Window: 255, Payload: record[:n]})
		record = record[n:]
	}
	return out
}

func (p *fsdpPeer) fragment(t *testing.T, id, total uint32, index uint16, payload []byte) []FSDPPacket {
	t.Helper()
	record, e := EncodeFragment(id, total, index, payload)
	if e != nil {
		t.Fatal(e)
	}
	return p.frames(record)
}

// request frames one RPC as a single fragment.
func (p *fsdpPeer) request(t *testing.T, r RPC) []FSDPPacket {
	t.Helper()
	raw := EncodeRPC(r)
	p.nextID++
	return p.fragment(t, p.nextID, uint32(len(raw)), 0, raw)
}

// absorb consumes server packets, ignoring retransmissions, and returns every
// RPC completed by them.
func (p *fsdpPeer) absorb(t *testing.T, packets []FSDPPacket) []RPC {
	t.Helper()
	var out []RPC
	for _, q := range packets {
		if !isData(q.Type) {
			continue
		}
		gap := seqDistance(q.Seq, p.ack)
		if gap == 0 || gap >= 2048 {
			continue
		}
		if gap != 1 {
			t.Fatalf("server sequence %d follows %d", q.Seq, p.ack)
		}
		p.ack = q.Seq
		p.partial = append(p.partial, q.Payload...)
		if q.Type == Continuation || q.Type == ContinuationACK {
			continue
		}
		record := p.partial
		p.partial = nil
		p.records++
		raw, e := p.asm.add(record)
		if e != nil {
			t.Fatalf("server fragment: %v", e)
		}
		if raw == nil {
			continue
		}
		r, e := DecodeRPC(raw)
		if e != nil {
			t.Fatalf("server RPC: %v", e)
		}
		out = append(out, r)
	}
	return out
}

// open performs SYN -> SYN+ACK -> ACK against a bare connection.
func (p *fsdpPeer) open(t *testing.T, c *FSDPConn) {
	t.Helper()
	out, rpcs, closed, e := c.Handle(p.syn())
	if e != nil || closed || len(rpcs) != 0 || len(out) != 1 {
		t.Fatalf("SYN: out=%d rpcs=%d closed=%v err=%v", len(out), len(rpcs), closed, e)
	}
	if out[0].Type != SYNACK || out[0].Ack != p.seq || !bytes.Equal(out[0].Payload, SYNPayload(receiveCapacity)) {
		t.Fatalf("SYN+ACK: %+v", out[0])
	}
	p.ack = out[0].Seq
	deliver(t, c, []FSDPPacket{p.ackPacket()})
}

// deliver passes packets through their wire form into the connection.
func deliver(t *testing.T, c *FSDPConn, packets []FSDPPacket) ([]FSDPPacket, []RPC) {
	t.Helper()
	var out []FSDPPacket
	var rpcs []RPC
	for _, q := range packets {
		raw, e := q.MarshalBinary()
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := ParseFSDP(raw)
		if e != nil {
			t.Fatal(e)
		}
		o, r, closed, e := c.Handle(parsed)
		if e != nil || closed {
			t.Fatalf("handle type %#x: closed=%v err=%v", q.Type, closed, e)
		}
		out = append(out, o...)
		rpcs = append(rpcs, r...)
	}
	return out, rpcs
}

// drain acknowledges server data until its send queue is empty.
func (p *fsdpPeer) drain(t *testing.T, c *FSDPConn, packets []FSDPPacket) []RPC {
	t.Helper()
	var rpcs []RPC
	for round := 0; len(packets) > 0; round++ {
		if round > 4096 {
			t.Fatal("send queue never drained")
		}
		rpcs = append(rpcs, p.absorb(t, packets)...)
		packets, _ = deliver(t, c, []FSDPPacket{p.ackPacket()})
	}
	return rpcs
}

func sameRPC(a, b RPC) bool {
	return a.ID == b.ID && a.Correlation == b.Correlation && bytes.Equal(a.Body, b.Body)
}

func TestFSDPHeaderPacking(t *testing.T) {
	wire := []byte{0xf5, 0x02, 0x56, 0x41, 0x23, 0x32, 0xff, 0x12, 0x10, 0x03, 0x01, 0x00, 0x00, 0x3f, 0xff}
	p := FSDPPacket{Seq: 0x456, Ack: 0x123, Type: SYNACK, Window: 0xff, Payload: SYNPayload(16384)}
	got, e := p.MarshalBinary()
	if e != nil || !bytes.Equal(got, wire) {
		t.Fatalf("marshal %x: %v", got, e)
	}
	q, e := ParseFSDP(wire)
	if e != nil || q.Seq != p.Seq || q.Ack != p.Ack || q.Type != p.Type || q.Window != p.Window || !bytes.Equal(q.Payload, p.Payload) {
		t.Fatalf("parse %+v: %v", q, e)
	}
	edges := []uint16{0, 1, 15, 16, 255, 256, 2047, 2048, 4094, 4095}
	for _, seq := range edges {
		for _, ack := range edges {
			b, e := FSDPPacket{Seq: seq, Ack: ack, Type: ACK, Window: 7}.MarshalBinary()
			if e != nil || len(b) != 7 {
				t.Fatalf("seq %d ack %d: %x %v", seq, ack, b, e)
			}
			if b[2] != byte(seq) || b[3] != byte(seq>>8)<<4|byte(ack>>8) || b[4] != byte(ack) || b[5] != ACK || b[6] != 7 {
				t.Fatalf("seq %d ack %d packed as %x", seq, ack, b)
			}
			r, e := ParseFSDP(b)
			if e != nil || r.Seq != seq || r.Ack != ack || len(r.Payload) != 0 {
				t.Fatalf("seq %d ack %d parsed as %+v: %v", seq, ack, r, e)
			}
		}
	}
	for _, bad := range []FSDPPacket{{Seq: 4096, Type: ACK}, {Ack: 4096, Type: ACK}, {Type: 0x09}, {Type: 0}} {
		if _, e := bad.MarshalBinary(); e == nil {
			t.Fatalf("marshalled %+v", bad)
		}
	}
	if seqDistance(0, 4095) != 1 || seqDistance(4095, 0) != 4095 || seqDistance(5, 5) != 0 || seqDistance(1, 4094) != 3 {
		t.Fatal("sequence distance does not wrap at 12 bits")
	}
	if !bytes.Equal(SYNPayload(16384), []byte{0x12, 0x10, 0x03, 0x01, 0, 0, 0x3f, 0xff}) {
		t.Fatal("SYN payload")
	}
}

func TestFSDPParseRejectsMalformed(t *testing.T) {
	syn := []byte{0xf5, 2, 1, 0, 0, SYN, 255, 0x12, 0x10, 0x10, 0x10, 0, 0, 0x3f, 0xff}
	if _, e := ParseFSDP(syn); e != nil {
		t.Fatal(e)
	}
	mutate := func(edit func(b []byte) []byte) []byte { return edit(bytes.Clone(syn)) }
	for name, b := range map[string][]byte{
		"empty":   nil,
		"short":   syn[:6],
		"magic":   mutate(func(b []byte) []byte { b[0] = 0xf4; return b }),
		"version": mutate(func(b []byte) []byte { b[1] = 3; return b }),
		"type":    mutate(func(b []byte) []byte { b[5] = 0x33; return b }),
		"syn tag": mutate(func(b []byte) []byte { b[7] = 0x13; return b }),
		"syn len": syn[:14],
		"syn+ack": mutate(func(b []byte) []byte { b[5] = SYNACK; return b[:11] }),
		"ack":     {0xf5, 2, 0, 0, 0, ACK, 255, 0},
		"beat":    {0xf5, 2, 0, 0, 0, Heartbeat, 255, 0},
		"fin":     {0xf5, 2, 0, 0, 0, FIN, 255, 0},
		"fin+ack": {0xf5, 2, 0, 0, 0, FINACK, 255, 0},
		"reset":   {0xf5, 2, 0, 0, 0, Reset, 255, 0},
		"account": {0xf5, 2, 0, 0, 0, AccountingACK, 255, 1, 2, 3, 4, 5, 6, 7},
	} {
		if _, e := ParseFSDP(b); e == nil {
			t.Errorf("%s: accepted %x", name, b)
		}
	}
	for _, typ := range []byte{ACK, Heartbeat, FIN, FINACK, Reset, Data, DataACK, Continuation, ContinuationACK} {
		if _, e := ParseFSDP([]byte{0xf5, 2, 0, 0, 0, typ, 255}); e != nil {
			t.Errorf("type %#x: %v", typ, e)
		}
	}
}

func TestRPCCodec(t *testing.T) {
	raw := EncodeRPC(RPC{ID: 902, Correlation: 0x01020304, Body: []byte{0xde, 0xad}})
	if !bytes.Equal(raw, []byte{0, 0, 0x03, 0x86, 1, 2, 3, 4, 0, 0xde, 0xad}) {
		t.Fatalf("envelope %x", raw)
	}
	r, e := DecodeRPC(raw)
	if e != nil || !sameRPC(r, RPC{ID: 902, Correlation: 0x01020304, Body: []byte{0xde, 0xad}}) {
		t.Fatalf("decode %+v: %v", r, e)
	}
	if r, e = DecodeRPC(EncodeRPC(RPC{ID: 7})); e != nil || r.ID != 7 || len(r.Body) != 0 {
		t.Fatalf("empty body %+v: %v", r, e)
	}
	for n := 0; n < 9; n++ {
		if _, e := DecodeRPC(make([]byte, n)); e == nil {
			t.Fatalf("decoded %d-byte RPC", n)
		}
	}

	ok := OKResponse([]byte{1, 2})
	if !bytes.Equal(ok, append(make([]byte, 16), 1, 2)) {
		t.Fatalf("OK response %x", ok)
	}
	if body, e := ResponseBody(ok); e != nil || !bytes.Equal(body, []byte{1, 2}) {
		t.Fatalf("response body %x: %v", body, e)
	}
	if body, e := ResponseBody(OKResponse(nil)); e != nil || len(body) != 0 {
		t.Fatalf("empty response body %x: %v", body, e)
	}
	if _, e := ResponseBody(make([]byte, 15)); e == nil {
		t.Fatal("short response prefix")
	}
	if _, e := ResponseBody(rpcError()); e == nil {
		t.Fatal("error status read as success")
	}

	record, e := EncodeFragment(0x01020304, 0x20, 3, []byte{0xaa, 0xbb})
	if e != nil || !bytes.Equal(record, []byte{1, 2, 3, 4, 0, 0, 0, 0x20, 0, 3, 0, 2, 0xaa, 0xbb}) {
		t.Fatalf("fragment %x: %v", record, e)
	}
	if _, e = EncodeFragment(1, 1, 0, []byte{1, 2}); e == nil {
		t.Fatal("fragment larger than its message")
	}
	if _, e = EncodeFragment(1, MaxMessageSize+1, 0, []byte{1}); e == nil {
		t.Fatal("oversized message")
	}
	if _, e = EncodeFragment(1, MaxMessageSize, 0, make([]byte, 65536)); e == nil {
		t.Fatal("oversized fragment")
	}
}

func TestBodyCompression(t *testing.T) {
	small := bytes.Repeat([]byte{0x5a}, 3071)
	enc := EncodeBody(small)
	if len(enc) != 3072 || enc[0] != 0 || !bytes.Equal(enc[1:], small) {
		t.Fatalf("body below the threshold was not stored raw (flag %d, %d bytes)", enc[0], len(enc))
	}
	if got, e := DecodeBody(enc); e != nil || !bytes.Equal(got, small) {
		t.Fatal("raw round trip", e)
	}
	if enc = EncodeBody(nil); !bytes.Equal(enc, []byte{0}) {
		t.Fatalf("empty body %x", enc)
	}

	for _, size := range []int{3072, 5000, 70000} {
		large := bytes.Repeat([]byte{0x73}, size)
		enc = EncodeBody(large)
		if enc[0] != 1 || binary.BigEndian.Uint32(enc[1:]) != uint32(len(large)) {
			t.Fatalf("size %d: header %x", size, enc[:5])
		}
		z, e := zlib.NewReader(bytes.NewReader(enc[5:]))
		if e != nil {
			t.Fatalf("size %d: not a zlib stream: %v", size, e)
		}
		inflated, e := io.ReadAll(z)
		if e != nil || !bytes.Equal(inflated, large) {
			t.Fatalf("size %d: inflate: %v", size, e)
		}
		if got, e := DecodeBody(enc); e != nil || !bytes.Equal(got, large) {
			t.Fatalf("size %d: round trip: %v", size, e)
		}

		// An independently produced stream at another level must decode too.
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		_, _ = w.Write(large)
		_ = w.Close()
		foreign := binary.BigEndian.AppendUint32([]byte{1}, uint32(len(large)))
		foreign = append(foreign, buf.Bytes()...)
		if got, e := DecodeBody(foreign); e != nil || !bytes.Equal(got, large) {
			t.Fatalf("size %d: foreign stream: %v", size, e)
		}

		// ACV's func_018BCE7C flushes with Z_SYNC_FLUSH (00 00 ff ff) before Close().
		var syncBuf bytes.Buffer
		sw := zlib.NewWriter(&syncBuf)
		_, _ = sw.Write(large)
		_ = sw.Flush()
		syncBody := binary.BigEndian.AppendUint32([]byte{1}, uint32(len(large)))
		syncBody = append(syncBody, syncBuf.Bytes()...)
		if got, e := DecodeBody(syncBody); e != nil || !bytes.Equal(got, large) {
			t.Fatalf("size %d: Z_SYNC_FLUSH stream: %v", size, e)
		}

		for _, wrong := range []uint32{uint32(len(large)) - 1, uint32(len(large)) + 1, 0} {
			bad := bytes.Clone(enc)
			binary.BigEndian.PutUint32(bad[1:], wrong)
			if _, e := DecodeBody(bad); e == nil {
				t.Fatalf("size %d: accepted declared length %d", size, wrong)
			}
		}
		if _, e := DecodeBody(enc[:len(enc)-6]); e == nil {
			t.Fatalf("size %d: accepted truncated stream", size)
		}
	}

	random := noise(4096)
	if got, e := DecodeBody(EncodeBody(random)); e != nil || !bytes.Equal(got, random) {
		t.Fatal("incompressible round trip", e)
	}
	oversized := binary.BigEndian.AppendUint32([]byte{1}, MaxMessageSize+1)
	for name, b := range map[string][]byte{
		"empty":       nil,
		"no length":   {1, 0, 0, 0},
		"no stream":   {1, 0, 0, 0, 4},
		"not zlib":    {1, 0, 0, 0, 2, 0xde, 0xad, 0xbe, 0xef},
		"over limit":  append(oversized, 0x78, 0x9c),
		"unknown tag": {2, 0, 0, 0, 1, 0xff},
	} {
		if _, e := DecodeBody(b); e == nil {
			t.Errorf("%s: accepted %x", name, b)
		}
	}
	if _, e := DecodeBody(make([]byte, MaxMessageSize+2)); e == nil {
		t.Error("raw body above the message limit")
	}
}

func TestFSDPHandshake(t *testing.T) {
	c := NewFSDPConn(0x123)
	peer := &fsdpPeer{seq: 0x456}
	if _, e := c.SendRPC(RPC{ID: 1}); e == nil {
		t.Fatal("sent before SYN")
	}
	if _, ok := c.Keepalive(); ok {
		t.Fatal("keepalive before SYN")
	}
	for _, early := range []byte{DataACK, ACK, Heartbeat, FIN} {
		if _, _, _, e := NewFSDPConn(1).Handle(FSDPPacket{Seq: 1, Type: early, Window: 255}); e == nil {
			t.Fatalf("type %#x accepted before SYN", early)
		}
	}

	out, rpcs, closed, e := c.Handle(peer.syn())
	if e != nil || closed || len(rpcs) != 0 || len(out) != 1 {
		t.Fatalf("SYN: out=%d rpcs=%d closed=%v err=%v", len(out), len(rpcs), closed, e)
	}
	// seq 0x123, inclusive ack 0x456, type 32, full window, capacity-1.
	want := []byte{0xf5, 0x02, 0x23, 0x14, 0x56, 0x32, 0xff, 0x12, 0x10, 0x03, 0x01, 0x00, 0x00, 0x3f, 0xff}
	if wire, e := out[0].MarshalBinary(); e != nil || !bytes.Equal(wire, want) {
		t.Fatalf("SYN+ACK %x: %v", wire, e)
	}
	peer.ack = out[0].Seq

	// A retransmitted SYN gets the same SYN+ACK; a different one is refused.
	if again, _, _, e := c.Handle(peer.syn()); e != nil || len(again) != 1 || again[0].Type != SYNACK || again[0].Seq != 0x123 || again[0].Ack != 0x456 {
		t.Fatalf("duplicate SYN: %+v %v", again, e)
	}
	other := peer.syn()
	other.Seq = 0x457
	if _, _, _, e := c.Handle(other); e == nil {
		t.Fatal("second SYN with a new sequence")
	}
	if retry, done := c.Tick(time.Now().Add(2 * time.Second)); done || len(retry) != 1 || retry[0].Type != SYNACK {
		t.Fatalf("SYN+ACK retransmission: %+v", retry)
	}

	// An ACK for anything but the SYN+ACK leaves the stream half open.
	stale := peer.ackPacket()
	stale.Ack = 0x124
	if _, _, _, e := c.Handle(stale); e != nil {
		t.Fatal(e)
	}
	if _, e := c.SendRPC(RPC{ID: 1}); e == nil {
		t.Fatal("established by an ACK beyond the SYN+ACK")
	}
	deliver(t, c, []FSDPPacket{peer.ackPacket()})
	if retry, done := c.Tick(time.Now().Add(time.Hour)); done || len(retry) != 0 {
		t.Fatalf("SYN+ACK still pending after ACK: %+v", retry)
	}
	if _, e := c.SendRPC(RPC{ID: 1}); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := c.Handle(peer.syn()); e == nil {
		t.Fatal("SYN on an established stream")
	}

	// The first data packet may carry the handshake ACK itself.
	c = NewFSDPConn(9)
	peer = &fsdpPeer{seq: 77}
	if out, _, _, e = c.Handle(peer.syn()); e != nil || len(out) != 1 {
		t.Fatal("SYN", e)
	}
	peer.ack = out[0].Seq
	first := RPC{ID: 902, Correlation: 1, Body: []byte{0x10, 0x01}}
	out, rpcs = deliver(t, c, peer.request(t, first))
	if len(rpcs) != 1 || !sameRPC(rpcs[0], first) || len(out) != 1 || out[0].Type != ACK || out[0].Ack != 78 {
		t.Fatalf("piggybacked ACK: out=%+v rpcs=%+v", out, rpcs)
	}
}

func TestFSDPSequenceWrap(t *testing.T) {
	c := NewFSDPConn(4095)
	peer := &fsdpPeer{seq: 4095}
	peer.open(t, c)
	if peer.ack != 4095 {
		t.Fatalf("server initial sequence %d", peer.ack)
	}

	req := RPC{ID: 902, Correlation: 1, Body: []byte{0x08, 0x01}}
	packets := peer.request(t, req)
	if len(packets) != 1 || packets[0].Seq != 0 {
		t.Fatalf("client did not wrap: %+v", packets)
	}
	out, rpcs := deliver(t, c, packets)
	if len(rpcs) != 1 || !sameRPC(rpcs[0], req) {
		t.Fatalf("request across the wrap: %+v", rpcs)
	}
	if len(out) != 1 || out[0].Type != ACK || out[0].Ack != 0 {
		t.Fatalf("ACK across the wrap: %+v", out)
	}

	resp := RPC{ID: 902, Correlation: 1, Body: OKResponse(nil)}
	sent, e := c.SendRPC(resp)
	if e != nil || len(sent) != 1 || sent[0].Type != DataACK || sent[0].Seq != 0 || sent[0].Ack != 0 {
		t.Fatalf("response across the wrap: %+v %v", sent, e)
	}
	retry, done := c.Tick(time.Now().Add(2 * time.Second))
	if done || len(retry) != 1 || retry[0].Seq != 0 || !bytes.Equal(retry[0].Payload, sent[0].Payload) {
		t.Fatalf("retransmission: %+v", retry)
	}
	got := peer.drain(t, c, append(sent, retry...))
	if len(got) != 1 || !sameRPC(got[0], resp) {
		t.Fatalf("response: %+v", got)
	}
	if retry, done = c.Tick(time.Now().Add(time.Hour)); done || len(retry) != 0 {
		t.Fatalf("acknowledged data retransmitted: %+v", retry)
	}

	// Both directions lap the 12-bit space.
	for i := uint32(0); i < 4200; i++ {
		echo := RPC{ID: 1103, Correlation: i, Body: binary.BigEndian.AppendUint32(nil, i)}
		if _, rpcs = deliver(t, c, peer.request(t, echo)); len(rpcs) != 1 || !sameRPC(rpcs[0], echo) {
			t.Fatalf("request %d: %+v", i, rpcs)
		}
		if sent, e = c.SendRPC(echo); e != nil || len(sent) != 1 {
			t.Fatalf("response %d: %v", i, e)
		}
		if got = peer.drain(t, c, sent); len(got) != 1 || !sameRPC(got[0], echo) {
			t.Fatalf("response %d: %+v", i, got)
		}
	}
}

func TestFSDPOutgoingMessages(t *testing.T) {
	c := NewFSDPConn(100)
	peer := &fsdpPeer{seq: 200}
	peer.open(t, c)

	small := RPC{ID: 1001, Correlation: 1, Body: OKResponse([]byte{0x08, 0x01})}
	sent, e := c.SendRPC(small)
	if e != nil || len(sent) != 1 || sent[0].Type != DataACK || len(sent[0].Payload) != 12+8+1+len(small.Body) {
		t.Fatalf("single packet: %+v %v", sent, e)
	}
	header := sent[0].Payload[:12]
	if binary.BigEndian.Uint32(header[4:]) != uint32(8+1+len(small.Body)) || binary.BigEndian.Uint16(header[8:]) != 0 || int(binary.BigEndian.Uint16(header[10:])) != len(sent[0].Payload)-12 {
		t.Fatalf("fragment header %x", header)
	}
	if got := peer.drain(t, c, sent); len(got) != 1 || !sameRPC(got[0], small) {
		t.Fatalf("single packet: %+v", got)
	}

	// 2500 raw bytes: one fragment record of 12+8+1+2500 bytes in three packets.
	medium := RPC{ID: 1005, Correlation: 2, Body: noise(2500)}
	if sent, e = c.SendRPC(medium); e != nil || len(sent) != 3 {
		t.Fatalf("multi packet: %d %v", len(sent), e)
	}
	for i, want := range []struct {
		typ  byte
		size int
	}{{ContinuationACK, 1024}, {ContinuationACK, 1024}, {DataACK, 473}} {
		if sent[i].Type != want.typ || len(sent[i].Payload) != want.size || sent[i].Seq != uint16(102+i) {
			t.Fatalf("packet %d: type %#x, %d bytes, seq %d", i, sent[i].Type, len(sent[i].Payload), sent[i].Seq)
		}
	}
	if got := peer.drain(t, c, sent); len(got) != 1 || !sameRPC(got[0], medium) {
		t.Fatal("multi packet round trip")
	}

	// Compressible bodies at or above 3072 bytes travel deflated.
	deflated := RPC{ID: 1006, Correlation: 3, Body: bytes.Repeat([]byte("team "), 2000)}
	if raw := EncodeRPC(deflated); raw[8] != 1 || len(raw) >= len(deflated.Body) {
		t.Fatalf("flag %d, %d bytes", raw[8], len(raw))
	}
	if sent, e = c.SendRPC(deflated); e != nil {
		t.Fatal(e)
	}
	if got := peer.drain(t, c, sent); len(got) != 1 || !sameRPC(got[0], deflated) {
		t.Fatal("compressed round trip")
	}

	// 70000 incompressible bytes need two fragments and several window refills.
	huge := RPC{ID: 1131, Correlation: 4, Body: noise(70000)}
	before := peer.records
	if sent, e = c.SendRPC(huge); e != nil || len(sent) == 0 || len(sent) > 16 {
		t.Fatalf("first window: %d packets, %v", len(sent), e)
	}
	if got := peer.drain(t, c, sent); len(got) != 1 || !sameRPC(got[0], huge) {
		t.Fatal("multi fragment round trip")
	}
	if peer.records-before != 2 {
		t.Fatalf("%d fragments", peer.records-before)
	}

	if _, e = c.SendRPC(RPC{ID: 1, Body: noise(MaxMessageSize)}); e == nil {
		t.Fatal("message above the size limit")
	}
}

func TestFSDPIncomingMessages(t *testing.T) {
	c := NewFSDPConn(4000)
	peer := &fsdpPeer{seq: 4090}
	peer.open(t, c)

	// One message in four fragments, alternating 34/38 and 04/08 packet types.
	want := RPC{ID: 1073, Correlation: 9, Body: noise(5000)}
	raw := EncodeRPC(want)
	peer.nextID++
	var packets []FSDPPacket
	for off, index := 0, uint16(0); off < len(raw); off, index = off+1500, index+1 {
		packets = append(packets, peer.fragment(t, peer.nextID, uint32(len(raw)), index, raw[off:min(off+1500, len(raw))])...)
	}
	if len(packets) != 7 {
		t.Fatalf("%d packets", len(packets))
	}
	for i := range packets {
		if i%2 == 1 {
			packets[i].Type &^= 0x30
		}
	}
	out, rpcs := deliver(t, c, packets)
	if len(rpcs) != 1 || !sameRPC(rpcs[0], want) {
		t.Fatalf("reassembly: %d RPCs", len(rpcs))
	}
	if last := out[len(out)-1]; last.Type != ACK || last.Ack != peer.seq {
		t.Fatalf("final ACK %+v, want ack %d", last, peer.seq)
	}

	// A deflated request spanning several packets.
	deflated := RPC{ID: 1144, Correlation: 10, Body: append(noise(2000), make([]byte, 6000)...)}
	if raw = EncodeRPC(deflated); raw[8] != 1 || len(raw) < 1100 {
		t.Fatalf("flag %d, %d bytes", raw[8], len(raw))
	}
	if _, rpcs = deliver(t, c, peer.request(t, deflated)); len(rpcs) != 1 || !sameRPC(rpcs[0], deflated) {
		t.Fatal("compressed request")
	}

	// Reordered and duplicated packets are delivered once, in order.
	a := RPC{ID: 1, Correlation: 11, Body: []byte{1}}
	b := RPC{ID: 2, Correlation: 12, Body: []byte{2}}
	base := peer.seq
	pa, pb := peer.request(t, a), peer.request(t, b)
	if out, rpcs = deliver(t, c, pb); len(rpcs) != 0 || len(out) != 1 || out[0].Ack != base {
		t.Fatalf("out of order: out=%+v rpcs=%d", out, len(rpcs))
	}
	if out, rpcs = deliver(t, c, pa); len(rpcs) != 2 || !sameRPC(rpcs[0], a) || !sameRPC(rpcs[1], b) || out[0].Ack != peer.seq {
		t.Fatalf("in order: out=%+v rpcs=%+v", out, rpcs)
	}
	if out, rpcs = deliver(t, c, append(pa, pb...)); len(rpcs) != 0 || len(out) != 2 || out[1].Ack != peer.seq {
		t.Fatalf("duplicates: out=%+v rpcs=%d", out, len(rpcs))
	}
	far := FSDPPacket{Seq: (peer.seq + 500) & 4095, Ack: peer.ack, Type: DataACK, Window: 255, Payload: []byte{1}}
	if out, rpcs = deliver(t, c, []FSDPPacket{far}); len(rpcs) != 0 || len(out) != 1 || out[0].Ack != peer.seq {
		t.Fatalf("far future packet: out=%+v", out)
	}
}

func TestFSDPMalformedRecords(t *testing.T) {
	c := NewFSDPConn(5)
	peer := &fsdpPeer{seq: 6}
	peer.open(t, c)

	valid, e := EncodeFragment(50, 20, 0, []byte{1, 2, 3, 4})
	if e != nil {
		t.Fatal(e)
	}
	header := func(id, total uint32, index, size uint16, payload ...byte) []byte {
		b := make([]byte, 12)
		binary.BigEndian.PutUint32(b, id)
		binary.BigEndian.PutUint32(b[4:], total)
		binary.BigEndian.PutUint16(b[8:], index)
		binary.BigEndian.PutUint16(b[10:], size)
		return append(b, payload...)
	}
	for _, test := range []struct {
		name   string
		record []byte
		bad    bool
	}{
		{"short header", []byte{1, 2, 3}, true},
		{"length field", header(1, 20, 0, 9, 1, 2, 3, 4), true},
		{"empty fragment", header(2, 20, 0, 0), true},
		{"empty message", header(3, 0, 0, 1, 1), true},
		{"message limit", header(4, MaxMessageSize+1, 0, 1, 1), true},
		{"first index", header(5, 20, 1, 4, 1, 2, 3, 4), true},
		{"overflow", header(6, 2, 0, 4, 1, 2, 3, 4), true},
		{"short RPC", header(7, 8, 0, 8, 0, 0, 0, 1, 0, 0, 0, 2), true},
		{"bad zlib", header(8, 15, 0, 15, 0, 0, 0, 1, 0, 0, 0, 2, 1, 0, 0, 0, 5, 0xde, 0xad), true},
		{"first of five", valid, false},
		{"index gap", header(50, 20, 2, 4, 5, 6, 7, 8), true},
		{"abandoned assembly", header(50, 20, 1, 4, 5, 6, 7, 8), true},
	} {
		packets := peer.frames(test.record)
		if len(packets) != 1 {
			t.Fatalf("%s: %d packets", test.name, len(packets))
		}
		out, rpcs, closed, e := c.Handle(packets[0])
		if (e != nil) != test.bad || closed || len(rpcs) != 0 {
			t.Fatalf("%s: rpcs=%d closed=%v err=%v", test.name, len(rpcs), closed, e)
		}
		// The sequence is consumed and acknowledged either way.
		if len(out) == 0 || out[0].Type != ACK || out[0].Ack != peer.seq {
			t.Fatalf("%s: no ACK for %d: %+v", test.name, peer.seq, out)
		}
	}

	// The stream survives all of the above.
	good := RPC{ID: 1103, Correlation: 3, Body: []byte{0x08, 0x2a}}
	if _, rpcs := deliver(t, c, peer.request(t, good)); len(rpcs) != 1 || !sameRPC(rpcs[0], good) {
		t.Fatalf("stream did not recover: %+v", rpcs)
	}

	// A bad record does not discard requests completed by the same packet run.
	first, second := RPC{ID: 10, Body: []byte{1}}, RPC{ID: 11, Body: []byte{2}}
	run := peer.request(t, first)
	run = append(run, peer.frames([]byte{9})...)
	run = append(run, peer.request(t, second)...)
	for _, i := range []int{2, 1} {
		if _, rpcs, _, e := c.Handle(run[i]); e != nil || len(rpcs) != 0 {
			t.Fatalf("buffering packet %d: %v", i, e)
		}
	}
	_, rpcs, closed, e := c.Handle(run[0])
	if e == nil || closed || len(rpcs) != 2 || !sameRPC(rpcs[0], first) || !sameRPC(rpcs[1], second) {
		t.Fatalf("mixed run: rpcs=%+v closed=%v err=%v", rpcs, closed, e)
	}
}

func TestFSDPHeartbeatAndClose(t *testing.T) {
	c := NewFSDPConn(30)
	peer := &fsdpPeer{seq: 40}
	peer.open(t, c)

	beat := FSDPPacket{Seq: peer.seq, Ack: peer.ack, Type: Heartbeat, Window: 255}
	if wire, e := beat.MarshalBinary(); e != nil || len(wire) != 7 || wire[5] != 0x05 {
		t.Fatalf("heartbeat %x: %v", wire, e)
	}
	out, rpcs := deliver(t, c, []FSDPPacket{beat})
	if len(rpcs) != 0 || len(out) != 1 || out[0].Type != ACK || out[0].Ack != peer.seq || len(out[0].Payload) != 0 {
		t.Fatalf("heartbeat reply: %+v", out)
	}
	keep, ok := c.Keepalive()
	if !ok || keep.Type != Heartbeat || keep.Ack != peer.seq || len(keep.Payload) != 0 {
		t.Fatalf("keepalive: %+v", keep)
	}
	if wire, e := keep.MarshalBinary(); e != nil || len(wire) != 7 {
		t.Fatalf("keepalive %x: %v", wire, e)
	}

	// A heartbeat that reopens a closed window releases queued data.
	shut := peer.ackPacket()
	shut.Window = 0
	deliver(t, c, []FSDPPacket{shut})
	queued := RPC{ID: 1095, Correlation: 5, Body: OKResponse(nil)}
	if sent, e := c.SendRPC(queued); e != nil || len(sent) != 0 {
		t.Fatalf("sent %d packets into a closed window: %v", len(sent), e)
	}
	out, _ = deliver(t, c, []FSDPPacket{beat})
	if len(out) != 2 || out[0].Type != ACK || out[1].Type != DataACK {
		t.Fatalf("window reopen: %+v", out)
	}
	if got := peer.drain(t, c, out); len(got) != 1 || !sameRPC(got[0], queued) {
		t.Fatalf("queued response: %+v", got)
	}

	for _, typ := range []byte{FIN, FINACK} {
		c = NewFSDPConn(4095)
		peer = &fsdpPeer{seq: 4095}
		peer.open(t, c)
		fin := FSDPPacket{Seq: 0, Ack: peer.ack, Type: typ, Window: 255}
		if wire, e := fin.MarshalBinary(); e != nil || len(wire) != 7 || wire[5] != typ {
			t.Fatalf("FIN %x: %v", wire, e)
		}
		out, rpcs, closed, e := c.Handle(fin)
		if e != nil || !closed || len(rpcs) != 0 || len(out) != 1 || out[0].Type != FINACK || out[0].Ack != 0 {
			t.Fatalf("type %#x: out=%+v closed=%v err=%v", typ, out, closed, e)
		}
		if out, _, closed, e = c.Handle(beat); e != nil || !closed || len(out) != 0 {
			t.Fatalf("type %#x: packet accepted after close", typ)
		}
		if _, e = c.SendRPC(RPC{ID: 1}); e == nil {
			t.Fatalf("type %#x: sent after close", typ)
		}
		if _, ok := c.Keepalive(); ok {
			t.Fatalf("type %#x: keepalive after close", typ)
		}
		if out, done := c.Tick(time.Now()); !done || len(out) != 0 {
			t.Fatalf("type %#x: tick after close", typ)
		}
	}

	// A FIN ahead of missing data waits for it.
	c = NewFSDPConn(1)
	peer = &fsdpPeer{seq: 2}
	peer.open(t, c)
	if _, _, closed, e := c.Handle(FSDPPacket{Seq: 4, Ack: peer.ack, Type: FIN, Window: 255}); e != nil || closed {
		t.Fatalf("early FIN: closed=%v err=%v", closed, e)
	}
	last := RPC{ID: 1162, Correlation: 1}
	_, rpcs, closed, e := c.Handle(peer.request(t, last)[0])
	if e != nil || !closed || len(rpcs) != 1 || !sameRPC(rpcs[0], last) {
		t.Fatalf("FIN after data: rpcs=%+v closed=%v err=%v", rpcs, closed, e)
	}

	c = NewFSDPConn(1)
	peer = &fsdpPeer{seq: 2}
	peer.open(t, c)
	if _, _, closed, e := c.Handle(FSDPPacket{Type: Reset}); e != nil || !closed {
		t.Fatalf("reset: closed=%v err=%v", closed, e)
	}

	// Unacknowledged data is retried twelve times, then the stream gives up.
	c = NewFSDPConn(1)
	peer = &fsdpPeer{seq: 2}
	peer.open(t, c)
	if _, e := c.SendRPC(RPC{ID: 1}); e != nil {
		t.Fatal(e)
	}
	now, retries := time.Now(), 0
	for i := 0; i < 20; i++ {
		now = now.Add(2 * time.Second)
		out, done := c.Tick(now)
		if done {
			break
		}
		retries += len(out)
	}
	if _, done := c.Tick(now); !done || retries != 12 {
		t.Fatalf("%d retries", retries)
	}
}

func TestFSDPDupACKFlushesQueuedAndTickProbesZeroWindow(t *testing.T) {
	// 1. Duplicate DataACK carrying a cumulative ACK + open window MUST immediately
	// flush queued outbound packets instead of stalling until the 25s Keepalive.
	c := NewFSDPConn(10)
	peer := &fsdpPeer{seq: 20}
	// Handshake with 1024-byte peer capacity so SendRPC queues >1 packet behind the first in-flight packet.
	syn := FSDPPacket{Seq: peer.seq, Type: SYN, Window: 255, Payload: SYNPayload(1024)}
	synOut, _ := deliver(t, c, []FSDPPacket{syn})
	if len(synOut) != 1 || synOut[0].Type != SYNACK {
		t.Fatalf("SYNACK %+v", synOut)
	}
	peer.ack = synOut[0].Seq
	deliver(t, c, []FSDPPacket{peer.ackPacket()})
	big := RPC{ID: 0, Correlation: 7, Body: bytes.Repeat([]byte{0x42}, 2500)}
	first, err := c.SendRPC(big)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 {
		t.Fatalf("expected 1 initial packet under 1024B window, got %d", len(first))
	}
	// Client retransmits an old DataACK (distance==0) that acknowledges `first[0].Seq`
	// and advertises Window=255 -> Handle MUST emit [ACK, next queued packet...].
	dup := FSDPPacket{Seq: peer.seq, Ack: first[0].Seq, Type: DataACK, Window: 255, Payload: []byte{1}}
	out, _, closed, err := c.Handle(dup)
	if err != nil || closed {
		t.Fatalf("dup DataACK: closed=%v err=%v", closed, err)
	}
	if len(out) < 2 || out[0].Type != ACK || (out[1].Type != ContinuationACK && out[1].Type != DataACK) {
		t.Fatalf("dup DataACK failed to flush queued outbound packets: %+v", out)
	}

	// 2. When peerWindow == 0 with queued packets and nothing in flight, Tick() emits
	// a Heartbeat zero-window probe after 1s rather than stalling forever.
	c2 := NewFSDPConn(30)
	peer2 := &fsdpPeer{seq: 40}
	peer2.open(t, c2)
	_, _, _, _ = c2.Handle(FSDPPacket{Seq: peer2.seq, Ack: peer2.ack, Type: ACK, Window: 0})
	if sent, err := c2.SendRPC(RPC{ID: 0, Correlation: 8, Body: []byte("blocked")}); err != nil || len(sent) != 0 {
		t.Fatalf("expected 0 packets sent under zero window, got %d err=%v", len(sent), err)
	}
	probe, done := c2.Tick(time.Now().Add(2 * time.Second))
	if done || len(probe) != 1 || probe[0].Type != Heartbeat {
		t.Fatalf("expected 1 Heartbeat zero-window probe from Tick, got done=%v out=%+v", done, probe)
	}
}

func TestFSDPReorderCapDoesNotDeadlockNextContiguousAndHeartbeatHonorsAck(t *testing.T) {
	// 1. Filling reorderBytes >= 16 KiB with out-of-order packets (distance >= 2) MUST still
	// accept the missing contiguous packet (distance == 1) so the reorder buffer drains!
	c := NewFSDPConn(100)
	peer := &fsdpPeer{seq: 200}
	peer.open(t, c)
	// Inject 16 KiB of out-of-order valid FSDP fragments starting at peer.seq+2 (skipping peer.seq+1).
	// Build a valid 17-fragment (16 KiB+) RPC using uncompressed payload so 16 out-of-order
	// fragments fill reorderBytes to the exact 16 KiB cap.
	const chunkSize = 1012
	msg := make([]byte, 17*chunkSize)
	binary.BigEndian.PutUint32(msg[0:4], 1103) // RPC ID
	binary.BigEndian.PutUint32(msg[4:8], 42)   // Correlation
	msg[8] = 0                                 // uncompressed body flag
	var frags [][]byte
	for off := 0; off < len(msg); off += chunkSize {
		end := off + chunkSize
		if end > len(msg) {
			end = len(msg)
		}
		f, err := EncodeFragment(77, uint32(len(msg)), uint16(len(frags)), msg[off:end])
		if err != nil {
			t.Fatal(err)
		}
		frags = append(frags, f)
	}
	gapSeq := (peer.seq + 1) & 4095
	for i := 1; i < len(frags); i++ {
		seq := (peer.seq + 1 + uint16(i)) & 4095
		_, _, _, err := c.Handle(FSDPPacket{
			Seq:     seq,
			Ack:     peer.ack,
			Type:    Data,
			Window:  255,
			Payload: frags[i],
		})
		if err != nil {
			t.Fatalf("out-of-order pkt %d failed: %v", i, err)
		}
	}
	// Now deliver the missing contiguous packet at gapSeq (distance == 1) — MUST NOT drop!
	out, rpcs, closed, err := c.Handle(FSDPPacket{
		Seq:     gapSeq,
		Ack:     peer.ack,
		Type:    Data,
		Window:  255,
		Payload: frags[0],
	})
	if err != nil || closed {
		t.Fatalf("contiguous gap-filler packet rejected under full reorder buffer: closed=%v err=%v", closed, err)
	}
	if len(out) == 0 || out[0].Type != ACK || len(rpcs) != 1 || rpcs[0].ID != 1103 {
		t.Fatalf("expected ACK + decoded RPC after draining reorder buffer, got out=%+v rpcs=%d", out, len(rpcs))
	}
	wantAck := (peer.seq + uint16(len(frags))) & 4095
	if out[0].Ack != wantAck {
		t.Fatalf("reorder buffer did not drain: ack=%d want=%d", out[0].Ack, wantAck)
	}

	// 2. Heartbeat packet carrying cumulative Ack MUST retire in-flight packets and flush queued ones.
	c2 := NewFSDPConn(300)
	peer2 := &fsdpPeer{seq: 400}
	syn2 := FSDPPacket{Seq: peer2.seq, Type: SYN, Window: 255, Payload: SYNPayload(1024)}
	synOut2, _ := deliver(t, c2, []FSDPPacket{syn2})
	if len(synOut2) != 1 || synOut2[0].Type != SYNACK {
		t.Fatalf("SYNACK %+v", synOut2)
	}
	peer2.ack = synOut2[0].Seq
	deliver(t, c2, []FSDPPacket{peer2.ackPacket()})
	sent, err := c2.SendRPC(RPC{ID: 0, Correlation: 12, Body: bytes.Repeat([]byte{0x55}, 2500)})
	if err != nil || len(sent) != 1 {
		t.Fatalf("initial SendRPC: len=%d err=%v", len(sent), err)
	}
	out2, _, closed2, err2 := c2.Handle(FSDPPacket{
		Seq:    peer2.seq,
		Ack:    sent[0].Seq,
		Type:   Heartbeat,
		Window: 255,
	})
	if err2 != nil || closed2 || len(out2) == 0 {
		t.Fatalf("Heartbeat Ack failed to flush queued packets: out=%+v closed=%v err=%v", out2, closed2, err2)
	}
}
