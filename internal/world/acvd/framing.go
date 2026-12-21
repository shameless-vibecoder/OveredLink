// SPDX-License-Identifier: MIT
package acvd

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// Wire framing constants verified against retail BLUS31194 v01.02 (Armored Core: Verdict Day).
const (
	MaxTCPPacketSize  = 65535
	TCPPacketHdrSize  = 12
	MessageHdrSize    = 12
	ResponseHdrSize   = 16
	GameServerInfoLen = 0x38 // 56 bytes

	// TCP Login / Auth message types.
	TCPMsgReply            uint32 = 0
	TCPMsgKeyExchange      uint32 = 1 // CWC-encrypted 16B client random -> 16B gameKey
	TCPMsgServiceStatus    uint32 = 2 // CWC-encrypted GetServiceStatus -> GetServiceStatusResponse
	TCPMsgTicketAuth       uint32 = 3 // CWC-encrypted PSN/RPCN ticket -> 56B Frpg2GameServerInfo
	TCPMsgQueryLoginServer uint32 = 5 // RSA-OAEP RequestQueryLoginServerInfo -> RSA-X9.31 Response
	TCPMsgHandshake        uint32 = 6 // RSA-OAEP RequestHandshake(F1=16B authKey) -> ack

	// Reliable UDP (FSDP v2) constants.
	UDPInitialPrefixSize = 35
	UDPMaxDatagramSize   = 2048
	UDPMaxReassembled    = 1 << 20 // 1 MiB max single RPC payload
	UDPMaxCachedFrags    = 2 << 20 // 2 MiB max buffered incomplete fragments per session
	UDPMaxFragGroups     = 16
	UDPFragIdleTTL       = 30 * time.Second
	UDPFragMaxAge        = 180 * time.Second
	UDPMaxReplyFragBody  = 900
	UDPMaxReqFragBody    = 1012

	// FSDP opcodes.
	OpSYN        byte = 0x02
	OpRetransmit byte = 0x03
	OpDAT        byte = 0x04
	OpHBT        byte = 0x05
	OpFIN        byte = 0x06
	OpRST        byte = 0x07
	OpACK        byte = 0x31
	OpSYNACK     byte = 0x32
	OpDATACK     byte = 0x34
	OpFINACK     byte = 0x36

	// Typed server push message type and one-based internal subtype IDs
	// (wire header encodes subtype - 1 as BE4, verified from BLUS31194 factory table).
	OpServerPush uint32 = 0x0320

	PushSubtypeServerMessage            uint32 = 1
	PushSubtypeMatchingResult           uint32 = 2
	PushSubtypeMatchingError            uint32 = 3
	PushSubtypeMatchRoomInfo            uint32 = 4
	PushSubtypeMatchRoomError           uint32 = 5
	PushSubtypeBattleResultFixed        uint32 = 6
	PushSubtypeProfileUpdatedMemberList uint32 = 7
	PushSubtypeUpdateUploadAssembleFlag uint32 = 8
	PushSubtypeJoinSessionMember        uint32 = 9
	PushSubtypeLeaveSessionMember       uint32 = 10
	PushSubtypeChangeSessionHost        uint32 = 11
	PushSubtypeKickOutFromSession       uint32 = 12
)

var (
	fsdpMagic = []byte{0xf5, 0x02}

	// Retail UDP reply success header: result=0 (BE4), detail=1 (BE4), zero [8:16]
	// (verified from BLUS31194 func_019AC83C).
	udpSuccessRespHdr = [16]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}

	// Retail TCP reply success header: BE4 (0, 1, 0, 0).
	tcpSuccessRespHdr = [16]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}

	// Retail Frpg2GameServerInfo 10xBE4 FSDP transport parameters.
	defaultGameServerParams = [10]uint32{
		0x8000, 0x8000, 0xA000, 0xA000, 0x80,
		0x8000, 0xA000, 0x493E0, 0x61A8, 0x0C,
	}

	ErrFrame    = errors.New("acvd: invalid wire frame")
	ErrFragment = errors.New("acvd: invalid udp fragment")
)

// TCPPacket represents one length-prefixed FRPG2 TCP transport packet.
type TCPPacket struct {
	SendCounter uint16
	Unknown1    byte
	Unknown2    byte
	Unknown3    uint16
	Payload     []byte
}

// EncodeTCPPacket frames a TCPPacket with its 2-byte big-endian outer length prefix.
func EncodeTCPPacket(p TCPPacket) ([]byte, error) {
	if len(p.Payload) > MaxTCPPacketSize-TCPPacketHdrSize {
		return nil, fmt.Errorf("%w: tcp payload too large (%d)", ErrFrame, len(p.Payload))
	}
	bodyLen := TCPPacketHdrSize + len(p.Payload)
	out := make([]byte, 2+bodyLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(bodyLen))
	binary.BigEndian.PutUint16(out[2:4], p.SendCounter)
	out[4] = p.Unknown1
	out[5] = p.Unknown2
	binary.BigEndian.PutUint32(out[6:10], uint32(len(p.Payload)))
	binary.BigEndian.PutUint16(out[10:12], p.Unknown3)
	binary.BigEndian.PutUint16(out[12:14], uint16(len(p.Payload)))
	copy(out[14:], p.Payload)
	return out, nil
}

// DecodeTCPPacket decodes a TCPPacket body (excluding the 2-byte outer length prefix).
func DecodeTCPPacket(body []byte) (TCPPacket, error) {
	if len(body) < TCPPacketHdrSize {
		return TCPPacket{}, fmt.Errorf("%w: tcp packet too short (%d)", ErrFrame, len(body))
	}
	counter := binary.BigEndian.Uint16(body[0:2])
	u1 := body[2]
	u2 := body[3]
	payLen := binary.BigEndian.Uint32(body[4:8])
	u3 := binary.BigEndian.Uint16(body[8:10])
	payLenShort := uint32(binary.BigEndian.Uint16(body[10:12]))
	if payLen != payLenShort || payLen > MaxTCPPacketSize {
		return TCPPacket{}, fmt.Errorf("%w: tcp payload length mismatch (%d vs %d)", ErrFrame, payLen, payLenShort)
	}
	payload := body[TCPPacketHdrSize:]
	if uint32(len(payload)) != payLen {
		return TCPPacket{}, fmt.Errorf("%w: tcp payload truncated (%d != %d)", ErrFrame, len(payload), payLen)
	}
	return TCPPacket{
		SendCounter: counter,
		Unknown1:    u1,
		Unknown2:    u2,
		Unknown3:    u3,
		Payload:     bytes.Clone(payload),
	}, nil
}

// ReadTCPPacket reads one framed FRPG2 TCPPacket from r with bounded size.
func ReadTCPPacket(r io.Reader, maxLen int) (TCPPacket, error) {
	if maxLen <= 0 || maxLen > MaxTCPPacketSize {
		maxLen = MaxTCPPacketSize
	}
	var pfx [2]byte
	if _, err := io.ReadFull(r, pfx[:]); err != nil {
		return TCPPacket{}, err
	}
	n := int(binary.BigEndian.Uint16(pfx[:]))
	if n < TCPPacketHdrSize || n > maxLen {
		return TCPPacket{}, fmt.Errorf("%w: invalid tcp frame length %d", ErrFrame, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return TCPPacket{}, err
	}
	return DecodeTCPPacket(buf)
}

// TCPMessage represents one FRPG2 Login/Auth message envelope inside a TCPPacket.
type TCPMessage struct {
	MsgType    uint32
	MsgIndex   uint32 // little-endian on the wire
	RespHeader *[4]uint32
	Payload    []byte
}

func EncodeTCPMessage(m TCPMessage) []byte {
	hdrLen := MessageHdrSize
	if m.MsgType == TCPMsgReply {
		hdrLen += ResponseHdrSize
	}
	out := make([]byte, hdrLen+len(m.Payload))
	binary.BigEndian.PutUint32(out[0:4], MessageHdrSize)
	binary.BigEndian.PutUint32(out[4:8], m.MsgType)
	binary.LittleEndian.PutUint32(out[8:12], m.MsgIndex)
	if m.MsgType == TCPMsgReply {
		if m.RespHeader != nil {
			for i := 0; i < 4; i++ {
				binary.BigEndian.PutUint32(out[12+i*4:16+i*4], m.RespHeader[i])
			}
		} else {
			copy(out[12:28], tcpSuccessRespHdr[:])
		}
	}
	copy(out[hdrLen:], m.Payload)
	return out
}

func DecodeTCPMessage(b []byte) (TCPMessage, error) {
	if len(b) < MessageHdrSize {
		return TCPMessage{}, fmt.Errorf("%w: tcp message too short (%d)", ErrFrame, len(b))
	}
	if binary.BigEndian.Uint32(b[0:4]) != MessageHdrSize {
		return TCPMessage{}, fmt.Errorf("%w: unexpected tcp message header size %d", ErrFrame, binary.BigEndian.Uint32(b[0:4]))
	}
	msgType := binary.BigEndian.Uint32(b[4:8])
	msgIdx := binary.LittleEndian.Uint32(b[8:12])
	off := MessageHdrSize
	var resp *[4]uint32
	if msgType == TCPMsgReply {
		if len(b) < off+ResponseHdrSize {
			return TCPMessage{}, fmt.Errorf("%w: tcp reply missing 16-byte response header", ErrFrame)
		}
		var rh [4]uint32
		for i := 0; i < 4; i++ {
			rh[i] = binary.BigEndian.Uint32(b[off+i*4 : off+4+i*4])
		}
		resp = &rh
		off += ResponseHdrSize
	}
	return TCPMessage{
		MsgType:    msgType,
		MsgIndex:   msgIdx,
		RespHeader: resp,
		Payload:    bytes.Clone(b[off:]),
	}, nil
}

// EncodeGameServerInfo builds ACVD's compact 56-byte (0x38) Frpg2GameServerInfo handoff record.
func EncodeGameServerInfo(token [8]byte, ipv4 net.IP, port uint16) ([]byte, error) {
	ip4 := ipv4.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("%w: concrete IPv4 required", ErrFrame)
	}
	if port == 0 {
		return nil, fmt.Errorf("%w: non-zero UDP port required", ErrFrame)
	}
	out := make([]byte, GameServerInfoLen)
	copy(out[0:8], token[:])
	copy(out[8:12], ip4)
	binary.BigEndian.PutUint16(out[12:14], port)
	binary.BigEndian.PutUint16(out[14:16], 0)
	for i, v := range defaultGameServerParams {
		binary.BigEndian.PutUint32(out[16+i*4:20+i*4], v)
	}
	return out, nil
}

// ReliablePacket is one decrypted ACVD FSDP v2 UDP packet.
type ReliablePacket struct {
	LocalSeq      uint16
	RemoteSeq     uint16
	Opcode        byte
	Window        byte
	Payload       []byte
	InitialPrefix []byte // optional 35-byte prefix on initial client SYN
}

func validUDPOpcode(op byte) bool {
	switch op {
	case OpSYN, OpRetransmit, OpDAT, OpHBT, OpFIN, OpRST, OpACK, OpSYNACK, OpDATACK, OpFINACK:
		return true
	}
	return false
}

func EncodeReliablePacket(p ReliablePacket) ([]byte, error) {
	if p.LocalSeq > 4095 || p.RemoteSeq > 4095 || !validUDPOpcode(p.Opcode) {
		return nil, fmt.Errorf("%w: invalid reliable udp header", ErrFrame)
	}
	out := make([]byte, len(p.InitialPrefix)+7+len(p.Payload))
	off := copy(out, p.InitialPrefix)
	out[off+0] = fsdpMagic[0]
	out[off+1] = fsdpMagic[1]
	out[off+2] = byte(p.LocalSeq & 0xFF)
	out[off+3] = byte(((p.LocalSeq >> 8) << 4) | (p.RemoteSeq >> 8))
	out[off+4] = byte(p.RemoteSeq & 0xFF)
	out[off+5] = p.Opcode
	out[off+6] = p.Window
	copy(out[off+7:], p.Payload)
	return out, nil
}

func DecodeReliablePacket(raw []byte) (ReliablePacket, error) {
	var initPfx []byte
	b := raw
	if !bytes.HasPrefix(b, fsdpMagic) {
		if len(b) < UDPInitialPrefixSize+7 || !bytes.Equal(b[UDPInitialPrefixSize:UDPInitialPrefixSize+2], fsdpMagic) {
			return ReliablePacket{}, fmt.Errorf("%w: missing FSDP magic", ErrFrame)
		}
		initPfx = bytes.Clone(b[:UDPInitialPrefixSize])
		b = b[UDPInitialPrefixSize:]
	}
	if len(b) < 7 || !bytes.HasPrefix(b, fsdpMagic) {
		return ReliablePacket{}, fmt.Errorf("%w: truncated FSDP header", ErrFrame)
	}
	op := b[5]
	if !validUDPOpcode(op) {
		return ReliablePacket{}, fmt.Errorf("%w: unknown FSDP opcode 0x%02x", ErrFrame, op)
	}
	localSeq := uint16(b[2]) | uint16(b[3]&0xF0)<<4
	remoteSeq := uint16(b[4]) | uint16(b[3]&0x0F)<<8
	return ReliablePacket{
		LocalSeq:      localSeq,
		RemoteSeq:     remoteSeq,
		Opcode:        op,
		Window:        b[6],
		Payload:       bytes.Clone(b[7:]),
		InitialPrefix: initPfx,
	}, nil
}

// OpenClientUDPDatagram decrypts and authenticates one client->server ACVD UDP datagram.
// Wire layout: token(8) || iv(11) || tag(16) || pktType(1) || ciphertext; AAD = iv || token || pktType.
func OpenClientUDPDatagram(key, datagram []byte) (token [8]byte, iv [11]byte, pktType byte, plaintext []byte, err error) {
	if len(datagram) < 37 {
		err = worldcore.ErrPacket
		return
	}
	copy(token[:], datagram[0:8])
	copy(iv[:], datagram[8:19])
	pktType = datagram[35]
	var aad [20]byte
	copy(aad[0:11], datagram[8:19])
	copy(aad[11:19], datagram[0:8])
	aad[19] = pktType
	plaintext, err = worldcore.CWCOpen(key, datagram[8:19], aad[:], datagram[36:], datagram[19:35])
	return
}

// SealClientUDPDatagram seals one client->server ACVD UDP datagram (used by tests & probes).
func SealClientUDPDatagram(key, iv []byte, token [8]byte, pktType byte, plaintext []byte) ([]byte, error) {
	if len(iv) != 11 {
		return nil, worldcore.ErrPacket
	}
	var aad [20]byte
	copy(aad[0:11], iv)
	copy(aad[11:19], token[:])
	aad[19] = pktType
	ct, tag, err := worldcore.CWCSeal(key, iv, aad[:], plaintext)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 36+len(ct))
	copy(out[0:8], token[:])
	copy(out[8:19], iv)
	copy(out[19:35], tag)
	out[35] = pktType
	copy(out[36:], ct)
	return out, nil
}

// GameMessage is one reassembled ACVD application RPC message inside UDP FSDP v2.
type GameMessage struct {
	MsgType       uint32
	MsgIndex      [4]byte
	Payload       []byte
	PacketCounter uint16
}

// DecodeGameMessageBody decodes an already-reassembled 12B-headed game message body.
func DecodeGameMessageBody(body []byte, pktCounter uint16) (GameMessage, error) {
	if len(body) < MessageHdrSize {
		return GameMessage{}, fmt.Errorf("%w: game message too short (%d)", ErrFrame, len(body))
	}
	if binary.BigEndian.Uint32(body[0:4]) != MessageHdrSize {
		return GameMessage{}, fmt.Errorf("%w: unexpected game message header size %d", ErrFrame, binary.BigEndian.Uint32(body[0:4]))
	}
	var idx [4]byte
	copy(idx[:], body[8:12])
	return GameMessage{
		MsgType:       binary.BigEndian.Uint32(body[4:8]),
		MsgIndex:      idx,
		Payload:       bytes.Clone(body[12:]),
		PacketCounter: pktCounter,
	}, nil
}

// EncodeGameReplyFragments builds one or more 40-bit ACVD UDP fragments for a game reply.
// When errResult > 0, an error response header (result BE4, detail BE4, 8 zero bytes) is
// emitted with no protobuf payload; otherwise the retail success header (00000000 01000000 ...)
// precedes msg.Payload.
func EncodeGameReplyFragments(msg GameMessage, errResult, errDetail uint32, maxFragLen int) ([][]byte, error) {
	if maxFragLen <= 0 {
		maxFragLen = UDPMaxReplyFragBody
	}
	var respHdr [ResponseHdrSize]byte
	payload := msg.Payload
	if errResult > 0 {
		if errResult > 0x7FFFFFFF {
			return nil, fmt.Errorf("%w: error result out of int32 range", ErrFrame)
		}
		binary.BigEndian.PutUint32(respHdr[0:4], errResult)
		binary.BigEndian.PutUint32(respHdr[4:8], errDetail)
		payload = nil
	} else {
		respHdr = udpSuccessRespHdr
	}
	body := make([]byte, MessageHdrSize+ResponseHdrSize+len(payload))
	binary.BigEndian.PutUint32(body[0:4], MessageHdrSize)
	binary.BigEndian.PutUint32(body[4:8], 0)
	copy(body[8:12], msg.MsgIndex[:])
	copy(body[12:28], respHdr[:])
	copy(body[28:], payload)
	return splitFragments(msg.PacketCounter, body, maxFragLen)
}

// EncodeGameRequestFragments builds one or more 40-bit ACVD UDP fragments for a client request.
func EncodeGameRequestFragments(msg GameMessage, maxFragLen int) ([][]byte, error) {
	if maxFragLen <= 0 {
		maxFragLen = UDPMaxReqFragBody
	}
	body := make([]byte, MessageHdrSize+len(msg.Payload))
	binary.BigEndian.PutUint32(body[0:4], MessageHdrSize)
	binary.BigEndian.PutUint32(body[4:8], msg.MsgType)
	copy(body[8:12], msg.MsgIndex[:])
	copy(body[12:], msg.Payload)
	return splitFragments(msg.PacketCounter, body, maxFragLen)
}

// EncodeTypedPushFragments builds one or more fragments for a typed 0x0320 server push.
// subtype is the one-based internal ID; wire encoding writes (subtype - 1) as BE4.
func EncodeTypedPushFragments(packetCounter uint16, subtype uint32, protoPayload []byte, maxFragLen int) ([][]byte, error) {
	if subtype == 0 {
		return nil, fmt.Errorf("%w: push subtype must be >= 1", ErrFrame)
	}
	if maxFragLen <= 0 {
		maxFragLen = UDPMaxReplyFragBody
	}
	body := make([]byte, MessageHdrSize+4+len(protoPayload))
	binary.BigEndian.PutUint32(body[0:4], MessageHdrSize)
	binary.BigEndian.PutUint32(body[4:8], OpServerPush)
	body[8], body[9], body[10], body[11] = 0xFF, 0xFF, 0xFF, 0xFF
	binary.BigEndian.PutUint32(body[12:16], subtype-1)
	copy(body[16:], protoPayload)
	return splitFragments(packetCounter, body, maxFragLen)
}

func splitFragments(counter uint16, body []byte, maxFragLen int) ([][]byte, error) {
	total := uint64(len(body))
	if total == 0 || total > 0xFFFFFFFFFF {
		return nil, fmt.Errorf("%w: total length %d out of 40-bit bounds", ErrFragment, total)
	}
	count := (len(body) + maxFragLen - 1) / maxFragLen
	if count > 0x10000 {
		return nil, fmt.Errorf("%w: fragment count %d exceeds 16-bit index", ErrFragment, count)
	}
	out := make([][]byte, 0, count)
	for idx, off := 0, 0; off < len(body); idx, off = idx+1, off+maxFragLen {
		chunk := body[off:min(off+maxFragLen, len(body))]
		frag := make([]byte, 12+len(chunk))
		binary.BigEndian.PutUint16(frag[0:2], counter)
		frag[2] = 0 // uncompressed
		frag[3] = byte(total >> 32)
		frag[4] = byte(total >> 24)
		frag[5] = byte(total >> 16)
		frag[6] = byte(total >> 8)
		frag[7] = byte(total)
		binary.BigEndian.PutUint16(frag[8:10], uint16(idx))
		binary.BigEndian.PutUint16(frag[10:12], uint16(len(chunk)))
		copy(frag[12:], chunk)
		out = append(out, frag)
	}
	return out, nil
}

type fragGroup struct {
	total      uint64
	compressed bool
	parts      map[uint16][]byte
	gotBytes   int
	started    time.Time
	updated    time.Time
}

// Reassembler accumulates ACVD 40-bit multi-part UDP application fragments per session
// with strict memory, group-count, idle-TTL, and max-age bounds.
type Reassembler struct {
	groups     map[uint16]*fragGroup
	cachedDecl uint64
}

func NewReassembler() *Reassembler {
	return &Reassembler{groups: make(map[uint16]*fragGroup)}
}

func (r *Reassembler) PurgeExpired(now time.Time) {
	for counter, g := range r.groups {
		if now.Sub(g.updated) > UDPFragIdleTTL || now.Sub(g.started) > UDPFragMaxAge {
			r.drop(counter)
		}
	}
}

func (r *Reassembler) drop(counter uint16) {
	if g, ok := r.groups[counter]; ok {
		if r.cachedDecl >= g.total {
			r.cachedDecl -= g.total
		} else {
			r.cachedDecl = 0
		}
		delete(r.groups, counter)
	}
}

// Add ingests one FSDP DAT/DAT_ACK payload and returns a completed GameMessage once
// all contiguous fragments for that packet counter have arrived.
func (r *Reassembler) Add(payload []byte, now time.Time) (*GameMessage, error) {
	r.PurgeExpired(now)
	if len(payload) < 12 {
		return nil, fmt.Errorf("%w: fragment header shorter than 12 bytes", ErrFragment)
	}
	counter := binary.BigEndian.Uint16(payload[0:2])
	compressed := payload[2] != 0
	total := uint64(payload[3])<<32 | uint64(payload[4])<<24 | uint64(payload[5])<<16 | uint64(payload[6])<<8 | uint64(payload[7])
	fragIdx := binary.BigEndian.Uint16(payload[8:10])
	fragLen := int(binary.BigEndian.Uint16(payload[10:12]))
	chunk := payload[12:]

	if total == 0 || total > UDPMaxReassembled {
		return nil, fmt.Errorf("%w: total length %d out of range", ErrFragment, total)
	}
	if fragLen == 0 || fragLen != len(chunk) {
		return nil, fmt.Errorf("%w: fragment length mismatch (%d != %d)", ErrFragment, fragLen, len(chunk))
	}

	// Fast path: single-fragment complete message.
	if fragIdx == 0 && uint64(fragLen) == total {
		r.drop(counter)
		body, err := maybeInflateFragment(chunk, compressed)
		if err != nil {
			return nil, err
		}
		msg, err := DecodeGameMessageBody(body, counter)
		if err != nil {
			return nil, err
		}
		return &msg, nil
	}

	g, ok := r.groups[counter]
	if !ok {
		if len(r.groups) >= UDPMaxFragGroups || r.cachedDecl+total > UDPMaxCachedFrags {
			return nil, fmt.Errorf("%w: fragment cache quota exceeded", ErrFragment)
		}
		g = &fragGroup{
			total:      total,
			compressed: compressed,
			parts:      make(map[uint16][]byte),
			started:    now,
			updated:    now,
		}
		r.groups[counter] = g
		r.cachedDecl += total
	} else {
		if g.total != total || g.compressed != compressed {
			r.drop(counter)
			return nil, fmt.Errorf("%w: inconsistent fragment metadata for counter %d", ErrFragment, counter)
		}
	}

	if prev, dup := g.parts[fragIdx]; dup {
		if !bytes.Equal(prev, chunk) {
			r.drop(counter)
			return nil, fmt.Errorf("%w: conflicting duplicate fragment %d", ErrFragment, fragIdx)
		}
		g.updated = now
		return nil, nil
	}
	if uint64(g.gotBytes+len(chunk)) > g.total {
		r.drop(counter)
		return nil, fmt.Errorf("%w: assembled bytes exceed declared total", ErrFragment)
	}
	g.parts[fragIdx] = bytes.Clone(chunk)
	g.gotBytes += len(chunk)
	g.updated = now

	if uint64(g.gotBytes) < g.total {
		return nil, nil
	}

	// Assemble fragments 0..N-1 contiguously; reject any gap.
	buf := make([]byte, 0, g.total)
	for i := uint16(0); uint64(len(buf)) < g.total; i++ {
		part, exists := g.parts[i]
		if !exists {
			r.drop(counter)
			return nil, fmt.Errorf("%w: missing fragment index %d", ErrFragment, i)
		}
		buf = append(buf, part...)
		if i == 0xFFFF {
			break
		}
	}
	r.drop(counter)
	if uint64(len(buf)) != total {
		return nil, fmt.Errorf("%w: reassembled length mismatch (%d != %d)", ErrFragment, len(buf), total)
	}
	body, err := maybeInflateFragment(buf, compressed)
	if err != nil {
		return nil, err
	}
	msg, err := DecodeGameMessageBody(body, counter)
	if err != nil {
		return nil, err
	}
	return &msg, nil
}

func maybeInflateFragment(data []byte, compressed bool) ([]byte, error) {
	if !compressed {
		return data, nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: zlib header: %v", ErrFragment, err)
	}
	defer zr.Close()
	limited := io.LimitReader(zr, UDPMaxReassembled+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: zlib read: %v", ErrFragment, err)
	}
	if len(out) > UDPMaxReassembled {
		return nil, fmt.Errorf("%w: inflated payload exceeds limit", ErrFragment)
	}
	return out, nil
}

func seqDist12(a, b uint16) uint16 {
	return (a - b) & 4095
}
