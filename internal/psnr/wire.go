// SPDX-License-Identifier: MIT
package psnr

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	Hello          byte   = 0x01
	Heartbeat      byte   = 0x02
	CreateRoom     byte   = 0x10
	SearchRooms    byte   = 0x11
	JoinRoom       byte   = 0x12
	LeaveRoom      byte   = 0x13
	SetRoomData    byte   = 0x14
	RoomMessage    byte   = 0x15
	KickMember     byte   = 0x16
	QueryPresence  byte   = 0x17
	SendInvite     byte   = 0x18
	SetMemberData  byte   = 0x19
	RecordScore    byte   = 0x20
	GetRanking     byte   = 0x21
	GetRankingByID byte   = 0x22
	StreamConnect  byte   = 0x30
	StreamAccept   byte   = 0x31
	HelloAck       byte   = 0x81
	Error          byte   = 0x8f
	RoomJoined     byte   = 0x90
	RoomList       byte   = 0x91
	OK             byte   = 0x93
	StreamReady    byte   = 0x96
	PresenceList   byte   = 0x97
	MemberJoined   byte   = 0xa1
	MemberLeft     byte   = 0xa2
	RoomData       byte   = 0xa3
	RoomMsg        byte   = 0xa4
	Kicked         byte   = 0xa5
	StreamOffer    byte   = 0xa6
	Route          byte   = 0xa7
	InviteReceived byte   = 0xa8
	MemberData     byte   = 0xa9
	ScoreRecorded  byte   = 0xb0
	Ranking        byte   = 0xb1
	EBadRequest    uint32 = 1
	ENotFound      uint32 = 2
	ERoomFull      uint32 = 3
	ENotOwner      uint32 = 4
	ENotInRoom     uint32 = 5
	ELimit         uint32 = 6
	ENoHello       uint32 = 7
	ENameTaken     uint32 = 8
	ENoRelay       uint32 = 9
	ESignIn        uint32 = 10
	ENotYourName   uint32 = 11
	ERefused       uint32 = 12
	ENotInvited    uint32 = 13
)

var be = binary.BigEndian

func u16(b []byte) uint16 { return be.Uint16(b) }
func u32(b []byte) uint32 { return be.Uint32(b) }
func u64(b []byte) uint64 { return be.Uint64(b) }

type enc []byte

func (e *enc) b(v byte)              { *e = append(*e, v) }
func (e *enc) n16(v uint16)          { *e = be.AppendUint16(*e, v) }
func (e *enc) n32(v uint32)          { *e = be.AppendUint32(*e, v) }
func (e *enc) n64(v uint64)          { *e = be.AppendUint64(*e, v) }
func (e *enc) raw(v []byte)          { *e = append(*e, v...) }
func (e *enc) blob(v []byte)         { e.n16(uint16(len(v))); e.raw(v) }
func (e *enc) fixed(s string, n int) { b := make([]byte, n); copy(b, s); e.raw(b) }

type dec struct {
	b   []byte
	bad bool
}

func (d *dec) take(n int) []byte {
	if n > len(d.b) {
		d.bad = true
		return make([]byte, n)
	}
	b := d.b[:n]
	d.b = d.b[n:]
	return b
}
func (d *dec) b8() byte     { return d.take(1)[0] }
func (d *dec) n16() uint16  { return u16(d.take(2)) }
func (d *dec) n32() uint32  { return u32(d.take(4)) }
func (d *dec) n64() uint64  { return u64(d.take(8)) }
func (d *dec) blob() []byte { return d.take(int(d.n16())) }
func (d *dec) done() bool   { return !d.bad && len(d.b) == 0 }
func frame(t byte, req uint32, body []byte) []byte {
	var p enc
	if t&0xf0 != 0xa0 {
		p.n32(req)
	}
	p.raw(body)
	if len(p) > 65535 {
		return nil
	}
	var e enc
	e.b(t)
	e.n16(uint16(len(p)))
	e.raw(p)
	return e
}
func readRequest(r io.Reader) (byte, uint32, []byte, error) {
	var h [3]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, 0, nil, err
	}
	n := int(u16(h[1:]))
	if n < 4 {
		return 0, 0, nil, errors.New("short frame")
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, 0, nil, err
	}
	return h[0], u32(p), p[4:], nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
