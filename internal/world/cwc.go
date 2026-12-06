// SPDX-License-Identifier: MIT
package world

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

var errPacket = errors.New("invalid authenticated packet")

// gf127 represents a 127-bit value (hi*2^64 + lo, 0 <= hi < 2^63) modulo
// p = 2^127 - 1 while deliberately preserving the non-canonical value p
// to match ACV's compiled CWC-HASH routine. All operations are fixed-limb,
// branchless, zero-allocation, and constant-time.
type gf127 struct {
	hi, lo uint64
}

const mask63 = (uint64(1) << 63) - 1

func gf127Add(a, b gf127) gf127 {
	lo, c := bits.Add64(a.lo, b.lo, 0)
	hi, _ := bits.Add64(a.hi, b.hi, c)
	carry := hi >> 63
	hi &= mask63
	lo, c = bits.Add64(lo, carry, 0)
	hi += c
	carry = hi >> 63
	hi &= mask63
	lo, c = bits.Add64(lo, carry, 0)
	hi += c
	return gf127{hi: hi, lo: lo}
}

func gf127Mul(a, b gf127) gf127 {
	p0h, p0l := bits.Mul64(a.lo, b.lo)
	p1h, p1l := bits.Mul64(a.lo, b.hi)
	p2h, p2l := bits.Mul64(a.hi, b.lo)
	p3h, p3l := bits.Mul64(a.hi, b.hi)

	w0 := p0l
	w1, c := bits.Add64(p0h, p1l, 0)
	w2, _ := bits.Add64(p1h, 0, c)
	w1, c = bits.Add64(w1, p2l, 0)
	w2, c2 := bits.Add64(w2, p2h, c)
	w3 := c2
	w2, c = bits.Add64(w2, p3l, 0)
	w3 += p3h + c

	lo := gf127{hi: w1 & mask63, lo: w0}
	hi := gf127{hi: (w2 >> 63) | (w3 << 1), lo: (w1 >> 63) | (w2 << 1)}
	return gf127Add(lo, hi)
}

func cwcCipher(key, nonce []byte) (cipher.Block, error) {
	if len(key) != 16 || len(nonce) != 11 {
		return nil, errPacket
	}
	return aes.NewCipher(key)
}

func cwcCTR(b cipher.Block, nonce, src []byte) []byte {
	var y, stream [16]byte
	y[0] = 0x80
	copy(y[1:12], nonce)
	out := make([]byte, len(src))
	for off, i := 0, uint32(1); off < len(src); off, i = off+16, i+1 {
		binary.BigEndian.PutUint32(y[12:], i)
		b.Encrypt(stream[:], y[:])
		for j := 0; j < 16 && off+j < len(src); j++ {
			out[off+j] = src[off+j] ^ stream[j]
		}
	}
	return out
}

func cwcTag(b cipher.Block, nonce, aad, ct []byte) []byte {
	var seed, zbytes [16]byte
	seed[0] = 0xc0
	b.Encrypt(zbytes[:], seed[:])
	zbytes[0] &= 0x7f
	z := gf127{
		hi: binary.BigEndian.Uint64(zbytes[0:8]),
		lo: binary.BigEndian.Uint64(zbytes[8:16]),
	}
	var h gf127
	for _, data := range [][]byte{aad, ct} {
		for off := 0; off < len(data); off += 12 {
			var block, swapped [12]byte
			copy(block[:], data[off:min(off+12, len(data))])
			for j := 0; j < 12; j += 4 {
				swapped[j+0] = block[j+3]
				swapped[j+1] = block[j+2]
				swapped[j+2] = block[j+1]
				swapped[j+3] = block[j+0]
			}
			// 12-byte big-endian block -> 96-bit value (hi = top 32 bits, lo = bottom 64 bits).
			blk := gf127{
				hi: uint64(binary.BigEndian.Uint32(swapped[0:4])),
				lo: binary.BigEndian.Uint64(swapped[4:12]),
			}
			h = gf127Mul(gf127Add(h, blk), z)
		}
	}
	// Final length block: (len(aad) << 64) | len(ct), reduced mod 2^127-1.
	lenBlk := gf127{hi: uint64(len(aad)) & mask63, lo: uint64(len(ct))}
	h = gf127Add(h, lenBlk)

	var hb, mask, y, tag [16]byte
	binary.BigEndian.PutUint64(hb[0:8], h.hi)
	binary.BigEndian.PutUint64(hb[8:16], h.lo)
	b.Encrypt(tag[:], hb[:])
	y[0] = 0x80
	copy(y[1:12], nonce)
	b.Encrypt(mask[:], y[:])
	for i := range tag {
		tag[i] ^= mask[i]
	}
	return tag[:]
}

func cwcSeal(key, nonce, aad, pt []byte) ([]byte, []byte, error) {
	b, e := cwcCipher(key, nonce)
	if e != nil {
		return nil, nil, e
	}
	ct := cwcCTR(b, nonce, pt)
	return ct, cwcTag(b, nonce, aad, ct), nil
}

func cwcOpen(key, nonce, aad, ct, tag []byte) ([]byte, error) {
	b, e := cwcCipher(key, nonce)
	if e != nil {
		return nil, e
	}
	if subtle.ConstantTimeCompare(cwcTag(b, nonce, aad, ct), tag) != 1 {
		return nil, errPacket
	}
	return cwcCTR(b, nonce, ct), nil
}

func OpenClientPacket(key, p []byte) (sessionID uint64, authFlag byte, npID, fsdp []byte, err error) {
	if len(p) < 36 {
		err = errPacket
		return
	}
	aad := append(append(append([]byte{}, p[8:19]...), p[:8]...), p[35])
	var pt []byte
	pt, err = cwcOpen(key, p[8:19], aad, p[36:], p[19:35])
	if err != nil {
		return
	}
	if p[35] != 0 {
		if len(pt) < 16 {
			err = errPacket
			return
		}
		npID = pt[:16]
		pt = pt[16:]
	}
	return binary.BigEndian.Uint64(p), p[35], npID, pt, nil
}

func SealServerPacket(key, nonce, fsdp []byte) ([]byte, error) {
	ct, tag, e := cwcSeal(key, nonce, nonce, fsdp)
	if e != nil {
		return nil, e
	}
	p := append([]byte{}, nonce...)
	p = append(p, tag...)
	return append(p, ct...), nil
}

func OpenServerPacket(key, p []byte) ([]byte, error) {
	if len(p) < 27 {
		return nil, errPacket
	}
	return cwcOpen(key, p[:11], p[:11], p[27:], p[11:27])
}

// SealClientPacket is also useful for protocol probes and independent clients.
func SealClientPacket(key, nonce []byte, sessionID uint64, authFlag byte, npID, fsdp []byte) ([]byte, error) {
	p := make([]byte, 36)
	binary.BigEndian.PutUint64(p, sessionID)
	if len(nonce) != 11 {
		return nil, errPacket
	}
	copy(p[8:19], nonce)
	p[35] = authFlag
	pt := append([]byte{}, fsdp...)
	if authFlag != 0 {
		if len(npID) != 16 {
			return nil, errPacket
		}
		pt = append(append([]byte{}, npID...), pt...)
	}
	aad := append(append(append([]byte{}, nonce...), p[:8]...), authFlag)
	ct, tag, e := cwcSeal(key, nonce, aad, pt)
	if e != nil {
		return nil, e
	}
	copy(p[19:35], tag)
	return append(p, ct...), nil
}
