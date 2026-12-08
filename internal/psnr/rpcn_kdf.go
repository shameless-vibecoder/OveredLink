package psnr

import (
	"encoding/binary"
	"math/bits"
)

// RPCS3 RPCN password derivation constants (rpcs3/rpcs3qt/rpcn_settings_dialog.cpp):
// PBKDF2-HMAC-SHA3-256(password, salt, 200_000, 32) -> 64-char uppercase hex.
const (
	rpcnKDFSalt  = "No matter where you go, everybody's connected."
	rpcnKDFIters = 200_000
	sha3Rate     = 136 // SHA3-256 rate in bytes (1088 bits = 17 uint64 lanes)
)

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// keccakF1600 runs the 24-round Keccak-f[1600] permutation using scalar local
// lanes (fully unrolled Rho/Pi/Chi) for high throughput and zero memory-alias
// overhead under both normal execution and the Go race detector.
func keccakF1600(a *[25]uint64) {
	a0, a1, a2, a3, a4 := a[0], a[1], a[2], a[3], a[4]
	a5, a6, a7, a8, a9 := a[5], a[6], a[7], a[8], a[9]
	a10, a11, a12, a13, a14 := a[10], a[11], a[12], a[13], a[14]
	a15, a16, a17, a18, a19 := a[15], a[16], a[17], a[18], a[19]
	a20, a21, a22, a23, a24 := a[20], a[21], a[22], a[23], a[24]

	for round := 0; round < 24; round++ {
		// Theta
		c0 := a0 ^ a5 ^ a10 ^ a15 ^ a20
		c1 := a1 ^ a6 ^ a11 ^ a16 ^ a21
		c2 := a2 ^ a7 ^ a12 ^ a17 ^ a22
		c3 := a3 ^ a8 ^ a13 ^ a18 ^ a23
		c4 := a4 ^ a9 ^ a14 ^ a19 ^ a24

		d0 := c4 ^ bits.RotateLeft64(c1, 1)
		d1 := c0 ^ bits.RotateLeft64(c2, 1)
		d2 := c1 ^ bits.RotateLeft64(c3, 1)
		d3 := c2 ^ bits.RotateLeft64(c4, 1)
		d4 := c3 ^ bits.RotateLeft64(c0, 1)

		// Rho + Pi (unrolled into b0..b24)
		b0 := a0 ^ d0
		b10 := bits.RotateLeft64(a1^d1, 1)
		b20 := bits.RotateLeft64(a2^d2, 62)
		b5 := bits.RotateLeft64(a3^d3, 28)
		b15 := bits.RotateLeft64(a4^d4, 27)

		b16 := bits.RotateLeft64(a5^d0, 36)
		b1 := bits.RotateLeft64(a6^d1, 44)
		b11 := bits.RotateLeft64(a7^d2, 6)
		b21 := bits.RotateLeft64(a8^d3, 55)
		b6 := bits.RotateLeft64(a9^d4, 20)

		b7 := bits.RotateLeft64(a10^d0, 3)
		b17 := bits.RotateLeft64(a11^d1, 10)
		b2 := bits.RotateLeft64(a12^d2, 43)
		b12 := bits.RotateLeft64(a13^d3, 25)
		b22 := bits.RotateLeft64(a14^d4, 39)

		b23 := bits.RotateLeft64(a15^d0, 41)
		b8 := bits.RotateLeft64(a16^d1, 45)
		b18 := bits.RotateLeft64(a17^d2, 15)
		b3 := bits.RotateLeft64(a18^d3, 21)
		b13 := bits.RotateLeft64(a19^d4, 8)

		b14 := bits.RotateLeft64(a20^d0, 18)
		b24 := bits.RotateLeft64(a21^d1, 2)
		b9 := bits.RotateLeft64(a22^d2, 61)
		b19 := bits.RotateLeft64(a23^d3, 56)
		b4 := bits.RotateLeft64(a24^d4, 14)

		// Chi + Iota
		a0 = b0 ^ (^b1 & b2) ^ keccakRC[round]
		a1 = b1 ^ (^b2 & b3)
		a2 = b2 ^ (^b3 & b4)
		a3 = b3 ^ (^b4 & b0)
		a4 = b4 ^ (^b0 & b1)

		a5 = b5 ^ (^b6 & b7)
		a6 = b6 ^ (^b7 & b8)
		a7 = b7 ^ (^b8 & b9)
		a8 = b8 ^ (^b9 & b5)
		a9 = b9 ^ (^b5 & b6)

		a10 = b10 ^ (^b11 & b12)
		a11 = b11 ^ (^b12 & b13)
		a12 = b12 ^ (^b13 & b14)
		a13 = b13 ^ (^b14 & b10)
		a14 = b14 ^ (^b10 & b11)

		a15 = b15 ^ (^b16 & b17)
		a16 = b16 ^ (^b17 & b18)
		a17 = b17 ^ (^b18 & b19)
		a18 = b18 ^ (^b19 & b15)
		a19 = b19 ^ (^b15 & b16)

		a20 = b20 ^ (^b21 & b22)
		a21 = b21 ^ (^b22 & b23)
		a22 = b22 ^ (^b23 & b24)
		a23 = b23 ^ (^b24 & b20)
		a24 = b24 ^ (^b20 & b21)
	}

	a[0], a[1], a[2], a[3], a[4] = a0, a1, a2, a3, a4
	a[5], a[6], a[7], a[8], a[9] = a5, a6, a7, a8, a9
	a[10], a[11], a[12], a[13], a[14] = a10, a11, a12, a13, a14
	a[15], a[16], a[17], a[18], a[19] = a15, a16, a17, a18, a19
	a[20], a[21], a[22], a[23], a[24] = a20, a21, a22, a23, a24
}

func sha3AbsorbBlock(st *[25]uint64, blk []byte) {
	for i := 0; i < sha3Rate/8; i++ {
		st[i] ^= binary.LittleEndian.Uint64(blk[i*8 : i*8+8])
	}
	keccakF1600(st)
}

func sha3_256Finish(st *[25]uint64, rem []byte) [4]uint64 {
	var blk [sha3Rate]byte
	for len(rem) >= sha3Rate {
		sha3AbsorbBlock(st, rem[:sha3Rate])
		rem = rem[sha3Rate:]
	}
	copy(blk[:], rem)
	blk[len(rem)] ^= 0x06 // NIST FIPS 202 SHA3 domain separator
	blk[sha3Rate-1] ^= 0x80
	sha3AbsorbBlock(st, blk[:])
	return [4]uint64{st[0], st[1], st[2], st[3]}
}

func sha3_256Sum(data []byte) [32]byte {
	var st [25]uint64
	lanes := sha3_256Finish(&st, data)
	var out [32]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[i*8:i*8+8], lanes[i])
	}
	return out
}

// deriveRPCNPassword implements RPCS3's exact PBKDF2-HMAC-SHA3-256 password
// derivation (200,000 iterations, 32-byte output, uppercase 64-char hex) so
// accounts created or used on overed.link, OveredV, and RPCS3 are 100% unified.
func deriveRPCNPassword(raw string) string {
	var keyBlock [sha3Rate]byte
	if len(raw) > sha3Rate {
		sum := sha3_256Sum([]byte(raw))
		copy(keyBlock[:], sum[:])
	} else {
		copy(keyBlock[:], raw)
	}

	var ipadBlk, opadBlk [sha3Rate]byte
	for i := 0; i < sha3Rate; i++ {
		ipadBlk[i] = keyBlock[i] ^ 0x36
		opadBlk[i] = keyBlock[i] ^ 0x5c
	}

	var ipadState, opadState [25]uint64
	sha3AbsorbBlock(&ipadState, ipadBlk[:])
	sha3AbsorbBlock(&opadState, opadBlk[:])

	// U_1 = HMAC-SHA3-256(password, salt || INT_32_BE(1))
	var saltBlock [len(rpcnKDFSalt) + 4]byte
	copy(saltBlock[:], rpcnKDFSalt)
	binary.BigEndian.PutUint32(saltBlock[len(rpcnKDFSalt):], 1)

	st := ipadState
	inner := sha3_256Finish(&st, saltBlock[:])

	st = opadState
	st[0] ^= inner[0]
	st[1] ^= inner[1]
	st[2] ^= inner[2]
	st[3] ^= inner[3]
	st[4] ^= 0x06
	st[16] ^= 0x8000000000000000
	keccakF1600(&st)

	u0, u1, u2, u3 := st[0], st[1], st[2], st[3]
	t0, t1, t2, t3 := u0, u1, u2, u3

	// Iterations 2..200_000: zero allocations, 2 Keccak permutations per iter.
	for iter := 1; iter < rpcnKDFIters; iter++ {
		st = ipadState
		st[0] ^= u0
		st[1] ^= u1
		st[2] ^= u2
		st[3] ^= u3
		st[4] ^= 0x06
		st[16] ^= 0x8000000000000000
		keccakF1600(&st)

		i0, i1, i2, i3 := st[0], st[1], st[2], st[3]
		st = opadState
		st[0] ^= i0
		st[1] ^= i1
		st[2] ^= i2
		st[3] ^= i3
		st[4] ^= 0x06
		st[16] ^= 0x8000000000000000
		keccakF1600(&st)

		u0, u1, u2, u3 = st[0], st[1], st[2], st[3]
		t0 ^= u0
		t1 ^= u1
		t2 ^= u2
		t3 ^= u3
	}

	var dk [32]byte
	binary.LittleEndian.PutUint64(dk[0:8], t0)
	binary.LittleEndian.PutUint64(dk[8:16], t1)
	binary.LittleEndian.PutUint64(dk[16:24], t2)
	binary.LittleEndian.PutUint64(dk[24:32], t3)

	const hexUpper = "0123456789ABCDEF"
	var out [64]byte
	for i, b := range dk {
		out[i*2] = hexUpper[b>>4]
		out[i*2+1] = hexUpper[b&0x0f]
	}
	return string(out[:])
}
