// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"sync"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestCWCKnownAnswer(t *testing.T) {
	key := unhex(t, "000102030405060708090a0b0c0d0e0f")
	nonce := unhex(t, "000102030405060708090a")
	pt := unhex(t, "f50256412332ff1210101000003fff")
	want := unhex(t, "000102030405060708090a2f87bd119007e552b6e5f41177348bed966621cee4045a77e0c7c3b82c1724")
	got, e := SealServerPacket(key, nonce, pt)
	if e != nil || !bytes.Equal(got, want) {
		t.Fatalf("packet=%x err=%v", got, e)
	}
	raw, e := OpenServerPacket(key, want)
	if e != nil || !bytes.Equal(raw, pt) {
		t.Fatalf("open=%x err=%v", raw, e)
	}
	p := gf127{hi: mask63, lo: ^uint64(0)}
	if got := gf127Add(p, gf127{}); got != p {
		t.Fatalf("canonicalized p: %+v", got)
	}
	if got := gf127Add(p, p); got != p {
		t.Fatalf("incorrect repeated folding on 2p: %+v", got)
	}
	if got := gf127Mul(p, gf127{lo: 2}); got != p {
		t.Fatalf("incorrect multiplication folding on 2*p: %+v", got)
	}
	// Differential check against big.Int reduce127 preserving non-canonical p.
	bigP := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))
	reduceRef := func(n *big.Int) *big.Int {
		v := new(big.Int).Set(n)
		for v.BitLen() > 127 {
			hi := new(big.Int).Rsh(new(big.Int).Set(v), 127)
			v.And(v, bigP)
			v.Add(v, hi)
		}
		return v
	}
	toBig := func(g gf127) *big.Int {
		v := new(big.Int).Lsh(new(big.Int).SetUint64(g.hi), 64)
		return v.Or(v, new(big.Int).SetUint64(g.lo))
	}
	samples := []gf127{
		{}, {lo: 1}, {lo: 2}, {lo: ^uint64(0)},
		{hi: mask63, lo: ^uint64(0) - 1}, p,
		{hi: 0x123456789abcdef0 & mask63, lo: 0xfedcba9876543210},
		{hi: 0x7000000000000001, lo: 0x8000000000000001},
	}
	var x uint64 = 0x9e3779b97f4a7c15
	for i := 0; i < 64; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		hi := x & mask63
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		samples = append(samples, gf127{hi: hi, lo: x})
	}
	for _, a := range samples {
		ba := toBig(a)
		for _, b := range samples {
			bb := toBig(b)
			if got, want := toBig(gf127Add(a, b)), reduceRef(new(big.Int).Add(ba, bb)); got.Cmp(want) != 0 {
				t.Fatalf("add(%x,%x) = %x, want %x", ba, bb, got, want)
			}
			if got, want := toBig(gf127Mul(a, b)), reduceRef(new(big.Int).Mul(ba, bb)); got.Cmp(want) != 0 {
				t.Fatalf("mul(%x,%x) = %x, want %x", ba, bb, got, want)
			}
		}
	}
}
func TestCWCEnvelopes(t *testing.T) {
	key := make([]byte, 16)
	nonce := make([]byte, 11)
	np := make([]byte, 16)
	copy(np, "SyntheticPilot")
	for _, size := range []int{0, 1, 11, 12, 13, 15, 16, 17, 1024} {
		pt := bytes.Repeat([]byte{0xa5}, size)
		for _, flag := range []byte{0, 1, 255} {
			p, e := SealClientPacket(key, nonce, 0x0123456789abcdef, flag, np, pt)
			if e != nil {
				t.Fatal(e)
			}
			id, f, identity, raw, e := OpenClientPacket(key, p)
			if e != nil || id != 0x0123456789abcdef || f != flag || !bytes.Equal(raw, pt) || (flag != 0 && !bytes.Equal(identity, np)) {
				t.Fatalf("client roundtrip %d/%d: %v", size, flag, e)
			}
			for i := range p {
				bad := bytes.Clone(p)
				bad[i] ^= 1
				if _, _, _, _, e = OpenClientPacket(key, bad); e == nil {
					t.Fatalf("accepted tamper at %d", i)
				}
			}
		}
		p, e := SealServerPacket(key, nonce, pt)
		if e != nil {
			t.Fatal(e)
		}
		for i := range p {
			bad := bytes.Clone(p)
			bad[i] ^= 1
			if _, e = OpenServerPacket(key, bad); e == nil {
				t.Fatalf("accepted server tamper at %d", i)
			}
		}
	}
	for n := 0; n < 36; n++ {
		if _, _, _, _, e := OpenClientPacket(key, make([]byte, n)); e == nil {
			t.Fatal("short client packet")
		}
	}
	if _, e := SealServerPacket(key[:15], nonce, nil); e == nil {
		t.Fatal("short key")
	}
	if _, e := SealServerPacket(key, nonce[:10], nil); e == nil {
		t.Fatal("short nonce")
	}
	if _, e := SealClientPacket(key, nonce, 1, 1, nil, nil); e == nil {
		t.Fatal("short identity")
	}
	p, e := SealClientPacket(key, nonce, 1, 0, nil, []byte{1})
	if e != nil {
		t.Fatal(e)
	}
	p[35] = 1
	aad := append(append(append([]byte{}, nonce...), p[:8]...), byte(1))
	ct, tag, e := cwcSeal(key, nonce, aad, []byte{1})
	if e != nil {
		t.Fatal(e)
	}
	copy(p[19:35], tag)
	p = append(p[:36], ct...)
	if _, _, _, _, e = OpenClientPacket(key, p); e == nil {
		t.Fatal("short authenticated plaintext")
	}
}
func TestCWCConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				p, e := SealServerPacket(make([]byte, 16), make([]byte, 11), []byte("synthetic"))
				if e != nil {
					t.Error(e)
					return
				}
				if _, e = OpenServerPacket(make([]byte, 16), p); e != nil {
					t.Error(e)
				}
			}
		}()
	}
	wg.Wait()
}
func FuzzOpenPackets(f *testing.F) {
	f.Add([]byte{0})
	f.Add(make([]byte, 80))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _, _, _ = OpenClientPacket(make([]byte, 16), b)
		_, _ = OpenServerPacket(make([]byte, 16), b)
	})
}
