// SPDX-License-Identifier: MIT
package worldcore

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"math/big"
	"testing"
)

func TestGF127Invariants(t *testing.T) {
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

func TestSecp224k1CurveInvariants(t *testing.T) {
	if !secp224k1P.ProbablyPrime(40) {
		t.Fatal("secp224k1P is not prime")
	}
	if !secp224k1N.ProbablyPrime(40) {
		t.Fatal("secp224k1N is not prime")
	}
	if !secp224k1IsOnCurve(secp224k1Gx, secp224k1Gy) {
		t.Fatal("generator G is not on secp224k1")
	}
	rx, ry := secp224k1ScalarMult(secp224k1Gx, secp224k1Gy, secp224k1N)
	if rx != nil || ry != nil {
		t.Fatalf("expected [n]G = infinity, got (%v, %v)", rx, ry)
	}
}

func TestTitleRoutingAndNormalization(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"", "", true},
		{"acv", TitleACV, true},
		{"V", TitleACV, true},
		{"BLUS30516", TitleACV, true},
		{"NPWR03050_00", TitleACV, true},
		{"acvd", TitleACVD, true},
		{"vd", TitleACVD, true},
		{"BLUS31194", TitleACVD, true},
		{"NPWR04749_00", TitleACVD, true},
		{"acfa", "", false},
		{"../etc", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeTitle(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("NormalizeTitle(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}

	hostCases := []struct {
		host string
		want string
	}{
		{"vd.overed.link", TitleACVD},
		{"VD.OVERED.LINK:443", TitleACVD},
		{"vd.example.org.", TitleACVD},
		{"v.overed.link", TitleACV},
		{"overed.link", TitleACV},
		{"localhost:36101", TitleACV},
		{"127.0.0.1:36101", TitleACV},
		{"", TitleACV},
	}
	for _, tc := range hostCases {
		if got := TitleFromHost(tc.host); got != tc.want {
			t.Fatalf("TitleFromHost(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestServiceIDHelpersAndTransportRoundtrip(t *testing.T) {
	vdIDs := DefaultACVDServiceIDs()
	if len(vdIDs) != 6 {
		t.Fatalf("expected 6 ACVD service IDs, got %d: %v", len(vdIDs), vdIDs)
	}
	for _, svc := range vdIDs {
		com, ok := ComIDForServiceID(svc)
		if !ok || com != DefaultACVDComID {
			t.Fatalf("ComIDForServiceID(%q) = (%q, %v), want (%q, true)", svc, com, ok, DefaultACVDComID)
		}
	}
	for _, svc := range DefaultACVServiceIDs() {
		com, ok := ComIDForServiceID(svc)
		if !ok || com != DefaultACVComID {
			t.Fatalf("ComIDForServiceID(%q) = (%q, %v), want (%q, true)", svc, com, ok, DefaultACVComID)
		}
	}

	// RSA OAEP + X9.31 roundtrip
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv.Precompute()
	msg := []byte("worldcore-session-key-16B")
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DecryptOAEP(priv, ct)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("DecryptOAEP mismatch: %v", err)
	}
	sig, err := EncryptX931(priv, msg)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := RecoverX931(&priv.PublicKey, sig)
	if err != nil || !bytes.Equal(rec, msg) {
		t.Fatalf("RecoverX931 mismatch: %v", err)
	}

	// CWC + FSDP + ErrorResponse + Proto roundtrip
	key := make([]byte, 16)
	nonce := make([]byte, 11)
	errResp := ErrorResponse(2, 0x23)
	if len(errResp) != 16 || binary.BigEndian.Uint32(errResp[0:4]) != 2 || binary.BigEndian.Uint32(errResp[4:8]) != 0x23 {
		t.Fatalf("unexpected ErrorResponse: %x", errResp)
	}
	type sampleMsg struct {
		A uint32 `pb:"1"`
		B string `pb:"2"`
	}
	enc, err := MarshalProto(sampleMsg{A: 42, B: "verdict"})
	if err != nil {
		t.Fatal(err)
	}
	var dec sampleMsg
	if err := UnmarshalProto(enc, &dec); err != nil || dec.A != 42 || dec.B != "verdict" {
		t.Fatalf("UnmarshalProto mismatch: %+v err=%v", dec, err)
	}
	rawRPC := EncodeRPC(RPC{ID: 1001, Correlation: 7, Body: OKResponse(enc)})
	pkt, err := SealServerPacket(key, nonce, rawRPC)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenServerPacket(key, pkt)
	if err != nil || !bytes.Equal(opened, rawRPC) {
		t.Fatalf("CWC server roundtrip failed: %v", err)
	}
	rpcOut, err := DecodeRPC(opened)
	if err != nil || rpcOut.ID != 1001 || rpcOut.Correlation != 7 {
		t.Fatalf("DecodeRPC mismatch: %+v err=%v", rpcOut, err)
	}
	body, err := ResponseBody(rpcOut.Body)
	if err != nil || !bytes.Equal(body, enc) {
		t.Fatalf("ResponseBody mismatch: %v", err)
	}

	// RPCHandlerFunc adapter
	called := false
	h := RPCHandlerFunc(func(sess SessionView, req RPC) ([]byte, bool) {
		called = true
		if sess.Identity != "RavenVD" || req.ID != 1001 {
			t.Errorf("unexpected view/req: %+v %+v", sess, req)
		}
		return OKResponse(nil), false
	})
	rep, disc := h.HandleRPC(SessionView{SessionID: 9, Identity: "RavenVD"}, RPC{ID: 1001})
	if !called || disc || len(rep) != 16 {
		t.Fatalf("RPCHandlerFunc failed: called=%v disc=%v len=%d", called, disc, len(rep))
	}
}
