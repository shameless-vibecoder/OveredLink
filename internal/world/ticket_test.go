// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func buildTLV(typ uint16, val []byte) []byte {
	out := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(out[0:], typ)
	binary.BigEndian.PutUint16(out[2:], uint16(len(val)))
	copy(out[4:], val)
	return out
}

// buildRPCNTicketBody constructs the exact 0x3000 section emitted by RipleyTom/rpcn ticket.rs.
func buildRPCNTicketBody(userID uint64, npid, serviceID string, issued, expire time.Time, cookie []byte) []byte {
	serial := make([]byte, 0x14)
	copy(serial, "42")
	var issuer [4]byte
	binary.BigEndian.PutUint32(issuer[:], 0x100)
	var iss, exp, uid [8]byte
	binary.BigEndian.PutUint64(iss[:], uint64(issued.UTC().UnixMilli()))
	binary.BigEndian.PutUint64(exp[:], uint64(expire.UTC().UnixMilli()))
	binary.BigEndian.PutUint64(uid[:], userID)

	oid := make([]byte, 0x20)
	copy(oid, npid)
	svc := make([]byte, 0x18)
	copy(svc, serviceID)
	var status [4]byte

	var inner []byte
	inner = append(inner, buildTLV(8, serial)...)
	inner = append(inner, buildTLV(1, issuer[:])...)
	inner = append(inner, buildTLV(7, iss[:])...)
	inner = append(inner, buildTLV(7, exp[:])...)
	inner = append(inner, buildTLV(2, uid[:])...)
	inner = append(inner, buildTLV(4, oid)...)
	inner = append(inner, buildTLV(8, []byte{'b', 'r', 0, 0})...)
	inner = append(inner, buildTLV(4, []byte{'u', 'n', 0, 0})...)
	inner = append(inner, buildTLV(8, svc)...)
	inner = append(inner, buildTLV(1, status[:])...)
	if len(cookie) > 0 {
		inner = append(inner, buildTLV(8, cookie)...)
	}
	inner = append(inner, buildTLV(0, nil)...)
	inner = append(inner, buildTLV(0, nil)...)
	return buildTLV(0x3000, inner)
}

func wrapRPCNTicket(rawBodySection, marker, sigDER []byte) []byte {
	var footerInner []byte
	footerInner = append(footerInner, buildTLV(8, marker)...)
	footerInner = append(footerInner, buildTLV(8, sigDER)...)
	footer := buildTLV(0x3002, footerInner)

	var out []byte
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:], 0x21010000)
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(rawBodySection)+len(footer)))
	out = append(out, hdr[:]...)
	out = append(out, rawBodySection...)
	out = append(out, footer...)
	return out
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

func TestRPCNTicketVerifierP256AndRejections(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	tpub, err := ParseTicketPublicKey(pubPEM)
	if err != nil {
		t.Fatalf("ParseTicketPublicKey(P-256): %v", err)
	}
	if tpub.CurveName() != "P-256" {
		t.Fatalf("curve=%q want P-256", tpub.CurveName())
	}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	verifier, err := NewRPCNTicketVerifier(tpub, TicketVerifierOptions{
		ExpectedServiceID: DefaultACVServiceID,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	sessionKey := []byte("0123456789ABCDEF")
	cookie := append(append([]byte(nil), sessionKey...), make([]byte, 17)...)
	sign := func(body []byte) []byte {
		h := sha256.Sum256(body)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}

	// 1. Valid signed ticket with matching sessionKey cookie succeeds.
	body := buildRPCNTicketBody(7, "Raven_01", DefaultACVServiceID, now.Add(-time.Minute), now.Add(14*time.Minute), cookie)
	ticket := wrapRPCNTicket(body, []byte("RPCN"), sign(body))
	if id, ok := verifier(ticket, sessionKey); !ok || id != "Raven_01" {
		t.Fatalf("valid ticket rejected: id=%q ok=%v", id, ok)
	}

	// 2. Tampered body byte fails signature verification.
	tampered := bytes.Clone(ticket)
	tampered[len(tampered)-len(sign(body))-20] ^= 0x01
	if _, ok := verifier(tampered, sessionKey); ok {
		t.Fatal("tampered ticket accepted")
	}

	// 3. Replayed ticket against a different Gate sessionKey fails cookie binding.
	otherKey := []byte("FEDCBA9876543210")
	if _, ok := verifier(ticket, otherKey); ok {
		t.Fatal("replayed ticket with mismatched sessionKey accepted")
	}

	// 4. Unsigned RPCN footer ([0,0,0,0]) rejected.
	unsigned := wrapRPCNTicket(body, []byte{0, 0, 0, 0}, make([]byte, 56))
	if _, ok := verifier(unsigned, sessionKey); ok {
		t.Fatal("unsigned ticket accepted")
	}

	// 5. Expired ticket rejected.
	expBody := buildRPCNTicketBody(7, "Raven_01", DefaultACVServiceID, now.Add(-20*time.Minute), now.Add(-2*time.Minute), cookie)
	if _, ok := verifier(wrapRPCNTicket(expBody, []byte("RPCN"), sign(expBody)), sessionKey); ok {
		t.Fatal("expired ticket accepted")
	}

	// 6. Future-dated ticket beyond skew rejected.
	futBody := buildRPCNTicketBody(7, "Raven_01", DefaultACVServiceID, now.Add(10*time.Minute), now.Add(25*time.Minute), cookie)
	if _, ok := verifier(wrapRPCNTicket(futBody, []byte("RPCN"), sign(futBody)), sessionKey); ok {
		t.Fatal("future-dated ticket accepted")
	}

	// 7. Wrong service ID rejected.
	wrongSvc := buildRPCNTicketBody(7, "Raven_01", "UP0000-WRONG0000_00", now.Add(-time.Minute), now.Add(14*time.Minute), cookie)
	if _, ok := verifier(wrapRPCNTicket(wrongSvc, []byte("RPCN"), sign(wrongSvc)), sessionKey); ok {
		t.Fatal("wrong service_id ticket accepted")
	}

	// 8. Missing cookie rejected.
	noCookie := buildRPCNTicketBody(7, "Raven_01", DefaultACVServiceID, now.Add(-time.Minute), now.Add(14*time.Minute), nil)
	if _, ok := verifier(wrapRPCNTicket(noCookie, []byte("RPCN"), sign(noCookie)), sessionKey); ok {
		t.Fatal("ticket without session cookie accepted")
	}

	// 9. Refuses private key PEM.
	privDER, _ := x509.MarshalECPrivateKey(priv)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})
	if _, err := ParseTicketPublicKey(privPEM); err == nil {
		t.Fatal("ParseTicketPublicKey accepted private key PEM")
	}
}

func TestRPCNTicketVerifierSecp224k1OpenSSLDifferential(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl CLI not available")
	}
	dir := t.TempDir()
	privPath := filepath.Join(dir, "ticket_private.pem")
	pubPath := filepath.Join(dir, "ticket_public.pem")
	bodyPath := filepath.Join(dir, "body.bin")
	sig224Path := filepath.Join(dir, "sig224.der")
	sig256Path := filepath.Join(dir, "sig256.der")

	if out, err := exec.Command("openssl", "ecparam", "-name", "secp224k1", "-genkey", "-noout", "-out", privPath).CombinedOutput(); err != nil {
		t.Fatalf("openssl genkey secp224k1: %v (%s)", err, out)
	}
	if out, err := exec.Command("openssl", "pkey", "-in", privPath, "-pubout", "-out", pubPath).CombinedOutput(); err != nil {
		t.Fatalf("openssl pubout: %v (%s)", err, out)
	}

	tpub, err := LoadTicketPublicKeyFile(pubPath)
	if err != nil {
		t.Fatalf("LoadTicketPublicKeyFile(secp224k1): %v", err)
	}
	if tpub.CurveName() != "secp224k1" {
		t.Fatalf("curve=%q want secp224k1", tpub.CurveName())
	}

	now := time.Now().UTC()
	sessionKey := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	cookie := append(append([]byte(nil), sessionKey...), make([]byte, 17)...)
	body := buildRPCNTicketBody(99, "NineBall", DefaultACVServiceID, now.Add(-time.Minute), now.Add(14*time.Minute), cookie)
	if err := os.WriteFile(bodyPath, body, 0600); err != nil {
		t.Fatal(err)
	}

	// Sign with SHA224 (exact default RipleyTom/rpcn VPS config) and SHA256 (tests order-bit truncation).
	for _, tc := range []struct {
		digest  string
		sigFile string
	}{
		{"sha224", sig224Path},
		{"sha256", sig256Path},
	} {
		if out, err := exec.Command("openssl", "dgst", "-"+tc.digest, "-sign", privPath, "-out", tc.sigFile, bodyPath).CombinedOutput(); err != nil {
			t.Fatalf("openssl dgst -%s: %v (%s)", tc.digest, err, out)
		}
		sigDER, err := os.ReadFile(tc.sigFile)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := NewRPCNTicketVerifier(tpub, TicketVerifierOptions{
			Digest:            tc.digest,
			ExpectedServiceID: DefaultACVServiceID,
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewRPCNTicketVerifier(%s): %v", tc.digest, err)
		}
		ticket := wrapRPCNTicket(body, []byte("RPCN"), sigDER)
		if id, ok := verifier(ticket, sessionKey); !ok || id != "NineBall" {
			t.Fatalf("secp224k1+%s valid OpenSSL signature rejected: id=%q ok=%v", tc.digest, id, ok)
		}
		// Flip 1 bit in signature and verify rejection.
		badSig := bytes.Clone(sigDER)
		badSig[len(badSig)-1] ^= 0x01
		if _, ok := verifier(wrapRPCNTicket(body, []byte("RPCN"), badSig), sessionKey); ok {
			t.Fatalf("secp224k1+%s tampered signature accepted", tc.digest)
		}
	}
}

func TestGateHandshakeCryptographicTicketVerifier(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	tpub, err := ParseTicketPublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewRPCNTicketVerifier(tpub, TicketVerifierOptions{
		ExpectedServiceID: DefaultACVServiceID,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		GateAddr:                  "127.0.0.1:0",
		GameAddr:                  "127.0.0.1:0",
		AdvertiseIPv4:             "127.0.0.1",
		PrivateKey:                rsaKey,
		TicketVerifierWithSession: verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	runGate := func(signWith *ecdsa.PrivateKey, useRealKey bool) bool {
		c, err := net.Dial("tcp4", srv.GateAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))

		// cmd 2: GetServiceStatus
		req2, _ := (GetServiceStatus{F1: 1}).MarshalBinary()
		ct2, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &rsaKey.PublicKey, req2, nil)
		if err := WriteGateRecord(c, GateRecord{AssemblyID: 1, Command: 2, Correlation: 1, Body: ct2}); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadGateRecord(c); err != nil {
			t.Fatal(err)
		}

		// cmd 1: key exchange
		var chal [16]byte
		copy(chal[8:], []byte("CLIENT01"))
		ct1, _ := rsa.EncryptOAEP(sha1.New(), rand.Reader, &rsaKey.PublicKey, chal[:], nil)
		if err := WriteGateRecord(c, GateRecord{AssemblyID: 2, Command: 1, Correlation: 2, Body: ct1}); err != nil {
			t.Fatal(err)
		}
		rep1, err := ReadGateRecord(c)
		if err != nil {
			t.Fatal(err)
		}
		sessKey, err := RecoverX931(&rsaKey.PublicKey, rep1.Body[16:])
		if err != nil || len(sessKey) != 16 {
			t.Fatalf("RecoverX931 cmd 1: len=%d err=%v", len(sessKey), err)
		}

		// cmd 3: send signed RPCN ticket bound to sessKey
		cookieKey := sessKey
		if !useRealKey {
			cookieKey = bytes.Repeat([]byte{0x55}, 16)
		}
		cookie := append(append([]byte(nil), cookieKey...), make([]byte, 17)...)
		now := time.Now().UTC()
		body := buildRPCNTicketBody(1, "VerifiedAce", DefaultACVServiceID, now.Add(-time.Minute), now.Add(14*time.Minute), cookie)
		h := sha256.Sum256(body)
		sig, _ := ecdsa.SignASN1(rand.Reader, signWith, h[:])
		ticket := wrapRPCNTicket(body, []byte("RPCN"), sig)

		if err := WriteGateRecord(c, GateRecord{AssemblyID: 3, Command: 3, Correlation: 3, Body: ticket}); err != nil {
			return false
		}
		rep3, err := ReadGateRecord(c)
		return err == nil && len(rep3.Body) == 16+48
	}

	// Valid key + matching sessionKey cookie -> handoff succeeds.
	if !runGate(ecPriv, true) {
		t.Fatal("Gate rejected valid signed ticket")
	}
	// Wrong sessionKey cookie (replay attack) -> rejected.
	if runGate(ecPriv, false) {
		t.Fatal("Gate accepted replayed ticket with wrong session key")
	}
	// Forged key -> rejected.
	forged, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if runGate(forged, true) {
		t.Fatal("Gate accepted ticket signed by untrusted key")
	}
}

func TestRPCNTicketVerifierMultiTitleAndComIDMapping(t *testing.T) {
	// Verify ComIDForServiceID maps all ACV + ACVD service IDs and rejects unknown titles.
	for _, tc := range []struct {
		svc  string
		want string
		ok   bool
	}{
		{"UP0700-BLUS30516_00", DefaultACVComID, true},
		{"EP0700-BLES01440_00", DefaultACVComID, true},
		{"JP0506-BLJS10150_00", DefaultACVComID, true},
		{"UP0700-BLUS31194_00", DefaultACVDComID, true},
		{"EP0700-BLES01898_00", DefaultACVDComID, true},
		{"JP0506-BLJM61014_00", DefaultACVDComID, true},
		{"UP0700-NPUB31245_00", DefaultACVDComID, true},
		{"UP0700-BLUS99999_00", "", false},
		{"", "", false},
	} {
		got, ok := ComIDForServiceID(tc.svc)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ComIDForServiceID(%q) = (%q, %v), want (%q, %v)", tc.svc, got, ok, tc.want, tc.ok)
		}
	}

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	tpub, err := ParseTicketPublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	nonce := append([]byte(OVRLTicketCookiePrefix), bytes.Repeat([]byte{0x42}, 11)...)
	signTicket := func(npid, svc string, cookie []byte) []byte {
		body := buildRPCNTicketBody(1, npid, svc, now.Add(-time.Minute), now.Add(14*time.Minute), cookie)
		h := sha256.Sum256(body)
		sig, err := ecdsa.SignASN1(rand.Reader, ecPriv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return wrapRPCNTicket(body, []byte("RPCN"), sig)
	}

	// Shared OVRL verifier accepts both ACV and ACVD service IDs and returns the signed service ID.
	ovrlVer, err := NewRPCNTicketVerifierWithService(tpub, TicketVerifierOptions{
		AllowedServiceIDs:   DefaultOVRLServiceIDs(),
		RequireCookiePrefix: []byte(OVRLTicketCookiePrefix),
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if id, svc, ok := ovrlVer(signTicket("Raven", DefaultACVServiceID, nonce), nonce); !ok || id != "Raven" || svc != DefaultACVServiceID {
		t.Fatalf("ACV OVRL ticket rejected: id=%q svc=%q ok=%v", id, svc, ok)
	}
	if id, svc, ok := ovrlVer(signTicket("Reaper", DefaultACVDServiceID, nonce), nonce); !ok || id != "Reaper" || svc != DefaultACVDServiceID {
		t.Fatalf("ACVD OVRL ticket rejected: id=%q svc=%q ok=%v", id, svc, ok)
	}
	if _, _, ok := ovrlVer(signTicket("Intruder", "UP0001-BLUS00001_00", nonce), nonce); ok {
		t.Fatal("OVRL verifier accepted unlisted service ID")
	}

	// ACV World Gate verifier MUST reject validly signed ACVD tickets (no cross-title auth).
	gateKey := bytes.Repeat([]byte{0x11}, 16)
	gateVer, err := NewRPCNTicketVerifier(tpub, TicketVerifierOptions{
		ExpectedServiceID:  DefaultACVServiceID,
		RejectCookiePrefix: []byte(OVRLTicketCookiePrefix),
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := gateVer(signTicket("Reaper", DefaultACVDServiceID, gateKey), gateKey); ok {
		t.Fatal("ACV World Gate verifier accepted an ACVD ticket")
	}
	if id, ok := gateVer(signTicket("Raven", DefaultACVServiceID, gateKey), gateKey); !ok || id != "Raven" {
		t.Fatalf("ACV World Gate verifier rejected valid ACV ticket: id=%q ok=%v", id, ok)
	}
}
