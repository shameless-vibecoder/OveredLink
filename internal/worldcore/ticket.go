// SPDX-License-Identifier: MIT
package worldcore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"strings"
	"time"
)

const (
	DefaultACVComID        = "NPWR03050_00"
	DefaultACVDComID       = "NPWR04749_00"
	DefaultACVServiceID    = "UP0700-BLUS30516_00"
	DefaultACVDServiceID   = "UP0700-BLUS31194_00"
	OVRLTicketCookiePrefix = "OVRL1"
	MaxGateTicketSize      = 4096
	maxTicketPubKeyBytes   = 8192
	maxTicketLifetime      = 24 * time.Hour
	ticketIssuedSkewLimit  = 5 * time.Minute
	ticketExpireSkewLimit  = 30 * time.Second
)

// CleanIdentity normalizes a NUL-terminated PSN/RPCN Online ID (1..16 ASCII [A-Za-z0-9_-]).
func CleanIdentity(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	if len(b) == 0 || len(b) > 16 {
		return ""
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return ""
		}
	}
	return string(b)
}

// DefaultACVServiceIDs returns the Armored Core V regional disc service IDs.
func DefaultACVServiceIDs() []string {
	return []string{
		"UP0700-BLUS30516_00",
		"EP0700-BLES01440_00",
		"JP0506-BLJS10150_00",
	}
}

// DefaultACVDServiceIDs returns all Armored Core: Verdict Day disc and PSN digital service IDs.
func DefaultACVDServiceIDs() []string {
	return []string{
		"UP0700-BLUS31194_00",
		"EP0700-BLES01898_00",
		"JP0506-BLJM61014_00",
		"UP0700-NPUB31245_00",
		"EP0700-NPEB01440_00",
		"JP0506-NPJB00370_00",
	}
}

// DefaultOVRLServiceIDs returns all Armored Core V + Verdict Day service IDs
// permitted to authenticate with the shared OVRL v1 UDP relay.
func DefaultOVRLServiceIDs() []string {
	out := make([]string, 0, 9)
	out = append(out, DefaultACVServiceIDs()...)
	out = append(out, DefaultACVDServiceIDs()...)
	return out
}

// ComIDForServiceID maps a verified PSN/RPCN service ID to its canonical 12-byte NP communication ID.
func ComIDForServiceID(serviceID string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(serviceID)) {
	case "UP0700-BLUS30516_00", "EP0700-BLES01440_00", "JP0506-BLJS10150_00":
		return DefaultACVComID, true
	case "UP0700-BLUS31194_00", "EP0700-BLES01898_00", "JP0506-BLJM61014_00",
		"UP0700-NPUB31245_00", "EP0700-NPEB01440_00", "JP0506-NPJB00370_00":
		return DefaultACVDComID, true
	default:
		return "", false
	}
}

// TicketVerifierOptions configures cryptographic verification of RPCN-signed PS3 tickets.
type TicketVerifierOptions struct {
	Digest                    string
	ExpectedServiceID         string
	AllowedServiceIDs         []string
	DisableSessionCookieCheck bool
	RequireCookiePrefix       []byte
	RejectCookiePrefix        []byte
	MaxIssuedAge              time.Duration
	Now                       func() time.Time
}

// TicketPublicKey wraps a validated ECDSA public key on NIST curves or secp224k1.
type TicketPublicKey struct {
	std     *ecdsa.PublicKey
	k224X   *big.Int
	k224Y   *big.Int
	bitSize int
	curve   string
}

var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSecp224k1   = asn1.ObjectIdentifier{1, 3, 132, 0, 32}

	secp224k1P  = mustBigHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFE56D")
	secp224k1B  = big.NewInt(5)
	secp224k1N  = mustBigHex("010000000000000000000000000001DCE8D2EC6184CAF0A971769FB1F7")
	secp224k1Gx = mustBigHex("A1455B334DF099DF30FC28A169A467E9E47075A90F7E650EB6B7A45C")
	secp224k1Gy = mustBigHex("7E089FED7FBA344282CAFBD6F7E319F7C0B0BD59E2CA4BDB556D61A5")
	bigTwo      = big.NewInt(2)
	bigThree    = big.NewInt(3)
)

func mustBigHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid curve constant: " + s)
	}
	return v
}

func LoadTicketPublicKeyFile(path string) (*TicketPublicKey, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("refusing symlinked ticket public key")
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxTicketPubKeyBytes {
		return nil, errors.New("invalid ticket public key file size")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseTicketPublicKey(raw)
}

func ParseTicketPublicKey(pemBytes []byte) (*TicketPublicKey, error) {
	if len(pemBytes) == 0 || len(pemBytes) > maxTicketPubKeyBytes {
		return nil, errors.New("invalid ticket public key length")
	}
	if bytes.Contains(pemBytes, []byte("PRIVATE KEY")) {
		return nil, errors.New("refusing private key where public key is required")
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected single PEM PUBLIC KEY block")
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec == nil || ec.Curve == nil || ec.X == nil || ec.Y == nil {
			return nil, errors.New("ticket public key must be ECDSA")
		}
		if !ec.Curve.IsOnCurve(ec.X, ec.Y) {
			return nil, errors.New("ECDSA public key point not on curve")
		}
		return &TicketPublicKey{
			std:     ec,
			bitSize: ec.Curve.Params().BitSize,
			curve:   ec.Curve.Params().Name,
		}, nil
	}
	var spki struct {
		Algo struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.ObjectIdentifier
		}
		PublicKey asn1.BitString
	}
	rem, err := asn1.Unmarshal(block.Bytes, &spki)
	if err != nil || len(rem) != 0 {
		return nil, errors.New("unsupported or malformed ECDSA public key")
	}
	if !spki.Algo.Algorithm.Equal(oidECPublicKey) || !spki.Algo.Parameters.Equal(oidSecp224k1) {
		return nil, errors.New("unsupported ECDSA curve OID")
	}
	if spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8 {
		return nil, errors.New("invalid ECDSA public key bitstring")
	}
	x, y, err := decodeSecp224k1Point(spki.PublicKey.Bytes)
	if err != nil {
		return nil, err
	}
	return &TicketPublicKey{
		k224X:   x,
		k224Y:   y,
		bitSize: 224,
		curve:   "secp224k1",
	}, nil
}

func (k *TicketPublicKey) CurveName() string {
	if k == nil {
		return ""
	}
	return k.curve
}

func secp224k1IsOnCurve(x, y *big.Int) bool {
	if x == nil || y == nil || x.Sign() < 0 || y.Sign() < 0 || x.Cmp(secp224k1P) >= 0 || y.Cmp(secp224k1P) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, secp224k1P)
	x3 := new(big.Int).Mul(x, x)
	x3.Mod(x3, secp224k1P)
	x3.Mul(x3, x)
	x3.Add(x3, secp224k1B)
	x3.Mod(x3, secp224k1P)
	return y2.Cmp(x3) == 0
}

func decodeSecp224k1Point(raw []byte) (*big.Int, *big.Int, error) {
	switch len(raw) {
	case 57:
		if raw[0] != 0x04 {
			return nil, nil, errors.New("invalid uncompressed secp224k1 prefix")
		}
		x := new(big.Int).SetBytes(raw[1:29])
		y := new(big.Int).SetBytes(raw[29:57])
		if !secp224k1IsOnCurve(x, y) {
			return nil, nil, errors.New("secp224k1 point not on curve")
		}
		return x, y, nil
	case 29:
		if raw[0] != 0x02 && raw[0] != 0x03 {
			return nil, nil, errors.New("invalid compressed secp224k1 prefix")
		}
		x := new(big.Int).SetBytes(raw[1:29])
		if x.Cmp(secp224k1P) >= 0 {
			return nil, nil, errors.New("secp224k1 x out of range")
		}
		rhs := new(big.Int).Mul(x, x)
		rhs.Mod(rhs, secp224k1P)
		rhs.Mul(rhs, x)
		rhs.Add(rhs, secp224k1B)
		rhs.Mod(rhs, secp224k1P)
		y := new(big.Int).ModSqrt(rhs, secp224k1P)
		if y == nil {
			return nil, nil, errors.New("secp224k1 compressed point has no square root")
		}
		wantOdd := raw[0] == 0x03
		if (y.Bit(0) == 1) != wantOdd {
			y.Sub(secp224k1P, y)
		}
		if !secp224k1IsOnCurve(x, y) {
			return nil, nil, errors.New("secp224k1 point validation failed")
		}
		return x, y, nil
	default:
		return nil, nil, errors.New("invalid secp224k1 public key point length")
	}
}

func secp224k1Double(x1, y1 *big.Int) (*big.Int, *big.Int) {
	if x1 == nil || y1 == nil || y1.Sign() == 0 {
		return nil, nil
	}
	num := new(big.Int).Mul(x1, x1)
	num.Mod(num, secp224k1P)
	num.Mul(num, bigThree)
	num.Mod(num, secp224k1P)

	den := new(big.Int).Mul(bigTwo, y1)
	den.Mod(den, secp224k1P)
	inv := new(big.Int).ModInverse(den, secp224k1P)
	if inv == nil {
		return nil, nil
	}
	lam := new(big.Int).Mul(num, inv)
	lam.Mod(lam, secp224k1P)

	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, x1)
	x3.Sub(x3, x1)
	x3.Mod(x3, secp224k1P)

	y3 := new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, y1)
	y3.Mod(y3, secp224k1P)
	return x3, y3
}

func secp224k1Add(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	if x1 == nil || y1 == nil {
		if x2 == nil || y2 == nil {
			return nil, nil
		}
		return new(big.Int).Set(x2), new(big.Int).Set(y2)
	}
	if x2 == nil || y2 == nil {
		return new(big.Int).Set(x1), new(big.Int).Set(y1)
	}
	if x1.Cmp(x2) == 0 {
		if y1.Cmp(y2) == 0 {
			return secp224k1Double(x1, y1)
		}
		return nil, nil
	}
	num := new(big.Int).Sub(y2, y1)
	num.Mod(num, secp224k1P)
	den := new(big.Int).Sub(x2, x1)
	den.Mod(den, secp224k1P)
	inv := new(big.Int).ModInverse(den, secp224k1P)
	if inv == nil {
		return nil, nil
	}
	lam := new(big.Int).Mul(num, inv)
	lam.Mod(lam, secp224k1P)

	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, x1)
	x3.Sub(x3, x2)
	x3.Mod(x3, secp224k1P)

	y3 := new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, y1)
	y3.Mod(y3, secp224k1P)
	return x3, y3
}

func secp224k1ScalarMult(px, py, k *big.Int) (*big.Int, *big.Int) {
	if px == nil || py == nil || k == nil || k.Sign() <= 0 {
		return nil, nil
	}
	var rx, ry *big.Int
	qx, qy := new(big.Int).Set(px), new(big.Int).Set(py)
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			rx, ry = secp224k1Add(rx, ry, qx, qy)
		}
		qx, qy = secp224k1Double(qx, qy)
	}
	return rx, ry
}

func verifySecp224k1ASN1(qx, qy *big.Int, digest, sigDER []byte) bool {
	if !secp224k1IsOnCurve(qx, qy) || len(sigDER) == 0 || len(sigDER) > 256 {
		return false
	}
	var sig struct {
		R, S *big.Int
	}
	rest, err := asn1.Unmarshal(sigDER, &sig)
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil {
		return false
	}
	canon, err := asn1.Marshal(sig)
	if err != nil || !bytes.Equal(canon, sigDER) {
		return false
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.Cmp(secp224k1N) >= 0 || sig.S.Cmp(secp224k1N) >= 0 {
		return false
	}
	orderBits := secp224k1N.BitLen()
	e := new(big.Int).SetBytes(digest)
	if excess := len(digest)*8 - orderBits; excess > 0 {
		e.Rsh(e, uint(excess))
	}
	w := new(big.Int).ModInverse(sig.S, secp224k1N)
	if w == nil {
		return false
	}
	u1 := new(big.Int).Mul(e, w)
	u1.Mod(u1, secp224k1N)
	u2 := new(big.Int).Mul(sig.R, w)
	u2.Mod(u2, secp224k1N)

	x1, y1 := secp224k1ScalarMult(secp224k1Gx, secp224k1Gy, u1)
	x2, y2 := secp224k1ScalarMult(qx, qy, u2)
	rx, ry := secp224k1Add(x1, y1, x2, y2)
	if rx == nil || ry == nil {
		return false
	}
	rx.Mod(rx, secp224k1N)
	return rx.Cmp(sig.R) == 0
}

func (k *TicketPublicKey) VerifyASN1(digest, sigDER []byte) bool {
	if k == nil {
		return false
	}
	if k.std != nil {
		return ecdsa.VerifyASN1(k.std, digest, sigDER)
	}
	return verifySecp224k1ASN1(k.k224X, k.k224Y, digest, sigDER)
}

func resolveTicketHash(digestName string, keyBits int) (crypto.Hash, error) {
	name := strings.ToLower(strings.TrimSpace(digestName))
	if name == "" {
		if keyBits <= 224 {
			return crypto.SHA224, nil
		}
		return crypto.SHA256, nil
	}
	switch name {
	case "sha224", "sha-224":
		return crypto.SHA224, nil
	case "sha256", "sha-256":
		return crypto.SHA256, nil
	case "sha384", "sha-384":
		return crypto.SHA384, nil
	case "sha512", "sha-512":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported ticket digest %q (supported: sha224, sha256, sha384, sha512)", digestName)
	}
}

func computeTicketDigest(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA224:
		d := sha256.Sum224(data)
		return d[:]
	case crypto.SHA256:
		d := sha256.Sum256(data)
		return d[:]
	case crypto.SHA384:
		d := sha512.Sum384(data)
		return d[:]
	case crypto.SHA512:
		d := sha512.Sum512(data)
		return d[:]
	default:
		return nil
	}
}

func cleanCStringASCII(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return ""
		}
	}
	return string(b)
}

func NewRPCNTicketVerifier(pub *TicketPublicKey, opts TicketVerifierOptions) (func(ticket, sessionKey []byte) (string, bool), error) {
	fn, err := NewRPCNTicketVerifierWithService(pub, opts)
	if err != nil {
		return nil, err
	}
	return func(ticket, sessionKey []byte) (string, bool) {
		onlineID, _, ok := fn(ticket, sessionKey)
		return onlineID, ok
	}, nil
}

func NewRPCNTicketVerifierWithService(pub *TicketPublicKey, opts TicketVerifierOptions) (func(ticket, sessionKey []byte) (onlineID, serviceID string, ok bool), error) {
	if pub == nil {
		return nil, errors.New("ticket public key required")
	}
	hashAlg, err := resolveTicketHash(opts.Digest, pub.bitSize)
	if err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	allowedSvcs := make(map[string]struct{})
	for _, raw := range opts.AllowedServiceIDs {
		if s := strings.TrimSpace(raw); s != "" {
			allowedSvcs[s] = struct{}{}
		}
	}
	if len(allowedSvcs) == 0 {
		if s := strings.TrimSpace(opts.ExpectedServiceID); s != "" {
			allowedSvcs[s] = struct{}{}
		}
	}
	requireCookie := !opts.DisableSessionCookieCheck
	requirePrefix := bytes.Clone(opts.RequireCookiePrefix)
	rejectPrefix := bytes.Clone(opts.RejectCookiePrefix)
	maxIssuedAge := opts.MaxIssuedAge

	return func(ticket, sessionKey []byte) (string, string, bool) {
		if len(ticket) < 12 || len(ticket) > MaxGateTicketSize {
			return "", "", false
		}
		verNibble := ticket[0] >> 4
		if verNibble != 2 && verNibble != 3 {
			return "", "", false
		}
		if uint64(binary.BigEndian.Uint32(ticket[4:8])) != uint64(len(ticket)-8) {
			return "", "", false
		}

		var rawBodySection []byte
		var bodyPayload []byte
		var footerPayload []byte
		pos := 8
		for pos < len(ticket) {
			if len(ticket)-pos < 4 {
				return "", "", false
			}
			typ := binary.BigEndian.Uint16(ticket[pos:])
			n := int(binary.BigEndian.Uint16(ticket[pos+2:]))
			if n > len(ticket)-(pos+4) {
				return "", "", false
			}
			secRaw := ticket[pos : pos+4+n]
			secVal := ticket[pos+4 : pos+4+n]
			pos += 4 + n
			switch typ {
			case 0x3000:
				if rawBodySection != nil {
					return "", "", false
				}
				rawBodySection = secRaw
				bodyPayload = secVal
			case 0x3002:
				if footerPayload != nil {
					return "", "", false
				}
				footerPayload = secVal
			default:
				return "", "", false
			}
		}
		if rawBodySection == nil || footerPayload == nil {
			return "", "", false
		}

		var sigMarker, sigDER []byte
		fpos := 0
		fidx := 0
		for fpos < len(footerPayload) {
			if len(footerPayload)-fpos < 4 {
				return "", "", false
			}
			t := binary.BigEndian.Uint16(footerPayload[fpos:])
			l := int(binary.BigEndian.Uint16(footerPayload[fpos+2:]))
			fpos += 4
			if l > len(footerPayload)-fpos {
				return "", "", false
			}
			val := footerPayload[fpos : fpos+l]
			fpos += l
			if t != 8 {
				return "", "", false
			}
			switch fidx {
			case 0:
				sigMarker = val
			case 1:
				sigDER = val
			default:
				return "", "", false
			}
			fidx++
		}
		if fidx != 2 || !bytes.Equal(sigMarker, []byte("RPCN")) || len(sigDER) == 0 {
			return "", "", false
		}

		var issuedMs, expireMs uint64
		var haveIssued, haveExpire bool
		var onlineID string
		var serviceID string
		var cookie []byte
		bpos := 0
		for idx := 0; bpos < len(bodyPayload); idx++ {
			if len(bodyPayload)-bpos < 4 {
				return "", "", false
			}
			t := binary.BigEndian.Uint16(bodyPayload[bpos:])
			l := int(binary.BigEndian.Uint16(bodyPayload[bpos+2:]))
			bpos += 4
			if l > len(bodyPayload)-bpos {
				return "", "", false
			}
			val := bodyPayload[bpos : bpos+l]
			bpos += l
			switch idx {
			case 2:
				if t != 7 || l != 8 {
					return "", "", false
				}
				issuedMs = binary.BigEndian.Uint64(val)
				haveIssued = true
			case 3:
				if t != 7 || l != 8 {
					return "", "", false
				}
				expireMs = binary.BigEndian.Uint64(val)
				haveExpire = true
			case 5:
				if t != 4 {
					return "", "", false
				}
				onlineID = CleanIdentity(val)
			case 8:
				if t != 8 {
					return "", "", false
				}
				serviceID = cleanCStringASCII(val)
			case 10:
				if t == 8 {
					cookie = val
				}
			}
		}

		if onlineID == "" || !haveIssued || !haveExpire {
			return "", "", false
		}
		if issuedMs > math.MaxInt64 || expireMs > math.MaxInt64 || expireMs <= issuedMs {
			return "", "", false
		}
		if expireMs-issuedMs > uint64(maxTicketLifetime/time.Millisecond) {
			return "", "", false
		}
		now := nowFn().UTC()
		issuedAt := time.UnixMilli(int64(issuedMs)).UTC()
		expireAt := time.UnixMilli(int64(expireMs)).UTC()
		if issuedAt.After(now.Add(ticketIssuedSkewLimit)) || now.After(expireAt.Add(ticketExpireSkewLimit)) {
			return "", "", false
		}
		if maxIssuedAge > 0 && now.Sub(issuedAt) > maxIssuedAge {
			return "", "", false
		}
		if len(allowedSvcs) > 0 {
			if _, ok := allowedSvcs[serviceID]; !ok {
				return "", "", false
			}
		}
		if len(requirePrefix) > 0 {
			if len(cookie) < len(requirePrefix) || subtle.ConstantTimeCompare(cookie[:len(requirePrefix)], requirePrefix) != 1 {
				return "", "", false
			}
		}
		if len(rejectPrefix) > 0 {
			if len(cookie) >= len(rejectPrefix) && subtle.ConstantTimeCompare(cookie[:len(rejectPrefix)], rejectPrefix) == 1 {
				return "", "", false
			}
		}
		if requireCookie {
			if len(sessionKey) != 16 || len(cookie) < 16 || subtle.ConstantTimeCompare(cookie[:16], sessionKey) != 1 {
				return "", "", false
			}
		}

		digest := computeTicketDigest(hashAlg, rawBodySection)
		if len(digest) == 0 || !pub.VerifyASN1(digest, sigDER) {
			return "", "", false
		}
		return onlineID, serviceID, true
	}, nil
}
