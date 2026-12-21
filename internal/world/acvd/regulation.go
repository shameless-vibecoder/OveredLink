// SPDX-License-Identifier: MIT
package acvd

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

// Clean-room implementation of ACVD's two-stage signed regulation download CDN
// (/regulation/contents_101.bin manifest + /regulation/regulation.bnd payload).
//
// OveredLink ships zero copyrighted regulation files. Operators provide their own
// legally-extracted regulation.bnd (raw BND30.00 archive, REGU.DAT 4B-length-prefixed
// BND3, or an already-signed container) at <data-dir>/world-acvd/regulation.bnd.
// This service verifies/parses serversystemparam.bin for the regulation version word
// and signs fresh native downloads on-the-fly with the server's RSA-2048 private key.
const (
	RegulationManifestPath = "/regulation/contents_101.bin"
	RegulationPayloadPath  = "/regulation/regulation.bnd"

	regHeaderBytes      = 0x70 // 112 bytes inside RSA-X9.31 signature block
	regMaxPayloadBytes  = 16 << 20
	regNativeCacheLimit = 256_000
)

var (
	// Retail BLUS31194 client regulation envelope keys (protocol constants required by
	// the retail client's regulation verifier; not used for any other server secret).
	regulationAESKey  = [16]byte{0x73, 0x9c, 0x12, 0xa4, 0xf1, 0xa2, 0x52, 0x66, 0x28, 0x50, 0xeb, 0xb0, 0x2d, 0xdd, 0x34, 0x02}
	regulationHMACKey = [20]byte{0x9b, 0x0e, 0x70, 0x3f, 0x14, 0xbb, 0xda, 0x7f, 0x2b, 0x63, 0xef, 0xb7, 0xb7, 0x1f, 0xa5, 0x19, 0x2b, 0xb7, 0x72, 0x7a}

	ErrRegulation = errors.New("acvd: invalid regulation source or container")
)

// RegulationSnapshot holds the verified raw regulation BND3 payload, version, and
// pre-signed HTTP download artifacts for one source byte revision.
type RegulationSnapshot struct {
	RawBND       []byte
	Version      uint32
	DigestsSHA1  [][20]byte // both exact-extent and padded-stream SHA-1 for RequestCheckRegulationData
	SourceSHA256 [32]byte
	ManifestBin  []byte
	PayloadBin   []byte
}

// BuildRegulationContainer wraps payload in FromSoftware's RSA-X9.31 + AES-128-CBC +
// HMAC-SHA1 container format. Native HTTP downloads use littleEndian=true; legacy
// stored seeds use littleEndian=false (big-endian length).
func BuildRegulationContainer(payload []byte, priv *rsa.PrivateKey, littleEndian bool) ([]byte, error) {
	if priv == nil || priv.N.BitLen() != 2048 {
		return nil, fmt.Errorf("%w: RSA-2048 private key required", ErrRegulation)
	}
	if len(payload) == 0 || len(payload) > regMaxPayloadBytes {
		return nil, fmt.Errorf("%w: payload size %d out of bounds", ErrRegulation, len(payload))
	}
	var iv [16]byte
	if _, err := rand.Read(iv[:]); err != nil {
		return nil, err
	}
	mac := hmac.New(sha1.New, regulationHMACKey[:])
	_, _ = mac.Write(payload)
	digest := mac.Sum(nil)

	var hdr [regHeaderBytes]byte
	if littleEndian {
		binary.LittleEndian.PutUint64(hdr[8:16], uint64(len(payload)))
	} else {
		binary.BigEndian.PutUint64(hdr[8:16], uint64(len(payload)))
	}
	copy(hdr[16:32], iv[:])
	copy(hdr[48:68], digest)

	sig, err := worldcore.EncryptX931(priv, hdr[:])
	if err != nil {
		return nil, fmt.Errorf("%w: x9.31 sign: %v", ErrRegulation, err)
	}

	paddedLen := ((len(payload) + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	padded := make([]byte, paddedLen)
	copy(padded, payload)
	blk, err := aes.NewCipher(regulationAESKey[:])
	if err != nil {
		return nil, err
	}
	ct := make([]byte, paddedLen)
	cipher.NewCBCEncrypter(blk, iv[:]).CryptBlocks(ct, padded)

	out := make([]byte, len(sig)+len(ct))
	copy(out, sig)
	copy(out[len(sig):], ct)
	return out, nil
}

// OpenRegulationContainer authenticates and decrypts a regulation container against
// the trusted RSA-2048 public key.
func OpenRegulationContainer(container []byte, pub *rsa.PublicKey, littleEndian bool) ([]byte, error) {
	if pub == nil || pub.N.BitLen() != 2048 {
		return nil, fmt.Errorf("%w: RSA-2048 public key required", ErrRegulation)
	}
	sigSize := pub.Size()
	if len(container) < sigSize || len(container) > sigSize+regMaxPayloadBytes+aes.BlockSize {
		return nil, fmt.Errorf("%w: container size %d out of bounds", ErrRegulation, len(container))
	}
	hdr, err := worldcore.RecoverX931(pub, container[:sigSize])
	if err != nil || len(hdr) != regHeaderBytes {
		return nil, fmt.Errorf("%w: x9.31 verification failed", ErrRegulation)
	}
	for _, z := range [][]byte{hdr[0:8], hdr[32:48], hdr[68:112]} {
		for _, b := range z {
			if b != 0 {
				return nil, fmt.Errorf("%w: non-zero reserved header bytes", ErrRegulation)
			}
		}
	}
	var size uint64
	if littleEndian {
		size = binary.LittleEndian.Uint64(hdr[8:16])
	} else {
		size = binary.BigEndian.Uint64(hdr[8:16])
	}
	if size == 0 || size > regMaxPayloadBytes {
		return nil, fmt.Errorf("%w: invalid payload length %d", ErrRegulation, size)
	}
	ct := container[sigSize:]
	wantCT := ((int(size) + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	if len(ct) != wantCT {
		return nil, fmt.Errorf("%w: ciphertext length mismatch (%d != %d)", ErrRegulation, len(ct), wantCT)
	}
	blk, err := aes.NewCipher(regulationAESKey[:])
	if err != nil {
		return nil, err
	}
	clear := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, hdr[16:32]).CryptBlocks(clear, ct)
	for _, b := range clear[int(size):] {
		if b != 0 {
			return nil, fmt.Errorf("%w: non-zero AES padding", ErrRegulation)
		}
	}
	payload := clear[:int(size)]
	mac := hmac.New(sha1.New, regulationHMACKey[:])
	_, _ = mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), hdr[48:68]) {
		return nil, fmt.Errorf("%w: HMAC-SHA1 verification failed", ErrRegulation)
	}
	return payload, nil
}

// ParseRegulationBND inspects an ACVD big-endian BND30.00 regulation archive, returning
// the tight archive extent and the extracted serversystemparam.bin version word (offset 0x6C:0x70).
func ParseRegulationBND(bnd []byte) (extent int, version uint32, err error) {
	if len(bnd) < 0x20 || !bytes.Equal(bnd[:8], []byte("BND30.00")) {
		return 0, 0, fmt.Errorf("%w: not a BND30.00 archive", ErrRegulation)
	}
	flags := bnd[0x0C]
	count := int(binary.BigEndian.Uint32(bnd[0x10:0x14]))
	headerEnd := int(binary.BigEndian.Uint32(bnd[0x14:0x18]))
	if count <= 0 || count > 256 || headerEnd < 0x20 || headerEnd > len(bnd) {
		return 0, 0, fmt.Errorf("%w: invalid BND3 header (count=%d hdrEnd=%d)", ErrRegulation, count, headerEnd)
	}

	// BND30.00 regulation archives use flags 0x24 (20B entries: flags, size, offset, nameOff, uncompSize)
	// or flags 0x2C / 0x74 (24B entries: flags, size, offset, id, nameOff, uncompSize).
	entrySize := 20
	hasID := (flags & 0x08) != 0
	if hasID {
		entrySize = 24
	}
	if 0x20+count*entrySize > headerEnd {
		// Fall back between 20B and 24B if flag bit convention differs.
		if entrySize == 20 && 0x20+count*24 <= headerEnd {
			entrySize = 24
			hasID = true
		} else if entrySize == 24 && 0x20+count*20 <= headerEnd {
			entrySize = 20
			hasID = false
		} else {
			return 0, 0, fmt.Errorf("%w: BND3 entry table overflows header", ErrRegulation)
		}
	}

	maxEnd := headerEnd
	var foundSysParam bool
	for i := 0; i < count; i++ {
		off := 0x20 + i*entrySize
		eFlags := binary.BigEndian.Uint32(bnd[off : off+4])
		compSize := int(binary.BigEndian.Uint32(bnd[off+4 : off+8]))
		dataOff := int(binary.BigEndian.Uint32(bnd[off+8 : off+12]))
		var nameOff int
		if hasID {
			nameOff = int(binary.BigEndian.Uint32(bnd[off+16 : off+20]))
		} else {
			nameOff = int(binary.BigEndian.Uint32(bnd[off+12 : off+16]))
		}
		if dataOff < 0 || compSize < 0 || dataOff+compSize > len(bnd) {
			return 0, 0, fmt.Errorf("%w: BND3 entry %d out of bounds", ErrRegulation, i)
		}
		if dataOff+compSize > maxEnd {
			maxEnd = dataOff + compSize
		}
		if nameOff <= 0 || nameOff >= len(bnd) {
			continue
		}
		endIdx := bytes.IndexByte(bnd[nameOff:], 0)
		if endIdx <= 0 {
			continue
		}
		name := strings.ToLower(string(bnd[nameOff : nameOff+endIdx]))
		if strings.HasSuffix(name, "serversystemparam.bin") {
			rawEntry := bnd[dataOff : dataOff+compSize]
			var plain []byte
			if (eFlags&0x01000000) != 0 || (len(rawEntry) >= 2 && rawEntry[0] == 0x78) {
				var zerr error
				plain, zerr = maybeInflateFragment(rawEntry, true)
				if zerr != nil {
					return 0, 0, fmt.Errorf("%w: decompress serversystemparam.bin: %v", ErrRegulation, zerr)
				}
			} else {
				plain = rawEntry
			}
			if len(plain) < 0x70 {
				return 0, 0, fmt.Errorf("%w: serversystemparam.bin shorter than 0x70 bytes (%d)", ErrRegulation, len(plain))
			}
			version = binary.BigEndian.Uint32(plain[0x6C:0x70])
			foundSysParam = true
		}
	}
	if !foundSysParam {
		return 0, 0, fmt.Errorf("%w: BND3 archive missing serversystemparam.bin", ErrRegulation)
	}
	return maxEnd, version, nil
}

// RegulationService owns the operator-configured regulation source and serves
// /regulation/contents_101.bin and /regulation/regulation.bnd over HTTP(S).
type RegulationService struct {
	mu         sync.Mutex
	path       string
	privKey    *rsa.PrivateKey
	publicBase string // e.g. "https://vd.overed.link" or "http://127.0.0.1:36101"
	cachedRaw  []byte
	cachedSnap *RegulationSnapshot
}

func NewRegulationService(sourcePath string, priv *rsa.PrivateKey, publicBaseURL string) *RegulationService {
	return &RegulationService{
		path:       strings.TrimSpace(sourcePath),
		privKey:    priv,
		publicBase: strings.TrimRight(strings.TrimSpace(publicBaseURL), "/"),
	}
}

// Load reads and verifies the regulation source from disk, caching by exact byte
// identity so live operator updates take effect immediately without restarting.
func (rs *RegulationService) Load() (*RegulationSnapshot, error) {
	if rs == nil || rs.path == "" {
		return nil, fmt.Errorf("%w: regulation source path not configured", ErrRegulation)
	}
	info, err := os.Lstat(rs.path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: refusing non-regular or symlink regulation file", ErrRegulation)
	}
	if info.Size() <= 0 || info.Size() > regMaxPayloadBytes+512 {
		return nil, fmt.Errorf("%w: regulation file size %d out of bounds", ErrRegulation, info.Size())
	}
	rawFile, err := os.ReadFile(rs.path)
	if err != nil {
		return nil, err
	}

	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.cachedSnap != nil && bytes.Equal(rs.cachedRaw, rawFile) {
		return rs.cachedSnap, nil
	}

	// Accept three clean-room operator inputs:
	// 1. Raw retail BND30.00 regulation.bnd
	// 2. Retail REGU.DAT (4-byte BE length + BND30.00 + zero padding)
	// 3. Container already signed by this server's private key (BE or LE length)
	var payload []byte
	switch {
	case bytes.HasPrefix(rawFile, []byte("BND30.00")):
		payload = rawFile
	case len(rawFile) > 12 && bytes.Equal(rawFile[4:12], []byte("BND30.00")):
		rlen := int(binary.BigEndian.Uint32(rawFile[0:4]))
		if rlen < 0x20 || 4+rlen > len(rawFile) {
			return nil, fmt.Errorf("%w: invalid REGU.DAT length prefix %d", ErrRegulation, rlen)
		}
		payload = rawFile[4 : 4+rlen]
	default:
		if rs.privKey == nil {
			return nil, fmt.Errorf("%w: unrecognized regulation format", ErrRegulation)
		}
		if p, err := OpenRegulationContainer(rawFile, &rs.privKey.PublicKey, true); err == nil {
			payload = p
		} else if p, err := OpenRegulationContainer(rawFile, &rs.privKey.PublicKey, false); err == nil {
			payload = p
		} else {
			return nil, fmt.Errorf("%w: unsupported regulation file format", ErrRegulation)
		}
	}

	if len(payload) > regNativeCacheLimit {
		return nil, fmt.Errorf("%w: regulation payload (%d) exceeds 256,000-byte native cache limit", ErrRegulation, len(payload))
	}
	extent, version, err := ParseRegulationBND(payload)
	if err != nil {
		return nil, err
	}

	// Compute accepted SHA-1 digests for RequestCheckRegulationData (both trimmed extent and full stream).
	d1 := sha1.Sum(payload[:extent])
	digests := [][20]byte{d1}
	if extent != len(payload) {
		d2 := sha1.Sum(payload)
		if d2 != d1 {
			digests = append(digests, d2)
		}
	}

	snap := &RegulationSnapshot{
		RawBND:       bytes.Clone(payload),
		Version:      version,
		DigestsSHA1:  digests,
		SourceSHA256: sha256.Sum256(rawFile),
	}

	if rs.privKey != nil {
		payloadURL := rs.publicBase + RegulationPayloadPath
		if rs.publicBase == "" {
			payloadURL = "https://vd.overed.link" + RegulationPayloadPath
		}
		mac := hmac.New(sha1.New, regulationHMACKey[:])
		_, _ = mac.Write(payload)
		hmacHex := strings.ToUpper(hex.EncodeToString(mac.Sum(nil)))
		manifestText := fmt.Sprintf(
			"Patch.List.Count=1\nPatch.List.File0.DIGEST=%s\nPatch.List.File0.Dir=\nPatch.List.File0.Name=regulation.bnd\nPatch.List.File0.SizeOrg=%d\nPatch.List.File0.Path=%s\n",
			hmacHex, len(payload), payloadURL,
		)
		manifestBin, err := BuildRegulationContainer([]byte(manifestText), rs.privKey, true)
		if err != nil {
			return nil, err
		}
		payloadBin, err := BuildRegulationContainer(payload, rs.privKey, true)
		if err != nil {
			return nil, err
		}
		snap.ManifestBin = manifestBin
		snap.PayloadBin = payloadBin
	}

	rs.cachedRaw = bytes.Clone(rawFile)
	rs.cachedSnap = snap
	return snap, nil
}

// ServeHTTP serves /regulation/contents_101.bin and /regulation/regulation.bnd.
func (rs *RegulationService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != RegulationManifestPath && r.URL.Path != RegulationPayloadPath {
		http.NotFound(w, r)
		return
	}
	snap, err := rs.Load()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var body []byte
	if r.URL.Path == RegulationManifestPath {
		body = snap.ManifestBin
	} else {
		body = snap.PayloadBin
	}
	if len(body) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}
