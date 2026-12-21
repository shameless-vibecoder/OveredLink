// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

const (
	rpcnHeaderSize       = 15
	rpcnProtoVersion     = 34
	rpcnPktRequest       = 0
	rpcnPktReply         = 1
	rpcnPktServerInfo    = 3
	rpcnCmdLogin         = 0
	rpcnCmdTerminate     = 1
	rpcnCmdCreate        = 2
	rpcnCmdDelete        = 3
	rpcnCmdSendToken     = 4
	rpcnCmdSendReset     = 5
	rpcnCmdResetPass     = 6
	rpcnCmdAddFriend     = 8
	rpcnCmdRemoveFriend  = 9
	rpcnMaxPacketBytes   = 512 * 1024
	rpcnSessionCookie    = "overedv_session"
	rpcnSessionTTL       = 24 * time.Hour
	rpcnMaxWebSessions   = 4096
	rpcnMaxUserSessions  = 4
	rpcnMaxLimitEntries  = 4096
	rpcnMaxInflightDials = 16
)

type rpcnFriendView struct {
	Username string `json:"username"`
	Online   bool   `json:"online"`
	Title    string `json:"title,omitempty"`
	Status   string `json:"status,omitempty"`
}

type rpcnWebSession struct {
	Username     string           `json:"username"`
	OnlineName   string           `json:"online_name"`
	UserID       int64            `json:"user_id"`
	Friends      []rpcnFriendView `json:"friends"`
	ReqSent      []string         `json:"requests_sent"`
	ReqReceived  []string         `json:"requests_received"`
	BlockedCount int              `json:"blocked_count"`
	SealedPass   []byte           `json:"-"`
	CreatedAt    time.Time        `json:"-"`
	ExpiresAt    time.Time        `json:"-"`
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func splitSessionCookie(raw string) (sid string, keyHex string, ok bool) {
	if len(raw) == 64 && isLowerHex64(raw) {
		return raw, "", true
	}
	if len(raw) == 129 && raw[64] == '.' && isLowerHex64(raw[:64]) && isLowerHex64(raw[65:]) {
		return raw[:64], raw[65:], true
	}
	return "", "", false
}

func sealSessionPass(username, password string) ([]byte, string, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, "", err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		wipeBytes(key[:])
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		wipeBytes(key[:])
		return nil, "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		wipeBytes(key[:])
		return nil, "", err
	}
	aad := []byte("rpcn-pass:" + strings.ToLower(username))
	ct := gcm.Seal(nonce, nonce, []byte(password), aad)
	keyHex := hex.EncodeToString(key[:])
	wipeBytes(key[:])
	return ct, keyHex, nil
}

func unsealSessionPass(username string, sealed []byte, keyHex string) (string, bool) {
	if len(sealed) == 0 || !isLowerHex64(keyHex) {
		return "", false
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return "", false
	}
	defer wipeBytes(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", false
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns+gcm.Overhead() {
		return "", false
	}
	aad := []byte("rpcn-pass:" + strings.ToLower(username))
	pt, err := gcm.Open(nil, sealed[:ns], sealed[ns:], aad)
	if err != nil {
		return "", false
	}
	defer wipeBytes(pt)
	return string(pt), true
}

type rpcnAuthBucket struct {
	at    time.Time
	count int
}

type rpcnWebStore struct {
	mu            sync.Mutex
	sessions      map[string]rpcnWebSession
	limits        map[[32]byte]*rpcnAuthBucket
	userLimits    map[string]*rpcnAuthBucket
	loginFails    map[string]*rpcnAuthBucket
	resetCooldown map[string]time.Time
	lastIPSweep   time.Time
	lastUsrSweep  time.Time
	dialSem       chan struct{}
	kdfSem        chan struct{}
}

func newRPCNWebStore() *rpcnWebStore {
	kdfConc := runtime.NumCPU() / 2
	if kdfConc < 1 {
		kdfConc = 1
	}
	if kdfConc > 4 {
		kdfConc = 4
	}
	return &rpcnWebStore{
		sessions:      make(map[string]rpcnWebSession),
		limits:        make(map[[32]byte]*rpcnAuthBucket),
		userLimits:    make(map[string]*rpcnAuthBucket),
		loginFails:    make(map[string]*rpcnAuthBucket),
		resetCooldown: make(map[string]time.Time),
		dialSem:       make(chan struct{}, rpcnMaxInflightDials),
		kdfSem:        make(chan struct{}, kdfConc),
	}
}

const rpcnResetSaveCooldown = 5 * time.Minute

func (st *rpcnWebStore) allowResetSave(username string) bool {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	if prev, ok := st.resetCooldown[u]; ok && now.Sub(prev) < rpcnResetSaveCooldown {
		return false
	}
	if len(st.resetCooldown) >= rpcnMaxLimitEntries {
		for k, v := range st.resetCooldown {
			if now.Sub(v) >= rpcnResetSaveCooldown {
				delete(st.resetCooldown, k)
			}
		}
	}
	return true
}

func (st *rpcnWebStore) markResetSave(username string) {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return
	}
	st.mu.Lock()
	st.resetCooldown[u] = time.Now()
	st.mu.Unlock()
}

// derivePasswordBounded bounds concurrent 200k-iteration PBKDF2-HMAC-SHA3-256
// work so web-portal auth bursts cannot starve UDP relay/World loops.
func (st *rpcnWebStore) derivePasswordBounded(ctx context.Context, password string) (string, bool) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case st.kdfSem <- struct{}{}:
		defer func() { <-st.kdfSem }()
		return deriveRPCNPassword(password), true
	case <-ctx.Done():
		return "", false
	case <-timer.C:
		return "", false
	}
}

// isRPCNPasswordFailure returns true only for authentication-failure error codes
// (excluding 9=needs email token, 6=already signed in, and 24=upstream DB error).
func isRPCNPasswordFailure(code byte) bool {
	return code != 0 && code != 9 && code != 6 && code != 24
}

func (st *rpcnWebStore) allowAuth(key [32]byte) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	b := st.limits[key]
	if b == nil {
		if len(st.limits) >= rpcnMaxLimitEntries {
			var oldestKey [32]byte
			var oldestAt time.Time
			hasOldest := false
			for k, v := range st.limits {
				if now.Sub(v.at) > 2*time.Minute {
					delete(st.limits, k)
					continue
				}
				if !hasOldest || v.at.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.at
					hasOldest = true
				}
			}
			if len(st.limits) >= rpcnMaxLimitEntries && hasOldest {
				delete(st.limits, oldestKey)
			}
		}
		b = &rpcnAuthBucket{at: now}
		st.limits[key] = b
	}
	if now.Sub(b.at) >= time.Minute {
		b.at = now
		b.count = 0
	}
	if b.count >= 12 {
		return false
	}
	b.count++
	return true
}

const (
	rpcnUserMaxFails   = 15
	rpcnUserFailWindow = 5 * time.Minute
)

func (st *rpcnWebStore) allowUser(username string) bool {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return true
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	b := st.userLimits[u]
	if b == nil {
		if len(st.userLimits) >= rpcnMaxLimitEntries {
			var oldestKey string
			var oldestAt time.Time
			hasOldest := false
			for k, v := range st.userLimits {
				if now.Sub(v.at) > 2*time.Minute {
					delete(st.userLimits, k)
					continue
				}
				if !hasOldest || v.at.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.at
					hasOldest = true
				}
			}
			if len(st.userLimits) >= rpcnMaxLimitEntries && hasOldest {
				delete(st.userLimits, oldestKey)
			}
		}
		b = &rpcnAuthBucket{at: now}
		st.userLimits[u] = b
	}
	if now.Sub(b.at) >= time.Minute {
		b.at = now
		b.count = 0
	}
	if b.count >= 10 {
		return false
	}
	b.count++
	return true
}

func (st *rpcnWebStore) isUserLocked(username string) bool {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	b := st.loginFails[u]
	if b == nil {
		return false
	}
	if time.Since(b.at) >= rpcnUserFailWindow {
		delete(st.loginFails, u)
		return false
	}
	return b.count >= rpcnUserMaxFails
}

func (st *rpcnWebStore) recordUserFailure(username string) {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	b := st.loginFails[u]
	if b == nil {
		if len(st.loginFails) >= rpcnMaxLimitEntries {
			var oldestUnlockedKey string
			var oldestUnlockedAt time.Time
			hasUnlocked := false
			for k, v := range st.loginFails {
				if now.Sub(v.at) > rpcnUserFailWindow {
					delete(st.loginFails, k)
					continue
				}
				// Never evict an actively locked callsign under table pressure.
				if v.count < rpcnUserMaxFails && (!hasUnlocked || v.at.Before(oldestUnlockedAt)) {
					oldestUnlockedKey = k
					oldestUnlockedAt = v.at
					hasUnlocked = true
				}
			}
			if len(st.loginFails) >= rpcnMaxLimitEntries {
				if !hasUnlocked {
					return
				}
				delete(st.loginFails, oldestUnlockedKey)
			}
		}
		b = &rpcnAuthBucket{at: now}
		st.loginFails[u] = b
	}
	if now.Sub(b.at) >= rpcnUserFailWindow {
		b.at = now
		b.count = 0
	}
	b.count++
}

func (st *rpcnWebStore) clearUserFailures(username string) {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return
	}
	st.mu.Lock()
	delete(st.loginFails, u)
	st.mu.Unlock()
}

func (st *rpcnWebStore) putSession(sess rpcnWebSession, password string, replaceCookie string) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := hex.EncodeToString(raw[:])
	sealed, keyHex, err := sealSessionPass(sess.Username, password)
	if err != nil {
		return "", err
	}
	sess.SealedPass = sealed
	now := time.Now()
	sess.CreatedAt = now
	sess.ExpiresAt = now.Add(rpcnSessionTTL)

	st.mu.Lock()
	defer st.mu.Unlock()
	if oldSID, _, ok := splitSessionCookie(replaceCookie); ok {
		if prev, exists := st.sessions[oldSID]; exists {
			wipeBytes(prev.SealedPass)
			delete(st.sessions, oldSID)
		}
	}
	// Sweep expired sessions first
	for k, v := range st.sessions {
		if now.After(v.ExpiresAt) {
			wipeBytes(v.SealedPass)
			delete(st.sessions, k)
		}
	}
	// Enforce per-username cap (evict oldest session for this user if exceeded)
	var userKeys []string
	for k, v := range st.sessions {
		if strings.EqualFold(v.Username, sess.Username) {
			userKeys = append(userKeys, k)
		}
	}
	for len(userKeys) >= rpcnMaxUserSessions {
		oldestIdx := 0
		for i := 1; i < len(userKeys); i++ {
			if st.sessions[userKeys[i]].CreatedAt.Before(st.sessions[userKeys[oldestIdx]].CreatedAt) {
				oldestIdx = i
			}
		}
		wipeBytes(st.sessions[userKeys[oldestIdx]].SealedPass)
		delete(st.sessions, userKeys[oldestIdx])
		userKeys = append(userKeys[:oldestIdx], userKeys[oldestIdx+1:]...)
	}
	// Enforce global cap by evicting oldest session (prevents 24h portal lockout DoS)
	for len(st.sessions) >= rpcnMaxWebSessions {
		var oldestKey string
		var oldestAt time.Time
		for k, v := range st.sessions {
			if oldestKey == "" || v.CreatedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.CreatedAt
			}
		}
		if oldestKey == "" {
			break
		}
		wipeBytes(st.sessions[oldestKey].SealedPass)
		delete(st.sessions, oldestKey)
	}
	st.sessions[sid] = sess
	return sid + "." + keyHex, nil
}

func (st *rpcnWebStore) getSession(cookieVal string) (rpcnWebSession, bool) {
	sid, _, ok := splitSessionCookie(cookieVal)
	if !ok {
		return rpcnWebSession{}, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	s, exists := st.sessions[sid]
	if !exists || time.Now().After(s.ExpiresAt) {
		if exists {
			wipeBytes(s.SealedPass)
			delete(st.sessions, sid)
		}
		return rpcnWebSession{}, false
	}
	return s, true
}

func (st *rpcnWebStore) getSessionWithPass(cookieVal string) (sid string, sess rpcnWebSession, pass string, ok bool) {
	sid, keyHex, valid := splitSessionCookie(cookieVal)
	if !valid {
		return "", rpcnWebSession{}, "", false
	}
	st.mu.Lock()
	s, exists := st.sessions[sid]
	if !exists || time.Now().After(s.ExpiresAt) {
		if exists {
			wipeBytes(s.SealedPass)
			delete(st.sessions, sid)
		}
		st.mu.Unlock()
		return "", rpcnWebSession{}, "", false
	}
	sealedCopy := append([]byte(nil), s.SealedPass...)
	st.mu.Unlock()
	defer wipeBytes(sealedCopy)
	p, okPass := unsealSessionPass(s.Username, sealedCopy, keyHex)
	if !okPass {
		return "", rpcnWebSession{}, "", false
	}
	return sid, s, p, true
}

func (st *rpcnWebStore) updateSessionProfile(sid string, updated rpcnWebSession) {
	st.mu.Lock()
	defer st.mu.Unlock()
	cur, ok := st.sessions[sid]
	if !ok || time.Now().After(cur.ExpiresAt) {
		return
	}
	updated.SealedPass = cur.SealedPass
	updated.CreatedAt = cur.CreatedAt
	updated.ExpiresAt = cur.ExpiresAt
	st.sessions[sid] = updated
}

func (st *rpcnWebStore) deleteSession(cookieVal string) {
	sid, _, ok := splitSessionCookie(cookieVal)
	if !ok {
		return
	}
	st.mu.Lock()
	if prev, exists := st.sessions[sid]; exists {
		wipeBytes(prev.SealedPass)
		delete(st.sessions, sid)
	}
	st.mu.Unlock()
}

func (st *rpcnWebStore) deleteUserSessions(username string) {
	if username == "" {
		return
	}
	st.mu.Lock()
	for k, v := range st.sessions {
		if strings.EqualFold(v.Username, username) {
			wipeBytes(v.SealedPass)
			delete(st.sessions, k)
		}
	}
	st.mu.Unlock()
}

func parseTrustedProxies(spec string) []*net.IPNet {
	if strings.TrimSpace(spec) == "" {
		spec = "127.0.0.1/32,::1/128"
	}
	var out []*net.IPNet
	for _, raw := range strings.Split(spec, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(part); err == nil {
			out = append(out, cidr)
			continue
		}
		if ip := net.ParseIP(part); ip != nil {
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
				bits = 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

func (s *Server) isTrustedProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range s.trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func rpcnErrorText(code byte) string {
	switch code {
	case 0:
		return "OK"
	case 1:
		return "Malformed request"
	case 2:
		return "Operation not enabled on this server"
	case 3:
		return "Invalid username, email, or input format"
	case 4:
		return "Please wait before requesting another email (24h cooldown)"
	case 5, 7, 8:
		return "Invalid username or password"
	case 6:
		return "Account is currently signed in elsewhere"
	case 9:
		return "First-time sign-in requires the verification code from your email"
	case 10:
		return "Account creation failed"
	case 11:
		return "Username is already taken"
	case 12:
		return "Email provider is not accepted"
	case 13:
		return "An account with this email already exists"
	case 23:
		return "Account is suspended or unauthorized"
	case 24:
		return "Server database error"
	case 25:
		return "Could not send verification email — try again shortly"
	case 26:
		return "Pilot callsign not found"
	case 27:
		return "Cannot add this pilot (blocked)"
	case 28:
		return "Already friends with this pilot"
	default:
		return "RPCN server rejected the request"
	}
}

func rpcnReadPacket(r io.Reader) (pktType byte, cmd uint16, pktID uint64, payload []byte, err error) {
	var hdr [rpcnHeaderSize]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	pktType = hdr[0]
	cmd = binary.LittleEndian.Uint16(hdr[1:3])
	total := binary.LittleEndian.Uint32(hdr[3:7])
	pktID = binary.LittleEndian.Uint64(hdr[7:15])
	if total < rpcnHeaderSize || total > rpcnMaxPacketBytes {
		return 0, 0, 0, nil, errors.New("invalid rpcn packet length")
	}
	bodyLen := total - rpcnHeaderSize
	if bodyLen > 0 {
		payload = make([]byte, bodyLen)
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, 0, 0, nil, err
		}
	}
	return pktType, cmd, pktID, payload, nil
}

func rpcnWriteRequest(w io.Writer, cmd uint16, pktID uint64, body []byte) error {
	total := uint32(rpcnHeaderSize + len(body))
	buf := make([]byte, total)
	buf[0] = rpcnPktRequest
	binary.LittleEndian.PutUint16(buf[1:3], cmd)
	binary.LittleEndian.PutUint32(buf[3:7], total)
	binary.LittleEndian.PutUint64(buf[7:15], pktID)
	copy(buf[rpcnHeaderSize:], body)
	_, err := w.Write(buf)
	return err
}

func rpcnEncodeCStrings(parts ...string) ([]byte, error) {
	var b bytes.Buffer
	for _, s := range parts {
		if strings.IndexByte(s, 0) >= 0 {
			return nil, errors.New("invalid null byte in input")
		}
		b.WriteString(s)
		b.WriteByte(0)
	}
	return b.Bytes(), nil
}

func isLoopbackPortalURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// rpcnPortalBaseURL returns the loopback HTTP base URL for patched rpcn's
// web-portal coexistence endpoints (POST .../web/{login,friends/add,friends/remove}),
// allowing web sign-in and friend management while actively playing in-game.
func (s *Server) rpcnPortalBaseURL() string {
	if raw := strings.TrimRight(strings.TrimSpace(s.cfg.RPCNPortalURL), "/"); raw != "" {
		if isLoopbackPortalURL(raw) {
			return raw
		}
		return ""
	}
	if raw := strings.TrimSpace(s.cfg.RPCNPeersURL); strings.HasSuffix(raw, "/map_peers") {
		derived := strings.TrimSuffix(raw, "/map_peers") + "/web"
		if isLoopbackPortalURL(derived) {
			return derived
		}
	}
	if raw := strings.TrimSpace(s.cfg.RPCNStatsURL); strings.HasSuffix(raw, "/usage") {
		derived := strings.TrimSuffix(raw, "/usage") + "/web"
		if isLoopbackPortalURL(derived) {
			return derived
		}
	}
	return ""
}

var rpcnPortalHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// rpcnPortalCall invokes a loopback web-portal endpoint on patched rpcn.
// If the RPCN server does not support the endpoint (404/405/empty body from stock rpcn),
// handled is returned false so the caller cleanly falls back to public TCP RPCN.
func (s *Server) rpcnPortalCall(ctx context.Context, suffix string, body []byte) (byte, rpcnWebSession, bool, error) {
	base := s.rpcnPortalBaseURL()
	if base == "" {
		return 0, rpcnWebSession{}, false, nil
	}
	select {
	case s.rpcnWeb.dialSem <- struct{}{}:
		defer func() { <-s.rpcnWeb.dialSem }()
	default:
		return 0, rpcnWebSession{}, true, errors.New("server busy — retry in a moment")
	}

	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, base+suffix, bytes.NewReader(body))
	if err != nil {
		return 0, rpcnWebSession{}, false, nil
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := rpcnPortalHTTPClient.Do(req)
	if err != nil {
		// Fall back to TCP RPCN if the loopback stats port is not reachable or disabled.
		return 0, rpcnWebSession{}, false, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusForbidden {
		return 0, rpcnWebSession{}, false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, rpcnMaxPacketBytes))
	if err != nil {
		return 0, rpcnWebSession{}, true, errors.New("failed reading RPCN portal reply")
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		// Stock upstream rpcn returns HTTP 200 with an empty body for unknown routes / POST.
		return 0, rpcnWebSession{}, false, nil
	}
	var parsed struct {
		Code    *byte           `json:"code"`
		Account *rpcnWebSession `json:"account"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Code == nil {
		return 0, rpcnWebSession{}, false, nil
	}
	if *parsed.Code != 0 {
		return *parsed.Code, rpcnWebSession{}, true, nil
	}
	if parsed.Account == nil {
		return 0, rpcnWebSession{}, true, errors.New("empty RPCN account profile")
	}
	acct := *parsed.Account
	if acct.Friends == nil {
		acct.Friends = []rpcnFriendView{}
	}
	if acct.ReqSent == nil {
		acct.ReqSent = []string{}
	}
	if acct.ReqReceived == nil {
		acct.ReqReceived = []string{}
	}
	if acct.OnlineName == "" {
		acct.OnlineName = acct.Username
	}
	return 0, acct, true, nil
}

func (s *Server) rpcnCall(ctx context.Context, cmd uint16, body []byte) (byte, []byte, error) {
	addr := s.cfg.RPCNAddr
	if addr == "" {
		return 0, nil, errors.New("rpcn portal disabled")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, nil, errors.New("RPCN server misconfigured")
	}
	select {
	case s.rpcnWeb.dialSem <- struct{}{}:
		defer func() { <-s.rpcnWeb.dialSem }()
	default:
		return 0, nil, errors.New("server busy — retry in a moment")
	}

	serverName := s.cfg.RPCNTLSName
	if serverName == "" {
		serverName = host
	}
	callCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	rawDialer := &net.Dialer{Timeout: 5 * time.Second}
	tlsDialer := &tls.Dialer{
		NetDialer: rawDialer,
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         serverName,
			InsecureSkipVerify: s.cfg.RPCNInsecureTLS,
		},
	}
	conn, err := tlsDialer.DialContext(callCtx, "tcp", addr)
	if err != nil {
		return 0, nil, errors.New("could not reach RPCN server")
	}
	defer conn.Close()
	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stopWatch := context.AfterFunc(callCtx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopWatch()

	// Read ServerInfo banner (v34)
	pt, _, _, info, err := rpcnReadPacket(conn)
	if err != nil || pt != rpcnPktServerInfo || len(info) < 4 {
		return 0, nil, errors.New("invalid RPCN ServerInfo")
	}
	if binary.LittleEndian.Uint32(info[:4]) != rpcnProtoVersion {
		return 0, nil, errors.New("unsupported RPCN protocol version")
	}

	if err := rpcnWriteRequest(conn, cmd, 1, body); err != nil {
		return 0, nil, errors.New("failed sending RPCN request")
	}
	for range 8 {
		rt, _, rid, rep, err := rpcnReadPacket(conn)
		if err != nil {
			return 0, nil, errors.New("no reply from RPCN server")
		}
		if rt == rpcnPktReply && rid == 1 {
			if len(rep) < 1 {
				return 0, nil, errors.New("empty RPCN reply")
			}
			if cmd == rpcnCmdLogin && rep[0] == 0 {
				// Cleanly disconnect immediately so the user can launch ACV without LoginAlreadyLoggedIn.
				_ = rpcnWriteRequest(conn, rpcnCmdTerminate, 2, nil)
			}
			return rep[0], rep[1:], nil
		}
	}
	return 0, nil, errors.New("timed out waiting for RPCN reply")
}

// rpcnFriendOp logs into RPCN on a short-lived TLS session, executes AddFriend (8)
// or RemoveFriend (9) for target, cleanly sends Terminate, and refreshes the
// authoritative profile snapshot via a second Login+Terminate.
func (s *Server) rpcnFriendOp(ctx context.Context, username, password string, cmd uint16, target string) (byte, rpcnWebSession, error) {
	addr := s.cfg.RPCNAddr
	if addr == "" {
		return 0, rpcnWebSession{}, errors.New("rpcn portal disabled")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, rpcnWebSession{}, errors.New("RPCN server misconfigured")
	}
	loginBody, err := rpcnEncodeCStrings(username, password, "")
	if err != nil {
		return 0, rpcnWebSession{}, errors.New("invalid credentials")
	}
	targetBody, err := rpcnEncodeCStrings(target)
	if err != nil {
		return 0, rpcnWebSession{}, errors.New("invalid pilot callsign")
	}

	opCode, err := func() (byte, error) {
		select {
		case s.rpcnWeb.dialSem <- struct{}{}:
			defer func() { <-s.rpcnWeb.dialSem }()
		default:
			return 0, errors.New("server busy — retry in a moment")
		}
		serverName := s.cfg.RPCNTLSName
		if serverName == "" {
			serverName = host
		}
		callCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()

		tlsDialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 5 * time.Second},
			Config: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				ServerName:         serverName,
				InsecureSkipVerify: s.cfg.RPCNInsecureTLS,
			},
		}
		conn, err := tlsDialer.DialContext(callCtx, "tcp", addr)
		if err != nil {
			return 0, errors.New("could not reach RPCN server")
		}
		defer conn.Close()
		if dl, ok := callCtx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		stopWatch := context.AfterFunc(callCtx, func() { _ = conn.SetDeadline(time.Now()) })
		defer stopWatch()

		pt, _, _, info, err := rpcnReadPacket(conn)
		if err != nil || pt != rpcnPktServerInfo || len(info) < 4 || binary.LittleEndian.Uint32(info[:4]) != rpcnProtoVersion {
			return 0, errors.New("invalid RPCN ServerInfo")
		}

		waitReply := func(wantID uint64) (byte, []byte, error) {
			for range 32 {
				rt, _, rid, rep, rerr := rpcnReadPacket(conn)
				if rerr != nil {
					return 0, nil, errors.New("no reply from RPCN server")
				}
				if rt == rpcnPktReply && rid == wantID {
					if len(rep) < 1 {
						return 0, nil, errors.New("empty RPCN reply")
					}
					return rep[0], rep[1:], nil
				}
			}
			return 0, nil, errors.New("timed out waiting for RPCN reply")
		}

		if err := rpcnWriteRequest(conn, rpcnCmdLogin, 1, loginBody); err != nil {
			return 0, errors.New("failed sending RPCN login")
		}
		code, _, err := waitReply(1)
		if err != nil {
			return 0, err
		}
		if code != 0 {
			return code, nil
		}
		defer func() {
			_ = rpcnWriteRequest(conn, rpcnCmdTerminate, 3, nil)
		}()

		if err := rpcnWriteRequest(conn, cmd, 2, targetBody); err != nil {
			return 0, errors.New("failed sending friend request")
		}
		code, _, err = waitReply(2)
		if err != nil {
			return 0, err
		}
		return code, nil
	}()
	if err != nil || opCode != 0 {
		return opCode, rpcnWebSession{}, err
	}

	// Refresh authoritative friend & request lists from RPCN (Login + immediate Terminate).
	code2, rep2, err := s.rpcnCall(ctx, rpcnCmdLogin, loginBody)
	if err != nil {
		return 0, rpcnWebSession{}, err
	}
	if code2 != 0 {
		return code2, rpcnWebSession{}, nil
	}
	refreshed, err := parseRPCNLoginProfile(username, rep2)
	if err != nil {
		return 0, rpcnWebSession{}, errors.New("failed reading updated account profile")
	}
	return 0, refreshed, nil
}

type rpcnReader struct {
	b   []byte
	pos int
	err bool
}

func (r *rpcnReader) cstr() string {
	if r.err {
		return ""
	}
	idx := bytes.IndexByte(r.b[r.pos:], 0)
	if idx < 0 {
		r.err = true
		return ""
	}
	s := string(r.b[r.pos : r.pos+idx])
	r.pos += idx + 1
	return s
}
func (r *rpcnReader) u8() byte {
	if r.err || r.pos+1 > len(r.b) {
		r.err = true
		return 0
	}
	v := r.b[r.pos]
	r.pos++
	return v
}
func (r *rpcnReader) u32() uint32 {
	if r.err || r.pos+4 > len(r.b) {
		r.err = true
		return 0
	}
	v := binary.LittleEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v
}
func (r *rpcnReader) i64() int64 {
	if r.err || r.pos+8 > len(r.b) {
		r.err = true
		return 0
	}
	v := int64(binary.LittleEndian.Uint64(r.b[r.pos : r.pos+8]))
	r.pos += 8
	return v
}
func (r *rpcnReader) skip(n int) {
	if r.err || n < 0 || r.pos+n > len(r.b) {
		r.err = true
		return
	}
	r.pos += n
}

func parseRPCNLoginProfile(username string, data []byte) (rpcnWebSession, error) {
	r := &rpcnReader{b: data}
	onlineName := r.cstr()
	_ = r.cstr() // avatar_url
	userID := r.i64()

	nf := r.u32()
	if nf > 256 {
		return rpcnWebSession{}, errors.New("bad friends count")
	}
	friends := make([]rpcnFriendView, 0, nf)
	for range nf {
		fn := r.cstr()
		online := r.u8() != 0
		r.skip(12) // pr_comm_id is fixed 12-byte array in RPCN v34
		title := r.cstr()
		status := r.cstr()
		_ = r.cstr() // pr_comment
		dlen := r.u32()
		if dlen > 65536 {
			r.err = true
			break
		}
		r.skip(int(dlen))
		if fn != "" {
			friends = append(friends, rpcnFriendView{
				Username: fn,
				Online:   online,
				Title:    title,
				Status:   status,
			})
		}
	}

	readNames := func() []string {
		n := r.u32()
		if n > 256 {
			r.err = true
			return nil
		}
		out := make([]string, 0, n)
		for range n {
			s := r.cstr()
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	reqSent := readNames()
	reqRecv := readNames()
	blocked := readNames()
	if r.err {
		return rpcnWebSession{}, errors.New("malformed RPCN login payload")
	}
	if onlineName == "" {
		onlineName = username
	}
	return rpcnWebSession{
		Username:     username,
		OnlineName:   onlineName,
		UserID:       userID,
		Friends:      friends,
		ReqSent:      reqSent,
		ReqReceived:  reqRecv,
		BlockedCount: len(blocked),
	}, nil
}

func validRPCNUsername(s string) bool { return validPilotName(s) }

func validRPCNEmail(s string) bool {
	if len(s) < 5 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	at := strings.IndexByte(s, '@')
	if at <= 0 || at+3 >= len(s) || strings.LastIndexByte(s, '@') != at {
		return false
	}
	dot := strings.IndexByte(s[at+1:], '.')
	return dot > 0 && at+1+dot+1 < len(s)
}

func validRPCNPassword(s string) bool {
	if len(s) < 4 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func validRPCNToken(s string) bool {
	if len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) clientIPForRateLimit(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !s.isTrustedProxy(ip) {
		return ip
	}
	// Walk X-Forwarded-For from RIGHT to LEFT first and take the rightmost untrusted IP,
	// so reverse proxies like default Caddy (which append the true peer IP to X-Forwarded-For
	// without stripping client-supplied X-Real-IP) cannot have their rate limits bypassed.
	var chain []net.IP
	for _, hdr := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(hdr, ",") {
			if p := net.ParseIP(strings.TrimSpace(part)); p != nil {
				chain = append(chain, p)
			}
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if !s.isTrustedProxy(chain[i]) {
			return chain[i]
		}
	}
	// Fall back to X-Real-IP only when X-Forwarded-For is absent (e.g. Nginx configs).
	if len(chain) == 0 {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed
			}
		}
	}
	return ip
}

func sameOriginPostAllowed(r *http.Request) bool {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		return false
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func (s *Server) registerRPCNWebRoutes(mux *http.ServeMux) {
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	isSecure := func(r *http.Request) bool {
		if r.TLS != nil {
			return true
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil && s.isTrustedProxy(net.ParseIP(host)) {
			return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		}
		return false
	}
	decodeBody := func(w http.ResponseWriter, r *http.Request, dst any) bool {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "Method not allowed"})
			return false
		}
		if !sameOriginPostAllowed(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Cross-origin or non-JSON request rejected"})
			return false
		}
		if s.cfg.RPCNAddr == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Web account portal is disabled on this node"})
			return false
		}
		ip := s.clientIPForRateLimit(r)
		if ip == nil || !s.rpcnWeb.allowAuth(s.key(ip)) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many attempts — wait a minute and retry"})
			return false
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid JSON request"})
			return false
		}
		return true
	}

	mux.HandleFunc("/api/rpcn/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false})
			return
		}
		enabled := s.cfg.RPCNAddr != ""
		c, err := r.Cookie(rpcnSessionCookie)
		if err != nil || !enabled {
			writeJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "authenticated": false})
			return
		}
		sess, ok := s.rpcnWeb.getSession(c.Value)
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "authenticated": false})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "authenticated": true, "account": sess})
	})

	mux.HandleFunc("/api/rpcn/register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.Email = strings.TrimSpace(req.Email)
		if !validRPCNUsername(req.Username) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Callsign must be 3–16 chars, start with a letter, and use only letters, digits, _ or -"})
			return
		}
		if !validRPCNEmail(req.Email) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter a valid email address"})
			return
		}
		if len(req.Password) < 6 || !validRPCNPassword(req.Password) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Password must be 6–64 printable ASCII characters"})
			return
		}
		if !s.rpcnWeb.allowUser(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many attempts for this account — wait a minute"})
			return
		}
		derivedPass, ok := s.rpcnWeb.derivePasswordBounded(r.Context(), req.Password)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Authentication service busy — retry in a moment"})
			return
		}
		body, err := rpcnEncodeCStrings(req.Username, derivedPass, req.Username, "https://overed.link/avatar.png", req.Email)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid characters in request"})
			return
		}
		code, _, err := s.rpcnCall(r.Context(), rpcnCmdCreate, body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if code != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"message": "Account created! Check your inbox for your first-time verification code, then sign in.",
		})
	})

	mux.HandleFunc("/api/rpcn/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Token    string `json:"token"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.Token = strings.TrimSpace(req.Token)
		if !validRPCNUsername(req.Username) || !validRPCNPassword(req.Password) || !validRPCNToken(req.Token) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid username, password, or code format"})
			return
		}
		if s.rpcnWeb.isUserLocked(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many failed sign-in attempts — wait a few minutes"})
			return
		}
		attemptLogin := func(wirePass string) (byte, rpcnWebSession, int, string) {
			body, encErr := rpcnEncodeCStrings(req.Username, wirePass, req.Token)
			if encErr != nil {
				return 0, rpcnWebSession{}, http.StatusBadRequest, "Invalid characters in request"
			}
			if pCode, pSess, handled, pErr := s.rpcnPortalCall(r.Context(), "/login", body); handled {
				if pErr != nil {
					return 0, rpcnWebSession{}, http.StatusBadGateway, pErr.Error()
				}
				return pCode, pSess, 0, ""
			}
			c, rep, callErr := s.rpcnCall(r.Context(), rpcnCmdLogin, body)
			if callErr != nil {
				return 0, rpcnWebSession{}, http.StatusBadGateway, callErr.Error()
			}
			if c == 0 {
				parsed, parseErr := parseRPCNLoginProfile(req.Username, rep)
				if parseErr != nil {
					return 0, rpcnWebSession{}, http.StatusBadGateway, "Failed reading account profile"
				}
				return 0, parsed, 0, ""
			}
			return c, rpcnWebSession{}, 0, ""
		}

		derivedPass, ok := s.rpcnWeb.derivePasswordBounded(r.Context(), req.Password)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Authentication service busy — retry in a moment"})
			return
		}
		usedPass := derivedPass
		code, sess, errStatus, errMsg := attemptLogin(usedPass)
		if errStatus == 0 && code == 8 && req.Password != derivedPass {
			// Legacy pre-unification OveredV/web account fallback (raw password).
			usedPass = req.Password
			code, sess, errStatus, errMsg = attemptLogin(usedPass)
		}
		if errStatus != 0 {
			writeJSON(w, errStatus, map[string]any{"ok": false, "error": errMsg})
			return
		}
		if code != 0 {
			if code == 9 {
				// First-time verification code prompt after valid credentials: not a password failure.
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"ok":         false,
					"need_token": true,
					"error":      rpcnErrorText(code),
				})
				return
			}
			if isRPCNPasswordFailure(code) {
				s.rpcnWeb.recordUserFailure(req.Username)
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		s.rpcnWeb.clearUserFailures(req.Username)
		oldTok := ""
		if c, cerr := r.Cookie(rpcnSessionCookie); cerr == nil {
			oldTok = c.Value
		}
		tok, err := s.rpcnWeb.putSession(sess, usedPass, oldTok)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Session error"})
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     rpcnSessionCookie,
			Value:    tok,
			Path:     "/",
			HttpOnly: true,
			Secure:   isSecure(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(rpcnSessionTTL.Seconds()),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "account": sess})
	})

	mux.HandleFunc("/api/rpcn/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false})
			return
		}
		if !sameOriginPostAllowed(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Cross-origin or non-JSON request rejected"})
			return
		}
		if c, err := r.Cookie(rpcnSessionCookie); err == nil {
			s.rpcnWeb.deleteSession(c.Value)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     rpcnSessionCookie,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   isSecure(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/rpcn/resend-token", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		if !validRPCNUsername(req.Username) || !validRPCNPassword(req.Password) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter your username and password"})
			return
		}
		if s.rpcnWeb.isUserLocked(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many failed attempts — wait a few minutes"})
			return
		}
		if !s.rpcnWeb.allowUser(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many attempts — wait a minute"})
			return
		}
		derivedPass, ok := s.rpcnWeb.derivePasswordBounded(r.Context(), req.Password)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Authentication service busy — retry in a moment"})
			return
		}
		body, err := rpcnEncodeCStrings(req.Username, derivedPass)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid characters in request"})
			return
		}
		code, _, err := s.rpcnCall(r.Context(), rpcnCmdSendToken, body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if (code == 8 || code == 5) && req.Password != derivedPass {
			if rawBody, encErr := rpcnEncodeCStrings(req.Username, req.Password); encErr == nil {
				if c2, _, err2 := s.rpcnCall(r.Context(), rpcnCmdSendToken, rawBody); err2 == nil {
					code = c2
				}
			}
		}
		if code != 0 {
			if isRPCNPasswordFailure(code) {
				s.rpcnWeb.recordUserFailure(req.Username)
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		s.rpcnWeb.clearUserFailures(req.Username)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Verification code resent to your account email."})
	})

	mux.HandleFunc("/api/rpcn/send-reset", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.Email = strings.TrimSpace(req.Email)
		if !validRPCNUsername(req.Username) || !validRPCNEmail(req.Email) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter your username and account email"})
			return
		}
		if !s.rpcnWeb.allowUser(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many attempts — wait a minute"})
			return
		}
		body, err := rpcnEncodeCStrings(req.Username, req.Email)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid characters in request"})
			return
		}
		code, _, err := s.rpcnCall(r.Context(), rpcnCmdSendReset, body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		// Rate-limit/email-delivery failures stay visible; suppress account/email existence oracle.
		if code == 4 || code == 25 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"message": "If an account matches that username and email, a reset code has been sent.",
		})
	})

	mux.HandleFunc("/api/rpcn/reset-password", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username    string `json:"username"`
			Token       string `json:"token"`
			NewPassword string `json:"new_password"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.Token = strings.TrimSpace(req.Token)
		if !validRPCNUsername(req.Username) || req.Token == "" || !validRPCNToken(req.Token) || len(req.NewPassword) < 6 || !validRPCNPassword(req.NewPassword) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter callsign, emailed reset code, and new password (6–64 chars)"})
			return
		}
		if !s.rpcnWeb.allowUser(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many attempts — wait a minute"})
			return
		}
		derivedNew, ok := s.rpcnWeb.derivePasswordBounded(r.Context(), req.NewPassword)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Authentication service busy — retry in a moment"})
			return
		}
		body, err := rpcnEncodeCStrings(req.Username, req.Token, derivedNew)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid characters in request"})
			return
		}
		code, _, err := s.rpcnCall(r.Context(), rpcnCmdResetPass, body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if code != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		// Revoke all active web sessions for this user after password reset.
		s.rpcnWeb.deleteUserSessions(req.Username)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Password updated! You can now sign in with your new password."})
	})

	mux.HandleFunc("/api/rpcn/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		c, err := r.Cookie(rpcnSessionCookie)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Sign in first to delete your account"})
			return
		}
		sess, ok := s.rpcnWeb.getSession(c.Value)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Session expired — sign in again"})
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		if !strings.EqualFold(req.Username, sess.Username) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Username does not match signed-in account"})
			return
		}
		if !validRPCNUsername(req.Username) || !validRPCNPassword(req.Password) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter your password to confirm deletion"})
			return
		}
		if !s.rpcnWeb.allowUser(sess.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many attempts — wait a minute"})
			return
		}
		derivedPass, ok := s.rpcnWeb.derivePasswordBounded(r.Context(), req.Password)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Authentication service busy — retry in a moment"})
			return
		}
		body, err := rpcnEncodeCStrings(sess.Username, derivedPass)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid characters in request"})
			return
		}
		code, _, err := s.rpcnCall(r.Context(), rpcnCmdDelete, body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if (code == 8 || code == 5) && req.Password != derivedPass {
			if rawBody, encErr := rpcnEncodeCStrings(sess.Username, req.Password); encErr == nil {
				if c2, _, err2 := s.rpcnCall(r.Context(), rpcnCmdDelete, rawBody); err2 == nil {
					code = c2
				}
			}
		}
		if code != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		s.rpcnWeb.deleteUserSessions(sess.Username)
		http.SetCookie(w, &http.Cookie{
			Name:     rpcnSessionCookie,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   isSecure(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Account permanently deleted."})
	})

	handleFriendMutation := func(w http.ResponseWriter, r *http.Request, cmd uint16) {
		var req struct {
			Username string `json:"username"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		c, err := r.Cookie(rpcnSessionCookie)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Sign in first to manage friends"})
			return
		}
		sid, sess, pass, ok := s.rpcnWeb.getSessionWithPass(c.Value)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Session expired — sign in again to manage friends"})
			return
		}
		target := strings.TrimSpace(req.Username)
		if !validRPCNUsername(target) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter a valid callsign (3–16 chars [A-Za-z0-9_-])"})
			return
		}
		if strings.EqualFold(target, sess.Username) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "You cannot add or remove yourself"})
			return
		}
		if !s.rpcnWeb.allowUser(sess.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many requests — wait a minute"})
			return
		}
		var (
			code    byte
			updated rpcnWebSession
		)
		portalSuffix := "/friends/add"
		if cmd == rpcnCmdRemoveFriend {
			portalSuffix = "/friends/remove"
		}
		portalBody, encErr := rpcnEncodeCStrings(sess.Username, pass, target)
		if encErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid characters in request"})
			return
		}
		if pCode, pSess, handled, pErr := s.rpcnPortalCall(r.Context(), portalSuffix, portalBody); handled {
			if pErr != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": pErr.Error()})
				return
			}
			code = pCode
			updated = pSess
		} else {
			code, updated, err = s.rpcnFriendOp(r.Context(), sess.Username, pass, cmd, target)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		if code != 0 {
			if code == 6 {
				writeJSON(w, http.StatusConflict, map[string]any{
					"ok":    false,
					"error": "Close ACV / RPCS3 before editing friends on the web portal, or manage friends in-game.",
				})
				return
			}
			if code == 5 || code == 7 || code == 8 {
				s.rpcnWeb.deleteSession(c.Value)
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"ok":    false,
					"error": "Credentials changed — please sign in again.",
				})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		s.rpcnWeb.updateSessionProfile(sid, updated)
		msg := "Updated friends list."
		if cmd == rpcnCmdAddFriend {
			becameFriend := false
			for _, f := range updated.Friends {
				if strings.EqualFold(f.Username, target) {
					becameFriend = true
					break
				}
			}
			if becameFriend {
				msg = "You are now friends with " + target + "."
			} else {
				msg = "Friend request sent to " + target + "."
			}
		} else {
			msg = "Removed " + target + "."
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg, "account": updated})
	}

	mux.HandleFunc("/api/rpcn/friends/add", func(w http.ResponseWriter, r *http.Request) {
		handleFriendMutation(w, r, rpcnCmdAddFriend)
	})

	mux.HandleFunc("/api/rpcn/friends/remove", func(w http.ResponseWriter, r *http.Request) {
		handleFriendMutation(w, r, rpcnCmdRemoveFriend)
	})

	mux.HandleFunc("/api/rpcn/world/reset-save", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username        string `json:"username"`
			Password        string `json:"password"`
			ConfirmUsername string `json:"confirm_username"`
			Title           string `json:"title"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		rawTitle := strings.TrimSpace(req.Title)
		if rawTitle == "" && r.URL != nil {
			rawTitle = r.URL.Query().Get("title")
		}
		worldTitle, validTitle := worldcore.NormalizeTitle(rawTitle)
		if !validTitle {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unsupported world title"})
			return
		}
		if worldTitle == "" {
			worldTitle = worldcore.TitleFromHost(r.Host)
		}
		hooks, hasHooks := s.cfg.Worlds[worldTitle]
		if !hasHooks || hooks.ResetPlayerFn == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": fmt.Sprintf("World Mode (%s) is not enabled on this server", worldTitle)})
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.ConfirmUsername = strings.TrimSpace(req.ConfirmUsername)
		if !validRPCNUsername(req.Username) || !validRPCNPassword(req.Password) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter your valid callsign and password"})
			return
		}
		if !strings.EqualFold(req.Username, req.ConfirmUsername) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Confirmation callsign does not match account"})
			return
		}
		if s.rpcnWeb.isUserLocked(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many failed attempts — wait a few minutes"})
			return
		}
		if !s.rpcnWeb.allowUser(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "Too many requests — wait a minute"})
			return
		}
		attemptAuth := func(wirePass string) (byte, rpcnWebSession, int, string) {
			body, encErr := rpcnEncodeCStrings(req.Username, wirePass, "")
			if encErr != nil {
				return 0, rpcnWebSession{}, http.StatusBadRequest, "Invalid characters in request"
			}
			if pCode, pSess, handled, pErr := s.rpcnPortalCall(r.Context(), "/login", body); handled {
				if pErr != nil {
					return 0, rpcnWebSession{}, http.StatusBadGateway, pErr.Error()
				}
				return pCode, pSess, 0, ""
			}
			c, rep, callErr := s.rpcnCall(r.Context(), rpcnCmdLogin, body)
			if callErr != nil {
				return 0, rpcnWebSession{}, http.StatusBadGateway, callErr.Error()
			}
			if c == 0 {
				parsed, parseErr := parseRPCNLoginProfile(req.Username, rep)
				if parseErr != nil {
					return 0, rpcnWebSession{}, http.StatusBadGateway, "Failed verifying account"
				}
				return 0, parsed, 0, ""
			}
			return c, rpcnWebSession{}, 0, ""
		}
		if !s.rpcnWeb.allowResetSave(req.Username) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "World save reset cooldown active — wait 5 minutes between resets"})
			return
		}
		derivedPass, ok := s.rpcnWeb.derivePasswordBounded(r.Context(), req.Password)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Authentication service busy — retry in a moment"})
			return
		}
		code, sess, errStatus, errMsg := attemptAuth(derivedPass)
		if errStatus == 0 && code == 8 && req.Password != derivedPass {
			code, sess, errStatus, errMsg = attemptAuth(req.Password)
		}
		if errStatus != 0 {
			writeJSON(w, errStatus, map[string]any{"ok": false, "error": errMsg})
			return
		}
		if code != 0 {
			if isRPCNPasswordFailure(code) {
				s.rpcnWeb.recordUserFailure(req.Username)
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": rpcnErrorText(code)})
			return
		}
		s.rpcnWeb.clearUserFailures(req.Username)
		target := sess.Username
		if target == "" {
			target = req.Username
		}
		res, err := hooks.ResetPlayerFn(target)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.rpcnWeb.markResetSave(target)
		s.rpcnWeb.markResetSave(req.Username)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"title":   worldTitle,
			"result":  res,
			"message": "Server World Mode record cleared. Launch the game with your chosen local save to upload it cleanly.",
		})
	})
}
