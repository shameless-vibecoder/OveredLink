// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeRPCNServer struct {
	ln         net.Listener
	mu         sync.Mutex
	seenCmds   []uint16
	terminated bool
	friends    []string
	reqSent    []string
	reqRecv    []string
	forceBusy  bool
}

func startFakeRPCN(t *testing.T) *fakeRPCNServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &fakeRPCNServer{
		ln:      ln,
		friends: []string{"ChiefACV", "Rosary"},
		reqSent: []string{"Fran"},
		reqRecv: []string{"RD_Pilot"},
	}
	go srv.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func writeFakePacket(conn net.Conn, pktType byte, cmd uint16, pktID uint64, payload []byte) error {
	total := uint32(rpcnHeaderSize + len(payload))
	buf := make([]byte, total)
	buf[0] = pktType
	binary.LittleEndian.PutUint16(buf[1:3], cmd)
	binary.LittleEndian.PutUint32(buf[3:7], total)
	binary.LittleEndian.PutUint64(buf[7:15], pktID)
	copy(buf[rpcnHeaderSize:], payload)
	_, err := conn.Write(buf)
	return err
}

func (f *fakeRPCNServer) buildLoginPayloadLocked() []byte {
	var b bytes.Buffer
	writeCStr := func(s string) {
		b.WriteString(s)
		b.WriteByte(0)
	}
	writeU32 := func(v uint32) {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], v)
		b.Write(tmp[:])
	}
	writeI64 := func(v int64) {
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], uint64(v))
		b.Write(tmp[:])
	}

	b.WriteByte(0) // error = NO_ERROR
	writeCStr("RavenOne")
	writeCStr("https://overed.link/avatar.png")
	writeI64(42)

	writeU32(uint32(len(f.friends)))
	for _, fn := range f.friends {
		writeCStr(fn)
		if fn == "ChiefACV" {
			b.WriteByte(1)
			b.Write([]byte("NPWR02551_00")) // fixed 12 bytes
			writeCStr("ARMORED CORE V")
			writeCStr("Free Battle")
			writeCStr("Ready")
			writeU32(4)
			b.Write([]byte{1, 2, 3, 4})
		} else {
			b.WriteByte(0)
			b.Write(make([]byte, 12))
			writeCStr("")
			writeCStr("")
			writeCStr("")
			writeU32(0)
		}
	}

	writeU32(uint32(len(f.reqSent)))
	for _, s := range f.reqSent {
		writeCStr(s)
	}
	writeU32(uint32(len(f.reqRecv)))
	for _, r := range f.reqRecv {
		writeCStr(r)
	}
	writeU32(1)
	writeCStr("Spammer")

	return b.Bytes()
}

var (
	testWrongPassDerived = deriveRPCNPassword("wrongpass")
	testNeedCodeDerived  = deriveRPCNPassword("needcode")
)

func (f *fakeRPCNServer) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var ver [4]byte
			binary.LittleEndian.PutUint32(ver[:], rpcnProtoVersion)
			if err := writeFakePacket(c, rpcnPktServerInfo, 0, 0, ver[:]); err != nil {
				return
			}
			for {
				pt, cmd, id, payload, err := rpcnReadPacket(c)
				if err != nil || pt != rpcnPktRequest {
					return
				}
				f.mu.Lock()
				f.seenCmds = append(f.seenCmds, cmd)
				if cmd == rpcnCmdTerminate {
					f.terminated = true
				}
				f.mu.Unlock()

				switch cmd {
				case rpcnCmdTerminate:
					return
				case rpcnCmdCreate, rpcnCmdSendToken, rpcnCmdSendReset, rpcnCmdResetPass, rpcnCmdDelete:
					if len(payload) < 4 {
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{1})
					} else {
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
					}
				case rpcnCmdLogin:
					f.mu.Lock()
					busy := f.forceBusy
					var lp []byte
					if !busy {
						lp = f.buildLoginPayloadLocked()
					}
					f.mu.Unlock()
					if busy {
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{6})
					} else if bytes.Contains(payload, []byte("wrongpass")) || bytes.Contains(payload, []byte(testWrongPassDerived)) {
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{8})
					} else if bytes.Contains(payload, []byte("needcode")) || bytes.Contains(payload, []byte(testNeedCodeDerived)) {
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{9})
					} else {
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, lp)
					}
				case rpcnCmdAddFriend:
					target := string(bytes.TrimRight(payload, "\x00"))
					f.mu.Lock()
					code := byte(0)
					if target == "GhostPilot" {
						code = 26
					} else {
						already := false
						for _, x := range f.friends {
							if x == target {
								already = true
							}
						}
						if already {
							code = 28
						} else {
							accepted := false
							for i, r := range f.reqRecv {
								if r == target {
									f.reqRecv = append(f.reqRecv[:i], f.reqRecv[i+1:]...)
									f.friends = append(f.friends, target)
									accepted = true
									break
								}
							}
							if !accepted {
								f.reqSent = append(f.reqSent, target)
							}
						}
					}
					f.mu.Unlock()
					_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{code})
				case rpcnCmdRemoveFriend:
					target := string(bytes.TrimRight(payload, "\x00"))
					f.mu.Lock()
					rmFrom := func(sl []string) []string {
						out := sl[:0]
						for _, x := range sl {
							if x != target {
								out = append(out, x)
							}
						}
						return out
					}
					f.friends = rmFrom(f.friends)
					f.reqSent = rmFrom(f.reqSent)
					f.reqRecv = rmFrom(f.reqRecv)
					f.mu.Unlock()
					_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
				default:
					_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{2})
				}
			}
		}(conn)
	}
}

func TestRPCNWebPortalFlowAndSecurity(t *testing.T) {
	fake := startFakeRPCN(t)
	cfg := DefaultConfig()
	cfg.RPCNAddr = fake.ln.Addr().String()
	cfg.RPCNInsecureTLS = true
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	doReq := func(method, path string, body any, cookie *http.Cookie, xff string) *httptest.ResponseRecorder {
		var rdr bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&rdr).Encode(body)
		}
		req := httptest.NewRequest(method, path, &rdr)
		req.Host = "overed.link"
		req.RemoteAddr = "127.0.0.1:45678"
		req.Header.Set("X-Forwarded-Proto", "https")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", "https://overed.link")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 0. CSRF defenses: cross-origin Origin or text/plain Content-Type must be 403
	{
		req := httptest.NewRequest(http.MethodPost, "/api/rpcn/login", bytes.NewBufferString(`{"username":"RavenOne","password":"secret-password"}`))
		req.Host = "overed.link"
		req.RemoteAddr = "127.0.0.1:45678"
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on text/plain CSRF POST, got %d", rec.Code)
		}
	}
	{
		req := httptest.NewRequest(http.MethodPost, "/api/rpcn/logout", bytes.NewBufferString(`{}`))
		req.Host = "overed.link"
		req.RemoteAddr = "127.0.0.1:45678"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on cross-origin Origin POST, got %d", rec.Code)
		}
	}

	// 1. Unauthenticated /api/rpcn/me + strict CSP check
	rec := doReq("GET", "/api/rpcn/me", nil, nil, "203.0.113.10")
	if rec.Code != http.StatusOK {
		t.Fatalf("me status = %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !bytes.Contains([]byte(csp), []byte("script-src 'self'")) {
		t.Fatalf("expected strict script-src 'self' CSP, got %q", csp)
	}

	// 2. Register
	rec = doReq("POST", "/api/rpcn/register", map[string]string{
		"username": "RavenOne",
		"email":    "raven@example.com",
		"password": "secret-password",
	}, nil, "203.0.113.10")
	if rec.Code != http.StatusOK {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. First-login missing verification code -> 401 with need_token=true
	rec = doReq("POST", "/api/rpcn/login", map[string]string{
		"username": "RavenOne",
		"password": "needcode",
	}, nil, "203.0.113.10")
	if rec.Code != http.StatusUnauthorized || !bytes.Contains(rec.Body.Bytes(), []byte(`"need_token":true`)) {
		t.Fatalf("expected 401 need_token=true, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Good login -> 200 + HttpOnly Secure SameSite=Strict cookie + full profile parsing
	rec = doReq("POST", "/api/rpcn/login", map[string]string{
		"username": "RavenOne",
		"password": "secret-password",
		"token":    "ABC123",
	}, nil, "203.0.113.10")
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == rpcnSessionCookie {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("bad session cookie: %#v", sessCookie)
	}

	rec = doReq("GET", "/api/rpcn/me", nil, sessCookie, "203.0.113.10")
	var authMe struct {
		Authenticated bool           `json:"authenticated"`
		Account       rpcnWebSession `json:"account"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &authMe); err != nil {
		t.Fatal(err)
	}
	if !authMe.Authenticated || authMe.Account.UserID != 42 || len(authMe.Account.Friends) != 2 {
		t.Fatalf("bad parsed account: %#v", authMe)
	}
	if authMe.Account.Friends[0].Username != "ChiefACV" || !authMe.Account.Friends[0].Online || authMe.Account.Friends[1].Username != "Rosary" {
		t.Fatalf("bad friends: %#v", authMe.Account.Friends)
	}

	time.Sleep(20 * time.Millisecond)
	fake.mu.Lock()
	term := fake.terminated
	fake.mu.Unlock()
	if !term {
		t.Fatal("expected web login to send RPCN_CMD_TERMINATE immediately after login")
	}

	// 4b. Friend management via split-secret cookie (accept incoming, add new, remove, error cases)
	if len(sessCookie.Value) != 129 || sessCookie.Value[64] != '.' {
		t.Fatalf("expected split-secret cookie <64hex>.<64hex>, got len=%d", len(sessCookie.Value))
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("secret-password")) {
		t.Fatal("password leaked into /api/rpcn/me JSON!")
	}
	// Self-add rejected
	rec = doReq("POST", "/api/rpcn/friends/add", map[string]string{"username": "RavenOne"}, sessCookie, "203.0.113.10")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on self-add, got %d", rec.Code)
	}
	// Corrupted wrap key fails closed with 401
	badCookie := *sessCookie
	badCookie.Value = sessCookie.Value[:65] + "0000000000000000000000000000000000000000000000000000000000000000"
	rec = doReq("POST", "/api/rpcn/friends/add", map[string]string{"username": "RD_Pilot"}, &badCookie, "203.0.113.10")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on corrupted wrap key, got %d", rec.Code)
	}
	// Accept incoming request RD_Pilot -> moves into Friends!
	rec = doReq("POST", "/api/rpcn/friends/add", map[string]string{"username": "RD_Pilot"}, sessCookie, "203.0.113.10")
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("now friends with RD_Pilot")) {
		t.Fatalf("accept friend failed: %d %s", rec.Code, rec.Body.String())
	}
	// Send new outgoing request to ZodiacNo1
	rec = doReq("POST", "/api/rpcn/friends/add", map[string]string{"username": "ZodiacNo1"}, sessCookie, "203.0.113.10")
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("Friend request sent to ZodiacNo1")) {
		t.Fatalf("add friend failed: %d %s", rec.Code, rec.Body.String())
	}
	// Unknown pilot returns 400 with clean message
	rec = doReq("POST", "/api/rpcn/friends/add", map[string]string{"username": "GhostPilot"}, sessCookie, "203.0.113.10")
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte("not found")) {
		t.Fatalf("ghost pilot expected 400 not found: %d %s", rec.Code, rec.Body.String())
	}
	// Remove friend Rosary -> removed cleanly
	rec = doReq("POST", "/api/rpcn/friends/remove", map[string]string{"username": "Rosary"}, sessCookie, "203.0.113.10")
	if rec.Code != http.StatusOK || bytes.Contains(rec.Body.Bytes(), []byte(`"Rosary"`)) {
		t.Fatalf("remove friend failed: %d %s", rec.Code, rec.Body.String())
	}
	// Active in-game login (LoginAlreadyLoggedIn = 6) -> 409 Conflict with friendly guidance
	fake.mu.Lock()
	fake.forceBusy = true
	fake.mu.Unlock()
	rec = doReq("POST", "/api/rpcn/friends/add", map[string]string{"username": "AnotherPilot"}, sessCookie, "203.0.113.10")
	fake.mu.Lock()
	fake.forceBusy = false
	fake.mu.Unlock()
	if rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte("Close ACV")) {
		t.Fatalf("expected 409 when signed in elsewhere, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Password reset must invalidate existing web sessions for that user
	rec = doReq("POST", "/api/rpcn/reset-password", map[string]string{
		"username": "RavenOne", "token": "RST99", "new_password": "new-password",
	}, nil, "203.0.113.11")
	if rec.Code != http.StatusOK {
		t.Fatalf("reset-password failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq("GET", "/api/rpcn/me", nil, sessCookie, "203.0.113.11")
	_ = json.Unmarshal(rec.Body.Bytes(), &authMe)
	if authMe.Authenticated {
		t.Fatal("expected session invalidated after password reset")
	}

	// 6. Re-login and delete requires matching session cookie
	rec = doReq("POST", "/api/rpcn/login", map[string]string{
		"username": "RavenOne", "password": "new-password",
	}, nil, "203.0.113.12")
	for _, c := range rec.Result().Cookies() {
		if c.Name == rpcnSessionCookie {
			sessCookie = c
		}
	}
	rec = doReq("POST", "/api/rpcn/delete", map[string]string{"username": "RavenOne", "password": "new-password"}, nil, "203.0.113.12")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated delete, got %d", rec.Code)
	}
	rec = doReq("POST", "/api/rpcn/delete", map[string]string{"username": "RavenOne", "password": "new-password"}, sessCookie, "203.0.113.12")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Spoofed leftmost X-Forwarded-For must NOT bypass rate limit (uses rightmost untrusted IP!)
	for i := range 12 {
		spoof := "198.51.100." + string(rune('1'+i%9)) + ", 203.0.113.99"
		rec = doReq("POST", "/api/rpcn/login", map[string]string{"username": "Pilot" + string(rune('A'+i)), "password": "wrongpass"}, nil, spoof)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}
	rec = doReq("POST", "/api/rpcn/login", map[string]string{"username": "PilotZ", "password": "wrongpass"}, nil, "198.51.100.77, 203.0.113.99")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("13th attempt with spoofed leftmost XFF expected 429, got %d", rec.Code)
	}
}

func TestUnifiedMapMergesOveredAndUnranked(t *testing.T) {
	// Fake loopback RPCN map_peers endpoint returning 2 connected OVERED IPs
	peersSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"peers": []string{"203.0.113.5", "198.51.100.9"},
		})
	}))
	defer peersSrv.Close()

	geoFile := filepath.Join(t.TempDir(), "geo.csv")
	if err := os.WriteFile(geoFile, []byte("203.0.113.0/24,North America,34.0,-118.0\n198.51.100.0/24,Japan,35.6,139.7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.GeoIPCSV = geoFile
	cfg.RPCNPeersURL = peersSrv.URL
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Inject 1 Unranked user in North America
	s.mu.Lock()
	s.users[1] = &client{id: 1, name: "UnrankedPilot", region: s.locate(net.ParseIP("203.0.113.42"))}
	s.mu.Unlock()

	// 1. Default /api/map stays strict v1 schema for shipped OveredV launchers while still summing OVERED + UNRANKED.
	recV1 := httptest.NewRecorder()
	reqV1 := httptest.NewRequest(http.MethodGet, "/api/map", nil)
	reqV1.RemoteAddr = "127.0.0.1:44444"
	s.Handler().ServeHTTP(recV1, reqV1)
	if recV1.Code != http.StatusOK {
		t.Fatalf("/api/map status = %d", recV1.Code)
	}
	var rawV1 map[string]any
	if err := json.Unmarshal(recV1.Body.Bytes(), &rawV1); err != nil {
		t.Fatal(err)
	}
	if _, hasExtra := rawV1["overed_pilots"]; hasExtra {
		t.Fatalf("/api/map v1 must not include extra keys (breaks strict launcher parser): %s", recV1.Body.String())
	}
	if rawV1["total_pilots"] != float64(3) {
		t.Fatalf("/api/map v1 expected merged total_pilots=3, got %v", rawV1["total_pilots"])
	}

	// 2. /api/map?v=2 stays strict v2 schema for shipped v0.2.1-beta launchers (NO independent_pilots key).
	recV2 := httptest.NewRecorder()
	reqV2 := httptest.NewRequest(http.MethodGet, "/api/map?v=2", nil)
	reqV2.RemoteAddr = "127.0.0.1:44444"
	s.Handler().ServeHTTP(recV2, reqV2)
	if recV2.Code != http.StatusOK {
		t.Fatalf("/api/map?v=2 status = %d", recV2.Code)
	}
	var rawV2 map[string]any
	if err := json.Unmarshal(recV2.Body.Bytes(), &rawV2); err != nil {
		t.Fatal(err)
	}
	if _, hasInd := rawV2["independent_pilots"]; hasInd {
		t.Fatalf("/api/map?v=2 must not include independent_pilots (breaks strict v0.2.1-beta launcher parser): %s", recV2.Body.String())
	}

	// 3. /api/map?v=3 includes independent_pilots alongside OVERED + legacy unranked_pilots for overed.link.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/map?v=3", nil)
	req.RemoteAddr = "127.0.0.1:44444"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/map?v=3 status = %d", rec.Code)
	}
	var mp mapStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &mp); err != nil {
		t.Fatal(err)
	}
	if mp.TotalPilots != 3 || mp.OveredPilots != 2 || mp.UnrankedPilots != 1 || mp.IndependentPilots != 1 {
		t.Fatalf("unexpected unified totals: %+v", mp)
	}
	if len(mp.Regions) != 2 {
		t.Fatalf("expected 2 merged regions, got %+v", mp.Regions)
	}
	foundNA := false
	for _, r := range mp.Regions {
		if r.Region == "North America" {
			foundNA = true
			if r.Pilots != 2 || r.OveredPilots != 1 || r.UnrankedPilots != 1 || r.IndependentPilots != 1 {
				t.Fatalf("North America region did not merge OVERED+UNRANKED: %+v", r)
			}
		}
	}
	if !foundNA {
		t.Fatalf("missing North America in regions: %+v", mp.Regions)
	}
}

func TestWebPortalNewEndpoints(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Unranked = false
	cfg.DataDir = t.TempDir()
	cfg.WorldStatusFn = func() any {
		return map[string]any{"enabled": true, "online_pilots": 2, "registered_pilots": 5, "teams": 1}
	}
	cfg.PilotLookupFn = func(name string) any {
		return map[string]any{"found": true, "pilot": name, "team_name": "Vanguard", "team_tag": "VG"}
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	// 1. /api/world/status
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/world/status", nil)
	req.RemoteAddr = "127.0.0.1:41001"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/world/status code = %d", rec.Code)
	}
	var ws map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ws); err != nil {
		t.Fatal(err)
	}
	if ws["enabled"] != true || ws["registered_pilots"] != float64(5) {
		t.Fatalf("unexpected world status: %+v", ws)
	}

	// 2. /api/pilot: rejects POST, rejects bad names with application/json, returns lookup for valid name
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/pilot?name=RavenOne", nil)
	req.RemoteAddr = "127.0.0.1:41002"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/pilot expected 405, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/pilot?name=../bad", nil)
	req.RemoteAddr = "127.0.0.1:41003"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad /api/pilot expected 400, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("bad /api/pilot Content-Type = %q", ct)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/pilot?name=RavenOne", nil)
	req.RemoteAddr = "127.0.0.1:41004"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid /api/pilot expected 200, got %d", rec.Code)
	}
	var pc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pc); err != nil {
		t.Fatal(err)
	}
	if pc["found"] != true || pc["team_name"] != "Vanguard" {
		t.Fatalf("unexpected pilot card: %+v", pc)
	}

	// 3. /api/leaderboards returns top entries when ranked
	s.mu.Lock()
	s.scores["NPWR03050_00:1"] = &board{Entries: map[string]score{
		"Alpha": {Name: "Alpha", Value: 900, When: 100},
		"Bravo": {Name: "Bravo", Value: 1500, When: 200},
	}}
	s.mu.Unlock()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/leaderboards", nil)
	req.RemoteAddr = "127.0.0.1:41005"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/leaderboards code = %d", rec.Code)
	}
	var lb leaderboardSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &lb); err != nil {
		t.Fatal(err)
	}
	if !lb.Enabled || len(lb.Entries) != 2 || lb.Entries[0].Pilot != "Bravo" || lb.Entries[0].Rank != 1 {
		t.Fatalf("unexpected leaderboard snapshot: %+v", lb)
	}
}

func TestRPCNWebPortalInGameCoexistenceAndFallback(t *testing.T) {
	// Fake TCP RPCN that always rejects Login with AlreadyLoggedIn (code 6), simulating active in-game play.
	fakeTCP := startFakeRPCN(t)
	fakeTCP.mu.Lock()
	fakeTCP.forceBusy = true
	fakeTCP.mu.Unlock()

	var (
		mu         sync.Mutex
		portalMode = "ok"
		friends    = []rpcnFriendView{{Username: "ChiefACV", Online: true, Title: "ARMORED CORE V"}}
		reqSent    = []string{}
		portalHits = 0
	)
	portalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		portalHits++
		if portalMode == "stock_empty" {
			// Stock unpatched rpcn StatServer replies 200 with empty body on POST.
			w.WriteHeader(http.StatusOK)
			return
		}
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(r.Body)
		parts := bytes.Split(bytes.TrimSuffix(raw.Bytes(), []byte{0}), []byte{0})
		if len(parts) != 3 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":1}`))
			return
		}
		user, pass, third := string(parts[0]), string(parts[1]), string(parts[2])
		if pass != "Secret123" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":8}`))
			return
		}
		if portalMode == "need_token" && third == "" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":9}`))
			return
		}
		switch r.URL.Path {
		case "/rpcn_stats/web/login":
			// ok
		case "/rpcn_stats/web/friends/add":
			reqSent = append(reqSent, third)
		case "/rpcn_stats/web/friends/remove":
			var kept []rpcnFriendView
			for _, f := range friends {
				if f.Username != third {
					kept = append(kept, f)
				}
			}
			friends = kept
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"account": rpcnWebSession{
				Username:    user,
				OnlineName:  user,
				UserID:      42,
				Friends:     friends,
				ReqSent:     reqSent,
				ReqReceived: []string{},
			},
		})
	}))
	defer portalSrv.Close()

	cfg := DefaultConfig()
	cfg.RPCNAddr = fakeTCP.ln.Addr().String()
	cfg.RPCNTLSName = "127.0.0.1"
	cfg.RPCNInsecureTLS = true
	// Auto-derive /web from RPCNPeersURL ending with /map_peers!
	cfg.RPCNPeersURL = portalSrv.URL + "/rpcn_stats/map_peers"

	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	doPost := func(path string, payload any, cookies []*http.Cookie) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.RemoteAddr = "127.0.0.1:42001"
		req.Host = "overed.link"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://overed.link")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Non-loopback RPCNPortalURL must be rejected (never POST credentials off-box over HTTP).
	if isLoopbackPortalURL("http://203.0.113.10:31314/rpcn_stats/web") {
		t.Fatal("non-loopback portal URL must not be accepted")
	}
	if !isLoopbackPortalURL(portalSrv.URL + "/rpcn_stats/web") {
		t.Fatal("loopback portal URL should be accepted")
	}

	// 2. Web login succeeds while in-game (TCP RPCN forceBusy=true is bypassed cleanly!).
	rec := doPost("/api/rpcn/login", map[string]string{
		"username": "RavenOne", "password": "Secret123",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("in-game web login failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	// 3. Add friend & remove friend succeed while in-game via loopback portal bridge.
	rec = doPost("/api/rpcn/friends/add", map[string]string{"username": "WhiteGlint"}, cookies)
	if rec.Code != http.StatusOK {
		t.Fatalf("in-game web friend add failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var addResp struct {
		OK      bool           `json:"ok"`
		Account rpcnWebSession `json:"account"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &addResp); err != nil || !addResp.OK || len(addResp.Account.ReqSent) != 1 || addResp.Account.ReqSent[0] != "WhiteGlint" {
		t.Fatalf("unexpected addResp: %s", rec.Body.String())
	}

	rec = doPost("/api/rpcn/friends/remove", map[string]string{"username": "ChiefACV"}, cookies)
	if rec.Code != http.StatusOK {
		t.Fatalf("in-game web friend remove failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. First-time verification code (code 9) propagates need_token=true cleanly.
	mu.Lock()
	portalMode = "need_token"
	mu.Unlock()
	rec = doPost("/api/rpcn/login", map[string]string{"username": "RavenOne", "password": "Secret123"}, nil)
	if rec.Code != http.StatusUnauthorized || !bytes.Contains(rec.Body.Bytes(), []byte(`"need_token":true`)) {
		t.Fatalf("expected need_token on code 9, got status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Stock unpatched rpcn (empty 200 on POST) transparently falls back to TCP RPCN (returning code 6).
	mu.Lock()
	portalMode = "stock_empty"
	mu.Unlock()
	rec = doPost("/api/rpcn/login", map[string]string{"username": "RavenOne", "password": "Secret123"}, nil)
	if rec.Code != http.StatusUnauthorized || !bytes.Contains(rec.Body.Bytes(), []byte("signed in elsewhere")) {
		t.Fatalf("expected TCP fallback to report signed in elsewhere, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	hits := portalHits
	mu.Unlock()
	if hits < 5 {
		t.Fatalf("expected loopback portal to be called, hits=%d", hits)
	}
}

func TestRPCNWebDerivedAndLegacyFallback(t *testing.T) {
	// Fake RPCN server that enforces exact wire passwords per command:
	// - Create & ResetPassword must receive the 64-char RPCS3 PBKDF2-HMAC-SHA3-256 hex digest.
	// - Login for "RPCS3Pilot" accepts ONLY the derived password.
	// - Login & Delete for "LegacyPilot" reject derived with code 8/5 and accept ONLY raw password.
	rawPass := "TestPass123!"
	wantDerived := deriveRPCNPassword(rawPass)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		mu             sync.Mutex
		seenCreatePass string
		seenResetPass  string
		legacyTries    []string
		deleteTries    []string
	)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var ver [4]byte
				binary.LittleEndian.PutUint32(ver[:], rpcnProtoVersion)
				if err := writeFakePacket(c, rpcnPktServerInfo, 0, 0, ver[:]); err != nil {
					return
				}
				for {
					pt, cmd, id, payload, err := rpcnReadPacket(c)
					if err != nil || pt != rpcnPktRequest {
						return
					}
					parts := bytes.Split(bytes.TrimSuffix(payload, []byte{0}), []byte{0})
					strAt := func(i int) string {
						if i < len(parts) {
							return string(parts[i])
						}
						return ""
					}
					switch cmd {
					case rpcnCmdTerminate:
						return
					case rpcnCmdCreate:
						mu.Lock()
						seenCreatePass = strAt(1)
						mu.Unlock()
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
					case rpcnCmdResetPass:
						mu.Lock()
						seenResetPass = strAt(2)
						mu.Unlock()
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
					case rpcnCmdLogin:
						user, pass := strAt(0), strAt(1)
						ok := false
						if user == "RPCS3Pilot" && pass == wantDerived {
							ok = true
						} else if user == "LegacyPilot" {
							mu.Lock()
							legacyTries = append(legacyTries, pass)
							mu.Unlock()
							ok = (pass == rawPass)
						}
						if !ok {
							_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{8})
							continue
						}
						var b bytes.Buffer
						b.WriteByte(0)
						b.WriteString(user)
						b.WriteByte(0)
						b.WriteString("https://overed.link/avatar.png")
						b.WriteByte(0)
						_ = binary.Write(&b, binary.LittleEndian, int64(77))
						for range 4 {
							_ = binary.Write(&b, binary.LittleEndian, uint32(0))
						}
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, b.Bytes())
					case rpcnCmdDelete:
						user, pass := strAt(0), strAt(1)
						if user == "LegacyPilot" {
							mu.Lock()
							deleteTries = append(deleteTries, pass)
							mu.Unlock()
							if pass == rawPass {
								_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
							} else {
								_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{5})
							}
							continue
						}
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
					default:
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
					}
				}
			}(c)
		}
	}()

	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.RPCNAddr = ln.Addr().String()
	cfg.RPCNInsecureTLS = true
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	doPost := func(path string, body map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Host = "overed.link"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "https://overed.link")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "127.0.0.1:45678"
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Register sends derived RPCS3 hex.
	if rec := doPost("/api/rpcn/register", map[string]string{
		"username": "RPCS3Pilot", "email": "pilot@example.com", "password": rawPass,
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotCreate := seenCreatePass
	mu.Unlock()
	if gotCreate != wantDerived {
		t.Fatalf("register sent %q, want derived %q", gotCreate, wantDerived)
	}

	// 2. ResetPassword sends derived RPCS3 hex.
	if rec := doPost("/api/rpcn/reset-password", map[string]string{
		"username": "RPCS3Pilot", "token": "ABCDEF0123456789", "new_password": rawPass,
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("reset-password failed: %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotReset := seenResetPass
	mu.Unlock()
	if gotReset != wantDerived {
		t.Fatalf("reset-password sent %q, want derived %q", gotReset, wantDerived)
	}

	// 3. RPCS3 account signs in on the first try using derived hex.
	if rec := doPost("/api/rpcn/login", map[string]string{
		"username": "RPCS3Pilot", "password": rawPass,
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("RPCS3Pilot login failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Legacy plaintext account tries derived first, then succeeds via fallback.
	rec := doPost("/api/rpcn/login", map[string]string{
		"username": "LegacyPilot", "password": rawPass,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("LegacyPilot login failed: %d %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()

	// 5. Legacy account deletion also tries derived first, then falls back to raw.
	if rec := doPost("/api/rpcn/delete", map[string]string{
		"username": "LegacyPilot", "password": rawPass,
	}, cookies); rec.Code != http.StatusOK {
		t.Fatalf("LegacyPilot delete failed: %d %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	lt, dt := append([]string(nil), legacyTries...), append([]string(nil), deleteTries...)
	mu.Unlock()
	if len(lt) != 2 || lt[0] != wantDerived || lt[1] != rawPass {
		t.Fatalf("unexpected legacy login attempts: %v", lt)
	}
	if len(dt) != 2 || dt[0] != wantDerived || dt[1] != rawPass {
		t.Fatalf("unexpected legacy delete attempts: %v", dt)
	}
}

func TestClientReleaseEndpoint(t *testing.T) {
	// 1. Offline / empty ClientReleaseAPI returns safe static fallback without network calls.
	{
		cfg := DefaultConfig()
		cfg.ClientReleaseAPI = ""
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		h := s.Handler()
		req := httptest.NewRequest(http.MethodGet, "/api/client-release", nil)
		req.RemoteAddr = "127.0.0.1:41001"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("fallback status = %d, want 200", rec.Code)
		}
		var got clientReleaseInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Tag != defaultClientReleaseTag || got.URL != defaultClientReleaseURL {
			t.Fatalf("fallback = %+v, want %q / %q", got, defaultClientReleaseTag, defaultClientReleaseURL)
		}
	}

	// 2. Live mock GitHub API is cached across calls and rejects tampered URLs/tags cleanly.
	var mu sync.Mutex
	calls := 0
	respStatus := http.StatusOK
	respBody := `{
		"tag_name":"v0.9.16-beta",
		"html_url":"https://github.com/shameless-vibecoder/OveredV/releases/tag/v0.9.16-beta",
		"assets":[
			{"name":"OveredV-win64.zip","browser_download_url":"https://github.com/shameless-vibecoder/OveredV/releases/download/v0.9.16-beta/OveredV-win64.zip","size":34567890,"digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
			{"name":"OveredV-x86_64.AppImage","browser_download_url":"https://github.com/shameless-vibecoder/OveredV/releases/download/v0.9.16-beta/OveredV-x86_64.AppImage","size":29876543,"digest":"sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"},
			{"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/shameless-vibecoder/OveredV/releases/download/v0.9.16-beta/SHA256SUMS.txt","size":256},
			{"name":"OveredV-win64.zip","browser_download_url":"https://evil.example/OveredV-win64.zip","size":999}
		]
	}`
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		st := respStatus
		body := respBody
		mu.Unlock()
		w.WriteHeader(st)
		_, _ = w.Write([]byte(body))
	}))
	defer mockGH.Close()

	cfg := DefaultConfig()
	cfg.ClientReleaseAPI = mockGH.URL
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	fetch := func() clientReleaseInfo {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/client-release", nil)
		req.RemoteAddr = "127.0.0.1:41002"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var out clientReleaseInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	got1 := fetch()
	if got1.Tag != "v0.9.16-beta" || got1.URL != "https://github.com/shameless-vibecoder/OveredV/releases/tag/v0.9.16-beta" {
		t.Fatalf("first fetch = %+v", got1)
	}
	if got1.WinURL != "https://github.com/shameless-vibecoder/OveredV/releases/download/v0.9.16-beta/OveredV-win64.zip" ||
		got1.WinSize != 34567890 ||
		got1.WinSHA256 != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" ||
		got1.LinuxURL != "https://github.com/shameless-vibecoder/OveredV/releases/download/v0.9.16-beta/OveredV-x86_64.AppImage" ||
		got1.LinuxSize != 29876543 ||
		got1.LinuxSHA256 != "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" ||
		got1.SHA256SumsURL != "https://github.com/shameless-vibecoder/OveredV/releases/download/v0.9.16-beta/SHA256SUMS.txt" {
		t.Fatalf("unexpected release assets parsed: %+v", got1)
	}
	// Second request hits 15-minute cache (still 1 upstream call).
	got2 := fetch()
	if got2 != got1 {
		t.Fatalf("cached fetch mismatch: %+v vs %+v", got2, got1)
	}
	mu.Lock()
	if calls != 1 {
		mu.Unlock()
		t.Fatalf("upstream calls = %d, want 1 (cached)", calls)
	}
	// Expire cache and return malicious html_url -> must reject and preserve last known good!
	respBody = `{"tag_name":"v0.9.9","html_url":"https://evil.example/malware"}`
	mu.Unlock()

	s.releaseMu.Lock()
	s.releaseCachedAt = time.Now().Add(-time.Hour)
	s.releaseMu.Unlock()

	got3 := fetch()
	if got3 != got1 {
		t.Fatalf("malicious upstream should keep last known good %+v, got %+v", got1, got3)
	}

	// Fresh server with invalid tag_name falls back to static default.
	mu.Lock()
	respBody = `{"tag_name":"../../evil","html_url":"https://github.com/shameless-vibecoder/OveredV/releases/tag/v0.2.8-beta"}`
	mu.Unlock()
	s2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/client-release", nil)
	req.RemoteAddr = "127.0.0.1:41003"
	rec := httptest.NewRecorder()
	s2.Handler().ServeHTTP(rec, req)
	var got4 clientReleaseInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got4); err != nil {
		t.Fatal(err)
	}
	if got4.Tag != defaultClientReleaseTag || got4.URL != defaultClientReleaseURL {
		t.Fatalf("invalid tag should fallback, got %+v", got4)
	}
}

func TestRPCNWorldResetSaveEndpoint(t *testing.T) {
	const rawPass = "Hunter2!"
	wantDerived := deriveRPCNPassword(rawPass)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var ver [4]byte
				binary.LittleEndian.PutUint32(ver[:], rpcnProtoVersion)
				if err := writeFakePacket(c, rpcnPktServerInfo, 0, 0, ver[:]); err != nil {
					return
				}
				for {
					pt, cmd, id, payload, err := rpcnReadPacket(c)
					if err != nil || pt != rpcnPktRequest {
						return
					}
					parts := bytes.Split(bytes.TrimSuffix(payload, []byte{0}), []byte{0})
					strAt := func(i int) string {
						if i < len(parts) {
							return string(parts[i])
						}
						return ""
					}
					if cmd == rpcnCmdTerminate {
						return
					}
					if cmd == rpcnCmdLogin {
						user, pass := strAt(0), strAt(1)
						if user != "Gilgamesh" || pass != wantDerived {
							_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{8})
							continue
						}
						var b bytes.Buffer
						b.WriteByte(0)
						b.WriteString(user)
						b.WriteByte(0)
						b.WriteString("https://overed.link/avatar.png")
						b.WriteByte(0)
						_ = binary.Write(&b, binary.LittleEndian, int64(42))
						for range 4 {
							_ = binary.Write(&b, binary.LittleEndian, uint32(0))
						}
						_ = writeFakePacket(c, rpcnPktReply, cmd, id, b.Bytes())
						continue
					}
					_ = writeFakePacket(c, rpcnPktReply, cmd, id, []byte{0})
				}
			}(c)
		}
	}()

	var resetCalledWith string
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.RPCNAddr = ln.Addr().String()
	cfg.RPCNInsecureTLS = true
	cfg.WorldResetPlayerFn = func(username string) (any, error) {
		resetCalledWith = username
		return map[string]any{"existed": true, "online_id": username, "prev_money": 234993}, nil
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	doReset := func(body map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/rpcn/world/reset-save", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "127.0.0.1:41900"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Mismatched confirm_username must reject 400.
	if rec := doReset(map[string]string{
		"username": "Gilgamesh", "password": rawPass, "confirm_username": "Other",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatch confirm = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// Wrong password must reject 401 and NOT invoke WorldResetPlayerFn.
	if rec := doReset(map[string]string{
		"username": "Gilgamesh", "password": "WrongPassword", "confirm_username": "Gilgamesh",
	}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad pass = %d, want 401 (%s)", rec.Code, rec.Body.String())
	}
	if resetCalledWith != "" {
		t.Fatalf("reset called on bad password: %q", resetCalledWith)
	}

	// Valid native POST (no browser Origin/cookies) succeeds 200 and calls WorldResetPlayerFn.
	rec := doReset(map[string]string{
		"username": "Gilgamesh", "password": rawPass, "confirm_username": "gilgamesh",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid reset = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if resetCalledWith != "Gilgamesh" {
		t.Fatalf("resetCalledWith = %q, want Gilgamesh", resetCalledWith)
	}

	// Immediate second reset for the same account must be blocked by cooldown (429).
	if recCool := doReset(map[string]string{
		"username": "Gilgamesh", "password": rawPass, "confirm_username": "Gilgamesh",
	}); recCool.Code != http.StatusTooManyRequests {
		t.Fatalf("repeat reset inside cooldown = %d, want 429 (%s)", recCool.Code, recCool.Body.String())
	}

	// IPv6 addresses in the same /64 must hash to the same rate-limit key.
	if srv.key(net.ParseIP("2001:db8:1:2::1")) != srv.key(net.ParseIP("2001:db8:1:2::abcd")) {
		t.Fatal("IPv6 addresses in the same /64 produced distinct rate-limit keys")
	}
	if srv.key(net.ParseIP("2001:db8:1:2::1")) == srv.key(net.ParseIP("2001:db8:1:3::1")) {
		t.Fatal("IPv6 addresses in distinct /64s collided")
	}

	// Disabled World Mode returns 503.
	cfg2 := DefaultConfig()
	cfg2.DataDir = t.TempDir()
	cfg2.RPCNAddr = ln.Addr().String()
	cfg2.RPCNInsecureTLS = true
	srv2, err := New(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"username": "Gilgamesh", "password": rawPass, "confirm_username": "Gilgamesh"})
	req := httptest.NewRequest(http.MethodPost, "/api/rpcn/world/reset-save", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:41901"
	rec2 := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled world reset = %d, want 503", rec2.Code)
	}
}
