// SPDX-License-Identifier: MIT
package psnr

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type peer struct {
	t              *testing.T
	c              net.Conn
	id, token, req uint32
	pushes         map[byte][][]byte
}

func launch(t *testing.T, cfg Config) *Server {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Start("127.0.0.1:0"); err != nil {
		startTestTransports(t, s, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func dial(t *testing.T, s *Server, name string) *peer {
	t.Helper()
	c, err := dialTest(s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return helloPeer(t, c, name)
}
func helloPeer(t *testing.T, c net.Conn, name string) *peer {
	t.Helper()
	t.Cleanup(func() { c.Close() })
	p := &peer{t: t, c: c, pushes: make(map[byte][][]byte)}
	var b enc
	b.fixed("NPWR00860_00", 12)
	b.fixed(name, 16)
	b.n16(3658)
	r := p.call(Hello, b, HelloAck)
	if len(r) != 13 || r[12] != 1 {
		t.Fatalf("HELLO_ACK %x", r)
	}
	p.id = u32(r)
	p.token = u32(r[8:])
	if !bytes.Equal(r[4:8], synthetic(p.id)) {
		t.Fatalf("ACK endpoint %x", r)
	}
	return p
}
func (p *peer) read() (byte, uint32, []byte) {
	p.t.Helper()
	p.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var h [3]byte
	if _, err := io.ReadFull(p.c, h[:]); err != nil {
		p.t.Fatal(err)
	}
	b := make([]byte, int(u16(h[1:])))
	if _, err := io.ReadFull(p.c, b); err != nil {
		p.t.Fatal(err)
	}
	if h[0]&0xf0 == 0xa0 {
		return h[0], 0, b
	}
	if len(b) < 4 {
		p.t.Fatal("missing req")
	}
	return h[0], u32(b), b[4:]
}
func (p *peer) call(op byte, b []byte, want byte) []byte {
	p.t.Helper()
	p.req++
	if err := writeAll(p.c, frame(op, p.req, b)); err != nil {
		p.t.Fatal(err)
	}
	for {
		typ, req, data := p.read()
		if typ&0xf0 == 0xa0 {
			p.pushes[typ] = append(p.pushes[typ], data)
			continue
		}
		if req != p.req || typ != want {
			p.t.Fatalf("op %x got type %x req %d body %x; want %x req %d", op, typ, req, data, want, p.req)
		}
		return data
	}
}
func (p *peer) push(typ byte) []byte {
	p.t.Helper()
	if q := p.pushes[typ]; len(q) > 0 {
		p.pushes[typ] = q[1:]
		return q[0]
	}
	for {
		t, _, b := p.read()
		if t == typ {
			return b
		}
		p.pushes[t] = append(p.pushes[t], b)
	}
}
func create(p *peer, max byte) uint64 {
	p.t.Helper()
	var e enc
	e.b(max)
	e.n32(0)
	e.blob(nil)
	e.blob(nil)
	e.blob(nil)
	b := p.call(CreateRoom, e, RoomJoined)
	checkJoined(p.t, b)
	return u64(b)
}
func join(p *peer, id uint64) []byte {
	var e enc
	e.n64(id)
	e.blob(nil)
	b := p.call(JoinRoom, e, RoomJoined)
	checkJoined(p.t, b)
	return b
}
func checkJoined(t *testing.T, b []byte) {
	t.Helper()
	d := dec{b: b}
	d.n64()
	d.n16()
	d.n16()
	d.b8()
	d.n32()
	d.blob()
	d.blob()
	n := d.b8()
	for i := 0; i < int(n); i++ {
		d.n16()
		id := d.n32()
		d.take(16)
		ip := d.take(4)
		port := d.n16()
		d.b8()
		d.blob()
		if !bytes.Equal(ip, synthetic(id)) || port != 3658 {
			t.Fatalf("peer endpoint leaked: %x:%d", ip, port)
		}
	}
	if !d.done() {
		t.Fatalf("bad ROOM_JOINED %x", b)
	}
}
func roomID(id uint64) enc { var e enc; e.n64(id); return e }
func assertError(t *testing.T, p *peer, op byte, b []byte, codeWant uint32) {
	t.Helper()
	got := p.call(op, b, Error)
	if len(got) != 4 || u32(got) != codeWant {
		t.Fatalf("error %x want %d", got, codeWant)
	}
}
func TestWireGolden(t *testing.T) {
	got := frame(Hello, 0x01020304, []byte{0xaa})
	if !bytes.Equal(got, []byte{1, 0, 5, 1, 2, 3, 4, 0xaa}) {
		t.Fatalf("%x", got)
	}
	got = frame(Route, 999, []byte{3})
	if !bytes.Equal(got, []byte{0xa7, 0, 1, 3}) {
		t.Fatalf("%x", got)
	}
	if frame(OK, 1, make([]byte, 65532)) != nil {
		t.Fatal("oversize")
	}
}
func TestHelloRoomsPrivacy(t *testing.T) {
	if got := synthetic(1); !bytes.Equal(got, []byte{198, 18, 0, 1}) {
		t.Fatalf("synthetic(1) = %v, want 198.18.0.1", got)
	}
	s := launch(t, DefaultConfig())
	a := dial(t, s, "Alpha")
	a.call(Heartbeat, nil, OK)
	id := create(a, 3)
	// ROUTE must have arrived BEFORE ROOM_JOINED so clients configure forced-relay before signaling.
	if len(a.pushes[Route]) == 0 {
		t.Fatal("expected ROUTE push before ROOM_JOINED")
	}
	route := a.push(Route)
	if len(route) != 13 || u64(route) != id || u32(route[8:]) != a.id || route[12] != 3 {
		t.Fatalf("route %x", route)
	}
	b := dial(t, s, "Bravo")
	joined := join(b, id)
	if joined[21] != 2 {
		t.Fatalf("member count %x", joined)
	}
	if len(b.pushes[Route]) < 2 {
		t.Fatalf("expected ROUTE pushes before ROOM_JOINED for joiner, got %d", len(b.pushes[Route]))
	}
	// Host receives ROUTE before MEMBER_JOINED on the wire.
	typ, _, firstPush := a.read()
	if typ != Route || len(firstPush) != 13 || firstPush[12] != 3 {
		t.Fatalf("expected ROUTE before MEMBER_JOINED, got type=%x body=%x", typ, firstPush)
	}
	member := a.push(MemberJoined)
	if len(member) != 39 || !bytes.Equal(member[30:34], synthetic(b.id)) || u16(member[34:]) != 3658 {
		t.Fatalf("MEMBER_JOINED %x", member)
	}
	route = b.push(Route)
	if len(route) != 13 || route[12] != 3 {
		t.Fatalf("route %x", route)
	}
	route = b.push(Route)
	if len(route) != 13 || route[12] != 3 {
		t.Fatalf("route %x", route)
	}
	var search enc
	search.n16(0)
	search.n16(100)
	list := a.call(SearchRooms, search, RoomList)
	if u16(list) != 1 || u16(list[2:]) != 1 || u64(list[4:]) != id || list[28] != 2 || list[29] != 3 {
		t.Fatalf("list %x", list)
	}
	var attrs enc
	attrs.n16(0x4c)
	attrs.b(0)
	attrs.n32(55)
	e := roomID(id)
	e.b(0)
	e.blob(attrs)
	a.call(SetRoomData, e, OK)
	push := b.push(RoomData)
	if !bytes.Equal(push, e) {
		t.Fatalf("ROOM_DATA %x", push)
	}
	assertError(t, b, SetRoomData, e, ENotOwner)
	msg := roomID(id)
	msg.n16(0)
	msg.blob([]byte("test"))
	a.call(RoomMessage, msg, OK)
	push = b.push(RoomMsg)
	if u64(push) != id || u16(push[8:]) != 1 || u16(push[10:]) != 0 || u16(push[12:]) != 4 || string(push[14:]) != "test" {
		t.Fatalf("ROOM_MSG %x", push)
	}
	kick := roomID(id)
	kick.n16(2)
	assertError(t, b, KickMember, kick, ENotOwner)
	a.call(KickMember, kick, OK)
	if u64(b.push(Kicked)) != id {
		t.Fatal("kick")
	}
	left := a.push(MemberLeft)
	if u16(left[8:]) != 2 || u16(left[10:]) != 1 {
		t.Fatal("member left")
	}
	join(b, id)
	a.call(LeaveRoom, roomID(id), OK)
	left = b.push(MemberLeft)
	if u16(left[8:]) != 1 || u16(left[10:]) != 2 {
		t.Fatalf("owner migration %x", left)
	}
	b.call(LeaveRoom, roomID(id), OK)
	st, _ := s.snapshot()
	if len(st.Rooms) != 0 {
		t.Fatal("room not deleted")
	}
}
func TestPresenceAndInvites(t *testing.T) {
	s := launch(t, DefaultConfig())
	a := dial(t, s, "HostPilot")
	b := dial(t, s, "FriendPilot")
	id := create(a, 4)

	var q enc
	q.b(3)
	q.fixed("HostPilot", 16)
	q.fixed("FriendPilot", 16)
	q.fixed("OfflinePilot", 16)
	resp := b.call(QueryPresence, q, PresenceList)
	d := dec{b: resp}
	if d.b8() != 3 {
		t.Fatalf("presence count")
	}
	// HostPilot: in_room (2), room id, 1/4
	if strings.TrimRight(string(d.take(16)), "\x00") != "HostPilot" || d.b8() != 2 || d.n64() != id || d.b8() != 1 || d.b8() != 4 {
		t.Fatalf("bad host presence %x", resp)
	}
	// FriendPilot: online (1), room 0, 0/0
	if strings.TrimRight(string(d.take(16)), "\x00") != "FriendPilot" || d.b8() != 1 || d.n64() != 0 || d.b8() != 0 || d.b8() != 0 {
		t.Fatalf("bad friend presence %x", resp)
	}
	// OfflinePilot: offline (0)
	if strings.TrimRight(string(d.take(16)), "\x00") != "OfflinePilot" || d.b8() != 0 || d.n64() != 0 || d.b8() != 0 || d.b8() != 0 || !d.done() {
		t.Fatalf("bad offline presence %x", resp)
	}

	// Send invite from HostPilot -> FriendPilot with 8-byte room payload
	var inv enc
	inv.fixed("FriendPilot", 16)
	inv.n64(id)
	var payload enc
	payload.n64(id)
	inv.blob(payload)
	a.call(SendInvite, inv, OK)
	got := b.push(InviteReceived)
	pd := dec{b: got}
	if pd.n32() != a.id || strings.TrimRight(string(pd.take(16)), "\x00") != "HostPilot" || pd.n64() != id || pd.b8() != 1 || pd.b8() != 4 || !bytes.Equal(pd.blob(), payload) || !pd.done() {
		t.Fatalf("bad invite push %x", got)
	}

	// Self-invite returns BAD_REQUEST; non-member returns NOT_IN_ROOM; offline target returns NOT_FOUND
	assertError(t, b, SendInvite, inv, EBadRequest)
	var nonMem enc
	nonMem.fixed("HostPilot", 16)
	nonMem.n64(id)
	nonMem.blob(payload)
	assertError(t, b, SendInvite, nonMem, ENotInRoom)
	var miss enc
	miss.fixed("OfflinePilot", 16)
	miss.n64(id)
	miss.blob(nil)
	assertError(t, a, SendInvite, miss, ENotFound)
}
func TestUnrankedModeDisablesScores(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Unranked = true
	s := launch(t, cfg)
	a := dial(t, s, "GuestPilot")
	var rec enc
	rec.n32(1)
	rec.b(0)
	rec.n64(12345)
	rec.blob([]byte("hi"))
	assertError(t, a, RecordScore, rec, ERefused)
	var get enc
	get.n32(1)
	get.n32(1)
	get.n16(10)
	resp := a.call(GetRanking, get, Ranking)
	if u32(resp) != 0 || u16(resp[4:]) != 0 {
		t.Fatalf("expected empty ranking in unranked mode, got %x", resp)
	}
	st, _ := s.snapshot()
	if !st.Unranked || st.LeaderboardsCount != 0 {
		t.Fatalf("unexpected unranked stats: %+v", st)
	}
}
func TestErrorsAndIsolation(t *testing.T) {
	s := launch(t, DefaultConfig())
	a := dial(t, s, "A")
	id := create(a, 1)
	b := dial(t, s, "B")
	var e enc
	e.n64(id)
	e.blob(nil)
	assertError(t, b, JoinRoom, e, ERoomFull)
	assertError(t, b, LeaveRoom, roomID(id), ENotInRoom)
	assertError(t, b, LeaveRoom, roomID(999), ENotFound)
	assertError(t, b, 0xff, nil, EBadRequest)
	assertError(t, b, Hello, nil, EBadRequest)
	for _, op := range []byte{CreateRoom, SearchRooms, JoinRoom, LeaveRoom, SetRoomData, RoomMessage, KickMember, RecordScore, GetRanking, GetRankingByID} {
		assertError(t, b, op, nil, EBadRequest)
	}
	c, err := dialTest(s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	writeAll(c, frame(Heartbeat, 9, nil))
	p := &peer{t: t, c: c}
	typ, req, data := p.read()
	if typ != Error || req != 9 || u32(data) != ENoHello {
		t.Fatal("no HELLO")
	}
	c, err = dialTest(s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var h enc
	h.fixed("NPWR00860_00", 12)
	h.fixed("A", 16)
	h.n16(0)
	writeAll(c, frame(Hello, 8, h))
	p.c = c
	typ, _, data = p.read()
	if typ != Error || u32(data) != ENameTaken {
		t.Fatal("name uniqueness")
	}
}
func udpPeer(t *testing.T, s *Server, p *peer) testUDP {
	t.Helper()
	u := listenTestUDP(t, s)
	t.Cleanup(func() { u.Close() })
	var e enc
	e.raw([]byte("PSNR"))
	e.b(1)
	e.n32(p.id)
	e.n32(p.token)
	e.raw([]byte{192, 168, 1, 10})
	addr, _ := net.ResolveUDPAddr("udp4", s.Addr().String())
	u.WriteToUDP(e, addr)
	u.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1501)
	n, _, err := u.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 11 || string(buf[:4]) != "PSNR" || buf[4] != 0x81 || !bytes.Equal(buf[5:9], synthetic(p.id)) || u16(buf[9:]) != 3658 {
		t.Fatalf("probe %x", buf[:n])
	}
	return u
}
func relayPacket(a *peer, to uint32, p []byte) enc {
	var e enc
	e.raw([]byte("PSNR"))
	e.b(3)
	e.n32(a.id)
	e.n32(a.token)
	e.n32(to)
	e.raw(p)
	return e
}
func TestUDPProbeRelayAuthorization(t *testing.T) {
	s := launch(t, DefaultConfig())
	a, b, c := dial(t, s, "A"), dial(t, s, "B"), dial(t, s, "C")
	id := create(a, 3)
	join(b, id)
	ua, ub, uc := udpPeer(t, s, a), udpPeer(t, s, b), udpPeer(t, s, c)
	addr, _ := net.ResolveUDPAddr("udp4", s.Addr().String())
	payload := []byte{0, 255, 4, 3, 2}
	ua.WriteToUDP(relayPacket(a, b.id, payload), addr)
	buf := make([]byte, 1501)
	ub.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := ub.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 9+len(payload) || string(buf[:4]) != "PSNR" || buf[4] != 3 || u32(buf[5:]) != a.id || !bytes.Equal(buf[9:n], payload) {
		t.Fatalf("relay %x", buf[:n])
	}
	for _, packet := range []enc{relayPacket(a, c.id, payload), relayPacket(a, c.id, make([]byte, 1484))} {
		ua.WriteToUDP(packet, addr)
	}
	uc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, _, err = uc.ReadFromUDP(buf); err == nil {
		t.Fatal("cross-room relay allowed")
	}
	bad := relayPacket(a, b.id, payload)
	bad[9] ^= 0xff
	ua.WriteToUDP(bad, addr)
	ua.WriteToUDP(relayPacket(a, b.id, make([]byte, 1484)), addr)
	ub.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, _, err = ub.ReadFromUDP(buf); err == nil {
		t.Fatal("invalid token/oversize relay allowed")
	}
	b.call(LeaveRoom, roomID(id), OK)
	ua.WriteToUDP(relayPacket(a, b.id, payload), addr)
	ub.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, _, err = ub.ReadFromUDP(buf); err == nil {
		t.Fatal("departed member relay")
	}
}
func record(p *peer, board uint32, order byte, value int64) uint32 {
	var e enc
	e.n32(board)
	e.b(order)
	e.n64(uint64(value))
	e.blob([]byte("clear"))
	return u32(p.call(RecordScore, e, ScoreRecorded))
}
func TestLeaderboardPersistence(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	s := launch(t, cfg)
	a, b := dial(t, s, "Alpha"), dial(t, s, "Bravo")
	if record(a, 7, 0, -2) != 1 || record(b, 7, 0, 100) != 1 || record(a, 7, 0, -5) != 2 {
		t.Fatal("ranks")
	}
	if record(a, 8, 1, 50) != 1 || record(b, 8, 1, 10) != 1 {
		t.Fatal("ascending order")
	}
	s.Close()
	s2 := launch(t, cfg)
	p := dial(t, s2, "Reader")
	var e enc
	e.n32(7)
	e.n32(1)
	e.n16(10)
	r := p.call(GetRanking, e, Ranking)
	if u32(r) != 2 || u16(r[4:]) != 2 || u32(r[6:]) != 1 || strings.TrimRight(string(r[10:26]), "\x00") != "Bravo" || int64(u64(r[26:])) != 100 {
		t.Fatalf("ranking %x", r)
	}
	e = nil
	e.n32(7)
	e.n16(2)
	e.fixed("Alpha", 16)
	e.fixed("Missing", 16)
	r = p.call(GetRankingByID, e, Ranking)
	d := dec{b: r}
	if d.n32() != 2 || d.n16() != 2 || d.n32() != 2 {
		t.Fatalf("by ID %x", r)
	}
	if string(bytes.TrimRight(d.take(16), "\x00")) != "Alpha" || int64(d.n64()) != -2 {
		t.Fatal("negative score")
	}
	d.blob()
	if d.n64() == 0 {
		t.Fatal("timestamp")
	}
	if d.n32() != 0 {
		t.Fatal("missing ID rank")
	}
	d.take(16)
	d.n64()
	d.blob()
	d.n64()
	if !d.done() {
		t.Fatal("entry format")
	}
	contents, err := os.ReadFile(filepath.Join(cfg.DataDir, "scores.json"))
	if err != nil || bytes.Contains(contents, []byte("127.0.0.1")) {
		t.Fatal("persistence or IP leak")
	}
	files, _ := os.ReadDir(cfg.DataDir)
	if len(files) != 1 {
		t.Fatal("temporary files left")
	}
}
func TestPersistenceFailureDoesNotAcknowledge(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	s := launch(t, cfg)
	p := dial(t, s, "A")
	os.Mkdir(filepath.Join(cfg.DataDir, "scores.json"), 0700)
	var e enc
	e.n32(1)
	e.b(0)
	e.n64(10)
	e.blob(nil)
	assertError(t, p, RecordScore, e, ELimit)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.scores) != 0 {
		t.Fatal("failed score retained")
	}
}
func TestHTTPMapCoarsePrivacy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GeoIPCSV = filepath.Join(t.TempDir(), "geo.csv")
	os.WriteFile(cfg.GeoIPCSV, []byte("cidr,region,lat,lon\n127.0.0.0/8,Test Sector,35.7,139.7\n"), 0600)
	s := launch(t, cfg)
	a := dial(t, s, "Pilot")
	id := create(a, 4)
	b := dial(t, s, "Wing")
	join(b, id)
	handler := s.Handler()
	get := func(path string) []byte {
		t.Helper()
		recorder := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		handler.ServeHTTP(recorder, r)
		raw := recorder.Body.Bytes()
		if recorder.Code != 200 {
			t.Fatalf("HTTP %d", recorder.Code)
		}
		for _, sensitive := range []string{"127.0.0.1", "139.7", "35.7", "\"ip\"", "\"public_ip\"", "\"token\""} {
			if bytes.Contains(raw, []byte(sensitive)) {
				t.Fatalf("privacy leak %s", raw)
			}
		}
		return raw
	}
	var mp mapStatus
	if err := json.Unmarshal(get("/api/map"), &mp); err != nil {
		t.Fatal(err)
	}
	if mp.TotalPilots != 2 || mp.OpenRooms != 1 || len(mp.Regions) != 1 || mp.Regions[0].Lat != 36 || mp.Regions[0].Lon != 140 || mp.Regions[0].Pilots != 2 {
		t.Fatalf("map %+v", mp)
	}
	var st stats
	json.Unmarshal(get("/api/stats"), &st)
	if st.OnlinePilots != 2 || st.OpenRooms != 1 || !st.RelayOnly || len(st.Rooms) != 1 {
		t.Fatalf("stats %+v", st)
	}
	e := roomID(id)
	e.b(2)
	e.blob(code(0x80000000)) // ACV open lobby flag must not count as in-match
	a.call(SetRoomData, e, OK)
	json.Unmarshal(get("/api/map"), &mp)
	json.Unmarshal(get("/api/stats"), &st)
	if mp.InMatch != 0 || st.ActiveMatches != 0 || st.OpenRooms != 1 {
		t.Fatalf("lobby flags misclassified: stats=%+v map=%+v", st, mp)
	}
	e = roomID(id)
	e.b(2)
	e.blob(code(0xD0000000)) // ACV closed/in-sortie flag
	a.call(SetRoomData, e, OK)
	json.Unmarshal(get("/api/map"), &mp)
	json.Unmarshal(get("/api/stats"), &st)
	if mp.InMatch != 2 || mp.OpenRooms != 0 || st.ActiveMatches != 1 || mp.Regions[0].InMatch != 2 {
		t.Fatal("match aggregation")
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	handler.ServeHTTP(rec, r)
	if !bytes.Contains(rec.Body.Bytes(), []byte("OVERED.LINK")) || !bytes.Contains(rec.Body.Bytes(), []byte("HOW TO CONNECT")) || !bytes.Contains(rec.Body.Bytes(), []byte("/app.js")) {
		t.Fatal("embedded UI")
	}
	s2 := launch(t, DefaultConfig())
	dial(t, s2, "Unknown")
	_, fallback := s2.snapshot()
	if fallback.Regions[0].Region != "Relay Region" {
		t.Fatal("no CSV fallback")
	}
}
func TestGeoRangesAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.csv")
	// Unsorted disjoint ranges exercise O(log N) binary search sorting path.
	os.WriteFile(path, []byte("start,end,region,lat,lon\n203.0.113.0,203.0.113.255,JP / Tokyo,35.7,139.7\n192.0.2.0,192.0.2.255,Range,-33.3,-71.1\n"), 0600)
	cfg := DefaultConfig()
	cfg.GeoIPCSV = path
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !s.geoDisjoint {
		t.Fatal("expected disjoint binary search mode")
	}
	loc := s.locate(net.ParseIP("192.0.2.5"))
	if loc.Lat != -34 || loc.Lon != -72 {
		t.Fatalf("%+v", loc)
	}
	loc2 := s.locate(net.ParseIP("203.0.113.42"))
	if loc2.Region != "JP / Tokyo" || loc2.Lat != 36 || loc2.Lon != 140 {
		t.Fatalf("%+v", loc2)
	}
	if miss := s.locate(net.ParseIP("198.51.100.1")); miss.Region != "Relay Region" {
		t.Fatalf("expected fallback, got %+v", miss)
	}
	// Overlapping CSV with 0.0.0.0/0 fallback preserves first-match precedence.
	os.WriteFile(path, []byte("cidr,region,lat,lon\n192.0.2.0/24,Specific,10.0,20.0\n0.0.0.0/0,Fallback,0.0,0.0\n"), 0600)
	s2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s2.geoDisjoint {
		t.Fatal("expected linear scan for overlapping ranges")
	}
	if got := s2.locate(net.ParseIP("192.0.2.9")); got.Region != "Specific" {
		t.Fatalf("overlap precedence broken: %+v", got)
	}
	if got := s2.locate(net.ParseIP("198.51.100.9")); got.Region != "Fallback" {
		t.Fatalf("fallback broken: %+v", got)
	}
	os.WriteFile(path, []byte("0.0.0.0/0,World,NaN,0\n"), 0600)
	if _, err = New(cfg); err == nil {
		t.Fatal("NaN accepted")
	}
}
func TestRateLimits(t *testing.T) {
	s := launch(t, DefaultConfig())
	k := s.key(net.IPv4(192, 0, 2, 1))
	s.mu.Lock()
	for i := 0; i < s.cfg.RequestsPerSecond; i++ {
		if !s.allow(k, 'r') {
			t.Fatal("early request limit")
		}
	}
	if s.allow(k, 'r') {
		t.Fatal("request limit")
	}
	for i := 0; i < s.cfg.UDPPacketsPerSecond; i++ {
		if !s.allow(k, 'u') {
			t.Fatal("early UDP limit")
		}
	}
	if s.allow(k, 'u') {
		t.Fatal("UDP limit")
	}
	s.limits[k].at = time.Now().Add(-2 * time.Second)
	if !s.allow(k, 'r') {
		t.Fatal("refill")
	}
	s.mu.Unlock()
	cfg := DefaultConfig()
	cfg.ConnectionsPerIP = 1
	s2 := launch(t, cfg)
	dial(t, s2, "First")
	c, err := dialTest(s2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection cap")
	}
	s.httpMu.Lock()
	key := s.key(net.IPv4(127, 0, 0, 1))
	s.httpLimits[key] = &bucket{at: time.Now(), req: s.cfg.RequestsPerSecond}
	s.httpMu.Unlock()
	r := httptest.NewRequest("GET", "/api/stats", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 429 {
		t.Fatal("HTTP request limit")
	}
}
func TestIdleTimeout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.IdleTimeout = 40 * time.Millisecond
	s := launch(t, cfg)
	a := dial(t, s, "Idle")
	a.c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := a.c.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle not dropped")
	}
}
func streamDial(t *testing.T, s *Server, op byte, body []byte) *peer {
	t.Helper()
	c, err := dialTest(s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err = writeAll(c, frame(op, 1, body)); err != nil {
		t.Fatal(err)
	}
	return &peer{t: t, c: c}
}
func streamConnectBody(a *peer, to uint32) enc {
	var e enc
	e.n32(a.id)
	e.n32(a.token)
	e.n32(to)
	e.n16(1000)
	return e
}
func TestStreamRelay(t *testing.T) {
	s := launch(t, DefaultConfig())
	a, b, c := dial(t, s, "A"), dial(t, s, "B"), dial(t, s, "C")
	id := create(a, 3)
	join(b, id)
	denied := streamDial(t, s, StreamConnect, streamConnectBody(a, c.id))
	typ, _, data := denied.read()
	if typ != Error || u32(data) != ENotInRoom {
		t.Fatal("cross-room stream allowed")
	}
	source := streamDial(t, s, StreamConnect, streamConnectBody(a, b.id))
	offer := b.push(StreamOffer)
	if len(offer) != 10 || u32(offer[4:]) != a.id || u16(offer[8:]) != 1000 {
		t.Fatalf("offer %x", offer)
	}
	var e enc
	e.n32(b.id)
	e.n32(b.token)
	e.n32(u32(offer))
	target := streamDial(t, s, StreamAccept, e)
	for _, leg := range []*peer{source, target} {
		typ, req, body := leg.read()
		if typ != StreamReady || req != 1 || len(body) != 0 {
			t.Fatal("ready frame")
		}
	}
	for _, pair := range [][2]*peer{{source, target}, {target, source}} {
		payload := []byte{0, 1, 255, 0, 3, 0, 7}
		writeAll(pair[0].c, payload)
		got := make([]byte, len(payload))
		pair[1].c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(pair[1].c, got); err != nil || !bytes.Equal(payload, got) {
			t.Fatalf("splice %x %v", got, err)
		}
	}
	b.call(LeaveRoom, roomID(id), OK)
	source.c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := source.c.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream survived room leave")
	}
}
func TestTLSWithPlaintextRelay(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s := launch(t, cfg)
	roots := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	roots.AddCert(parsed)
	connect := func(name string) *peer {
		t.Helper()
		raw, err := dialTest(s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12})
		err = c.Handshake()
		if err != nil {
			t.Fatal(err)
		}
		return helloPeer(t, c, name)
	}
	a, b := connect("Secure A"), connect("Secure B")
	id := create(a, 2)
	join(b, id)
	leg := streamDial(t, s, StreamConnect, streamConnectBody(a, b.id))
	offer := b.push(StreamOffer)
	var e enc
	e.n32(b.id)
	e.n32(b.token)
	e.n32(u32(offer))
	other := streamDial(t, s, StreamAccept, e)
	typ, _, _ := leg.read()
	if typ != StreamReady {
		t.Fatal("plain relay on TLS listener")
	}
	typ, _, _ = other.read()
	if typ != StreamReady {
		t.Fatal("accept")
	}
	leg.c.Close()
	other.c.Close()
	raw := streamDial(t, s, Hello, make([]byte, 30))
	typ, _, body := raw.read()
	if typ != Error || u32(body) != ERefused {
		t.Fatal("plaintext HELLO accepted")
	}
}
func FuzzRequestDecoder(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, p []byte) {
		d := dec{b: p}
		d.n64()
		d.blob()
		d.n32()
		d.done()
		validAttrs(p)
	})
}

func TestNetworkRateRejections(t *testing.T) {
	s := launch(t, DefaultConfig())
	p := dial(t, s, "Limited")
	s.mu.Lock()
	k := s.key(net.IPv4(127, 0, 0, 1))
	s.limits[k].at = time.Now()
	s.limits[k].req = s.cfg.RequestsPerSecond
	s.mu.Unlock()
	assertError(t, p, Heartbeat, nil, ELimit)
	s2 := launch(t, DefaultConfig())
	a := dial(t, s2, "UDP Limited")
	u := udpPeer(t, s2, a)
	addr, _ := net.ResolveUDPAddr("udp4", s2.Addr().String())
	var probe enc
	probe.raw([]byte("PSNR"))
	probe.b(1)
	probe.n32(a.id)
	probe.n32(a.token)
	probe.raw([]byte{0, 0, 0, 0})
	s2.mu.Lock()
	k = s2.key(net.IPv4(127, 0, 0, 1))
	s2.limits[k].at = time.Now()
	s2.limits[k].udp = s2.cfg.UDPPacketsPerSecond
	s2.mu.Unlock()
	u.WriteToUDP(probe, addr)
	u.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := u.ReadFromUDP(make([]byte, 1501)); err == nil {
		t.Fatal("UDP rate limit not enforced")
	}
}
func TestPendingStreamShutdown(t *testing.T) {
	s := launch(t, DefaultConfig())
	a, b := dial(t, s, "Pending A"), dial(t, s, "Pending B")
	id := create(a, 2)
	join(b, id)
	streamDial(t, s, StreamConnect, streamConnectBody(a, b.id))
	b.push(StreamOffer)
	start := time.Now()
	s.Close()
	if time.Since(start) > time.Second {
		t.Fatal("shutdown waited for pending stream timeout")
	}
}
func TestStreamAuthenticationAndMultiroom(t *testing.T) {
	s := launch(t, DefaultConfig())
	a, b, c := dial(t, s, "Multi A"), dial(t, s, "Multi B"), dial(t, s, "Stranger")
	id := create(a, 3)
	join(b, id)
	id2 := create(a, 3)
	join(b, id2)
	bad := streamConnectBody(a, b.id)
	bad[4] ^= 0xff
	denied := streamDial(t, s, StreamConnect, bad)
	typ, _, body := denied.read()
	if typ != Error || u32(body) != ENoHello {
		t.Fatal("stream token accepted")
	}
	source := streamDial(t, s, StreamConnect, streamConnectBody(a, b.id))
	offer := b.push(StreamOffer)
	var e enc
	e.n32(c.id)
	e.n32(c.token)
	e.n32(u32(offer))
	denied = streamDial(t, s, StreamAccept, e)
	typ, _, body = denied.read()
	if typ != Error || u32(body) != ENotFound {
		t.Fatal("offer stolen")
	}
	e = nil
	e.n32(b.id)
	e.n32(b.token)
	e.n32(u32(offer))
	target := streamDial(t, s, StreamAccept, e)
	for _, p := range []*peer{source, target} {
		typ, _, _ = p.read()
		if typ != StreamReady {
			t.Fatal("multiroom acceptance")
		}
	}
	source.c.Close()
	target.c.Close()
}
func TestFramingFragmentationAndLimits(t *testing.T) {
	s := launch(t, DefaultConfig())
	c, err := dialTest(s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var b enc
	b.fixed("NPWR00860_00", 12)
	b.fixed("Fragments", 16)
	b.n16(3658)
	wire := frame(Hello, 0x12345678, b)
	done := make(chan error, 1)
	go func() {
		for _, v := range wire {
			if err := writeAll(c, []byte{v}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	p := &peer{t: t, c: c}
	typ, req, ack := p.read()
	if typ != HelloAck || req != 0x12345678 || len(ack) != 13 {
		t.Fatal("fragmentation")
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	p.req = req
	p.pushes = make(map[byte][][]byte)
	var attrs enc
	attrs.n16(4)
	attrs.b(1)
	attrs.blob([]byte{0, 1, 2})
	var e enc
	e.b(255)
	e.n32(0)
	e.blob(attrs)
	e.blob(attrs)
	e.blob(attrs)
	room := p.call(CreateRoom, e, RoomJoined)
	if room[12] != 255 {
		t.Fatal("max u8 truncated")
	}
}

func TestRoomListMatchesCParserGuard(t *testing.T) {
	s := launch(t, DefaultConfig())
	p := dial(t, s, "Search")
	create(p, 4)
	create(p, 4)
	var query enc
	query.n16(0)
	query.n16(100)
	b := p.call(SearchRooms, query, RoomList)
	// Match the inspected C on_search pointer guard, offsets and advance exactly.
	off := 4
	parsed := 0
	for i := 0; i < int(u16(b[2:])) && off+34 <= len(b); i++ {
		n := int(u16(b[off+30:]))
		off += 32 + n
		if off > len(b) {
			t.Fatal("truncated entry")
		}
		parsed++
	}
	if parsed != 2 {
		t.Fatalf("C parser can see only %d rooms", parsed)
	}
}
func TestSessionExtensionAndMalformedFrames(t *testing.T) {
	s := launch(t, DefaultConfig())
	c, err := dialTest(s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var b enc
	b.fixed("NPWR00860_00", 12)
	b.fixed("Session", 16)
	b.n16(3658)
	b.blob(make([]byte, 32))
	done := make(chan error, 1)
	go func() { done <- writeAll(c, frame(Hello, 1, b)) }()
	p := &peer{t: t, c: c}
	typ, _, ack := p.read()
	if typ != HelloAck || len(ack) != 13 {
		t.Fatal("C session extension")
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	c2, err := dialTest(s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(time.Second))
	if err = writeAll(c2, []byte{Hello, 0, 3, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err = c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("short frame accepted")
	}
}

func TestPSNRSetMemberDataBroadcastMergeAndErrors(t *testing.T) {
	s := launch(t, DefaultConfig())
	host := dial(t, s, "Host120")
	guest := dial(t, s, "Guest120")

	// Create room with initial Sony/ACV member binattr 0x0058 (must remain 100% preserved).
	var initAttr enc
	initAttr.n16(0x0058)
	initAttr.b(1)
	initAttr.blob([]byte{0xDE, 0xAD, 0xBE, 0xEF})

	var createBody enc
	createBody.b(10)
	createBody.n32(0)
	createBody.blob(nil)
	createBody.blob(nil)
	createBody.blob(initAttr)
	created := host.call(CreateRoom, createBody, RoomJoined)
	rid := u64(created)

	var joinBody enc
	joinBody.n64(rid)
	joinBody.blob(initAttr)
	guest.call(JoinRoom, joinBody, RoomJoined)

	// 1. Canonical SetMemberData (0x19: room:u64 | attrs:blob) adds sideband 120 FPS attr (0x7F31)
	// without touching 0x0058, and broadcasts 0xA9 (PSNR_MEMBER_DATA) to all room members.
	var fpsAttr enc
	fpsAttr.n16(0x7F31)
	fpsAttr.b(1)
	fpsAttr.blob([]byte("120FPS"))

	var setReq enc
	setReq.n64(rid)
	setReq.blob(fpsAttr)
	host.call(SetMemberData, setReq, OK)

	wantMerged := append(append([]byte(nil), initAttr...), fpsAttr...)
	for _, recipient := range []*peer{guest, host} {
		push := recipient.push(MemberData)
		// Exact sceNpMatching2.c:1010 + 1125 framing:
		// room:u64 | mid:u16 | team:u8 | prev_team:u8 | group_id:u8 | flag_attr:u32 | prev_flag_attr:u32 | attrs:blob
		if len(push) != 23+len(wantMerged) {
			t.Fatalf("MemberData push len = %d, want %d (%x)", len(push), 23+len(wantMerged), push)
		}
		if u64(push[0:8]) != rid || u16(push[8:10]) != 1 {
			t.Fatalf("MemberData header room/mid mismatch: %x", push[:10])
		}
		if push[10] != 0 || push[11] != 0 || push[12] != 0 || u32(push[13:17]) != 0 || u32(push[17:21]) != 0 {
			t.Fatalf("MemberData initial meta mismatch: %x", push[10:21])
		}
		if int(u16(push[21:23])) != len(wantMerged) || !bytes.Equal(push[23:], wantMerged) {
			t.Fatalf("MemberData merged attrs = %x, want %x", push[23:], wantMerged)
		}
	}

	// 2. Extended SetMemberData with team + flagFilter + flagAttr updates metadata and emits prev values.
	var extReq enc
	extReq.n64(rid)
	extReq.b(2)            // new_team = 2
	extReq.n32(0x000000FF) // flag_filter
	extReq.n32(0x000000A5) // flag_attr
	extReq.blob(nil)       // metadata-only update preserves existing binattrs
	host.call(SetMemberData, extReq, OK)

	metaPush := guest.push(MemberData)
	if len(metaPush) != 23 || metaPush[10] != 2 || metaPush[11] != 0 || u32(metaPush[13:17]) != 0xA5 || u32(metaPush[17:21]) != 0 {
		t.Fatalf("extended MemberData push mismatch: %x", metaPush)
	}
	_ = host.push(MemberData)

	// 3. Late joiner receives the updated merged member binattrs in ROOM_JOINED (0x90).
	late := dial(t, s, "LateJoiner")
	joined := join(late, rid)
	if !bytes.Contains(joined, wantMerged) {
		t.Fatalf("ROOM_JOINED for late joiner did not contain updated member binattrs")
	}

	// 4. Member #7 (mid == 7) regression + explicit 0xFE tagged header (including group_id = 0 clear):
	// Join 4 more peers after Host(1), Guest(2), LateJoiner(3) so peer7 gets mid == 7.
	var peer7 *peer
	for idx := 4; idx <= 7; idx++ {
		p := dial(t, s, "Member"+string(rune('0'+idx)))
		join(p, rid)
		if idx == 7 {
			peer7 = p
		}
	}
	var m7Set enc
	m7Set.n64(rid)
	m7Set.b(0xFE)
	m7Set.b(0x07)          // set team + group + flags
	m7Set.b(1)             // team = 1
	m7Set.b(3)             // group_id = 3
	m7Set.n32(0xFFFFFFFF)  // flag_filter
	m7Set.n32(0x00000042)  // flag_attr
	m7Set.blob(fpsAttr)
	peer7.call(SetMemberData, m7Set, OK)
	p7Push := host.push(MemberData)
	if u16(p7Push[8:10]) != 7 || p7Push[10] != 1 || p7Push[12] != 3 || u32(p7Push[13:17]) != 0x42 {
		t.Fatalf("Member #7 tagged SetMemberData push mismatch: %x", p7Push)
	}
	// Clear group_id back to 0 explicitly via 0xFE mask bit 1.
	var m7ClearGrp enc
	m7ClearGrp.n64(rid)
	m7ClearGrp.b(0xFE)
	m7ClearGrp.b(0x02) // update group_id only
	m7ClearGrp.b(0)
	m7ClearGrp.b(0)    // group_id = 0
	m7ClearGrp.n32(0)
	m7ClearGrp.n32(0)
	m7ClearGrp.blob(nil)
	peer7.call(SetMemberData, m7ClearGrp, OK)
	p7ClrPush := host.push(MemberData)
	if u16(p7ClrPush[8:10]) != 7 || p7ClrPush[10] != 1 || p7ClrPush[12] != 0 || u32(p7ClrPush[13:17]) != 0x42 {
		t.Fatalf("Member #7 group_id=0 clear mismatch: %x", p7ClrPush)
	}

	// 5. Error handling: outsider -> ENotInRoom, missing room -> ENotFound, bad payload -> EBadRequest.
	outsider := dial(t, s, "Outsider")
	assertError(t, outsider, SetMemberData, setReq, ENotInRoom)
	var missingReq enc
	missingReq.n64(999999)
	missingReq.blob(fpsAttr)
	assertError(t, host, SetMemberData, missingReq, ENotFound)
	assertError(t, host, SetMemberData, nil, EBadRequest)
	var badAttrReq enc
	badAttrReq.n64(rid)
	badAttrReq.blob([]byte{0x00, 0x01, 0x99}) // invalid attr kind 0x99
	assertError(t, host, SetMemberData, badAttrReq, EBadRequest)
}

func TestPSNRSameWANIPMultiClient120HzRelayAnd10PlayerStreams(t *testing.T) {
	s := launch(t, DefaultConfig())
	if s.cfg.UDPPacketsPerSecond != 6000 {
		t.Fatalf("DefaultConfig().UDPPacketsPerSecond = %d, want 6000", s.cfg.UDPPacketsPerSecond)
	}

	const numRoomPeers = 10 // 4v4 + 2 Operators
	peers := make([]*peer, numRoomPeers)
	names := [numRoomPeers]string{
		"LanPilot1", "LanPilot2", "LanPilot3", "LanPilot4", "Remote5",
		"Remote6", "Remote7", "Remote8", "OperAlpha", "OperBravo",
	}
	for i := 0; i < numRoomPeers; i++ {
		peers[i] = dial(t, s, names[i])
	}
	rid := create(peers[0], numRoomPeers)
	for i := 1; i < numRoomPeers; i++ {
		join(peers[i], rid)
	}

	// 1. Verify 10-player TCP fallback stream cap (N-1 = 9 simultaneous streams for one peer;
	// previously capped at 8 which failed on the 9th peer with ELimit).
	srcLegs := make([]*peer, numRoomPeers-1)
	dstLegs := make([]*peer, numRoomPeers-1)
	for i := 1; i < numRoomPeers; i++ {
		leg := streamDial(t, s, StreamConnect, streamConnectBody(peers[0], peers[i].id))
		offer := peers[i].push(StreamOffer)
		var acc enc
		acc.n32(peers[i].id)
		acc.n32(peers[i].token)
		acc.n32(u32(offer))
		target := streamDial(t, s, StreamAccept, acc)
		for _, l := range []*peer{leg, target} {
			typ, _, body := l.read()
			if typ != StreamReady || len(body) != 0 {
				t.Fatalf("peer %d stream leg failed (got type 0x%x body %x)", i, typ, body)
			}
		}
		srcLegs[i-1] = leg
		dstLegs[i-1] = target
	}
	for _, l := range srcLegs {
		_ = l.c.Close()
	}
	for _, l := range dstLegs {
		_ = l.c.Close()
	}

	// 2. Multi-client same-WAN-IP (127.0.0.1 LAN/CGNAT) 120 Hz PSNR UDP relay test:
	// 4 LAN/CGNAT clients sharing 1 WAN IP in a 10-player room each send to 9 peers at 120 Hz
	// = 4 * 9 * 120 = 4,320 pps (> old 1,200 pps cap, <= 6,000 pps authenticated IP cap,
	// and 1,080 pps/client <= 3,000 pps per-client cap).
	udps := make([]testUDP, numRoomPeers)
	for i := 0; i < numRoomPeers; i++ {
		u := udpPeer(t, s, peers[i])
		if uc, ok := u.(*net.UDPConn); ok {
			_ = uc.SetReadBuffer(4 << 20)
			_ = uc.SetWriteBuffer(4 << 20)
		}
		udps[i] = u
	}

	// If running on sandboxed memoryUDP (32-slot channel), skip high-volume socket burst
	// while still verifying handleUDP per-client isolation and frozen /api/map v1 & v2 schemas.
	_, usingMemUDP := udps[0].(*memoryUDP)
	srvAddr, _ := net.ResolveUDPAddr("udp4", s.Addr().String())

	if !usingMemUDP {
		const (
			lanSenders = 4
			frames     = 120
			wantTotal  = lanSenders * (numRoomPeers - 1) * frames // 4,320 packets
		)
		wantRx := make([]int, numRoomPeers)
		for dst := 0; dst < numRoomPeers; dst++ {
			if dst < lanSenders {
				wantRx[dst] = (lanSenders - 1) * frames // 360
			} else {
				wantRx[dst] = lanSenders * frames // 480
			}
		}

		gotRx := make([]int, numRoomPeers)
		var rxWG sync.WaitGroup
		rxWG.Add(numRoomPeers)
		for dst := 0; dst < numRoomPeers; dst++ {
			go func(idx int) {
				defer rxWG.Done()
				buf := make([]byte, 1509)
				for gotRx[idx] < wantRx[idx] {
					_ = udps[idx].SetReadDeadline(time.Now().Add(4 * time.Second))
					n, _, err := udps[idx].ReadFromUDP(buf)
					if err != nil {
						return
					}
					if n >= 9 && string(buf[:4]) == "PSNR" && buf[4] == 3 {
						gotRx[idx]++
					}
				}
			}(dst)
		}

		var txWG sync.WaitGroup
		txWG.Add(lanSenders)
		for src := 0; src < lanSenders; src++ {
			go func(senderIdx int) {
				defer txWG.Done()
				payload := make([]byte, 48)
				copy(payload, "PSNR120")
				for f := 0; f < frames; f++ {
					be.PutUint32(payload[8:12], uint32(f))
					for dst := 0; dst < numRoomPeers; dst++ {
						if dst == senderIdx {
							continue
						}
						pkt := relayPacket(peers[senderIdx], peers[dst].id, payload)
						if _, err := udps[senderIdx].WriteToUDP(pkt, srvAddr); err != nil {
							t.Errorf("LAN sender %d write err: %v", senderIdx, err)
							return
						}
					}
					// Pace 120 frames at ~2ms/frame (~240ms total, well inside a single 1s rate window).
					time.Sleep(2 * time.Millisecond)
				}
			}(src)
		}

		txWG.Wait()
		rxWG.Wait()

		totalGot := 0
		for i, c := range gotRx {
			totalGot += c
			if c != wantRx[i] {
				t.Errorf("peer %d (%s) got %d/%d relayed packets", i, names[i], c, wantRx[i])
			}
		}
		if totalGot != wantTotal {
			t.Fatalf("LAN/CGNAT 120 Hz PSNR burst got %d/%d packets", totalGot, wantTotal)
		}
		st := s.snapshotStats()
		if st.PSNRUDPPacketsRelayed != wantTotal || st.PSNRUDPRateDrops != 0 {
			t.Fatalf("PSNR telemetry = relayed:%d drops:%d, want relayed:%d drops:0",
				st.PSNRUDPPacketsRelayed, st.PSNRUDPRateDrops, wantTotal)
		}
	}

	// 3. Per-client byte budget (2 MiB/s) isolates one noisy client on a shared WAN IP
	// without blocking a sibling LAN client on the exact same WAN IP!
	s.mu.Lock()
	noisy := s.users[peers[0].id]
	noisy.udpRateAt = time.Now()
	noisy.udpRateBytes = psnrMaxUDPBytesPerSecClient
	if k := noisy.key; s.limits[k] != nil {
		s.limits[k].udp = 0
	}
	s.mu.Unlock()

	_, _ = udps[0].WriteToUDP(relayPacket(peers[0], peers[1].id, []byte("over-budget")), srvAddr)
	_ = udps[1].SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	if _, _, err := udps[1].ReadFromUDP(make([]byte, 1509)); err == nil {
		t.Fatal("expected over-budget client packet to be dropped by per-client UDP limiter")
	}
	if s.psnrUDPRateDrops.Load() == 0 {
		t.Fatal("expected psnr_udp_rate_drops > 0 when per-client UDP limit tripped")
	}
	// Sibling LAN client peers[2] on the SAME WAN IP still relays cleanly to peers[1]!
	_, _ = udps[2].WriteToUDP(relayPacket(peers[2], peers[1].id, []byte("lan-sibling-ok")), srvAddr)
	_ = udps[1].SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1509)
	n, _, err := udps[1].ReadFromUDP(buf)
	if err != nil || !bytes.Equal(buf[9:n], []byte("lan-sibling-ok")) {
		t.Fatalf("same-WAN-IP sibling client blocked by noisy client's per-client limiter: err=%v", err)
	}

	// 4. Verify frozen /api/map (v1 and v2) schemas have zero extra top-level keys!
	h := s.Handler()
	checkFrozenKeys := func(path string, wantKeys []string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("GET %s status=%d", path, rec.Code)
		}
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if len(raw) != len(wantKeys) {
			t.Fatalf("%s top-level key count = %d (%v), want %d (%v)", path, len(raw), raw, len(wantKeys), wantKeys)
		}
		for _, k := range wantKeys {
			if _, ok := raw[k]; !ok {
				t.Fatalf("%s missing required frozen key %q", path, k)
			}
		}
	}
	checkFrozenKeys("/api/map", []string{"updated_unix", "total_pilots", "open_rooms", "in_match", "regions"})
	checkFrozenKeys("/api/map?v=2", []string{"updated_unix", "total_pilots", "overed_pilots", "unranked_pilots", "open_rooms", "in_match", "regions"})

	// 5. Verify zero heap allocations per relayed packet on steady-state handleUDP over *net.UDPConn.
	if !usingMemUDP {
		if uc, ok := udps[0].(*net.UDPConn); ok {
			srcAddr := uc.LocalAddr().(*net.UDPAddr)
			s.mu.Lock()
			for _, cl := range s.users {
				cl.udpRateAt = time.Time{}
				cl.udpRatePkts = 0
				cl.udpRateBytes = 0
			}
			for _, b := range s.limits {
				b.at = time.Time{}
				b.udp = 0
			}
			s.mu.Unlock()
			pkt := []byte(relayPacket(peers[0], peers[1].id, []byte("zero-alloc-120hz-frame")))
			allocs := testing.AllocsPerRun(200, func() {
				s.handleUDP(pkt, srcAddr)
			})
			// Drain test receiver socket.
			drainBuf := make([]byte, 1509)
			for {
				_ = udps[1].SetReadDeadline(time.Now().Add(15 * time.Millisecond))
				if _, _, err := udps[1].ReadFromUDP(drainBuf); err != nil {
					break
				}
			}
			if allocs != 0 {
				t.Fatalf("handleUDP allocated %.2f objects/packet on steady-state *net.UDPConn, want 0", allocs)
			}
		}
	}
}
