// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// Every identity, ticket and payload in this file is synthetic.
const pilot = "Synth_Pilot-01"

var handoffOptions = [8]uint32{65536, 65536, 16384, 16384, 128, 300000, 25000, 12}

type handoff struct {
	id  uint64
	key []byte
}

func startWorld(t *testing.T) *Server {
	t.Helper()
	s, e := New(Config{GateAddr: "127.0.0.1:0", GameAddr: "127.0.0.1:0", AdvertiseIPv4: "127.0.0.1", PrivateKey: rsaKey(t)})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func sessionCount(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

func dialGate(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c, e := net.Dial("tcp4", s.GateAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func oaep(t *testing.T, s *Server, plaintext []byte) []byte {
	t.Helper()
	b, e := rsa.EncryptOAEP(sha1.New(), rand.Reader, &s.cfg.PrivateKey.PublicKey, plaintext, nil)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// gateCall sends one Gate record and returns the response body that follows
// the 16-byte zero prefix.
func gateCall(t *testing.T, c net.Conn, command uint32, body []byte) []byte {
	t.Helper()
	req := GateRecord{Command: command, Correlation: 0x1000 + command, Parameter: 0x0102030405060708, Body: body}
	if e := WriteGateRecord(c, req); e != nil {
		t.Fatal(e)
	}
	r, e := ReadGateRecord(c)
	if e != nil {
		t.Fatalf("gate cmd %d: %v", command, e)
	}
	if r.Command != 0 || r.Correlation != req.Correlation || r.Parameter != req.Parameter {
		t.Fatalf("gate cmd %d: envelope %d/%#x/%#x", command, r.Command, r.Correlation, r.Parameter)
	}
	if len(r.Body) < 16 || !bytes.Equal(r.Body[:16], make([]byte, 16)) {
		t.Fatalf("gate cmd %d: response prefix %x", command, r.Body)
	}
	return r.Body[16:]
}

// syntheticTicket lays out a version 3.0 ticket body TLV with zeroed members
// around the online ID; nothing in it comes from a real ticket.
func syntheticTicket(onlineID string) []byte {
	tlv := func(typ uint16, value []byte) []byte {
		b := make([]byte, 4, 4+len(value))
		binary.BigEndian.PutUint16(b, typ)
		binary.BigEndian.PutUint16(b[2:], uint16(len(value)))
		return append(b, value...)
	}
	id := make([]byte, 32)
	copy(id, onlineID)
	// Members: serial, issuer, issued, expires, account, online ID, region.
	var body []byte
	body = append(body, tlv(8, make([]byte, 20))...)
	body = append(body, tlv(1, make([]byte, 4))...)
	body = append(body, tlv(7, make([]byte, 8))...)
	body = append(body, tlv(7, make([]byte, 8))...)
	body = append(body, tlv(2, make([]byte, 8))...)
	body = append(body, tlv(4, id)...)
	body = append(body, tlv(8, make([]byte, 4))...)
	section := tlv(0x3000, body)
	out := []byte{0x31, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[4:], uint32(len(section)))
	return append(out, section...)
}

// gateLogin runs cmd 2 -> cmd 1 -> cmd 3 and validates every response.
func gateLogin(t *testing.T, s *Server, statusF2, ticket []byte) handoff {
	t.Helper()
	c := dialGate(t, s)
	pub := &s.cfg.PrivateKey.PublicKey

	status, e := (GetServiceStatus{F1: 1, F2: statusF2, F4: 1}).MarshalBinary()
	if e != nil {
		t.Fatal(e)
	}
	sig := gateCall(t, c, 2, oaep(t, s, status))
	if len(sig) != 256 {
		t.Fatalf("status response is %d bytes", len(sig))
	}
	plain, e := RecoverX931(pub, sig)
	if e != nil {
		t.Fatal(e)
	}
	var service GetServiceStatusResponse
	if e = service.UnmarshalBinary(plain); e != nil || service.F1 != 2 {
		t.Fatalf("GetServiceStatusResponse %+v: %v", service, e)
	}

	exchange := make([]byte, 16)
	binary.BigEndian.PutUint32(exchange, 1)
	if _, e = rand.Read(exchange[8:]); e != nil {
		t.Fatal(e)
	}
	sig = gateCall(t, c, 1, oaep(t, s, exchange))
	if len(sig) != 256 {
		t.Fatalf("key response is %d bytes", len(sig))
	}
	key, e := RecoverX931(pub, sig)
	if e != nil || len(key) != 16 || !bytes.Equal(key[:8], exchange[8:]) {
		t.Fatalf("session key %x does not echo the challenge: %v", key, e)
	}
	if bytes.Equal(key[8:], make([]byte, 8)) {
		t.Fatal("session key has no server half")
	}

	body := gateCall(t, c, 3, ticket)
	if len(body) != 48 {
		t.Fatalf("handoff is %d bytes", len(body))
	}
	h := handoff{id: binary.BigEndian.Uint64(body), key: key}
	port := s.GameAddr().(*net.UDPAddr).Port
	if h.id == 0 || !net.IP(body[8:12]).Equal(net.IPv4(127, 0, 0, 1)) || int(binary.BigEndian.Uint16(body[12:])) != port || body[14] != 0 || body[15] != 0 {
		t.Fatalf("handoff header %x, want port %d", body[:16], port)
	}
	var options [8]uint32
	for i := range options {
		options[i] = binary.BigEndian.Uint32(body[16+4*i:])
	}
	if options != handoffOptions {
		t.Fatalf("handoff options %v", options)
	}
	// The handoff ends the exchange: the Gate hangs up.
	if _, e = ReadGateRecord(c); e == nil || errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatalf("gate stayed open after the handoff: %v", e)
	}
	return h
}

// gameClient is an independent UDP Game client built on fsdpPeer.
type gameClient struct {
	t     *testing.T
	conn  *net.UDPConn
	sess  handoff
	np    []byte
	peer  fsdpPeer
	nonce uint64
	corr  uint32
}

func npID(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}

func dialGame(t *testing.T, s *Server) *net.UDPConn {
	t.Helper()
	conn, e := net.DialUDP("udp4", nil, s.GameAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func newGameClient(t *testing.T, s *Server, sess handoff, name string, seq uint16) *gameClient {
	t.Helper()
	return &gameClient{t: t, conn: dialGame(t, s), sess: sess, np: npID(name), peer: fsdpPeer{seq: seq}}
}

// seal builds one client datagram under a fresh nonce.
func (g *gameClient) seal(id uint64, flag byte, np []byte, p FSDPPacket) []byte {
	g.t.Helper()
	raw, e := p.MarshalBinary()
	if e != nil {
		g.t.Fatal(e)
	}
	g.nonce++
	nonce := make([]byte, 11)
	nonce[0] = 0xc1
	binary.BigEndian.PutUint64(nonce[3:], g.nonce)
	out, e := SealClientPacket(g.sess.key, nonce, id, flag, np, raw)
	if e != nil {
		g.t.Fatal(e)
	}
	return out
}

func (g *gameClient) write(conn *net.UDPConn, datagram []byte) {
	g.t.Helper()
	if _, e := conn.Write(datagram); e != nil {
		g.t.Fatal(e)
	}
}

func (g *gameClient) send(flag byte, p FSDPPacket) {
	g.t.Helper()
	g.write(g.conn, g.seal(g.sess.id, flag, g.np, p))
}

// read returns the next server packet and its datagram size, or false when
// nothing arrives in time. Every datagram must authenticate and parse.
func (g *gameClient) read(conn *net.UDPConn, wait time.Duration) (FSDPPacket, int, bool) {
	g.t.Helper()
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	n, e := conn.Read(buf)
	if errors.Is(e, os.ErrDeadlineExceeded) {
		return FSDPPacket{}, 0, false
	}
	if e != nil {
		g.t.Fatal(e)
	}
	raw, e := OpenServerPacket(g.sess.key, buf[:n])
	if e != nil {
		g.t.Fatalf("server datagram failed authentication: %v", e)
	}
	p, e := ParseFSDP(raw)
	if e != nil {
		g.t.Fatalf("server sent malformed FSDP %x", raw)
	}
	return p, n, true
}

// await reads until a packet of the wanted type arrives.
func (g *gameClient) await(typ byte) (FSDPPacket, int) {
	g.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if p, n, ok := g.read(g.conn, 250*time.Millisecond); ok && p.Type == typ {
			return p, n
		}
	}
	g.t.Fatalf("no packet of type %#x", typ)
	return FSDPPacket{}, 0
}

// silent fails if anything at all arrives on conn.
func (g *gameClient) silent(conn *net.UDPConn, wait time.Duration) {
	g.t.Helper()
	if p, _, ok := g.read(conn, wait); ok {
		g.t.Fatalf("unexpected reply of type %#x", p.Type)
	}
}

// quiet tolerates only bare ACKs and retransmissions of data already received.
func (g *gameClient) quiet(wait time.Duration) {
	g.t.Helper()
	deadline := time.Now().Add(wait)
	for time.Until(deadline) > 0 {
		p, _, ok := g.read(g.conn, time.Until(deadline))
		if !ok {
			return
		}
		gap := seqDistance(p.Seq, g.peer.ack)
		if p.Type == ACK || isData(p.Type) && (gap == 0 || gap >= 2048) {
			continue
		}
		g.t.Fatalf("unexpected packet of type %#x", p.Type)
	}
}

// connect sends the authenticated SYN and checks the SYN+ACK.
func (g *gameClient) connect() {
	g.t.Helper()
	syn := g.seal(g.sess.id, 1, g.np, g.peer.syn())
	if len(syn) != 67 {
		g.t.Fatalf("authenticated SYN is %d bytes", len(syn))
	}
	g.write(g.conn, syn)
	p, n := g.await(SYNACK)
	if n != 42 || p.Ack != g.peer.seq || !bytes.Equal(p.Payload, SYNPayload(receiveCapacity)) {
		g.t.Fatalf("SYN+ACK of %d bytes: %+v, want ack %d", n, p, g.peer.seq)
	}
	g.peer.ack = p.Seq
}

// callRaw sends one request and returns the body of the matching response,
// acknowledging every data packet on the way.
func (g *gameClient) callRaw(flag byte, id uint32, body []byte) []byte {
	g.t.Helper()
	g.corr++
	for _, p := range g.peer.request(g.t, RPC{ID: id, Correlation: g.corr, Body: body}) {
		g.send(flag, p)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		p, _, ok := g.read(g.conn, 250*time.Millisecond)
		if !ok {
			continue
		}
		rpcs := g.peer.absorb(g.t, []FSDPPacket{p})
		if isData(p.Type) {
			g.send(0, g.peer.ackPacket())
		}
		for _, r := range rpcs {
			if r.ID != 0 || r.Correlation != g.corr {
				g.t.Fatalf("RPC %d/%d answered as %d/%d", id, g.corr, r.ID, r.Correlation)
			}
			return r.Body
		}
	}
	g.t.Fatalf("RPC %d: no response", id)
	return nil
}

func (g *gameClient) call(flag byte, id uint32, request any) []byte {
	g.t.Helper()
	body, e := MarshalProto(request)
	if e != nil {
		g.t.Fatal(e)
	}
	return g.callRaw(flag, id, body)
}

// decodeOK checks the 16-byte zero prefix and decodes what follows; a nil
// message means the payload must be empty.
func decodeOK(t *testing.T, id uint32, response []byte, message any) {
	t.Helper()
	body, e := ResponseBody(response)
	if e != nil || !bytes.Equal(response[:16], make([]byte, 16)) {
		t.Fatalf("RPC %d: response prefix %x: %v", id, response, e)
	}
	if message == nil {
		if len(body) != 0 {
			t.Fatalf("RPC %d: unexpected payload %x", id, body)
		}
		return
	}
	if e = UnmarshalProto(body, message); e != nil {
		t.Fatalf("RPC %d: %v\n%s", id, e, DumpProto(body))
	}
}

func TestWorldEndToEnd(t *testing.T) {
	s := startWorld(t)
	// f2 is deliberately unrelated to the pilot and not a valid identity.
	sess := gateLogin(t, s, []byte("unrelated status value!"), syntheticTicket(pilot))
	if n := sessionCount(s); n != 1 {
		t.Fatalf("%d sessions after the handoff", n)
	}
	// Starting at 4094 wraps the client sequence during login.
	g := newGameClient(t, s, sess, pilot, 4094)
	g.connect()

	// RPC 902 rides on the packet that acknowledges the SYN+ACK.
	decodeOK(t, 902, g.call(1, 902, WaitForUserLogin{F1: []byte(pilot), F2: 1}), nil)

	var clock ServerTime
	decodeOK(t, 1095, g.call(0, 1095, GetServerDateTime{}), &clock)
	d, year := clock.F1, uint32(time.Now().UTC().Year())
	if d.F1 < year-1 || d.F1 > year+1 || d.F2 < 1 || d.F2 > 12 || d.F3 < 1 || d.F3 > 31 || d.F4 > 23 || d.F5 > 59 || d.F6 > 60 || d.F7 > 999 {
		t.Fatalf("server time %+v", d)
	}

	var ping ServerPing
	decodeOK(t, 1103, g.call(0, 1103, ServerPing{F1: 0x1122334455}), &ping)
	if ping.F1 != 0x1122334455 {
		t.Fatalf("ping echo %#x", ping.F1)
	}

	// Before registration, RPC 1001 must stay strictly read-only and return
	// result=1, detail=0x1C (USER_NOT_FOUND) so ACV enters its authentic
	// offline-to-online registration flow instead of wiping local GPROG.DAT.
	if resp := g.call(0, 1001, GetUserInfo{}); len(resp) != 16 || binary.BigEndian.Uint32(resp[0:4]) != 1 || binary.BigEndian.Uint32(resp[4:8]) != rpcErrUserNotFound {
		t.Fatalf("unregistered self RPC 1001 answered with %x, want status=1 detail=0x1c", resp)
	}
	var user UserInfo
	decodeOK(t, 1003, g.call(0, 1003, CreateUserInfo{F2: []byte("alpha"), F3: []byte("beta")}), &user)
	if user.F1 != 1 || string(user.F2) != pilot || user.F3 != 0 || string(user.F4) != "alpha" || string(user.F5) != "beta" {
		t.Fatalf("created user %+v", user)
	}
	decodeOK(t, 1001, g.call(0, 1001, GetUserInfo{}), &user)
	if user.F1 != 1 || string(user.F2) != pilot || user.F3 != 0 {
		t.Fatalf("user after create %+v", user)
	}
	decodeOK(t, 1073, g.call(0, 1073, RequestRegisterPlayer{F2: []byte("gamma"), F3: []byte("delta")}), &user)
	if user.F1 != 1 || string(user.F4) != "gamma" || string(user.F5) != "delta" {
		t.Fatalf("registered player %+v", user)
	}

	decodeOK(t, 1006, g.call(0, 1006, CreateTeam{F3: []byte("Synthetic Team"), F4: []byte("ST"), F7: 2, F9: 3, F10: 4, F11: 5, F20: 7, F22: 6}), &user)
	if user.F1 != 1 || user.F3 != 1 {
		t.Fatalf("created team user %+v", user)
	}
	var team TeamInfo
	decodeOK(t, 1005, g.call(0, 1005, GetTeamInfo{}), &team)
	if team.F1 != 1 || string(team.F3) != "Synthetic Team" || string(team.F4) != "ST" || team.F9 != 3 || team.F10 != 4 || team.F11 != 5 || team.F16 != 2 || team.F20 != 7 || team.F24 != 6 {
		t.Fatalf("own team %+v", team)
	}
	decodeOK(t, 1001, g.call(0, 1001, GetUserInfo{F1: []byte(pilot)}), &user)
	if user.F3 != 1 {
		t.Fatalf("user is not in the new team: %+v", user)
	}

	var teams SearchTeamIDList
	decodeOK(t, 1019, g.call(0, 1019, RequestSearchTeamIDList{}), &teams)
	if len(teams.F1) != 1 || teams.F1[0] != 1 {
		t.Fatalf("team IDs %v", teams.F1)
	}
	var worlds WorldIDList
	decodeOK(t, 1043, g.call(0, 1043, RequestGetWorldIDList{}), &worlds)
	if len(worlds.F1) != 1 || worlds.F1[0] != defaultConquestWorldID {
		t.Fatalf("world IDs %v", worlds.F1)
	}
	var areas AreaIDList
	decodeOK(t, 1010, g.call(0, 1010, RequestGetAreaIDList{}), &areas)
	if len(areas.F1) != 8 || areas.F1[0] != 1 || areas.F1[7] != 8 {
		t.Fatalf("area IDs %v", areas.F1)
	}
	var missions AvailableBossMissionList
	decodeOK(t, 1131, g.call(0, 1131, RequestGetAvailableBossMissionList{F2: 1}), &missions)
	if len(missions.F1) != 0 {
		t.Fatalf("boss missions %+v", missions.F1)
	}
	var money SyncMoneyResult
	decodeOK(t, 1145, g.call(0, 1145, RequestSyncMoney{F4: 500}), &money)
	if money.F1 != 500 {
		t.Fatalf("money fallback %d", money.F1)
	}
	// Independent/offline save parity: F3 carries actual local Au (e.g. 275890) while F4
	// carries the initial baseline (100000). Server must preserve F3 rather than resetting to F4.
	decodeOK(t, 1145, g.call(0, 1145, RequestSyncMoney{F1: 1, F3: 275890, F4: 100000}), &money)
	if money.F1 != 275890 {
		t.Fatalf("money parity expected 275890, got %d", money.F1)
	}
	decodeOK(t, 1136, g.call(0, 1136, RequestCheckValidPlayer{F1: 1}), nil)
	var reg RegulationCheckResult
	decodeOK(t, 1067, g.call(0, 1067, RequestCheckRegulationData{F2: []byte{1, 2, 3}}), &reg)
	decodeOK(t, 1144, g.call(0, 1144, RequestSyncOfflineData{F1: 1, F2: []FixedPartsInfo{{F1: 0, F2: 110, F3: 0}}}), nil)

	var emblem PlayerEmblem
	decodeOK(t, 1054, g.call(0, 1054, RequestGetPlayerEmblem{F1: 1}), &emblem)
	if emblem.F1 == nil {
		t.Fatalf("emblem F1 nil: %+v", emblem)
	}
	acBlob := append(bytes.Repeat([]byte{0x41, 0x43, 0x56, 0x00}, 1024), []byte("end")...)
	decodeOK(t, 1075, g.call(0, 1075, RequestRegisterACData{F1: 1, F2: acBlob}), nil)
	var acData ACData
	decodeOK(t, 1074, g.call(0, 1074, RequestGetACData{F1: 1}), &acData)
	if !bytes.Equal(acData.F1, acBlob) {
		t.Fatalf("ACData round trip len=%d, want %d", len(acData.F1), len(acBlob))
	}
	var areaMenu WorldDataForAreaMenu
	decodeOK(t, 1088, g.call(0, 1088, RequestGetWorldDataForAreaMenu{F1: 1, F2: 13, F5: 16}), &areaMenu)
	if areaMenu.F1 != 13 || len(areaMenu.F2) != 8 || areaMenu.F2[0].F1.F1 != 13 || areaMenu.F2[0].F1.F2 != 1 || areaMenu.F2[7].F1.F2 != 8 {
		t.Fatalf("WorldDataForAreaMenu %+v", areaMenu)
	}
	var worldInfo WorldInfo
	decodeOK(t, 1044, g.call(0, 1044, RequestGetWorldInfo{F1: 13}), &worldInfo)
	if worldInfo.F1 != 13 || worldInfo.F2.F1 < year-1 || worldInfo.F3.F1 < year-1 || worldInfo.F6.F1 < year-1 {
		t.Fatalf("WorldInfo %+v", worldInfo)
	}
	var garage GarageCustomInfo
	decodeOK(t, 1110, g.call(0, 1110, RequestGetGarageCustomInfo{F1: 1}), &garage)
	var inv PartsInventorySize
	decodeOK(t, 1111, g.call(0, 1111, RequestGetPartsInventorySize{F1: 1}), &inv)
	if inv.F1 == 0 {
		t.Fatalf("PartsInventorySize %+v", inv)
	}
	var dlc DLCStatus
	decodeOK(t, 1146, g.call(0, 1146, RequestGetDLCStatus{F1: 1, F2: 2}), &dlc)
	var dlcAdd DLCAdditionalInfo
	decodeOK(t, 1153, g.call(0, 1153, RequestGetDLCAdditionalInfo{F1: 1, F2: 2}), &dlcAdd)
	var smallInv SmallItemInfoList
	decodeOK(t, 1033, g.call(0, 1033, RequestGetMyItemIDList{F1: 1, F2: 100, F3: 0}), &smallInv)
	if len(smallInv.F1) != 1 || smallInv.F1[0].F1 < minServerItemID || smallInv.F1[0].F3 != 110 {
		t.Fatalf("SmallItemInfoList after 1144 sync: %+v", smallInv.F1)
	}
	var welcome WelcomeMessageInfoList
	decodeOK(t, 1093, g.call(0, 1093, RequestGetWelcomeMessageInfoList{F1: 1}), &welcome)
	if len(welcome.F1) == 0 || len(welcome.F1[0].F2) == 0 || len(welcome.F1[0].F3) == 0 {
		t.Fatalf("WelcomeMessageInfoList unexpected: %+v", welcome.F1)
	}
	for _, emptyID := range []uint32{1061, 1064, 1071, 1072, 1094, 1097, 1109, 1147, 1151} {
		decodeOK(t, emptyID, g.callRaw(0, emptyID, nil), nil)
	}
	// Querying a nonexistent other player via 1001 must stay read-only and return
	// result=1, detail=0x1C without allocating a player entry.
	if resp := g.call(0, 1001, GetUserInfo{F1: []byte("Ghost_Pilot")}); len(resp) != 16 || binary.BigEndian.Uint32(resp[0:4]) != 1 || binary.BigEndian.Uint32(resp[4:8]) != rpcErrUserNotFound {
		t.Fatalf("nonexistent 1001 answered with %x, want status=1 detail=0x1c", resp)
	}
	if s.lookupPlayer("Ghost_Pilot") != nil {
		t.Fatal("read-only 1001 allocated Ghost_Pilot")
	}
	// Oversized ACData (>128 KiB) must be rejected.
	if rejected := g.call(0, 1075, RequestRegisterACData{F1: 1, F2: make([]byte, maxACDataBytes+1)}); len(rejected) != 16 || binary.BigEndian.Uint32(rejected) != 1 {
		t.Fatalf("oversized ACData answered with %x", rejected)
	}

	// Unknown RPCs get an empty success; undecodable known ones an error status.
	decodeOK(t, 1999, g.callRaw(0, 1999, []byte{0x08, 0x01}), nil)
	if failed := g.callRaw(0, 1103, []byte{0x08}); len(failed) != 16 || binary.BigEndian.Uint32(failed) != 1 {
		t.Fatalf("malformed request answered with %x", failed)
	}
	// Multi-packet and deflated requests, with identity attached again.
	decodeOK(t, 1999, g.callRaw(1, 1999, noise(6000)), nil)
	decodeOK(t, 1999, g.callRaw(0, 1999, append(noise(2000), make([]byte, 8000)...)), nil)

	// None of these may reach the stream: each is a FIN that would end it.
	fin := FSDPPacket{Seq: (g.peer.seq + 1) & 4095, Ack: g.peer.ack, Type: FIN, Window: 255}
	tag := g.seal(sess.id, 0, nil, fin)
	tag[19] ^= 0x80
	g.write(g.conn, tag)
	ciphertext := g.seal(sess.id, 0, nil, fin)
	ciphertext[len(ciphertext)-1] ^= 1
	g.write(g.conn, ciphertext)
	flag := g.seal(sess.id, 0, nil, fin)
	flag[35] = 1
	g.write(g.conn, flag)
	g.write(g.conn, g.seal(sess.id+1, 0, nil, fin))
	g.write(g.conn, g.seal(sess.id, 1, npID("Other_Pilot"), fin))
	stranger := dialGame(t, s)
	g.write(stranger, g.seal(sess.id, 0, nil, fin))
	g.silent(stranger, 300*time.Millisecond)
	g.quiet(300 * time.Millisecond)
	if n := sessionCount(s); n != 1 {
		t.Fatalf("%d sessions after rejected packets", n)
	}
	decodeOK(t, 1103, g.call(0, 1103, ServerPing{F1: 9}), &ping)
	if ping.F1 != 9 {
		t.Fatalf("ping after rejected packets %d", ping.F1)
	}

	// Heartbeat (05) is answered with a bare ACK of the current sequence.
	g.send(0, FSDPPacket{Seq: g.peer.seq, Ack: g.peer.ack, Type: Heartbeat, Window: 255})
	if p, n := g.await(ACK); n != 34 || p.Ack != g.peer.seq {
		t.Fatalf("heartbeat reply of %d bytes: %+v", n, p)
	}

	// FIN (06) -> FIN+ACK (36), then the session is gone.
	fin = FSDPPacket{Seq: (g.peer.seq + 1) & 4095, Ack: g.peer.ack, Type: FIN, Window: 255}
	g.send(0, fin)
	if p, n := g.await(FINACK); n != 34 || p.Ack != fin.Seq {
		t.Fatalf("FIN+ACK of %d bytes: %+v", n, p)
	}
	if n := sessionCount(s); n != 0 {
		t.Fatalf("%d sessions after FIN", n)
	}
	g.send(0, FSDPPacket{Seq: fin.Seq, Ack: g.peer.ack, Type: Heartbeat, Window: 255})
	g.send(1, g.peer.syn())
	g.silent(g.conn, 300*time.Millisecond)
}

func TestGateRejectsBadExchanges(t *testing.T) {
	s := startWorld(t)
	status, e := (GetServiceStatus{F1: 1}).MarshalBinary()
	if e != nil {
		t.Fatal(e)
	}
	exchange := make([]byte, 16)
	ticket := syntheticTicket(pilot)
	type step struct {
		command uint32
		body    []byte
	}
	ok2, ok1 := step{2, oaep(t, s, status)}, step{1, oaep(t, s, exchange)}
	for _, test := range []struct {
		name  string
		steps []step
	}{
		{"key exchange first", []step{ok1}},
		{"ticket first", []step{{3, ticket}}},
		{"status twice", []step{ok2, ok2}},
		{"ticket before key exchange", []step{ok2, {3, ticket}}},
		{"key exchange twice", []step{ok2, ok1, ok1}},
		{"status after key exchange", []step{ok2, ok1, ok2}},
		{"unknown command", []step{{9, nil}}},
		{"unknown command mid-exchange", []step{ok2, {0, nil}}},
		{"undecryptable status", []step{{2, make([]byte, 256)}}},
		{"partial RSA block", []step{{2, ok2.body[:255]}}},
		{"status is not protobuf", []step{{2, oaep(t, s, []byte{0x08})}}},
		{"short key exchange", []step{ok2, {1, oaep(t, s, exchange[:15])}}},
		{"long key exchange", []step{ok2, {1, oaep(t, s, make([]byte, 17))}}},
		{"oversized status oaep", []step{{2, bytes.Repeat(ok2.body, 3)}}},
		{"oversized key oaep", []step{ok2, {1, bytes.Repeat(ok1.body, 2)}}},
		{"empty ticket", []step{ok2, ok1, {3, nil}}},
		{"oversized ticket", []step{ok2, ok1, {3, make([]byte, maxGateTicketSize+1)}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := dialGate(t, s)
			for i, st := range test.steps {
				if e := WriteGateRecord(c, GateRecord{Command: st.command, Body: st.body}); e != nil {
					t.Fatal(e)
				}
				r, e := ReadGateRecord(c)
				if i < len(test.steps)-1 {
					if e != nil {
						t.Fatalf("step %d: %v", i, e)
					}
					continue
				}
				if e == nil {
					t.Fatalf("step %d answered with command %d", i, r.Command)
				}
				if errors.Is(e, os.ErrDeadlineExceeded) {
					t.Fatal("gate kept the connection open")
				}
			}
		})
	}

	t.Run("short envelope", func(t *testing.T) {
		c := dialGate(t, s)
		if _, e := c.Write([]byte{0, 4, 0, 0, 0, 2}); e != nil {
			t.Fatal(e)
		}
		if _, e := ReadGateRecord(c); e == nil || errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatalf("short envelope: %v", e)
		}
	})
	if n := sessionCount(s); n != 0 {
		t.Fatalf("%d sessions from rejected exchanges", n)
	}
}

func TestGameRejectsUnboundPackets(t *testing.T) {
	s := startWorld(t)
	sess := gateLogin(t, s, nil, syntheticTicket(pilot))
	// The NP ID differs from the ticket only by case and NUL padding.
	g := newGameClient(t, s, sess, "SYNTH_PILOT-01", 10)
	syn := g.peer.syn()

	g.write(g.conn, g.seal(sess.id, 0, nil, syn))
	g.write(g.conn, g.seal(sess.id, 1, g.np, FSDPPacket{Seq: 10, Type: Heartbeat, Window: 255}))
	g.write(g.conn, g.seal(sess.id, 1, g.np, FSDPPacket{Seq: 11, Type: DataACK, Window: 255, Payload: []byte{1}}))
	g.write(g.conn, g.seal(sess.id, 1, npID("Other_Pilot"), syn))
	g.write(g.conn, g.seal(sess.id, 1, npID("Synth_Pilot-0"), syn))
	g.write(g.conn, g.seal(sess.id, 1, make([]byte, 16), syn))
	g.write(g.conn, g.seal(sess.id, 1, npID("bad id!"), syn))
	g.write(g.conn, g.seal(sess.id^1, 1, g.np, syn))
	tampered := g.seal(sess.id, 1, g.np, syn)
	tampered[25] ^= 4
	g.write(g.conn, tampered)
	g.write(g.conn, tampered[:35])
	g.write(g.conn, []byte{0})
	g.silent(g.conn, 400*time.Millisecond)
	s.mu.Lock()
	bound := s.sessions[sess.id].peer != nil
	s.mu.Unlock()
	if bound {
		t.Fatal("a rejected packet bound the session")
	}

	g.connect()
	s.mu.Lock()
	identity := s.sessions[sess.id].identity
	s.mu.Unlock()
	if identity != pilot {
		t.Fatalf("session identity %q", identity)
	}
	decodeOK(t, 902, g.call(1, 902, WaitForUserLogin{F1: []byte(pilot)}), nil)
	var user UserInfo
	decodeOK(t, 1003, g.call(0, 1003, CreateUserInfo{}), &user)
	if string(user.F2) != pilot {
		t.Fatalf("user %+v", user)
	}
	decodeOK(t, 1001, g.call(0, 1001, GetUserInfo{}), &user)
	if string(user.F2) != pilot {
		t.Fatalf("user after 1001 %+v", user)
	}

	// Once bound, a replayed SYN from elsewhere cannot move the session.
	stranger := dialGame(t, s)
	g.write(stranger, g.seal(sess.id, 1, g.np, syn))
	g.silent(stranger, 300*time.Millisecond)
	decodeOK(t, 1103, g.call(0, 1103, ServerPing{F1: 1}), new(ServerPing))
}

func TestGameDevLoginWithoutTicketIdentity(t *testing.T) {
	s := startWorld(t)
	for i, test := range []struct {
		f2   []byte
		name string
	}{
		{nil, "abc"},
		{[]byte("SomeoneElse"), "ABC_def-123"},
		{[]byte("0123456789abcdef"), "0123456789abcdef"},
		{[]byte{0xff, 0x00}, "dev_user-7"},
	} {
		sess := gateLogin(t, s, test.f2, []byte("opaque development ticket"))
		g := newGameClient(t, s, sess, test.name, uint16(4095-i))
		g.connect()
		decodeOK(t, 902, g.call(1, 902, WaitForUserLogin{F1: []byte(test.name)}), nil)
		var user UserInfo
		decodeOK(t, 1003, g.call(0, 1003, CreateUserInfo{}), &user)
		if user.F1 != uint32(i+1) || string(user.F2) != test.name {
			t.Fatalf("%s: user %+v", test.name, user)
		}
		decodeOK(t, 1001, g.call(0, 1001, GetUserInfo{}), &user)
		if user.F1 != uint32(i+1) || string(user.F2) != test.name {
			t.Fatalf("%s: user 1001 %+v", test.name, user)
		}
		// RPC 1162 is answered and then drops the session.
		decodeOK(t, 1162, g.callRaw(0, 1162, nil), nil)
		if n := sessionCount(s); n != 0 {
			t.Fatalf("%s: %d sessions after disconnect", test.name, n)
		}
	}
}

func TestIdentityParsing(t *testing.T) {
	for _, test := range []struct{ in, want string }{
		{"abc", "abc"},
		{"abc\x00\x00\x00", "abc"},
		{"abc\x00junk after NUL", "abc"},
		{"ABC_def-123", "ABC_def-123"},
		{"0123456789abcdef", "0123456789abcdef"},
		{"0123456789abcdef\x00\x00", "0123456789abcdef"},
		{"0123456789abcdefg", ""},
		{"", ""},
		{"\x00abc", ""},
		{"a b", ""},
		{"a.b", ""},
		{"caf\xc3\xa9", ""},
		{"\x00\x00\x00\x00\x00\x00", ""},
	} {
		if got := cleanIdentity([]byte(test.in)); got != test.want {
			t.Errorf("cleanIdentity(%q) = %q, want %q", test.in, got, test.want)
		}
	}

	ticket := syntheticTicket(pilot)
	if got := TicketOnlineID(ticket); got != pilot {
		t.Fatalf("ticket online ID %q", got)
	}
	if got := TicketOnlineID(syntheticTicket("0123456789abcdef")); got != "0123456789abcdef" {
		t.Fatalf("16-character online ID %q", got)
	}
	wrongLength := bytes.Clone(ticket)
	wrongLength[7]++
	wrongSection := bytes.Clone(ticket)
	wrongSection[8] = 0x31
	longMember := bytes.Clone(ticket)
	longMember[14] = 0xff
	for name, bad := range map[string][]byte{
		"empty":         nil,
		"opaque":        []byte("opaque development ticket"),
		"truncated":     ticket[:len(ticket)-1],
		"length field":  wrongLength,
		"other section": wrongSection,
		"member length": longMember,
		"bad online ID": syntheticTicket("not valid!"),
		"long ID":       syntheticTicket("0123456789abcdefg"),
	} {
		if got := TicketOnlineID(bad); got != "" {
			t.Errorf("%s: online ID %q", name, got)
		}
	}
}

func TestGateRecordFraming(t *testing.T) {
	var buf bytes.Buffer
	in := GateRecord{Command: 2, Correlation: 0x0a0b0c0d, Parameter: 0x0102030405060708, Body: []byte{0xaa, 0xbb}}
	if e := WriteGateRecord(&buf, in); e != nil {
		t.Fatal(e)
	}
	want := []byte{
		0, 30, // BE16 TCP record length (12 + 16 + 2)
		0, 0, 0, 1, // BE32 fragment assembly ID
		0, 0, 0, 18, // BE32 total message size (16 + 2)
		0, 0, // BE16 fragment index
		0, 18, // BE16 fragment payload length
		0, 0, 0, 2, // BE32 gate command
		0x0a, 0x0b, 0x0c, 0x0d, // BE32 correlation ID
		1, 2, 3, 4, 5, 6, 7, 8, // BE64 parameter
		0xaa, 0xbb, // body
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("record %x", buf.Bytes())
	}
	out, e := ReadGateRecord(&buf)
	if e != nil || out.Command != in.Command || out.Correlation != in.Correlation || out.Parameter != in.Parameter || !bytes.Equal(out.Body, in.Body) {
		t.Fatalf("read %+v: %v", out, e)
	}
	if e = WriteGateRecord(&buf, GateRecord{}); e != nil {
		t.Fatal(e)
	}
	if out, e = ReadGateRecord(&buf); e != nil || len(out.Body) != 0 {
		t.Fatalf("empty body %+v: %v", out, e)
	}
	for name, raw := range map[string][]byte{
		"empty":          nil,
		"half length":    {0},
		"short fragment": {0, 11, 0, 0, 0, 1, 0, 0, 0, 16, 0, 0, 0},
		"short envelope": {0, 27, 0, 0, 0, 1, 0, 0, 0, 15, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"truncated":      want[:len(want)-1],
	} {
		if _, e := ReadGateRecord(bytes.NewReader(raw)); e == nil {
			t.Errorf("%s: accepted %x", name, raw)
		}
	}
	if e = WriteGateRecord(&buf, GateRecord{Body: make([]byte, 65535-27)}); e == nil {
		t.Error("oversized body")
	}
	if e = WriteGateRecord(&buf, GateRecord{Body: make([]byte, 65535-28)}); e != nil {
		t.Error(e)
	}

	// The Gate prefix sits outside the RSA block, the 48-byte handoff after it.
	if r := OKResponse(make([]byte, 256)); len(r) != 272 {
		t.Errorf("prefixed RSA block is %d bytes", len(r))
	}
}

func TestServerConfigAndLifecycle(t *testing.T) {
	key := rsaKey(t)
	for _, cfg := range []Config{
		{},
		{PrivateKey: key, AdvertiseIPv4: "0.0.0.0"},
		{PrivateKey: key, AdvertiseIPv4: "::1"},
		{PrivateKey: key, AdvertiseIPv4: "not an address"},
	} {
		if _, e := New(cfg); e == nil {
			t.Errorf("accepted config with advertise %q", cfg.AdvertiseIPv4)
		}
	}
	s, e := New(Config{GateAddr: "127.0.0.1:0", GameAddr: "127.0.0.1:0", PrivateKey: key})
	if e != nil {
		t.Fatal(e)
	}
	if s.GateAddr() != nil || s.GameAddr() != nil {
		t.Fatal("addresses before Start")
	}
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	if s.Start() == nil {
		t.Error("started twice")
	}
	if s.GateAddr().(*net.TCPAddr).Port == 0 || s.GameAddr().(*net.UDPAddr).Port == 0 {
		t.Error("ephemeral ports were not resolved")
	}
	idle := dialGate(t, s)
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	// Close drops open Gate connections rather than waiting on them.
	if _, e = idle.Read(make([]byte, 1)); e == nil || errors.Is(e, os.ErrDeadlineExceeded) {
		t.Errorf("idle gate connection after Close: %v", e)
	}
	if e = s.Close(); e != nil {
		t.Error(e)
	}
	if s.Start() == nil {
		t.Error("restarted after Close")
	}
}

func TestGameNATPortRoaming(t *testing.T) {
	s := startWorld(t)
	sess := gateLogin(t, s, nil, syntheticTicket(pilot))
	g := newGameClient(t, s, sess, pilot, 100)
	g.connect()
	decodeOK(t, 902, g.call(1, 902, WaitForUserLogin{F1: []byte(pilot), F2: 1}), nil)

	// Send one Heartbeat on the original port and save the exact datagram for replay tests.
	hb := g.seal(sess.id, 0, nil, FSDPPacket{Seq: g.peer.seq, Ack: g.peer.ack, Type: Heartbeat, Window: 255})
	g.write(g.conn, hb)
	if p, _ := g.await(ACK); p.Ack != g.peer.seq {
		t.Fatalf("initial heartbeat ack=%d want=%d", p.Ack, g.peer.seq)
	}

	// Simulate NAT port rebind onto a new ephemeral UDP socket on the same IP.
	rebound := dialGame(t, s)

	// 1. Replaying the previously seen Heartbeat from the new port MUST NOT roam.
	g.write(rebound, hb)
	g.silent(rebound, 250*time.Millisecond)

	// 2. Sending a fresh-nonce FIN from the new port MUST NOT roam or close the session.
	fin := FSDPPacket{Seq: (g.peer.seq + 1) & 4095, Ack: g.peer.ack, Type: FIN, Window: 255}
	g.write(rebound, g.seal(sess.id, 0, nil, fin))
	g.silent(rebound, 250*time.Millisecond)
	if n := sessionCount(s); n != 1 {
		t.Fatalf("session closed by mismatched-port FIN: count=%d", n)
	}

	// 3. Switching client socket to the rebound NAT port and sending a fresh-nonce RPC
	// roams the bound UDP endpoint seamlessly and delivers the response to the new port.
	oldConn := g.conn
	g.conn = rebound
	var ping ServerPing
	decodeOK(t, 1103, g.call(0, 1103, ServerPing{F1: 0xfeedface}), &ping)
	if ping.F1 != 0xfeedface {
		t.Fatalf("ping after NAT port rebind = %#x", ping.F1)
	}
	// Old socket receives nothing further.
	g.silent(oldConn, 200*time.Millisecond)
}
