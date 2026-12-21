// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"net"
	"testing"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

func TestCustomRPCHandlerHookDispatch(t *testing.T) {
	var seenSess worldcore.SessionView
	var seenReq worldcore.RPC
	wantPayload := []byte("acvd-verdict-war-reply")

	s, err := New(Config{
		PrivateKey:             rsaKey(t),
		AllowUnverifiedTickets: true,
		RPCHandler: worldcore.RPCHandlerFunc(func(sess worldcore.SessionView, req worldcore.RPC) ([]byte, bool) {
			seenSess = sess
			seenReq = req
			return worldcore.OKResponse(wantPayload), false
		}),
	})
	if err != nil {
		t.Fatalf("world.New: %v", err)
	}

	ss := &session{
		id:       0x12345678,
		identity: "VerdictPilot",
		peer:     &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50012},
		conn:     NewFSDPConn(10),
	}
	// Complete FSDP SYN/ACK handshake so SendRPC works.
	syn := FSDPPacket{Seq: 1, Type: SYN, Window: 255, Payload: SYNPayload(16384)}
	synOut, _, _, err := ss.conn.Handle(syn)
	if err != nil || len(synOut) != 1 {
		t.Fatalf("SYN handle failed: %v", err)
	}
	if _, _, _, err := ss.conn.Handle(FSDPPacket{Seq: 1, Ack: synOut[0].Seq, Type: ACK, Window: 255}); err != nil {
		t.Fatalf("ACK handle failed: %v", err)
	}

	s.mu.Lock()
	s.sessions[ss.id] = ss
	s.processSessionRPCsLocked(ss, []RPC{{ID: 2042, Correlation: 99, Body: []byte("vd-ping")}}, false)
	s.mu.Unlock()

	if seenSess.SessionID != ss.id || seenSess.Identity != "VerdictPilot" {
		t.Fatalf("RPCHandler got wrong session view: %+v", seenSess)
	}
	if seenReq.ID != 2042 || seenReq.Correlation != 99 || !bytes.Equal(seenReq.Body, []byte("vd-ping")) {
		t.Fatalf("RPCHandler got wrong request: %+v", seenReq)
	}
}
