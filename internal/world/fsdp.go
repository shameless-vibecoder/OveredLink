// SPDX-License-Identifier: MIT
package world

import "github.com/shameless-vibecoder/OveredLink/internal/worldcore"

const (
	SYN             = worldcore.SYN
	SYNACK          = worldcore.SYNACK
	AccountingACK   = worldcore.AccountingACK
	ACK             = worldcore.ACK
	Heartbeat       = worldcore.Heartbeat
	Data            = worldcore.Data
	DataACK         = worldcore.DataACK
	Continuation    = worldcore.Continuation
	ContinuationACK = worldcore.ContinuationACK
	FIN             = worldcore.FIN
	FINACK          = worldcore.FINACK
	Reset           = worldcore.Reset
	MaxMessageSize  = worldcore.MaxMessageSize
	receiveCapacity = worldcore.ReceiveCapacity
)

var errFSDP = worldcore.ErrFSDP

type FSDPPacket = worldcore.FSDPPacket
type RPC = worldcore.RPC
type FSDPConn = worldcore.FSDPConn

type fragmentAssembly struct {
	worldcore.FragmentAssembly
}

func (a *fragmentAssembly) addLimit(b []byte, maxTotal int) ([]byte, error) {
	return a.AddLimit(b, maxTotal)
}

func (a *fragmentAssembly) add(b []byte) ([]byte, error) {
	return a.Add(b)
}

func ParseFSDP(b []byte) (FSDPPacket, error) {
	return worldcore.ParseFSDP(b)
}

func SYNPayloadWithHeader(platform, product byte, capacity uint32) []byte {
	return worldcore.SYNPayloadWithHeader(platform, product, capacity)
}

func SYNPayload(capacity uint32) []byte {
	return worldcore.SYNPayload(capacity)
}

func seqDistance(a, b uint16) uint16 { return (a - b) & 4095 }

func EncodeRPC(r RPC) []byte {
	return worldcore.EncodeRPC(r)
}

func DecodeRPC(b []byte) (RPC, error) {
	return worldcore.DecodeRPC(b)
}

func DecodeRPCMax(b []byte, maxSize int) (RPC, error) {
	return worldcore.DecodeRPCMax(b, maxSize)
}

func OKResponse(body []byte) []byte {
	return worldcore.OKResponse(body)
}

func ResponseBody(b []byte) ([]byte, error) {
	return worldcore.ResponseBody(b)
}

func EncodeBody(raw []byte) []byte {
	return worldcore.EncodeBody(raw)
}

func DecodeBody(b []byte) ([]byte, error) {
	return worldcore.DecodeBody(b)
}

func DecodeBodyMax(b []byte, maxSize int) ([]byte, error) {
	return worldcore.DecodeBodyMax(b, maxSize)
}

func EncodeFragment(id, total uint32, index uint16, payload []byte) ([]byte, error) {
	return worldcore.EncodeFragment(id, total, index, payload)
}

func NewFSDPConn(initial uint16) *FSDPConn {
	return worldcore.NewFSDPConn(initial)
}
