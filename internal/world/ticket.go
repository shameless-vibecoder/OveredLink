// SPDX-License-Identifier: MIT
package world

import "github.com/shameless-vibecoder/OveredLink/internal/worldcore"

const (
	DefaultACVComID        = worldcore.DefaultACVComID
	DefaultACVDComID       = worldcore.DefaultACVDComID
	DefaultACVServiceID    = worldcore.DefaultACVServiceID
	DefaultACVDServiceID   = worldcore.DefaultACVDServiceID
	OVRLTicketCookiePrefix = worldcore.OVRLTicketCookiePrefix
)

type TicketVerifierOptions = worldcore.TicketVerifierOptions
type TicketPublicKey = worldcore.TicketPublicKey

func DefaultACVServiceIDs() []string {
	return worldcore.DefaultACVServiceIDs()
}

func DefaultACVDServiceIDs() []string {
	return worldcore.DefaultACVDServiceIDs()
}

func DefaultOVRLServiceIDs() []string {
	return worldcore.DefaultOVRLServiceIDs()
}

func ComIDForServiceID(serviceID string) (string, bool) {
	return worldcore.ComIDForServiceID(serviceID)
}

func LoadTicketPublicKeyFile(path string) (*TicketPublicKey, error) {
	return worldcore.LoadTicketPublicKeyFile(path)
}

func ParseTicketPublicKey(pemBytes []byte) (*TicketPublicKey, error) {
	return worldcore.ParseTicketPublicKey(pemBytes)
}

func NewRPCNTicketVerifier(pub *TicketPublicKey, opts TicketVerifierOptions) (func(ticket, sessionKey []byte) (onlineID string, ok bool), error) {
	return worldcore.NewRPCNTicketVerifier(pub, opts)
}

func NewRPCNTicketVerifierWithService(pub *TicketPublicKey, opts TicketVerifierOptions) (func(ticket, sessionKey []byte) (onlineID, serviceID string, ok bool), error) {
	return worldcore.NewRPCNTicketVerifierWithService(pub, opts)
}
