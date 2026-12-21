// SPDX-License-Identifier: MIT
package world

import "github.com/shameless-vibecoder/OveredLink/internal/worldcore"

var errPacket = worldcore.ErrPacket

func cwcSeal(key, nonce, aad, pt []byte) ([]byte, []byte, error) {
	return worldcore.CWCSeal(key, nonce, aad, pt)
}

func cwcOpen(key, nonce, aad, ct, tag []byte) ([]byte, error) {
	return worldcore.CWCOpen(key, nonce, aad, ct, tag)
}

func OpenClientPacket(key, p []byte) (sessionID uint64, authFlag byte, npID, fsdp []byte, err error) {
	return worldcore.OpenClientPacket(key, p)
}

func SealServerPacket(key, nonce, fsdp []byte) ([]byte, error) {
	return worldcore.SealServerPacket(key, nonce, fsdp)
}

func OpenServerPacket(key, p []byte) ([]byte, error) {
	return worldcore.OpenServerPacket(key, p)
}

// SealClientPacket is also useful for protocol probes and independent clients.
func SealClientPacket(key, nonce []byte, sessionID uint64, authFlag byte, npID, fsdp []byte) ([]byte, error) {
	return worldcore.SealClientPacket(key, nonce, sessionID, authFlag, npID, fsdp)
}
