// SPDX-License-Identifier: MIT
package world

import (
	"crypto/rsa"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
)

var (
	errRSA        = worldcore.ErrRSA
	errSymlinkKey = worldcore.ErrSymlinkKey
)

// LoadOrGenerateKey persists a PKCS#8 private key and a PKCS#1 RSA public key
// ("RSA PUBLIC KEY", matching OpenSSL 0.9.8o PEM_read_bio_RSAPublicKey).
func LoadOrGenerateKey(dir string) (*rsa.PrivateKey, error) {
	return worldcore.LoadOrGenerateKey(dir)
}

// PublicKeyPEM encodes an RSA public key in OpenSSL 0.9.8o PKCS#1 PEM format.
func PublicKeyPEM(pub *rsa.PublicKey) []byte {
	return worldcore.PublicKeyPEM(pub)
}

func DecryptOAEP(priv *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	return worldcore.DecryptOAEP(priv, ciphertext)
}

func EncryptX931(priv *rsa.PrivateKey, plaintext []byte) ([]byte, error) {
	return worldcore.EncryptX931(priv, plaintext)
}

func RecoverX931(pub *rsa.PublicKey, signature []byte) ([]byte, error) {
	return worldcore.RecoverX931(pub, signature)
}
