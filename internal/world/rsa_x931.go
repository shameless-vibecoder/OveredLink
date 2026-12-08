// SPDX-License-Identifier: MIT
package world

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
)

var (
	errRSA        = errors.New("invalid RSA block or padding")
	errSymlinkKey = errors.New("refusing to read or write symlink key file")
)

func syncDir(dir string) {
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
}

func writeFileAtomic(dir, name string, data []byte, perm os.FileMode, noClobber bool) error {
	target := filepath.Join(dir, name)
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errSymlinkKey
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if noClobber {
		if err := os.Link(tmpPath, target); err != nil {
			return err
		}
		// Remove temp hard link now that target points to the synced inode.
		_ = os.Remove(tmpPath)
		cleanup = false
	} else {
		if err := os.Rename(tmpPath, target); err != nil {
			return err
		}
		cleanup = false
	}
	syncDir(dir)
	return nil
}

// LoadOrGenerateKey persists a PKCS#8 private key and a PKCS#1 RSA public key
// ("RSA PUBLIC KEY", matching OpenSSL 0.9.8o PEM_read_bio_RSAPublicKey).
// Key creation uses O_EXCL and atomic writes so truncated or symlinked files
// are never left in place.
func LoadOrGenerateKey(dir string) (*rsa.PrivateKey, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	if e := os.Chmod(dir, 0700); e != nil {
		return nil, e
	}
	path := filepath.Join(dir, "PrivateKey.pem")
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errSymlinkKey
	}
	data, e := os.ReadFile(path)
	var key *rsa.PrivateKey
	if errors.Is(e, os.ErrNotExist) {
		key, e = rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			return nil, e
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		// Write to a synced temp file and link atomically without clobbering.
		if err = writeFileAtomic(dir, "PrivateKey.pem", pemBytes, 0600, true); err != nil {
			return nil, err
		}
	} else if e != nil {
		return nil, e
	} else {
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "PRIVATE KEY" {
			return nil, errRSA
		}
		v, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		var ok bool
		key, ok = v.(*rsa.PrivateKey)
		if !ok {
			return nil, errRSA
		}
	}
	if key.N.BitLen() != 2048 {
		return nil, errRSA
	}
	if e = key.Validate(); e != nil {
		return nil, e
	}
	key.Precompute()
	if e = os.Chmod(path, 0600); e != nil {
		return nil, e
	}
	der := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	pubBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der})
	if e = writeFileAtomic(dir, "PublicKey.pem", pubBytes, 0644, false); e != nil {
		return nil, e
	}
	return key, nil
}

// PublicKeyPEM encodes an RSA public key in OpenSSL 0.9.8o PKCS#1 PEM format.
func PublicKeyPEM(pub *rsa.PublicKey) []byte {
	if pub == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(pub)})
}
func DecryptOAEP(priv *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	k := priv.Size()
	if len(ciphertext) == 0 || len(ciphertext)%k != 0 {
		return nil, errRSA
	}
	var out []byte
	for len(ciphertext) > 0 {
		pt, e := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, ciphertext[:k], nil)
		if e != nil {
			return nil, errRSA
		}
		out = append(out, pt...)
		ciphertext = ciphertext[k:]
	}
	return out, nil
}

// privateRSA blinds the base before exponentiation, using CRT when precomputed.
func privateRSA(priv *rsa.PrivateKey, m *big.Int) (*big.Int, error) {
	var r, inv *big.Int
	for {
		var e error
		r, e = rand.Int(rand.Reader, priv.N)
		if e != nil {
			return nil, e
		}
		inv = new(big.Int).ModInverse(r, priv.N)
		if inv != nil {
			break
		}
	}
	bigE := big.NewInt(int64(priv.E))
	re := new(big.Int).Exp(r, bigE, priv.N)
	blinded := new(big.Int).Mod(new(big.Int).Mul(m, re), priv.N)
	var s *big.Int
	if len(priv.Primes) == 2 && priv.Precomputed.Dp != nil && priv.Precomputed.Dq != nil && priv.Precomputed.Qinv != nil {
		p, q := priv.Primes[0], priv.Primes[1]
		m1 := new(big.Int).Exp(new(big.Int).Mod(blinded, p), priv.Precomputed.Dp, p)
		m2 := new(big.Int).Exp(new(big.Int).Mod(blinded, q), priv.Precomputed.Dq, q)
		h := new(big.Int).Sub(m1, m2)
		if h.Sign() < 0 {
			h.Add(h, p)
		}
		h.Mul(h, priv.Precomputed.Qinv)
		h.Mod(h, p)
		s = new(big.Int).Add(m2, new(big.Int).Mul(h, q))
	} else {
		s = new(big.Int).Exp(blinded, priv.D, priv.N)
	}
	s.Mod(s.Mul(s, inv), priv.N)
	if new(big.Int).Exp(s, bigE, priv.N).Cmp(m) != 0 {
		return nil, errRSA
	}
	return s, nil
}
func EncryptX931(priv *rsa.PrivateKey, plaintext []byte) ([]byte, error) {
	k := priv.Size()
	var out []byte
	for first := true; first || len(plaintext) > 0; first = false {
		n := min(k-2, len(plaintext))
		em := make([]byte, k)
		if n == k-2 {
			em[0] = 0x6a
		} else {
			em[0] = 0x6b
			for i := 1; i < k-n-2; i++ {
				em[i] = 0xbb
			}
			em[k-n-2] = 0xba
		}
		copy(em[k-n-1:], plaintext[:n])
		em[k-1] = 0xcc
		m := new(big.Int).SetBytes(em)
		if m.Cmp(priv.N) >= 0 {
			return nil, errRSA
		}
		sig, e := privateRSA(priv, m)
		if e != nil {
			return nil, e
		}
		// OpenSSL's private operation chooses the smaller signature representative.
		alt := new(big.Int).Sub(priv.N, sig)
		if alt.Cmp(sig) < 0 {
			sig = alt
		}
		block := make([]byte, k)
		sig.FillBytes(block)
		out = append(out, block...)
		plaintext = plaintext[n:]
	}
	return out, nil
}

// RecoverX931 follows the public-decrypt representative adjustment and the raw
// 6A/6B ... CC padding checker; there is no digest identifier to remove.
func RecoverX931(pub *rsa.PublicKey, signature []byte) ([]byte, error) {
	k := pub.Size()
	if len(signature) == 0 || len(signature)%k != 0 {
		return nil, errRSA
	}
	var out []byte
	for len(signature) > 0 {
		s := new(big.Int).SetBytes(signature[:k])
		if s.Cmp(pub.N) >= 0 {
			return nil, errRSA
		}
		r := new(big.Int).Exp(s, big.NewInt(int64(pub.E)), pub.N)
		lowNibble := r.Bit(0) | (r.Bit(1) << 1) | (r.Bit(2) << 2) | (r.Bit(3) << 3)
		if lowNibble != 12 {
			r.Sub(pub.N, r)
		}
		em := make([]byte, k)
		r.FillBytes(em)
		if em[k-1] != 0xcc {
			return nil, errRSA
		}
		start := 1
		switch em[0] {
		case 0x6a:
		case 0x6b:
			for start < k-1 && em[start] == 0xbb {
				start++
			}
			if start >= k-1 || em[start] != 0xba {
				return nil, errRSA
			}
			start++
		default:
			return nil, errRSA
		}
		out = append(out, em[start:k-1]...)
		signature = signature[k:]
	}
	return out, nil
}
