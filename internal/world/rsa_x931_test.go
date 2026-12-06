// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var testKeyOnce sync.Once
var testKey *rsa.PrivateKey
var testKeyErr error

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() { testKey, testKeyErr = rsa.GenerateKey(rand.Reader, 2048) })
	if testKeyErr != nil {
		t.Fatal(testKeyErr)
	}
	return testKey
}
func TestKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	a, e := LoadOrGenerateKey(dir)
	if e != nil {
		t.Fatal(e)
	}
	b, e := LoadOrGenerateKey(dir)
	if e != nil || a.N.Cmp(b.N) != 0 {
		t.Fatal("key changed", e)
	}
	for _, file := range []struct {
		name string
		mode os.FileMode
		typ  string
	}{{"PrivateKey.pem", 0600, "PRIVATE KEY"}, {"PublicKey.pem", 0644, "RSA PUBLIC KEY"}} {
		info, e := os.Stat(filepath.Join(dir, file.name))
		if e != nil || info.Mode().Perm() != file.mode {
			t.Fatalf("permissions %s: %v", file.name, e)
		}
		data, e := os.ReadFile(filepath.Join(dir, file.name))
		if e != nil {
			t.Fatal(e)
		}
		block, _ := pem.Decode(data)
		if block == nil || block.Type != file.typ {
			t.Fatal("bad PEM")
		}
		if file.typ == "RSA PUBLIC KEY" {
			pub, e := x509.ParsePKCS1PublicKey(block.Bytes)
			if e != nil || pub.N.Cmp(a.N) != 0 {
				t.Fatal("bad PKCS#1 public key", e)
			}
		}
	}
	if e = os.WriteFile(filepath.Join(dir, "PrivateKey.pem"), []byte("invalid"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadOrGenerateKey(dir); e == nil {
		t.Fatal("replaced malformed key")
	}
}
func TestOAEPChunks(t *testing.T) {
	priv := rsaKey(t)
	pt := bytes.Repeat([]byte{0xa7}, 600)
	var wire []byte
	for off := 0; off < len(pt); off += 214 {
		b, e := rsa.EncryptOAEP(sha1.New(), rand.Reader, &priv.PublicKey, pt[off:min(off+214, len(pt))], nil)
		if e != nil {
			t.Fatal(e)
		}
		wire = append(wire, b...)
	}
	got, e := DecryptOAEP(priv, wire)
	if e != nil || !bytes.Equal(got, pt) {
		t.Fatal("OAEP", e)
	}
	wire[0] ^= 1
	if _, e = DecryptOAEP(priv, wire); e == nil {
		t.Fatal("OAEP tamper")
	}
	if _, e = DecryptOAEP(priv, wire[:255]); e == nil {
		t.Fatal("OAEP partial block")
	}
}

// Reference recovery spells out the OpenSSL 0.9.8o public operation and padding
// predicates independently from RecoverX931. Only protocol behavior is reproduced.
func referenceRecover(pub *rsa.PublicKey, sig []byte) ([]byte, bool) {
	r := new(big.Int).Exp(new(big.Int).SetBytes(sig), big.NewInt(int64(pub.E)), pub.N)
	if new(big.Int).And(new(big.Int).Set(r), big.NewInt(15)).Uint64() != 12 {
		r.Sub(pub.N, r)
	}
	b := r.FillBytes(make([]byte, pub.Size()))
	if b[0] != 0x6a && b[0] != 0x6b {
		return nil, false
	}
	i := 1
	if b[0] == 0x6b {
		for i < len(b) && b[i] == 0xbb {
			i++
		}
		if i == len(b) || b[i] != 0xba {
			return nil, false
		}
		i++
	}
	if i > len(b)-1 || b[len(b)-1] != 0xcc {
		return nil, false
	}
	return b[i : len(b)-1], true
}
func TestX931OpenSSLRecovery(t *testing.T) {
	priv := rsaKey(t)
	for _, size := range []int{0, 1, 16, 253, 254, 255, 508, 700} {
		pt := bytes.Repeat([]byte{0x35}, size)
		sig, e := EncryptX931(priv, pt)
		if e != nil {
			t.Fatal(e)
		}
		got, e := RecoverX931(&priv.PublicKey, sig)
		if e != nil || !bytes.Equal(got, pt) {
			t.Fatalf("size %d: %v", size, e)
		}
		var reference []byte
		for off := 0; off < len(sig); off += 256 {
			b, ok := referenceRecover(&priv.PublicKey, sig[off:off+256])
			if !ok {
				t.Fatal("OpenSSL predicates rejected signature")
			}
			reference = append(reference, b...)
			// Both s and n-s must recover the same data, exercising the public adjustment.
			alt := new(big.Int).Sub(priv.N, new(big.Int).SetBytes(sig[off:off+256])).FillBytes(make([]byte, 256))
			other, e := RecoverX931(&priv.PublicKey, alt)
			if e != nil || !bytes.Equal(other, b) {
				t.Fatal("representative adjustment", e)
			}
		}
		if !bytes.Equal(reference, pt) {
			t.Fatal("reference plaintext mismatch")
		}
	}
	// Independently exponentiate encoded messages to check 6A, BB/BA, CC validation.
	for _, test := range []struct {
		head, fill, sep, tail byte
		valid                 bool
	}{{0x6b, 0xbb, 0xba, 0xcc, true}, {0x6a, 0xbb, 0xba, 0xcc, true}, {0x6b, 0xbc, 0xba, 0xcc, false}, {0x6b, 0xbb, 0xbc, 0xcc, false}, {0x6c, 0xbb, 0xba, 0xcc, false}, {0x6b, 0xbb, 0xba, 0xdc, false}} {
		em := bytes.Repeat([]byte{test.fill}, 256)
		em[0] = test.head
		em[250] = test.sep
		copy(em[251:255], []byte{1, 2, 3, 4})
		em[255] = test.tail
		sig := new(big.Int).Exp(new(big.Int).SetBytes(em), priv.D, priv.N).FillBytes(make([]byte, 256))
		_, e := RecoverX931(&priv.PublicKey, sig)
		if (e == nil) != test.valid {
			t.Fatalf("padding %+v err=%v", test, e)
		}
	}
	if _, e := RecoverX931(&priv.PublicKey, priv.N.FillBytes(make([]byte, 256))); e == nil {
		t.Fatal("accepted sig >= N")
	}
}
