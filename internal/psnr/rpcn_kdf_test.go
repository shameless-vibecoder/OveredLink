package psnr

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestSHA3_256GoldenVectors(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"},
		{"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
	}
	for _, tc := range cases {
		sum := sha3_256Sum([]byte(tc.in))
		got := hex.EncodeToString(sum[:])
		if got != tc.want {
			t.Fatalf("sha3_256Sum(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestDeriveRPCNPasswordGoldenVectors(t *testing.T) {
	// Cross-verified against Python OpenSSL hashlib.pbkdf2_hmac('sha3_256', ...)
	// and RPCS3 rpcn_settings_dialog.cpp derive_password().
	cases := []struct {
		raw  string
		want string
	}{
		{"password", "B09A048D27C3129F9AF3023CCECCB4C42ADAD43C10B50B22277DF68F83C9D9F7"},
		{"TestPass123!", "C7FDB24398678D24CB1662F3FB162DE1E0C570732D3053ED8823606F3C44CCA3"},
		{strings.Repeat("A", 64), "26076E00A0B59BD0417C964ABD62D50D5AA6BA0E08196EEE62D0F5FAF238606F"},
	}
	for _, tc := range cases {
		got := deriveRPCNPassword(tc.raw)
		if got != tc.want {
			t.Fatalf("deriveRPCNPassword(%q) = %s, want %s", tc.raw, got, tc.want)
		}
	}
}
