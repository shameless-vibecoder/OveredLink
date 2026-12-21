// SPDX-License-Identifier: MIT
package acvd

import (
	"fmt"
	"strconv"
	"strings"
)

// Retail BLUS31194 v01.02 (Armored Core: Verdict Day) EBOOT addresses verified directly
// against ELF SHA-256 3fe28771dd4b72a35bc88e86057fdff69223039f791796cd7acfb8817581e24a.
const (
	RPCS3PatchPPUHash = "PPU-546acba4dd056f495ece5908935cc84a5b1b17ae"

	// func_002ABE64 property initialization patches:
	//   - 0x002ad110: bl 0x002a92dc (sys_ps3_network.properties overlay -> NOP)
	//   - 0x002ad48c: mr r4, r27 -> lwz r4, 0xb870(r2) (ACVGameServer.Port uses 0x01a8def8
	//                 so 0x01a8deb8 stays "50011" and Network.EnvironmentID stays 50011)
	//   - 0x002ad55c: bl 0x01a4e344 (dead ACVGameServer.UseDummy insert -> NOP)
	vaSkipNetPropsOverlay uint32 = 0x002ad110
	vaPortValueLoad       uint32 = 0x002ad48c
	vaSkipUseDummyInsert  uint32 = 0x002ad55c

	// In-place string & RSA key slots in BLUS31194 v01.02 .rodata:
	vaGameServerHostUTF16 uint32 = 0x01a8de58 // 56B slot (<= 27 ASCII chars + NUL)
	vaGameServerPortUTF16 uint32 = 0x01a8def8 // 48B slot (formerly ACVGameServer.UseDummy)
	vaRegulationURLASCII  uint32 = 0x01a8e2b0 // 72B slot (<= 71 ASCII chars + NUL)
	vaRegulationPubKeyPEM uint32 = 0x01b6b130 // 431B slot (PKCS#1 RSA-2048 PEM = 426B + NUL)
)

// BuildRPCS3WorldPatch generates a clean-room RPCS3 Version 1.2 patch.yml for retail
// Armored Core: Verdict Day (BLUS31194 v01.02) targeting host:port, with optional
// Regulation CDN URL (plain HTTP for PS3/RPCS3 cellHttp compatibility, RSA-2048 X9.31
// signed) and embedded Regulation RSA-2048 PKCS#1 public key PEM.
func BuildRPCS3WorldPatch(host string, port uint16, regURL string, pubKeyPEM []byte) (string, bool) {
	host = strings.TrimSpace(host)
	if len(host) == 0 || len(host) > 27 || port == 0 {
		return "", false
	}
	if host[0] == '-' || host[len(host)-1] == '-' || host[0] == '.' || host[len(host)-1] == '.' || strings.Contains(host, "..") {
		return "", false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return "", false
		}
	}
	portStr := strconv.Itoa(int(port))
	if len(portStr) > 5 {
		return "", false
	}

	regURL = strings.TrimSpace(regURL)
	if regURL == "" {
		// Default to plain HTTP for retail PS3/RPCS3 cellHttp compatibility (the downloaded
		// manifest & regulation.bnd are RSA-2048 X9.31 + AES-128-CBC + HMAC-SHA1 authenticated).
		regURL = "http://" + host + RegulationManifestPath
	}
	if len(regURL) > 71 {
		return "", false
	}
	for i := 0; i < len(regURL); i++ {
		if regURL[i] < 0x20 || regURL[i] > 0x7e {
			return "", false
		}
	}

	pemStr := strings.TrimSpace(string(pubKeyPEM))
	if pemStr != "" {
		pemStr += "\n"
		if len(pemStr) > 430 {
			return "", false
		}
	}

	writeBe32Chunks := func(b *strings.Builder, baseAddr uint32, raw []byte) {
		padded := make([]byte, len(raw))
		copy(padded, raw)
		for len(padded)%4 != 0 {
			padded = append(padded, 0)
		}
		for i := 0; i < len(padded); i += 4 {
			w := uint32(padded[i])<<24 | uint32(padded[i+1])<<16 | uint32(padded[i+2])<<8 | uint32(padded[i+3])
			fmt.Fprintf(b, "      - [ be32, 0x%08x, 0x%08x ]\n", baseAddr+uint32(i), w)
		}
	}

	writeUTF16BE := func(b *strings.Builder, baseAddr uint32, s string) {
		raw := make([]byte, 0, (len(s)+1)*2)
		for i := 0; i < len(s); i++ {
			raw = append(raw, 0, s[i])
		}
		raw = append(raw, 0, 0)
		writeBe32Chunks(b, baseAddr, raw)
	}

	var b strings.Builder
	b.WriteString("Version: 1.2\n\n")
	b.WriteString(RPCS3PatchPPUHash + ":\n")
	fmt.Fprintf(&b, "  \"OveredLink ACVD World Mode (%s:%d)\":\n", host, port)
	b.WriteString("    Games:\n")
	b.WriteString("      \"Armored Core: Verdict Day\":\n")
	b.WriteString("        BLUS31194: [ 01.02 ]\n")
	b.WriteString("    Author: OveredLink\n")
	fmt.Fprintf(&b, "    Notes: \"Redirects Armored Core: Verdict Day (BLUS31194 v01.02) World Mode Gate to %s:%d, skips disc sys_ps3_network.properties overlay, redirects Regulation CDN to %s, and installs the matching Regulation RSA-2048 public key. Also replace PS3_GAME/USRDIR/system/publickey.pem with /api/world/pubkey?title=acvd (back up original first).\"\n", host, port, regURL)
	b.WriteString("    Patch Version: 1.0\n")
	b.WriteString("    Patch:\n")
	b.WriteString("      # Skip retail disc sys_ps3_network.properties overlay in func_002ABE64 (bl -> nop)\n")
	fmt.Fprintf(&b, "      - [ be32, 0x%08x, 0x60000000 ]\n", vaSkipNetPropsOverlay)
	b.WriteString("      # Point ACVGameServer.Port value load to unused UseDummy slot (0x01a8def8)\n")
	b.WriteString("      # so 0x01a8deb8 stays \"50011\" and Network.EnvironmentID remains 50011.\n")
	fmt.Fprintf(&b, "      - [ be32, 0x%08x, 0x8082b870 ]\n", vaPortValueLoad)
	b.WriteString("      # Skip dead ACVGameServer.UseDummy insert in func_002ABE64 (bl -> nop)\n")
	fmt.Fprintf(&b, "      - [ be32, 0x%08x, 0x60000000 ]\n", vaSkipUseDummyInsert)
	fmt.Fprintf(&b, "      # Redirect ACVGameServer.IP (UTF-16BE, 56B slot) -> %q\n", host)
	writeUTF16BE(&b, vaGameServerHostUTF16, host)
	fmt.Fprintf(&b, "      # Redirect ACVGameServer.Port (UTF-16BE, 48B slot) -> %q\n", portStr)
	writeUTF16BE(&b, vaGameServerPortUTF16, portStr)
	fmt.Fprintf(&b, "      # Redirect Regulation CDN URL (ASCII, 72B slot) -> %q\n", regURL)
	writeBe32Chunks(&b, vaRegulationURLASCII, append([]byte(regURL), 0))
	if pemStr != "" {
		b.WriteString("      # Replace embedded Regulation CDN PKCS#1 RSA-2048 public key (431B slot)\n")
		writeBe32Chunks(&b, vaRegulationPubKeyPEM, append([]byte(pemStr), 0))
	}
	return b.String(), true
}
