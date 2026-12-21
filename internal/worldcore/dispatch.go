// SPDX-License-Identifier: MIT
package worldcore

import (
	"net"
	"strings"
)

const (
	TitleACV  = "acv"
	TitleACVD = "acvd"
)

// NormalizeTitle canonicalizes a query/host/CLI title selector into "acv" or "acvd".
// An empty input maps to "" with ok=true so callers can apply their own default.
func NormalizeTitle(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", true
	case "acv", "v", "blus30516", "npwr03050_00":
		return TitleACV, true
	case "acvd", "vd", "blus31194", "npwr04749_00":
		return TitleACVD, true
	default:
		return "", false
	}
}

// TitleFromHost infers the target World title from an HTTP Host header.
// vd.overed.link (and vd.* subdomains) route to ACVD; v.overed.link,
// overed.link, localhost, and raw IPs default to ACV.
func TitleFromHost(hostHeader string) string {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return TitleACV
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.TrimRight(strings.ToLower(strings.Trim(h, "[]")), ".")
	if h == "vd.overed.link" || strings.HasPrefix(h, "vd.") {
		return TitleACVD
	}
	return TitleACV
}

// SessionView exposes authenticated transport session metadata to per-title
// RPC dispatchers without coupling title logic to transport internals.
type SessionView struct {
	SessionID uint64
	Identity  string
	Remote    *net.UDPAddr
}

// RPCHandler dispatches one decoded FSDP RPC for a title-specific World engine.
// Returning disconnect=true terminates the FSDP session after replying.
type RPCHandler interface {
	HandleRPC(sess SessionView, req RPC) (reply []byte, disconnect bool)
}

// RPCHandlerFunc adapts a plain function to RPCHandler.
type RPCHandlerFunc func(sess SessionView, req RPC) (reply []byte, disconnect bool)

func (f RPCHandlerFunc) HandleRPC(sess SessionView, req RPC) ([]byte, bool) {
	return f(sess, req)
}
