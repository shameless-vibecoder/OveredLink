package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestWorldLogBridgeNilSafeAndRedactsVerboseProto(t *testing.T) {
	// OL-01: Nil worldLogBridge must never panic when relay-only / -world=false runs with admin enabled.
	var nilBridge *worldLogBridge
	nilBridge.SetSink(func(service, level, msg string) {
		t.Fatal("nil bridge should not invoke sink")
	})

	// OL-22: Multi-line verbose RPC proto dumps go to stderr dst but MUST NOT enter the admin event ring.
	var dst bytes.Buffer
	wb := newWorldLogBridge(&dst)
	var forwarded []string
	wb.SetSink(func(service, level, msg string) {
		forwarded = append(forwarded, service+"/"+level+": "+msg)
	})

	verboseDump := "world: 2026/12/17 12:00:00 RPC 1006\n  field 8: 736563726574 (\"SuperSecretTeamPass\")\n"
	if _, err := wb.Write([]byte(verboseDump)); err != nil {
		t.Fatalf("write verbose dump: %v", err)
	}
	if !strings.Contains(dst.String(), "SuperSecretTeamPass") {
		t.Fatal("verbose dump should still be written to local stderr writer")
	}
	if len(forwarded) != 0 {
		t.Fatalf("verbose RPC dump leaked into admin event sink: %v", forwarded)
	}

	// Normal world operational logs must still bridge into the admin event ring.
	if _, err := wb.Write([]byte("world: 2026/12/17 12:00:01 pre-rollover verified world backup saved: x.json\n")); err != nil {
		t.Fatalf("write normal log: %v", err)
	}
	if len(forwarded) != 1 || !strings.Contains(forwarded[0], "pre-rollover verified world backup saved") {
		t.Fatalf("expected normal world log in sink, got %v", forwarded)
	}
}
