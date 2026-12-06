// SPDX-License-Identifier: MIT
package mailbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"sync"
	"testing"
)

func TestRewriteMessageAndQuotedPrintable(t *testing.T) {
	raw := "From: RPCN <np@rpcs3.net>\r\n" +
		"To: Enkidu <pilot@example.com>\r\n" +
		"Subject: Your token for RPCN\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n" +
		"\r\n" +
		"Your token for username Enkidu is:=0AABCD-1234\r\n"
	subj, body, err := rewriteMessage([]byte(raw), "OveredV (OVERED)")
	if err != nil {
		t.Fatalf("rewriteMessage: %v", err)
	}
	if subj != "Your token for OveredV (OVERED)" {
		t.Fatalf("unexpected subject: %q", subj)
	}
	if !strings.Contains(body, "ABCD-1234") || !strings.Contains(body, "https://overed.link") {
		t.Fatalf("unexpected body: %q", body)
	}
}

func TestSMTPAuthAndResendDelivery(t *testing.T) {
	var mu sync.Mutex
	var got emailPayload
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":"email_test_123"}`))
	}))
	defer ts.Close()

	b := newBridge(bridgeConfig{
		ListenAddr:   "127.0.0.1:0",
		SMTPUser:     "rpcn",
		SMTPPass:     "local-secret-42",
		MailFrom:     "OveredV <noreply@overed.link>",
		BrandName:    "OveredV (OVERED)",
		ResendAPIKey: "re_unit_test_dummy",
		ResendURL:    ts.URL,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.handleConn(ctx, c)
		}
	}()

	// Reject wrong credentials
	badAuth := smtp.PlainAuth("", "rpcn", "wrong", "127.0.0.1")
	if err := smtp.SendMail(ln.Addr().String(), badAuth, "np@rpcs3.net", []string{"pilot@example.com"}, []byte("Subject: test\r\n\r\nhi")); err == nil {
		t.Fatal("expected auth failure with wrong password")
	}

	// Valid credentials rewrite From & Subject and post to Resend
	goodAuth := smtp.PlainAuth("", "rpcn", "local-secret-42", "127.0.0.1")
	msg := "From: RPCN <np@rpcs3.net>\r\nTo: pilot@example.com\r\nSubject: Your password reset code for RPCN\r\n\r\nCode: ZZZ-999\r\n"
	if err := smtp.SendMail(ln.Addr().String(), goodAuth, "np@rpcs3.net", []string{"pilot@example.com"}, []byte(msg)); err != nil {
		t.Fatalf("SendMail failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer re_unit_test_dummy" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if got.From != "OveredV <noreply@overed.link>" {
		t.Fatalf("unexpected from: %q", got.From)
	}
	if len(got.To) != 1 || got.To[0] != "pilot@example.com" {
		t.Fatalf("unexpected to: %v", got.To)
	}
	if got.Subject != "Your password reset code for OveredV (OVERED)" {
		t.Fatalf("unexpected subject: %q", got.Subject)
	}
	if !strings.Contains(got.Text, "ZZZ-999") {
		t.Fatalf("missing reset code in body: %q", got.Text)
	}

	// Verify parseAuthPlain helper
	b64 := base64.StdEncoding.EncodeToString([]byte("\x00rpcn\x00local-secret-42"))
	u, p, ok := parseAuthPlain(b64)
	if !ok || u != "rpcn" || p != "local-secret-42" {
		t.Fatalf("parseAuthPlain failed: %v %q %q", ok, u, p)
	}

	// Verify bare LF SMTP smuggling is rejected and bad addresses are rejected
	if extractAddr("<a@b.com,c@d.com>") != "" || extractAddr("a@b.com\r\n") != "" {
		t.Fatal("extractAddr accepted malformed recipient")
	}
	if extractAddr("<pilot@example.com>") != "pilot@example.com" {
		t.Fatal("extractAddr rejected valid recipient")
	}
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 256)
	_, _ = c.Read(buf)                         // banner
	_, _ = c.Write([]byte("EHLO localhost\n")) // bare LF (no CR) must be rejected
	n, _ := c.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "500") {
		t.Fatalf("expected 500 on bare LF, got %q", string(buf[:n]))
	}
}
