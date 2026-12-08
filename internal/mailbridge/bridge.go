// SPDX-License-Identifier: MIT
// Package mailbridge implements a hardened localhost-only ESMTP-to-Resend HTTPS
// bridge for self-hosted RipleyTom/rpcn servers. It rewrites upstream's
// hardcoded From/Subject headers to the self-hoster's verified domain and
// delivers via Resend HTTPS API (works even when outbound TCP 25 is blocked).
package mailbridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxCmdLineBytes  = 1024
	maxDataLineBytes = 4096
	maxMessageBytes  = 131072
	maxCommandsConn  = 50
	maxAuthFailures  = 3
	maxConnLifetime  = 60 * time.Second
	maxSendsPerMin   = 30
)

type bridgeConfig struct {
	ListenAddr   string
	SMTPUser     string
	SMTPPass     string
	MailFrom     string
	BrandName    string
	ResendAPIKey string
	ResendURL    string
}

type emailPayload struct {
	From    string   `json:"from"`
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
}

type bridge struct {
	cfg      bridgeConfig
	userHash [32]byte
	passHash [32]byte
	client   *http.Client
	sem      chan struct{}
	rlMu     sync.Mutex
	rlWindow time.Time
	rlCount  int
}

func newBridge(cfg bridgeConfig) *bridge {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:2525"
	}
	if cfg.BrandName == "" {
		cfg.BrandName = "OveredV (OVERED)"
	}
	if cfg.ResendURL == "" {
		cfg.ResendURL = "https://api.resend.com/emails"
	}
	return &bridge{
		cfg:      cfg,
		userHash: sha256.Sum256([]byte(cfg.SMTPUser)),
		passHash: sha256.Sum256([]byte(cfg.SMTPPass)),
		client:   &http.Client{Timeout: 10 * time.Second},
		sem:      make(chan struct{}, 16),
	}
}

func (b *bridge) allowSend() bool {
	b.rlMu.Lock()
	defer b.rlMu.Unlock()
	now := time.Now()
	if now.Sub(b.rlWindow) >= time.Minute {
		b.rlWindow = now
		b.rlCount = 0
	}
	if b.rlCount >= maxSendsPerMin {
		return false
	}
	b.rlCount++
	return true
}

func parseAuthPlain(b64 string) (user, pass string, ok bool) {
	b64 = strings.TrimSpace(b64)
	if len(b64) == 0 || len(b64) > 700 {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) > 512 {
		return "", "", false
	}
	parts := bytes.Split(raw, []byte{0})
	if len(parts) != 3 {
		return "", "", false
	}
	return string(parts[1]), string(parts[2]), true
}

func extractAddr(arg string) string {
	if strings.ContainsAny(arg, "\r\n") {
		return ""
	}
	s := strings.TrimSpace(arg)
	if strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">") {
		s = s[1 : len(s)-1]
	}
	s = strings.TrimSpace(s)
	if len(s) < 3 || len(s) > 254 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == ',' || c == '"' || c == '<' || c == '>' {
			return ""
		}
	}
	parsed, err := mail.ParseAddress(s)
	if err != nil || parsed.Name != "" || parsed.Address != s {
		return ""
	}
	return parsed.Address
}

func sanitizeSubject(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		runes++
		if runes >= 200 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// readStrictCRLFLine reads a single RFC 5321 CRLF-terminated line up to maxBytes.
// Rejects oversized lines (OOM defense) and bare LF / bare CR (SMTP smuggling defense).
var (
	errLineTooLong = errors.New("line too long")
	errBadCRLF     = errors.New("bare CR or LF rejected")
)

func readStrictCRLFLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			if len(buf) == 0 || buf[len(buf)-1] != '\r' {
				return "", errBadCRLF
			}
			line := buf[:len(buf)-1]
			if bytes.IndexByte(line, '\r') >= 0 {
				return "", errBadCRLF
			}
			return string(line), nil
		}
		if len(buf) >= maxBytes {
			return "", errLineTooLong
		}
		buf = append(buf, b)
	}
}

func rewriteMessage(raw []byte, brand string) (subject string, body string, err error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", "", err
	}
	dec := new(mime.WordDecoder)
	rawSubj := msg.Header.Get("Subject")
	if decoded, derr := dec.DecodeHeader(rawSubj); derr == nil && decoded != "" {
		subject = decoded
	} else {
		subject = rawSubj
	}
	subject = sanitizeSubject(strings.ReplaceAll(subject, "RPCN", brand))
	if subject == "" {
		subject = sanitizeSubject(brand + " Account Verification")
	}

	var r io.Reader = io.LimitReader(msg.Body, maxMessageBytes)
	cte := strings.ToLower(strings.TrimSpace(msg.Header.Get("Content-Transfer-Encoding")))
	switch cte {
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, r)
	}
	b, err := io.ReadAll(io.LimitReader(r, maxMessageBytes))
	if err != nil {
		return "", "", err
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	text = strings.TrimSpace(text)
	if text != "" {
		text += "\n\n--\nOveredLink // Armored Core Network (https://overed.link)\nIf you did not request this email, you can safely ignore it.\n"
	}
	return subject, text, nil
}

func (b *bridge) sendResend(ctx context.Context, to []string, subject, text string) error {
	payload := emailPayload{
		From:    b.cfg.MailFrom,
		To:      to,
		Subject: subject,
		Text:    text,
	}
	jb, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.ResendURL, bytes.NewReader(jb))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.cfg.ResendAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OveredV-MailBridge/1.1")
	resp, err := b.client.Do(req)
	if err != nil {
		return errors.New("resend upstream network error")
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Log only HTTP status and Resend error name/code — never raw body (may echo recipient email PII).
		var apiErr struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(respBody, &apiErr)
		if apiErr.Name != "" && len(apiErr.Name) <= 48 {
			return fmt.Errorf("resend http %d (%s)", resp.StatusCode, sanitizeSubject(apiErr.Name))
		}
		return fmt.Errorf("resend http %d", resp.StatusCode)
	}
	return nil
}

func (b *bridge) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	select {
	case b.sem <- struct{}{}:
		defer func() { <-b.sem }()
	default:
		_, _ = io.WriteString(conn, "421 4.7.0 Too many connections\r\n")
		return
	}

	connDeadline := time.Now().Add(maxConnLifetime)
	nextReadDeadline := func() time.Time {
		d := time.Now().Add(15 * time.Second)
		if d.After(connDeadline) {
			return connDeadline
		}
		return d
	}
	writeLine := func(s string) bool {
		d := time.Now().Add(10 * time.Second)
		if d.After(connDeadline) {
			d = connDeadline
		}
		_ = conn.SetWriteDeadline(d)
		_, err := io.WriteString(conn, s+"\r\n")
		return err == nil
	}

	if !writeLine("220 overed.link ESMTP OveredV Mail Bridge") {
		return
	}
	reader := bufio.NewReaderSize(conn, 8192)
	authed := false
	authFails := 0
	haveMailFrom := false
	var rcpts []string

	for cmds := 0; cmds < maxCommandsConn; cmds++ {
		if time.Now().After(connDeadline) {
			_ = writeLine("421 4.4.2 Connection timeout")
			return
		}
		_ = conn.SetReadDeadline(nextReadDeadline())
		line, err := readStrictCRLFLine(reader, maxCmdLineBytes)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				_ = writeLine("500 5.5.2 Line too long")
			} else if errors.Is(err, errBadCRLF) {
				_ = writeLine("500 5.5.2 Bare CR/LF not permitted")
			}
			return
		}
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO "):
			if !writeLine("250-overed.link") ||
				!writeLine("250-SIZE 131072") ||
				!writeLine("250-8BITMIME") ||
				!writeLine("250 AUTH PLAIN") {
				return
			}
		case strings.HasPrefix(upper, "HELO "):
			if !writeLine("250 overed.link") {
				return
			}
		case upper == "AUTH PLAIN" || strings.HasPrefix(upper, "AUTH PLAIN "):
			arg := ""
			if len(line) > len("AUTH PLAIN") {
				arg = strings.TrimSpace(line[len("AUTH PLAIN"):])
			}
			if arg == "" {
				if !writeLine("334 ") {
					return
				}
				_ = conn.SetReadDeadline(nextReadDeadline())
				next, rerr := readStrictCRLFLine(reader, maxCmdLineBytes)
				if rerr != nil {
					return
				}
				arg = strings.TrimSpace(next)
			}
			u, p, ok := parseAuthPlain(arg)
			uh := sha256.Sum256([]byte(u))
			ph := sha256.Sum256([]byte(p))
			uMatch := subtle.ConstantTimeCompare(uh[:], b.userHash[:]) == 1
			pMatch := subtle.ConstantTimeCompare(ph[:], b.passHash[:]) == 1
			if ok && uMatch && pMatch && b.cfg.SMTPUser != "" && b.cfg.SMTPPass != "" {
				authed = true
				if !writeLine("235 2.7.0 Authentication successful") {
					return
				}
			} else {
				authFails++
				if !writeLine("535 5.7.8 Authentication credentials invalid") {
					return
				}
				if authFails >= maxAuthFailures {
					return
				}
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			if !authed {
				if !writeLine("530 5.7.0 Authentication required") {
					return
				}
				continue
			}
			haveMailFrom = true
			rcpts = nil
			if !writeLine("250 2.1.0 OK") {
				return
			}
		case strings.HasPrefix(upper, "RCPT TO:"):
			if !authed || !haveMailFrom {
				if !writeLine("503 5.5.1 Bad sequence of commands") {
					return
				}
				continue
			}
			addr := extractAddr(line[len("RCPT TO:"):])
			if addr == "" || len(rcpts) >= 1 {
				if !writeLine("550 5.1.1 Invalid recipient") {
					return
				}
				continue
			}
			rcpts = append(rcpts, addr)
			if !writeLine("250 2.1.5 OK") {
				return
			}
		case upper == "DATA":
			if !authed || !haveMailFrom || len(rcpts) == 0 {
				if !writeLine("503 5.5.1 Bad sequence of commands") {
					return
				}
				continue
			}
			if !writeLine("354 End data with <CR><LF>.<CR><LF>") {
				return
			}
			var buf bytes.Buffer
			for {
				if time.Now().After(connDeadline) {
					_ = writeLine("421 4.4.2 Connection timeout")
					return
				}
				_ = conn.SetReadDeadline(nextReadDeadline())
				dl, derr := readStrictCRLFLine(reader, maxDataLineBytes)
				if derr != nil {
					if errors.Is(derr, errLineTooLong) {
						_ = writeLine("552 5.3.4 Line exceeds limit")
					} else if errors.Is(derr, errBadCRLF) {
						_ = writeLine("554 5.6.0 Bare CR/LF not permitted in DATA")
					}
					return
				}
				if dl == "." {
					break
				}
				if strings.HasPrefix(dl, "..") {
					dl = dl[1:]
				}
				if buf.Len()+len(dl)+2 > maxMessageBytes {
					_ = writeLine("552 5.3.4 Message size exceeds limit")
					return
				}
				buf.WriteString(dl)
				buf.WriteString("\r\n")
			}
			if !b.allowSend() {
				fmt.Fprintf(os.Stderr, "[mail-bridge] send quota exceeded\n")
				if !writeLine("451 4.7.1 Rate limit exceeded") {
					return
				}
				haveMailFrom = false
				rcpts = nil
				continue
			}
			subj, body, rerr := rewriteMessage(buf.Bytes(), b.cfg.BrandName)
			if rerr != nil || body == "" {
				fmt.Fprintf(os.Stderr, "[mail-bridge] rejected malformed message\n")
				if !writeLine("554 5.6.0 Malformed message") {
					return
				}
			} else if serr := b.sendResend(ctx, rcpts, subj, body); serr != nil {
				fmt.Fprintf(os.Stderr, "[mail-bridge] delivery failed: %v\n", serr)
				if !writeLine("451 4.3.0 Temporary delivery error") {
					return
				}
			} else {
				fmt.Printf("[mail-bridge] delivered transactional email (recipients=%d)\n", len(rcpts))
				if !writeLine("250 2.0.0 OK queued via Resend") {
					return
				}
			}
			haveMailFrom = false
			rcpts = nil
		case upper == "RSET":
			haveMailFrom = false
			rcpts = nil
			if !writeLine("250 2.0.0 OK") {
				return
			}
		case upper == "NOOP":
			if !writeLine("250 2.0.0 OK") {
				return
			}
		case upper == "QUIT":
			_ = writeLine("221 2.0.0 Bye")
			return
		default:
			if !writeLine("502 5.5.1 Command not implemented") {
				return
			}
		}
	}
	_ = writeLine("421 4.7.0 Command limit reached")
}

// Run runs the ESMTP-to-Resend bridge from environment variables until ctx is canceled.
func Run(ctx context.Context) error {
	cfg := bridgeConfig{
		ListenAddr:   os.Getenv("SMTP_LISTEN"),
		SMTPUser:     os.Getenv("SMTP_USER"),
		SMTPPass:     os.Getenv("SMTP_PASS"),
		MailFrom:     os.Getenv("MAIL_FROM"),
		BrandName:    os.Getenv("MAIL_BRAND"),
		ResendAPIKey: os.Getenv("RESEND_API_KEY"),
		ResendURL:    os.Getenv("RESEND_API_URL"),
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:2525"
	}
	if cfg.MailFrom == "" {
		cfg.MailFrom = "OveredLink <noreply@overed.link>"
	}
	if cfg.SMTPUser == "" || cfg.SMTPPass == "" {
		return errors.New("SMTP_USER and SMTP_PASS are required (refusing open relay)")
	}
	if cfg.ResendAPIKey == "" {
		return errors.New("RESEND_API_KEY is required")
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("invalid SMTP_LISTEN: %w", err)
	}
	if !strings.EqualFold(host, "localhost") {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("refusing non-loopback SMTP_LISTEN=%q (localhost only)", cfg.ListenAddr)
		}
	}

	b := newBridge(cfg)
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	fmt.Printf("overedlink mail-bridge listening on %s (from=%s)\n", cfg.ListenAddr, cfg.MailFrom)
	var wg sync.WaitGroup
	var acceptDelay time.Duration
acceptLoop:
	for {
		conn, aerr := ln.Accept()
		if aerr != nil {
			if ctx.Err() != nil {
				break
			}
			if acceptDelay == 0 {
				acceptDelay = 50 * time.Millisecond
			} else {
				acceptDelay *= 2
				if acceptDelay > time.Second {
					acceptDelay = time.Second
				}
			}
			select {
			case <-ctx.Done():
				break acceptLoop
			case <-time.After(acceptDelay):
			}
			continue
		}
		acceptDelay = 0
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			b.handleConn(ctx, c)
		}(conn)
	}
	wg.Wait()
	return nil
}

// RunFromEnv installs SIGINT/SIGTERM handling and runs the mail bridge.
func RunFromEnv() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return Run(ctx)
}
