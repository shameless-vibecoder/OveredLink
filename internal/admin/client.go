// SPDX-License-Identifier: MIT
package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Client talks to a running OveredLink Admin API over a local Unix socket or loopback TCP.
type Client struct {
	baseURL string
	token   string
	target  string
	http    *http.Client
}

// NewClient creates a client targeting an explicit socket, loopback TCP address, or auto-discovered path.
func NewClient(socketPath, tcpAddr, tokenFile, dataDir string) (*Client, error) {
	if tcpAddr == "" && socketPath == "" {
		if envAddr := os.Getenv("OVEREDLINK_ADMIN_ADDR"); envAddr != "" {
			tcpAddr = envAddr
		} else if runtime.GOOS == "windows" {
			tcpAddr = "127.0.0.1:36102"
		}
	}
	if tcpAddr != "" {
		tok := os.Getenv("OVEREDLINK_ADMIN_TOKEN")
		if tok == "" {
			if tokenFile == "" {
				if dataDir != "" {
					tokenFile = filepath.Join(dataDir, "admin.token")
				} else {
					tokenFile = filepath.Join("data", "admin.token")
				}
			}
			if raw, err := os.ReadFile(tokenFile); err == nil {
				tok = strings.TrimSpace(string(raw))
			}
		}
		if !strings.HasPrefix(tcpAddr, "http://") {
			tcpAddr = "http://" + tcpAddr
		}
		return &Client{
			baseURL: strings.TrimRight(tcpAddr, "/"),
			token:   tok,
			target:  tcpAddr,
			http:    &http.Client{Timeout: 10 * time.Second},
		}, nil
	}

	// Auto-discover Unix domain socket.
	if socketPath == "" {
		candidates := []string{}
		if envSock := os.Getenv("OVEREDLINK_ADMIN_SOCKET"); envSock != "" {
			candidates = append(candidates, envSock)
		}
		if dataDir != "" {
			candidates = append(candidates, filepath.Join(dataDir, "admin.sock"))
		}
		candidates = append(candidates,
			"/var/lib/overedlink/admin.sock",
			"/var/lib/overedv/admin.sock",
			"/opt/overedv/data/admin.sock",
			"/data/admin.sock",
			filepath.Join("data", "admin.sock"),
			filepath.Join("data", "world", "admin.sock"),
		)
		for _, c := range candidates {
			if info, err := os.Stat(c); err == nil && info.Mode()&os.ModeSocket != 0 {
				socketPath = c
				break
			}
		}
	}
	if socketPath == "" {
		return nil, errors.New("could not find OveredLink admin socket (pass --socket <path>, --data-dir <dir>, or --addr 127.0.0.1:36102)")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		baseURL: "http://unix",
		target:  "unix://" + socketPath,
		http:    &http.Client{Transport: tr, Timeout: 10 * time.Second},
	}, nil
}

func (c *Client) Target() string { return c.target }

// WithTimeout returns a copy of the client with a different whole-request timeout
// (for calls such as a full snapshot that legitimately take longer than the default).
func (c *Client) WithTimeout(d time.Duration) *Client {
	cp := *c
	hc := *c.http
	hc.Timeout = d
	cp.http = &hc
	return &cp
}

type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return e.Msg }

func (c *Client) DoJSON(method, path string, reqBody, out any) ([]byte, error) {
	return c.DoJSONContext(context.Background(), method, path, reqBody, out)
}

func (c *Client) DoJSONContext(ctx context.Context, method, path string, reqBody, out any) ([]byte, error) {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach OveredLink admin (%s): %w", c.target, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		var er struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &er)
		msg := er.Error
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return raw, &APIError{Status: resp.StatusCode, Msg: msg}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return raw, err
		}
	}
	return raw, nil
}
