// SPDX-License-Identifier: MIT
package psnr

// On sandboxed builders that deny socket(2), run the same integration flows
// through bounded in-memory transports. No network tests are silently skipped.
import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var testNetworks sync.Map
var testPorts atomic.Int32
var packetsMu sync.Mutex
var packets = make(map[string]*memoryUDP)

type memoryListener struct {
	addr     *net.TCPAddr
	incoming chan net.Conn
	stop     chan struct{}
	once     sync.Once
}

func (l *memoryListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.incoming:
		return c, nil
	case <-l.stop:
		return nil, net.ErrClosed
	}
}
func (l *memoryListener) Close() error   { l.once.Do(func() { close(l.stop) }); return nil }
func (l *memoryListener) Addr() net.Addr { return l.addr }

type addrConn struct {
	net.Conn
	addr *net.TCPAddr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }
func dialTest(addr string) (net.Conn, error) {
	if v, ok := testNetworks.Load(addr); ok {
		l := v.(*memoryListener)
		a, b := net.Pipe()
		select {
		case l.incoming <- addrConn{a, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000}}:
			return b, nil
		case <-l.stop:
			a.Close()
			b.Close()
			return nil, net.ErrClosed
		}
	}
	return net.Dial("tcp", addr)
}
func startTestTransports(t *testing.T, s *Server, original error) {
	t.Helper()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		probe.Close()
		t.Fatal(original)
	}
	if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
		t.Fatal(original)
	}
	port := 30000 + int(testPorts.Add(1))
	l := &memoryListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, incoming: make(chan net.Conn), stop: make(chan struct{})}
	u := newMemoryUDP(&net.UDPAddr{IP: l.addr.IP, Port: port})
	testNetworks.Store(l.addr.String(), l)
	t.Cleanup(func() { testNetworks.Delete(l.addr.String()) })
	if err = s.startTransports(l, u); err != nil {
		t.Fatal(err)
	}
	t.Log("socket(2) denied: using in-memory TCP/UDP transports")
}

type datagram struct {
	b    []byte
	from *net.UDPAddr
}
type memoryUDP struct {
	addr     *net.UDPAddr
	in       chan datagram
	stop     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	deadline time.Time
}

func newMemoryUDP(addr *net.UDPAddr) *memoryUDP {
	u := &memoryUDP{addr: addr, in: make(chan datagram, 32), stop: make(chan struct{})}
	packetsMu.Lock()
	packets[addr.String()] = u
	packetsMu.Unlock()
	return u
}
func (u *memoryUDP) Close() error {
	u.once.Do(func() { close(u.stop); packetsMu.Lock(); delete(packets, u.addr.String()); packetsMu.Unlock() })
	return nil
}
func (u *memoryUDP) SetReadDeadline(t time.Time) error {
	u.mu.Lock()
	u.deadline = t
	u.mu.Unlock()
	return nil
}
func (u *memoryUDP) WriteToUDP(b []byte, to *net.UDPAddr) (int, error) {
	packetsMu.Lock()
	target := packets[to.String()]
	packetsMu.Unlock()
	if target == nil {
		return 0, net.ErrClosed
	}
	p := datagram{append([]byte(nil), b...), u.addr}
	select {
	case target.in <- p:
		return len(b), nil
	case <-target.stop:
		return 0, net.ErrClosed
	default:
		return 0, io.ErrShortWrite
	}
}
func (u *memoryUDP) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	u.mu.Lock()
	deadline := u.deadline
	u.mu.Unlock()
	var timeout <-chan time.Time
	var timer *time.Timer
	if !deadline.IsZero() {
		timer = time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case p := <-u.in:
		return copy(b, p.b), p.from, nil
	case <-u.stop:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

type testUDP interface {
	packetConn
	SetReadDeadline(time.Time) error
}

func listenTestUDP(t *testing.T, s *Server) testUDP {
	t.Helper()
	if _, ok := testNetworks.Load(s.Addr().String()); ok {
		return newMemoryUDP(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000 + int(testPorts.Add(1))})
	}
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return u
}
