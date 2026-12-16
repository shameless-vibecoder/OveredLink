// SPDX-License-Identifier: MIT
//go:build linux

package admin

import (
	"errors"
	"io"
	"os"
	"syscall"
	"unsafe"
)

type ttyState struct {
	fd       int
	orig     syscall.Termios
	restored bool
}

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

func terminalSize(f *os.File) (cols, rows int) {
	if f == nil {
		return 80, 24
	}
	var ws struct {
		Row    uint16
		Col    uint16
		Xpixel uint16
		Ypixel uint16
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

func makeRawTTY(f *os.File) (*ttyState, error) {
	fd := int(f.Fd())
	var orig syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&orig)))
	if errno != 0 {
		return nil, errno
	}
	raw := orig
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 0
	raw.Cc[syscall.VTIME] = 1 // 100ms read timeout for responsive refresh & resize
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&raw)))
	if errno != 0 {
		return nil, errno
	}
	return &ttyState{fd: fd, orig: orig}, nil
}

func (s *ttyState) Restore() {
	if s == nil || s.restored {
		return
	}
	s.restored = true
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(s.fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&s.orig)))
}

func tuiStopSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
}

// readTTYInput waits up to timeoutMs for input on f without spinning on SSH/PTY
// hangup (returns eof=true on POLLHUP/POLLERR/POLLNVAL, io.EOF, or EIO).
func readTTYInput(f *os.File, buf []byte, timeoutMs int) (n int, eof bool, err error) {
	if f == nil {
		return 0, true, nil
	}
	const (
		pollIn   int16 = 0x0001
		pollErr  int16 = 0x0008
		pollHup  int16 = 0x0010
		pollNval int16 = 0x0020
	)
	type pollFD struct {
		fd      int32
		events  int16
		revents int16
	}
	pfd := pollFD{fd: int32(f.Fd()), events: pollIn}
	var ts *syscall.Timespec
	if timeoutMs >= 0 {
		t := syscall.NsecToTimespec(int64(timeoutMs) * 1e6)
		ts = &t
	}
	r1, _, errno := syscall.Syscall6(
		syscall.SYS_PPOLL,
		uintptr(unsafe.Pointer(&pfd)),
		1,
		uintptr(unsafe.Pointer(ts)),
		0, 0, 0,
	)
	if errno != 0 {
		if errno == syscall.EINTR {
			return 0, false, nil
		}
		return 0, true, errno
	}
	if r1 == 0 {
		return 0, false, nil
	}
	if (pfd.revents & (pollErr | pollHup | pollNval)) != 0 {
		if (pfd.revents & pollIn) == 0 {
			return 0, true, nil
		}
	}
	n, err = f.Read(buf)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, syscall.EIO) || errors.Is(err, os.ErrClosed) {
			return n, true, nil
		}
		if errors.Is(err, syscall.EINTR) {
			return 0, false, nil
		}
		return n, true, err
	}
	if n == 0 {
		return 0, true, nil
	}
	return n, false, nil
}
