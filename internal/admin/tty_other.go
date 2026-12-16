// SPDX-License-Identifier: MIT
//go:build !linux

package admin

import (
	"errors"
	"io"
	"os"
	"syscall"
)

type ttyState struct{}

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func terminalSize(_ *os.File) (cols, rows int) {
	return 80, 24
}

func makeRawTTY(_ *os.File) (*ttyState, error) {
	return nil, errors.New("interactive raw TUI requires Linux/POSIX TTY; use CLI subcommands (overedlink admin status / help)")
}

func (s *ttyState) Restore() {}

func tuiStopSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

func readTTYInput(f *os.File, buf []byte, _ int) (n int, eof bool, err error) {
	if f == nil {
		return 0, true, nil
	}
	n, err = f.Read(buf)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
			return n, true, nil
		}
		return n, true, err
	}
	if n == 0 {
		return 0, true, nil
	}
	return n, false, nil
}
