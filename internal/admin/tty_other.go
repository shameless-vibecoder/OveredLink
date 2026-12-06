// SPDX-License-Identifier: MIT
//go:build !linux

package admin

import (
	"errors"
	"os"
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
