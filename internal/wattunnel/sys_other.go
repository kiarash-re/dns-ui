//go:build !linux

package wattunnel

import (
	"errors"
	"syscall"
)

// ControlMark never allows a requested marked dial to proceed unmarked.
func ControlMark(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New("WatTunnel SO_MARK routing requires Linux")
	}
}

func wgHasNetAdmin() bool { return false }
