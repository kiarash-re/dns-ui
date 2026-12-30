//go:build linux

package wattunnel

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// ControlMark is suitable for net.Dialer.Control. A failed mark must abort the dial.
func ControlMark(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("set SO_MARK: %w", sockErr)
		}
		return nil
	}
}

func wgHasNetAdmin() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	return unix.Capget(&header, &data[0]) == nil && data[0].Effective&(1<<unix.CAP_NET_ADMIN) != 0
}
