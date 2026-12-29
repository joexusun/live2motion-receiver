//go:build !windows

package main

import (
	"net"
	"syscall"
)

// enableMulticastLoop lets other programs on this computer see our announcements.
// Go turns loopback off by default for multicast listeners.
func enableMulticastLoop(c *net.UDPConn) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		if syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1) != nil {
			_ = syscall.SetsockoptByte(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
		}
	})
}
