//go:build darwin || linux

package upnp

import (
	"net"
	"net/netip"
	"syscall"
)

// Binding to local does not pick the outgoing interface for multicast; without IP_MULTICAST_IF the kernel
// uses the multicast route, which can be another interface than the one local is on.
func setMulticastInterface(c *net.UDPConn, local netip.Addr) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, local.As4())
	}); err != nil {
		return err
	}
	return serr
}
