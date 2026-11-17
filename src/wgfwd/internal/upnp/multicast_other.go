//go:build !darwin && !linux

package upnp

import (
	"net"
	"net/netip"
)

func setMulticastInterface(*net.UDPConn, netip.Addr) error { return nil }
