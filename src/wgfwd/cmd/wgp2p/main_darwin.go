package main

import (
	"log"
	"net"
	"net/netip"
	"strconv"
)

const (
	defaultInterface = "utun"
	interfaceUsage   = "tunnel interface to create: utun for the next free utunN, or utunN"
	privilege        = "root"
	// launchd writes the log file as it comes, with no time of its own.
	logFlags = log.LstdFlags
)

func ifconfig(args ...string) error { return command("/sbin/ifconfig", args...) }

func route(args ...string) error { return command("/sbin/route", append([]string{"-n"}, args...)...) }

func routeArgs(verb string, r netip.Prefix) []string {
	family, kind, dst := "-inet", "-net", r.String()
	if r.Addr().Is6() {
		family = "-inet6"
	}
	if r.IsSingleIP() {
		kind, dst = "-host", r.Addr().String()
	}
	return []string{verb, family, kind, dst}
}

func configure(name string, cfg settings) (func(), error) {
	var added []netip.Prefix
	cleanup := func() {
		for _, r := range added {
			route(append(routeArgs("delete", r), "-interface", name)...)
		}
	}
	v4 := 0
	for _, a := range cfg.addresses {
		var err error
		if a.Addr().Is4() {
			// A point-to-point interface given no netmask gets the classful one, 255.0.0.0 for 10.x.
			mask := net.IP(net.CIDRMask(a.Bits(), 32)).String()
			args := []string{name, "inet", a.Addr().String(), a.Addr().String(), "netmask", mask}
			if v4 > 0 {
				args = append(args, "alias")
			}
			v4++
			err = ifconfig(args...)
		} else {
			err = ifconfig(name, "inet6", a.Addr().String(), "prefixlen", strconv.Itoa(a.Bits()), "alias")
		}
		if err != nil {
			return cleanup, err
		}
	}
	if err := ifconfig(name, "mtu", strconv.Itoa(cfg.mtu), "up"); err != nil {
		return cleanup, err
	}
	for _, r := range cfg.routes {
		// route add refuses a destination that already has a route; deleting first is what Linux's
		// "ip route replace" does in one step.
		route(routeArgs("delete", r)...)
		if err := route(append(routeArgs("add", r), "-interface", name)...); err != nil {
			return cleanup, err
		}
		added = append(added, r)
	}
	return cleanup, nil
}
