package main

import "strconv"

const (
	defaultInterface = "wgp2p0"
	interfaceUsage   = "name of the tunnel interface to create"
	privilege        = "CAP_NET_ADMIN"
	// systemd's journal adds the time.
	logFlags = 0
)

func ip(args ...string) error { return command("ip", args...) }

// configure needs no cleanup: the routes go with the interface, and the interface goes when WireGuard closes it.
func configure(name string, cfg settings) (func(), error) {
	none := func() {}
	for _, a := range cfg.addresses {
		if err := ip("address", "add", a.String(), "dev", name); err != nil {
			return none, err
		}
	}
	if err := ip("link", "set", "dev", name, "mtu", strconv.Itoa(cfg.mtu), "up"); err != nil {
		return none, err
	}
	for _, r := range cfg.routes {
		if err := ip("route", "replace", r.String(), "dev", name); err != nil {
			return none, err
		}
	}
	return none, nil
}
