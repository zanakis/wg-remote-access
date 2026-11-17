package main

import (
	"context"
	"encoding/hex"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wgfwd/internal/nest"
	"wgfwd/internal/upnp"
	"wgfwd/p2p"
)

var (
	observeEvery = 2 * time.Second
	// Replaced by tests that put this machine on a simulated network.
	directTransport = func() nest.Transport { return nest.UDP4("direct", nil) }
	interfaceAddrs  = localInterfaceAddrs
)

// p2pHost connects the direct-path protocol to this process: the socket devices reach directly, the
// signalling socket inside the tunnel, the relay's control channel, and the router's port mapping.
type p2pHost struct {
	host *p2p.Host
	// This machine's WireGuard key, from which each device's lookup key is derived.
	private []byte
	outer   *nested
	static  []netip.AddrPort
	bind    *nest.Bind
	via     int
	keeper  *upnp.Keeper
	kick    chan struct{}

	mu        sync.Mutex
	mapped    netip.AddrPort
	reflexive netip.AddrPort
	offered   string
	sockErr   atomic.Value
}

func newP2PHost(tnet *netstack.Net, addr netip.Addr, outer *nested, static []netip.AddrPort) (*p2pHost, error) {
	signal, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(addr, p2p.SigPort))
	if err != nil {
		return nil, err
	}
	ph := &p2pHost{outer: outer, static: static, kick: make(chan struct{}, 1)}
	ph.sockErr.Store("")
	ph.host = p2p.NewHost(p2p.HostConfig{
		Signal: signal,
		Send:   func(dst netip.AddrPort, pkt []byte) { ph.bind.SendRaw(ph.via, dst, pkt) },
		Flow:   outer.flowAddr,
		Logf:   log.Printf,
	})
	return ph, nil
}

func (ph *p2pHost) transport() nest.Transport {
	t := directTransport()
	open := t.Open
	t.Open = func(port uint16) (net.PacketConn, error) {
		c, err := open(port)
		if err != nil {
			return nil, err
		}
		return errorKeeper{c, &ph.sockErr}, nil
	}
	t.Intercept = ph.host.HandleProbe
	t.Sent = func(pkt []byte) { ph.outer.sawHandshake(pkt, false) }
	return t
}

// uapiValue returns the decoded value of the first line "name=HEX" in WireGuard's configuration text.
func uapiValue(text, name string) []byte {
	for _, line := range strings.Split(text, "\n") {
		if k, v, _ := strings.Cut(line, "="); k == name {
			b, _ := hex.DecodeString(v)
			return b
		}
	}
	return nil
}

func (ph *p2pHost) setPeers(blocks []peerBlock) {
	var peers []p2p.Peer
	for _, b := range blocks {
		for _, prefix := range b.ips {
			if prefix.Addr().Is4() && prefix.Bits() == 32 {
				// A device whose key cannot be derived is served as before, through the relay first.
				key, _ := p2p.LookupKey(ph.private, b.key[:], uapiValue(b.uapi, "preshared_key"), false)
				peers = append(peers, p2p.Peer{IP: prefix.Addr(), PublicKey: b.key[:], LookupKey: key})
				break
			}
		}
	}
	ph.host.SetPeers(peers)
}

// attach gives the socket probes and answers are sent from. It has to happen before WireGuard is brought
// up: from then on a device's lookup may arrive, and its answer needs the socket.
func (ph *p2pHost) attach(bind *nest.Bind) {
	ph.bind, ph.via = bind, bind.Index("direct")
}

func (ph *p2pHost) start(ctx context.Context, dev *device.Device, bind *nest.Bind, useUPnP bool) {
	go ph.host.Run()
	if useUPnP {
		ph.keeper = upnp.NewKeeper(bind.Port(), func(public netip.AddrPort) {
			ph.mu.Lock()
			ph.mapped = public
			ph.mu.Unlock()
			select {
			case ph.kick <- struct{}{}:
			default:
			}
		}, log.Printf)
	}
	go ph.observe(ctx, dev)
	go ph.candidates(ctx)
}

func (ph *p2pHost) close() {
	if ph.keeper != nil {
		ph.keeper.Close()
	}
}

// observe tells the protocol what WireGuard knows about each device. WireGuard has no event for "this peer
// now arrives from elsewhere", so its peer list is read every couple of seconds.
func (ph *p2pHost) observe(ctx context.Context, dev *device.Device) {
	tick := time.NewTicker(observeEvery)
	defer tick.Stop()
	for {
		if state, err := dev.IpcGet(); err == nil {
			var ip netip.Addr
			var connected bool
			var relayPort uint16
			flush := func() {
				if ip.IsValid() {
					ph.host.Observe(ip, connected, relayPort)
				}
				ip, connected, relayPort = netip.Addr{}, false, 0
			}
			for _, line := range strings.Split(state, "\n") {
				k, v, _ := strings.Cut(line, "=")
				switch k {
				case "public_key":
					flush()
				case "endpoint":
					if ap, err := netip.ParseAddrPort(v); err == nil && ap.Addr() == nest.RelayAddr {
						relayPort = ap.Port()
					}
				case "last_handshake_time_sec":
					sec, _ := strconv.ParseInt(v, 10, 64)
					connected = sec > 0
				case "allowed_ip":
					if prefix, err := netip.ParsePrefix(v); err == nil && prefix.Addr().Is4() && prefix.Bits() == 32 && !ip.IsValid() {
						ip = prefix.Addr()
					}
				}
			}
			flush()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// localInterfaceAddrs lists this machine's IPv4 addresses on real networks. Point-to-point interfaces are
// left out: they are VPNs, and a device cannot reach this machine at the address a VPN gave it.
func localInterfaceAddrs() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipn.IP.To4()); ok && !ip.IsLinkLocalUnicast() {
				out = append(out, ip)
			}
		}
	}
	return out
}

// candidates keeps the list of addresses this machine may be reachable at: its addresses on the networks it
// is attached to, a port the router mapped, addresses given on the command line, and what the relay sees the
// direct socket's packets arrive from.
//
// Asking the relay for that last one is also the direct socket's health check. When the relay's device port
// hears the outer tunnel's socket on this network but not the direct socket, the direct socket is opened
// again. It keeps its port, which the router's mapping and the addresses offered to devices are made for, so
// this helps a socket that stopped working, not a path that drops whatever uses that port.
func (ph *p2pHost) candidates(ctx context.Context) {
	var (
		local    string
		asked    time.Time
		misses   int
		due      = 1
		reopened bool
	)
	for ctx.Err() == nil {
		cur := localAddrOf(ph.outer.relay)
		if cur != local {
			local, asked, misses, due = cur, time.Time{}, 0, 1
			ph.mu.Lock()
			ph.reflexive = netip.AddrPort{}
			ph.mu.Unlock()
			if ph.keeper != nil {
				addr, _ := netip.ParseAddr(cur)
				ph.keeper.NetworkChanged(addr)
			}
		}
		if ph.outer.state.Load() == "up" && wall().Sub(asked) >= probeEvery {
			asked = wall()
			// Asking also keeps the NAT's mapping for the direct socket alive.
			ap, ok := ph.outer.reflexive(func(to netip.AddrPort, pkt []byte) { ph.bind.SendRaw(ph.via, to, pkt) })
			ph.mu.Lock()
			if ok {
				ph.reflexive = ap
			}
			ph.mu.Unlock()
			switch {
			case ok:
				if reopened {
					log.Print("p2p: the relay hears the direct socket again")
				}
				misses, due, reopened = 0, 1, false
			case local != "" && ph.outer.probesFrom.Load() == local:
				if misses++; misses < due {
					break
				}
				if !reopened {
					last, _ := ph.sockErr.Load().(string)
					if last == "" {
						last = "none"
					}
					log.Printf("p2p: the relay hears the outer tunnel's socket but not the direct one, opening the direct socket again on port %d (last error of the old one: %s)", ph.bind.Port(), last)
				}
				ph.bind.Reopen(ph.via)
				// Closing the old socket makes its pending read fail; that error is ours, not the path's.
				ph.sockErr.Store("")
				// A path that a new socket does not mend is left alone for longer each time.
				misses, due, reopened, asked = 0, min(2*due, 16), true, time.Time{}
			}
		}
		ph.publish(local)
		select {
		case <-ctx.Done():
		case <-ph.kick:
		case <-time.After(pollEvery):
		}
	}
}

func (ph *p2pHost) publish(local string) {
	port := ph.bind.Port()
	var cands []netip.AddrPort
	add := func(ap netip.AddrPort) {
		if ap.IsValid() && ap.Port() != 0 && !slices.Contains(cands, ap) {
			cands = append(cands, ap)
		}
	}
	// The address on the default route first: it is the one a device on the same network can reach.
	if addr, err := netip.ParseAddr(local); err == nil {
		add(netip.AddrPortFrom(addr, port))
	}
	for _, addr := range interfaceAddrs() {
		add(netip.AddrPortFrom(addr, port))
	}
	for _, ap := range ph.static {
		add(ap)
	}
	ph.mu.Lock()
	add(ph.mapped)
	add(ph.reflexive)
	summary := strconv.Itoa(len(cands)) + " address(es)"
	if ph.mapped.IsValid() {
		summary += ", one of them a port the router mapped"
	}
	changed := summary != ph.offered
	ph.offered = summary
	ph.mu.Unlock()
	ph.host.SetCandidates(cands)
	if changed {
		log.Printf("p2p: devices are offered %s for a direct path", summary)
	}
}

func (ph *p2pHost) status() []string { return ph.host.Status() }
