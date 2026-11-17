package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wgfwd/internal/natsim"
	"wgfwd/internal/nest"
	wgrelay "wgfwd/internal/relay"
	"wgfwd/p2p"
)

const (
	simRelay  = "203.0.113.1"
	simOuter  = 3478
	simClient = 4500
)

// world is the whole system on a simulated internet: the relay on a public address, the Mac wherever the
// test puts it, and devices wherever the test puts them.
type world struct {
	t         *testing.T
	net       *natsim.Net
	relayHost *natsim.Host
	relayKey  keypair
	macOuter  keypair
	macInner  keypair
	srv       *wgrelay.Server
	mac       *natsim.Host
	macDev    *device.Device
	ph        *p2pHost
	quiet     atomic.Bool
	// Changes the configuration of the next device, for a test that needs one unlike the others.
	tune func(*p2p.DeviceConfig)
	// The Mac's direct socket that is open now.
	direct atomic.Pointer[faulty]
}

// faulty is a socket that can be made to fail on its own, as a real outer socket has been seen to do, while a new one
// on the same port works.
type faulty struct {
	net.PacketConn
	// Everything it sends is lost; with deaf, also everything sent to it.
	mute, deaf atomic.Bool
	// Returned by the next read, in place of the datagram that arrived.
	readErr atomic.Pointer[error]
}

func (f *faulty) WriteTo(p []byte, to net.Addr) (int, error) {
	if f.mute.Load() {
		return len(p), nil
	}
	return f.PacketConn.WriteTo(p, to)
}

func (f *faulty) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := f.PacketConn.ReadFrom(p)
		if e := f.readErr.Swap(nil); e != nil && err == nil {
			return 0, nil, *e
		}
		if err == nil && f.deaf.Load() {
			continue
		}
		return n, from, err
	}
}

func (w *world) logf(format string, args ...any) {
	if !w.quiet.Load() {
		w.t.Logf(format, args...)
	}
}

func (w *world) startRelay() {
	w.t.Helper()
	srv, err := wgrelay.Start(wgrelay.Config{
		PrivateKey: w.relayKey.private, MacOuterPub: w.macOuter.public, MacInnerPub: w.macInner.public,
		OuterPort: simOuter, ClientPort: simClient, Logger: quiet(), Open: w.relayHost.Listen,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	w.srv = srv
}

// newWorld starts the relay and the Mac. mac is where the Mac sits; peers are the enrolled devices' keys,
// which get 10.77.77.2 onwards.
func newWorld(t *testing.T, sim *natsim.Net, mac *natsim.Host, peers ...keypair) *world {
	t.Helper()
	w := &world{t: t, net: sim, mac: mac, relayKey: newKeypair(t), macOuter: newKeypair(t), macInner: newKeypair(t)}
	w.relayHost = sim.Host(simRelay)
	t.Cleanup(func() { w.quiet.Store(true) })
	w.startRelay()
	t.Cleanup(func() { w.srv.Close() })

	oldPoll, oldProbe, oldObserve := pollEvery, probeEvery, observeEvery
	pollEvery, probeEvery, observeEvery = 200*time.Millisecond, 2*time.Second, 200*time.Millisecond
	outerTransport = func() nest.Transport {
		return nest.Transport{Name: "outer", Open: func(uint16) (net.PacketConn, error) { return mac.Listen(0) }}
	}
	directTransport = func() nest.Transport {
		return nest.Transport{Name: "direct", Open: func(port uint16) (net.PacketConn, error) {
			c, err := mac.Listen(port)
			if err != nil {
				return nil, err
			}
			f := &faulty{PacketConn: c}
			w.direct.Store(f)
			return f, nil
		}}
	}
	localAddrOf = func(netip.AddrPort) string { return mac.Addr().String() }
	interfaceAddrs = func() []netip.Addr { return []netip.Addr{mac.Addr()} }
	t.Cleanup(func() {
		pollEvery, probeEvery, observeEvery = oldPoll, oldProbe, oldObserve
		outerTransport, localAddrOf, interfaceAddrs = defaultOuterTransport, localAddr, localInterfaceAddrs
		directTransport = func() nest.Transport { return nest.UDP4("direct", nil) }
	})

	path := filepath.Join(t.TempDir(), "relay.conf")
	conf := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s:%d\nallowed_ip=%s/32\n",
		hx(w.macOuter.private), hx(w.relayKey.public), simRelay, simOuter, nest.RelayAddr)
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	outer, err := newNested(path, simClient, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(outer.dev.Close)
	if err := outer.dev.Up(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go outer.watch(ctx)

	addr := netip.MustParseAddr("10.77.77.1")
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	if w.ph, err = newP2PHost(tnet, addr, outer, nil); err != nil {
		t.Fatal(err)
	}
	bind := nest.NewBind(w.ph.transport(), outer.transport())
	w.ph.attach(bind)
	w.macDev = device.NewDevice(nest.QuietTUN{Device: tdev}, bind, quiet())
	t.Cleanup(w.macDev.Close)
	uapi := "private_key=" + hx(w.macInner.private) + "\nlisten_port=51820\n"
	var blocks []peerBlock
	for i, p := range peers {
		uapi += fmt.Sprintf("public_key=%s\nallowed_ip=10.77.77.%d/32\n", hx(p.public), i+2)
		blocks = append(blocks, peerBlock{key: p.public, ips: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 77, 77, byte(i + 2)}), 32)}})
	}
	if err := w.macDev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	w.ph.private = w.macInner.private[:]
	w.ph.setPeers(blocks)
	if err := w.macDev.Up(); err != nil {
		t.Fatal(err)
	}
	w.ph.start(ctx, w.macDev, bind, false)
	ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(addr, 443))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return w
}

type simDevice struct {
	w    *world
	key  keypair
	p2p  *p2p.Device
	tnet *netstack.Net
	dev  *device.Device
}

func (w *world) deviceUAPI(key keypair) string {
	return fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s:%d\nallowed_ip=10.77.77.1/32\npersistent_keepalive_interval=25\n",
		hx(key.private), hx(w.macInner.public), simRelay, simClient)
}

// device starts a device that runs the direct-path transport, as the rebuilt phone app does.
func (w *world) device(key keypair, octet int, host *natsim.Host) *simDevice {
	w.t.Helper()
	uapi := w.deviceUAPI(key)
	cfg, ok := p2p.FromUAPI(uapi)
	if !ok {
		w.t.Fatal("the device configuration has no peer the transport can serve")
	}
	cfg.Open, cfg.Local, cfg.Logf = host.Listen, host.Addr, w.logf
	cfg.Nets = func() []p2p.Net {
		if prefix := host.Prefix(); prefix.IsValid() {
			return []p2p.Net{{Prefix: prefix}}
		}
		return nil
	}
	if w.tune != nil {
		w.tune(&cfg)
	}
	d := &simDevice{w: w, key: key, p2p: p2p.NewDevice(cfg)}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.AddrFrom4([4]byte{10, 77, 77, byte(octet)})}, nil, mtu)
	if err != nil {
		w.t.Fatal(err)
	}
	d.tnet = tnet
	d.dev = device.NewDevice(d.p2p.WrapTUN(nest.QuietTUN{Device: tdev}), d.p2p.Bind(), quiet())
	w.t.Cleanup(d.dev.Close)
	if err := d.dev.IpcSet(uapi); err != nil {
		w.t.Fatal(err)
	}
	d.dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := d.dev.Up(); err != nil {
		w.t.Fatal(err)
	}
	return d
}

// stockDevice starts a device with nothing of ours in it: WireGuard over a plain socket, as the official app.
func (w *world) stockDevice(key keypair, octet int, host *natsim.Host) *simDevice {
	w.t.Helper()
	d := &simDevice{w: w, key: key}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.AddrFrom4([4]byte{10, 77, 77, byte(octet)})}, nil, mtu)
	if err != nil {
		w.t.Fatal(err)
	}
	d.tnet = tnet
	d.dev = device.NewDevice(nest.QuietTUN{Device: tdev}, nest.NewBind(nest.Transport{Name: "direct", Open: host.Listen}), quiet())
	w.t.Cleanup(d.dev.Close)
	if err := d.dev.IpcSet(w.deviceUAPI(key)); err != nil {
		w.t.Fatal(err)
	}
	d.dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := d.dev.Up(); err != nil {
		w.t.Fatal(err)
	}
	return d
}

func (d *simDevice) dial(timeout time.Duration) net.Conn {
	d.w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := d.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.77.77.1:443"))
	if err != nil {
		d.w.t.Fatalf("dial: %v", err)
	}
	d.w.t.Cleanup(func() { c.Close() })
	return c
}

func (d *simDevice) waitPath(prefix string, timeout time.Duration) time.Duration {
	d.w.t.Helper()
	start := time.Now()
	for !strings.HasPrefix(d.p2p.Path(), prefix) {
		if time.Since(start) > timeout {
			d.w.t.Fatalf("path is %q after %v, expected %q", d.p2p.Path(), timeout, prefix)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Since(start)
}

// macVia is the path the Mac's WireGuard currently sends this device's packets on.
func (w *world) macVia(key keypair) string {
	state, _ := w.macDev.IpcGet()
	mine := false
	for _, line := range strings.Split(state, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch {
		case k == "public_key":
			mine = v == hx(key.public)
		case k == "endpoint" && mine:
			if ap, err := netip.ParseAddrPort(v); err == nil && ap.Addr() == nest.RelayAddr {
				return "relay"
			}
			return "direct"
		}
	}
	return "none"
}

// macPeerAddr is the address the Mac's WireGuard sends this device's packets to.
func (w *world) macPeerAddr(key keypair) netip.Addr {
	state, _ := w.macDev.IpcGet()
	mine := false
	for _, line := range strings.Split(state, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch {
		case k == "public_key":
			mine = v == hx(key.public)
		case k == "endpoint" && mine:
			ap, _ := netip.ParseAddrPort(v)
			return ap.Addr()
		}
	}
	return netip.Addr{}
}

func (w *world) waitMacVia(key keypair, want string, timeout time.Duration) {
	w.t.Helper()
	for deadline := time.Now().Add(timeout); w.macVia(key) != want; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			w.t.Fatalf("the Mac reaches the device via %s, expected %s", w.macVia(key), want)
		}
	}
}

// relayed is how many datagrams the relay has carried in both directions.
func (w *world) relayed() int {
	var total int
	for _, marker := range []string{"datagrams to Mac ", "to devices "} {
		_, rest, _ := strings.Cut(w.srv.Stats(), marker)
		n, _ := strconv.Atoi(rest[:strings.IndexAny(rest, ",;")])
		total += n
	}
	return total
}

func (w *world) waitRelayUp() {
	w.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); w.ph.outer.state.Load() != "up"; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			w.t.Fatalf("relay path %s", w.ph.outer.state.Load())
		}
	}
}

func home(sim *natsim.Net) *natsim.NAT {
	return sim.NAT("198.51.100.10", natsim.EndpointIndependent, natsim.PortRestricted)
}

// between matches datagrams that travel straight between two public addresses, in either direction: the
// direct path, and nothing of the relay's.
func between(a, b netip.Addr) func(src, dst netip.AddrPort, size int) bool {
	return func(src, dst netip.AddrPort, _ int) bool {
		return (src.Addr() == a && dst.Addr() == b) || (src.Addr() == b && dst.Addr() == a)
	}
}

// chatter echoes through the tunnel every 100 ms and reports the longest silence.
type chatter struct {
	stop   chan struct{}
	done   chan struct{}
	worst  atomic.Int64
	rounds atomic.Int64
}

func chat(t *testing.T, c net.Conn) *chatter {
	ch := &chatter{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(ch.done)
		for i := 0; ; i++ {
			select {
			case <-ch.stop:
				return
			default:
			}
			start := time.Now()
			if err := echo(c, fmt.Sprintf("round %06d", i), 40*time.Second); err != nil {
				ch.worst.Store(int64(time.Hour))
				return
			}
			if d := int64(time.Since(start)); d > ch.worst.Load() {
				ch.worst.Store(d)
			}
			ch.rounds.Add(1)
			time.Sleep(100 * time.Millisecond)
		}
	}()
	t.Cleanup(ch.end)
	return ch
}

func (ch *chatter) end() {
	select {
	case <-ch.stop:
	default:
		close(ch.stop)
	}
	<-ch.done
}

func (ch *chatter) longest() time.Duration { return time.Duration(ch.worst.Load()) }

func TestDirectPathBetweenTwoEasyNATs(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	w := newWorld(t, sim, home(sim).Host("192.168.50.39"), phone)
	carrier := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted)
	d := w.device(phone, 2, carrier.Host("10.20.30.40"))
	c := d.dial(10 * time.Second)
	if err := echo(c, "first, through the relay", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	t.Logf("direct after %v", d.waitPath("direct, internet", 10*time.Second).Round(10*time.Millisecond))
	if err := echo(c, "over the direct path", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	w.waitMacVia(phone, "direct", 3*time.Second)
	before := w.relayed()
	for i := 0; i < 50; i++ {
		if err := echo(c, fmt.Sprintf("direct %d", i), 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if carried := w.relayed() - before; carried > 4 {
		t.Fatalf("the relay carried %d datagrams of a conversation that should have been direct", carried)
	}
}

func TestDirectPathOnTheSameLocalNetwork(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	lan := home(sim)
	w := newWorld(t, sim, lan.Host("192.168.50.39"), phone)
	d := w.device(phone, 2, lan.Host("192.168.50.77"))
	c := d.dial(10 * time.Second)
	d.waitPath("direct, local network", 10*time.Second)
	if err := echo(c, "across the room", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	w.waitMacVia(phone, "direct", 3*time.Second)
}

// The matrix of NAT pairs (who can reach whom directly), with the filtering behaviour that decides the mixed cases.
func TestNATMatrix(t *testing.T) {
	type place struct {
		public    bool
		mapping   natsim.Mapping
		filtering natsim.Filtering
		forward   bool
	}
	easy := func(f natsim.Filtering) place { return place{mapping: natsim.EndpointIndependent, filtering: f} }
	hard := place{mapping: natsim.PerDestination}
	cases := []struct {
		name   string
		mac    place
		device place
		direct bool
	}{
		{"easy and easy, both port-restricted", easy(natsim.PortRestricted), easy(natsim.PortRestricted), true},
		{"Mac behind a full cone, device symmetric", easy(natsim.Open), hard, true},
		{"Mac address-restricted, device symmetric", easy(natsim.AddressRestricted), hard, true},
		{"Mac port-restricted, device symmetric", easy(natsim.PortRestricted), hard, false},
		{"Mac port-restricted with a mapped port, device symmetric", place{filtering: natsim.PortRestricted, forward: true}, hard, true},
		{"Mac symmetric, device behind a full cone", hard, easy(natsim.Open), true},
		{"Mac symmetric, device address-restricted", hard, easy(natsim.AddressRestricted), true},
		{"Mac symmetric, device port-restricted", hard, easy(natsim.PortRestricted), false},
		{"Mac symmetric, device with a public address", hard, place{public: true}, true},
		{"both symmetric", hard, hard, false},
		{"Mac symmetric with a mapped port, device symmetric", place{mapping: natsim.PerDestination, forward: true}, hard, true},
	}
	old := p2p.T
	p2p.T.Round = []time.Duration{0, 100 * time.Millisecond, 300 * time.Millisecond, 600 * time.Millisecond, time.Second}
	t.Cleanup(func() { p2p.T = old })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sim := natsim.New()
			phone := newKeypair(t)
			var macHost, devHost *natsim.Host
			var macNAT *natsim.NAT
			if tc.mac.public {
				macHost = sim.Host("198.51.100.10")
			} else {
				macNAT = sim.NAT("198.51.100.10", tc.mac.mapping, tc.mac.filtering)
				macHost = macNAT.Host("192.168.50.39")
			}
			if tc.device.public {
				devHost = sim.Host("198.51.100.20")
			} else {
				devHost = sim.NAT("198.51.100.20", tc.device.mapping, tc.device.filtering).Host("10.20.30.40")
			}
			w := newWorld(t, sim, macHost, phone)
			if tc.mac.forward {
				// What the UPnP client does at home: a port on the router, and the address handed to the protocol.
				macNAT.Forward(40443, netip.AddrPortFrom(macHost.Addr(), 51820))
				w.ph.mu.Lock()
				w.ph.mapped = netip.AddrPortFrom(macNAT.Public(), 40443)
				w.ph.mu.Unlock()
			}
			d := w.device(phone, 2, devHost)
			c := d.dial(10 * time.Second)
			if err := echo(c, "through the relay", 5*time.Second); err != nil {
				t.Fatal(err)
			}
			if tc.direct {
				d.waitPath("direct", 8*time.Second)
				// The Mac follows the device: it changes path when a packet of the device's arrives on the new one.
				if err := echo(c, "over the direct path", 5*time.Second); err != nil {
					t.Fatal(err)
				}
				w.waitMacVia(phone, "direct", 5*time.Second)
			} else {
				time.Sleep(2500 * time.Millisecond)
				if got := d.p2p.Path(); got != "relay" {
					t.Fatalf("path is %q where no direct path can exist", got)
				}
			}
			for i := 0; i < 5; i++ {
				if err := echo(c, fmt.Sprintf("after %d", i), 5*time.Second); err != nil {
					t.Fatalf("connection broken after path selection: %v", err)
				}
			}
			if !tc.direct && w.macVia(phone) != "relay" {
				t.Fatal("the Mac left the relay path")
			}
		})
	}
}

func TestStockClientIsUntouched(t *testing.T) {
	sim := natsim.New()
	phone, laptop := newKeypair(t), newKeypair(t)
	w := newWorld(t, sim, home(sim).Host("192.168.50.39"), phone, laptop)
	stock := w.stockDevice(phone, 2, sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.Open).Host("10.20.30.40"))
	ours := w.device(laptop, 3, sim.NAT("198.51.100.30", natsim.EndpointIndependent, natsim.PortRestricted).Host("10.9.9.9"))
	a, b := stock.dial(10*time.Second), ours.dial(10*time.Second)
	ours.waitPath("direct", 10*time.Second)
	time.Sleep(time.Second)
	for i := 0; i < 5; i++ {
		if err := echo(a, fmt.Sprintf("stock %d", i), 5*time.Second); err != nil {
			t.Fatalf("stock client: %v", err)
		}
		if err := echo(b, fmt.Sprintf("ours %d", i), 5*time.Second); err != nil {
			t.Fatalf("our client: %v", err)
		}
	}
	if via := w.macVia(phone); via != "relay" {
		t.Fatalf("the stock client is reached via %s", via)
	}
	if status := strings.Join(w.ph.status(), "\n"); strings.Contains(status, "10.77.77.2") || !strings.Contains(status, "10.77.77.3") {
		t.Fatalf("status should name our client only:\n%s", status)
	}
}

func TestDirectPathThatDiesFallsBackAndComesBack(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	macNAT := home(sim)
	w := newWorld(t, sim, macNAT.Host("192.168.50.39"), phone)
	carrier := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted)
	d := w.device(phone, 2, carrier.Host("10.20.30.40"))
	c := d.dial(10 * time.Second)
	d.waitPath("direct", 10*time.Second)
	ch := chat(t, c)
	time.Sleep(time.Second)

	sim.Drop(between(macNAT.Public(), carrier.Public()))
	t.Logf("on the relay %v after the direct path was cut", d.waitPath("relay", 10*time.Second).Round(10*time.Millisecond))
	w.waitMacVia(phone, "relay", 5*time.Second)
	time.Sleep(2 * time.Second)
	if worst := ch.longest(); worst > 6*time.Second {
		t.Fatalf("the conversation stalled for %v when the direct path died", worst)
	} else {
		t.Logf("longest silence across the failure: %v", worst.Round(10*time.Millisecond))
	}

	sim.Drop(nil)
	t.Logf("direct again %v after the path was restored", d.waitPath("direct", 40*time.Second).Round(10*time.Millisecond))
	time.Sleep(time.Second)
	ch.end()
	if worst := ch.longest(); worst > 6*time.Second {
		t.Fatalf("the conversation stalled for %v", worst)
	}
	if d.p2p.Promotions() < 2 {
		t.Fatal("the direct path was not taken up a second time")
	}
}

func TestOneWayFailureOfTheDirectPath(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	macNAT := home(sim)
	w := newWorld(t, sim, macNAT.Host("192.168.50.39"), phone)
	carrier := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted)
	d := w.device(phone, 2, carrier.Host("10.20.30.40"))
	c := d.dial(10 * time.Second)
	d.waitPath("direct", 10*time.Second)
	ch := chat(t, c)
	time.Sleep(500 * time.Millisecond)
	// The device still reaches the Mac directly; nothing comes back that way.
	sim.Drop(func(src, dst netip.AddrPort, _ int) bool {
		return src.Addr() == macNAT.Public() && dst.Addr() == carrier.Public()
	})
	d.waitPath("relay", 10*time.Second)
	time.Sleep(2 * time.Second)
	ch.end()
	if worst := ch.longest(); worst > 6*time.Second {
		t.Fatalf("the conversation stalled for %v", worst)
	}
}

func TestPathThatDropsFullSizePacketsIsNeverUsed(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	macNAT := home(sim)
	w := newWorld(t, sim, macNAT.Host("192.168.50.39"), phone)
	carrier := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted)
	direct := between(macNAT.Public(), carrier.Public())
	sim.Drop(func(src, dst netip.AddrPort, size int) bool { return size > 1000 && direct(src, dst, size) })
	d := w.device(phone, 2, carrier.Host("10.20.30.40"))
	c := d.dial(10 * time.Second)
	time.Sleep(7 * time.Second)
	if got := d.p2p.Path(); got != "relay" {
		t.Fatalf("path is %q although the direct path cannot carry a full packet", got)
	}
	big := strings.Repeat("x", 4000)
	if err := echo(c, big, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestMacRoamsWhileDirect(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	mac := home(sim).Host("192.168.50.39")
	w := newWorld(t, sim, mac, phone)
	d := w.device(phone, 2, sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted).Host("10.20.30.40"))
	c := d.dial(10 * time.Second)
	d.waitPath("direct", 10*time.Second)
	ch := chat(t, c)
	time.Sleep(500 * time.Millisecond)

	hotel := sim.NAT("198.51.100.99", natsim.EndpointIndependent, natsim.PortRestricted)
	mac.MoveBehind(hotel, "172.16.5.5")
	start := time.Now()
	for d.p2p.Promotions() < 2 {
		if time.Since(start) > 40*time.Second {
			t.Fatalf("no direct path to the Mac's new network; path %q", d.p2p.Path())
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("direct to the Mac's new network after %v", time.Since(start).Round(10*time.Millisecond))
	time.Sleep(time.Second)
	ch.end()
	if worst := ch.longest(); worst > 12*time.Second {
		t.Fatalf("the conversation stalled for %v when the Mac changed network", worst)
	} else {
		t.Logf("longest silence across the move: %v", worst.Round(10*time.Millisecond))
	}
}

func (w *world) outerPort() uint16 {
	state, _ := w.ph.outer.dev.IpcGet()
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, _ := strconv.ParseUint(v, 10, 16)
			return uint16(port)
		}
	}
	return 0
}

// After a change of network the relay path has been seen to stay down for hours on a network where
// everything else worked; a restart, which gives the outer tunnel a new socket, repaired it at once. Here the
// network loses what passes through the old socket, in one direction or the other, and nothing of a new one.
func TestRelayPathLeavesASocketThatNoLongerWorks(t *testing.T) {
	for _, tc := range []struct {
		name string
		lost func(stuck netip.AddrPort) func(src, dst netip.AddrPort, size int) bool
	}{
		{"what it sends", func(stuck netip.AddrPort) func(src, dst netip.AddrPort, size int) bool {
			return func(src, _ netip.AddrPort, _ int) bool { return src == stuck }
		}},
		{"what it receives", func(stuck netip.AddrPort) func(src, dst netip.AddrPort, size int) bool {
			return func(_, dst netip.AddrPort, _ int) bool { return dst == stuck }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := natsim.New()
			phone := newKeypair(t)
			mac := home(sim).Host("192.168.50.39")
			w := newWorld(t, sim, mac, phone)
			c := w.stockDevice(phone, 2, sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted).Host("10.20.30.40")).dial(10 * time.Second)
			if err := echo(c, "before", 5*time.Second); err != nil {
				t.Fatal(err)
			}
			w.waitRelayUp()

			stuck := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.77"), w.outerPort())
			sim.Drop(tc.lost(stuck))
			mac.MoveToPublic(stuck.Addr().String())
			start := time.Now()
			for w.outerPort() == stuck.Port() || w.ph.outer.state.Load() != "up" {
				if time.Since(start) > time.Minute {
					t.Fatalf("relay path %s a minute after the move, outer socket on port %d", w.ph.outer.state.Load(), w.outerPort())
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("relay path up on a new socket %v after the move", time.Since(start).Round(100*time.Millisecond))
			if err := echo(c, "after", 20*time.Second); err != nil {
				t.Fatalf("the device's connection did not survive: %v", err)
			}
		})
	}
}

// The direct socket's counterpart of the test above: the socket fails by itself, and a new one on the same port
// works. A read error that is not temporary ends wireguard-go's reading from that socket for good unless the
// bind keeps it from wireguard-go.
func TestDirectPathLeavesASocketThatNoLongerWorks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(*faulty)
	}{
		{"what it sends is lost", func(f *faulty) { f.mute.Store(true) }},
		{"everything is lost", func(f *faulty) { f.mute.Store(true); f.deaf.Store(true) }},
		{"a read error", func(f *faulty) {
			err := error(&net.OpError{Op: "read", Net: "udp", Err: syscall.ENETDOWN})
			f.readErr.Store(&err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := natsim.New()
			phone := newKeypair(t)
			w := newWorld(t, sim, home(sim).Host("192.168.50.39"), phone)
			d := w.device(phone, 2, sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted).Host("10.20.30.40"))
			c := d.dial(10 * time.Second)
			d.waitPath("direct", 10*time.Second)
			ch := chat(t, c)
			time.Sleep(500 * time.Millisecond)

			broken := w.direct.Load()
			tc.fault(broken)
			start := time.Now()
			for w.direct.Load() == broken || !strings.HasPrefix(d.p2p.Path(), "direct") || w.macVia(phone) != "direct" {
				if time.Since(start) > time.Minute {
					t.Fatalf("a minute after the fault: path %q, the Mac via %s, direct socket replaced: %v", d.p2p.Path(), w.macVia(phone), w.direct.Load() != broken)
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("direct again on a new socket %v after the fault", time.Since(start).Round(100*time.Millisecond))
			if port := w.ph.bind.Port(); port != 51820 {
				t.Fatalf("the direct socket moved to port %d", port)
			}
			before := w.ph.bind.Received()["direct"]
			time.Sleep(time.Second)
			if after := w.ph.bind.Received()["direct"]; after <= before || w.macVia(phone) != "direct" {
				t.Fatalf("the new direct socket received %d datagram(s) in a second; the Mac reaches the device via %s", after-before, w.macVia(phone))
			}
			ch.end()
			if worst := ch.longest(); worst > 12*time.Second {
				t.Fatalf("the conversation stalled for %v", worst)
			} else {
				t.Logf("longest silence across the fault: %v, %d promotion(s)", worst.Round(10*time.Millisecond), d.p2p.Promotions())
			}
		})
	}
}

func TestDeviceRoamsWhileDirect(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	w := newWorld(t, sim, home(sim).Host("192.168.50.39"), phone)
	host := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted).Host("10.20.30.40")
	d := w.device(phone, 2, host)
	c := d.dial(10 * time.Second)
	d.waitPath("direct", 10*time.Second)
	ch := chat(t, c)
	time.Sleep(500 * time.Millisecond)

	// From mobile data to a Wi-Fi somewhere else.
	wifi := sim.NAT("198.51.100.77", natsim.EndpointIndependent, natsim.PortRestricted)
	host.MoveBehind(wifi, "192.168.1.50")
	start := time.Now()
	for w.macPeerAddr(phone) != wifi.Public() || !strings.HasPrefix(d.p2p.Path(), "direct") {
		if time.Since(start) > 40*time.Second {
			t.Fatalf("no direct path from the device's new network; path %q, the Mac via %s", d.p2p.Path(), w.macVia(phone))
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("direct from the device's new network after %v", time.Since(start).Round(10*time.Millisecond))
	time.Sleep(time.Second)
	ch.end()
	if worst := ch.longest(); worst > 12*time.Second {
		t.Fatalf("the conversation stalled for %v when the device changed network", worst)
	} else {
		t.Logf("longest silence across the move: %v", worst.Round(10*time.Millisecond))
	}
}

func TestRelayRestartDoesNotDisturbADirectPath(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	macNAT := home(sim)
	w := newWorld(t, sim, macNAT.Host("192.168.50.39"), phone)
	carrier := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted)
	d := w.device(phone, 2, carrier.Host("10.20.30.40"))
	c := d.dial(10 * time.Second)
	d.waitPath("direct", 10*time.Second)
	ch := chat(t, c)
	time.Sleep(500 * time.Millisecond)

	w.srv.Close()
	time.Sleep(4 * time.Second)
	if worst := ch.longest(); worst > time.Second {
		t.Fatalf("the conversation stalled for %v while the relay was down, on a direct path", worst)
	}
	if got := d.p2p.Path(); !strings.HasPrefix(got, "direct") {
		t.Fatalf("path is %q", got)
	}
	w.startRelay()
	for deadline := time.Now().Add(40 * time.Second); strings.Contains(w.srv.Stats(), "outer handshake never"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the Mac did not come back to the restarted relay")
		}
	}
	w.waitRelayUp()
	time.Sleep(time.Second)

	// The relay is the fallback again once the Mac is back on it. It has forgotten the device, whose session
	// was never renewed through it; the Mac has told it about that session again, so the device gets in
	// without waiting for a handshake.
	before, _ := peerOf(t, w.macDev, phone)
	sim.Drop(between(macNAT.Public(), carrier.Public()))
	d.waitPath("relay", 10*time.Second)
	rounds := ch.rounds.Load()
	for deadline := time.Now().Add(20 * time.Second); ch.rounds.Load() < rounds+5; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no traffic through the restarted relay after the direct path was cut")
		}
	}
	ch.end()
	if after, _ := peerOf(t, w.macDev, phone); after.handshake != before.handshake {
		t.Fatal("the device had to handshake again to get in through the restarted relay")
	}
	if worst := ch.longest(); worst > 6*time.Second {
		t.Fatalf("the conversation stalled for %v", worst)
	} else {
		t.Logf("longest silence, including the fall back onto a relay that had forgotten the device: %v", worst.Round(10*time.Millisecond))
	}
}

// A session set up over the direct path is unknown to the relay unless the Mac announces it. Without the
// announcement a device that falls back from a new address waits for WireGuard's own 15 s timer.
func TestSessionMadeOnTheDirectPathFallsBackWithoutAHandshake(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	macNAT := home(sim)
	w := newWorld(t, sim, macNAT.Host("192.168.50.39"), phone)
	host := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted).Host("10.20.30.40")
	d := w.device(phone, 2, host)
	c := d.dial(10 * time.Second)
	d.waitPath("direct", 10*time.Second)
	if err := echo(c, "before", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	before, _ := peerOf(t, w.macDev, phone)
	time.Sleep(device.RekeyTimeout + 200*time.Millisecond)
	d.dev.LookupPeer(w.macInner.public).SendHandshakeInitiation(false)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if now, _ := peerOf(t, w.macDev, phone); now.handshake != before.handshake {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no new handshake")
		}
	}
	if via := w.macVia(phone); via != "direct" {
		t.Fatalf("the new session was made via %s", via)
	}
	time.Sleep(time.Second)
	after, _ := peerOf(t, w.macDev, phone)

	other := sim.NAT("198.51.100.77", natsim.EndpointIndependent, natsim.PortRestricted)
	sim.Drop(func(src, dst netip.AddrPort, _ int) bool {
		return src.Addr() != netip.MustParseAddr(simRelay) && dst.Addr() != netip.MustParseAddr(simRelay)
	})
	host.MoveBehind(other, "192.168.1.50")
	if err := echo(c, "after", 12*time.Second); err != nil {
		t.Fatalf("no answer through the relay from the new address: %v", err)
	}
	if now, _ := peerOf(t, w.macDev, phone); now.handshake != after.handshake {
		t.Fatal("the device had to handshake again to get back in through the relay")
	}
}
