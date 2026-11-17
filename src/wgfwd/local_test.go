package main

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wgfwd/internal/natsim"
	"wgfwd/p2p"
)

// cutOff matches everything that crosses a NAT's uplink in either direction: a local network without internet.
func cutOff(lan *natsim.NAT) func(src, dst netip.AddrPort, size int) bool {
	return func(src, dst netip.AddrPort, _ int) bool {
		return src.Addr() == lan.Public() || dst.Addr() == lan.Public()
	}
}

func shorten(t *testing.T, change func()) {
	old := p2p.T
	change()
	t.Cleanup(func() { p2p.T = old })
}

func TestLocalNetworkWithoutInternet(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	lan := home(sim)
	sim.Drop(cutOff(lan))
	w := newWorld(t, sim, lan.Host("192.168.50.39"), phone)
	d := w.device(phone, 2, lan.Host("192.168.50.77"))
	start := time.Now()
	c := d.dial(15 * time.Second)
	if err := echo(c, "no relay anywhere", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("connected %v after switching on, with the relay out of reach", took.Round(10*time.Millisecond))
	if took > 6*time.Second {
		t.Fatalf("connecting took %v", took)
	}
	if got := d.p2p.Path(); got != "direct, local network" {
		t.Fatalf("path is %q", got)
	}
	w.waitMacVia(phone, "direct", 3*time.Second)
	if n := w.relayed(); n != 0 {
		t.Fatalf("the relay carried %d datagrams", n)
	}
	if d.p2p.Lookups() == 0 {
		t.Fatal("connected without a lookup, so not by what this test is about")
	}

	// The Mac gets another address on the same network, as after a new lease.
	ch := chat(t, c)
	time.Sleep(500 * time.Millisecond)
	w.mac.MoveBehind(lan, "192.168.50.99")
	moved := time.Now()
	for w.macPeerAddr(phone) != netip.MustParseAddr("192.168.50.77") || d.p2p.Promotions() < 2 {
		if time.Since(moved) > 40*time.Second {
			t.Fatalf("the Mac was not found at its new address; path %q", d.p2p.Path())
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("direct to the Mac's new address after %v", time.Since(moved).Round(10*time.Millisecond))
	time.Sleep(time.Second)
	ch.end()
	if worst := ch.longest(); worst > 30*time.Second {
		t.Fatalf("the conversation stalled for %v when the Mac's address changed", worst)
	} else {
		t.Logf("longest silence across the change: %v", worst.Round(10*time.Millisecond))
	}
}

func TestInternetGoesAwayThenTheDeviceStartsAgain(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	lan := home(sim)
	w := newWorld(t, sim, lan.Host("192.168.50.39"), phone)
	w.waitRelayUp()
	wifi := lan.Host("192.168.50.77")
	d := w.device(phone, 2, wifi)
	c := d.dial(10 * time.Second)
	d.waitPath("direct, local network", 10*time.Second)
	if n := d.p2p.Lookups(); n != 0 {
		t.Fatalf("%d lookups were sent on a network where the relay answers", n)
	}
	sim.Drop(cutOff(lan))
	for i := 0; i < 20; i++ {
		if err := echo(c, "the path that was direct stays", 5*time.Second); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The app is switched off and on: nothing is left of what it knew.
	d.dev.Close()
	d = w.device(phone, 2, wifi)
	start := time.Now()
	c = d.dial(15 * time.Second)
	if err := echo(c, "again, from nothing", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	t.Logf("connected again after %v", time.Since(start).Round(10*time.Millisecond))
	if got := d.p2p.Path(); got != "direct, local network" {
		t.Fatalf("path is %q", got)
	}

	// The internet comes back: the relay path works again, and the direct one stays in use.
	sim.Drop(nil)
	w.waitRelayUp()
	for i := 0; i < 10; i++ {
		if err := echo(c, "internet back", 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.p2p.Path(); got != "direct, local network" {
		t.Fatalf("path is %q after the internet came back", got)
	}
}

func TestStrangerAtTheRememberedAddressOnAnotherNetwork(t *testing.T) {
	shorten(t, func() { p2p.T.LocalEvery = 500 * time.Millisecond })
	sim := natsim.New()
	phone := newKeypair(t)
	homeNAT := home(sim)
	w := newWorld(t, sim, homeNAT.Host("192.168.50.39"), phone)
	host := homeNAT.Host("192.168.50.77")
	d := w.device(phone, 2, host)
	c := d.dial(10 * time.Second)
	d.waitPath("direct, local network", 10*time.Second)

	// A network numbered like home, with someone else at the Mac's address and port, and no way out yet
	// (a sign-in page, say).
	cafe := sim.NAT("198.51.100.30", natsim.EndpointIndependent, natsim.PortRestricted)
	sock, err := cafe.Host("192.168.50.39").Listen(51820)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	var mu sync.Mutex
	var got [][]byte
	go func() {
		buf := make([]byte, 2000)
		for {
			n, from, err := sock.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			mu.Lock()
			got = append(got, pkt)
			mu.Unlock()
			// Whatever arrives is sent back, once as it is and once altered.
			sock.WriteTo(pkt, from)
			pkt = append([]byte(nil), pkt...)
			pkt[len(pkt)-1] ^= 1
			sock.WriteTo(pkt, from)
		}
	}()
	sim.Drop(cutOff(cafe))
	host.MoveBehind(cafe, "192.168.50.50")
	// The device arrives with nothing under way. A conversation in full flow at the moment of the change
	// is another matter: until the device notices the change, at its next look at its own address, what it
	// sends still goes to the address the path had.
	time.Sleep(1200 * time.Millisecond)
	if err := echo(c, "nobody to hear this", 14*time.Second); err == nil {
		t.Fatal("a conversation continued without the Mac")
	}
	if got := d.p2p.Path(); got != "relay" {
		t.Fatalf("path is %q on a network where the Mac is not", got)
	}
	mu.Lock()
	var lookups, probes int
	for _, pkt := range got {
		switch {
		case p2p.IsLookup(pkt):
			lookups++
		case p2p.IsProbe(pkt):
			probes++
		default:
			t.Fatalf("the stranger received %d bytes that are neither a lookup nor a probe (first byte %d)", len(pkt), pkt[0])
		}
	}
	total := len(got)
	mu.Unlock()
	t.Logf("the stranger at the Mac's address received %d lookups and %d probes in 14 s, nothing else", lookups, probes)
	if lookups == 0 || total > 40 {
		t.Fatalf("%d lookups, %d datagrams in all", lookups, total)
	}

	// The network lets traffic out: everything is as it was before lookups existed.
	sim.Drop(nil)
	c2 := d.dial(40 * time.Second)
	if err := echo(c2, "through the relay again", 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestPhoneOnMobileDataFindsTheMacOnAWiFiWithoutInternet(t *testing.T) {
	sim := natsim.New()
	phone := newKeypair(t)
	lan := home(sim)
	carrier := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted)
	// The system's default network is mobile data, because the Wi-Fi has no internet; the Wi-Fi is there
	// all the same, and only a socket tied to it reaches it.
	mobile, wifi := carrier.Host("100.70.1.2"), lan.Host("192.168.50.77")
	var leaked atomic.Int32
	offline := cutOff(lan)
	sim.Drop(func(src, dst netip.AddrPort, size int) bool {
		if src.Addr() == carrier.Public() && (dst.Addr().IsPrivate() || size == p2p.LookSize) {
			leaked.Add(1)
		}
		return offline(src, dst, size)
	})
	w := newWorld(t, sim, lan.Host("192.168.50.39"), phone)
	w.tune = func(cfg *p2p.DeviceConfig) {
		cfg.OpenLAN = func(port uint16) (net.PacketConn, error) { return wifi.Listen(port) }
		cfg.Nets = func() []p2p.Net { return []p2p.Net{{Prefix: wifi.Prefix(), Split: true}} }
	}
	d := w.device(phone, 2, mobile)
	start := time.Now()
	c := d.dial(15 * time.Second)
	if err := echo(c, "over the Wi-Fi", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	t.Logf("connected after %v", time.Since(start).Round(10*time.Millisecond))
	if got := d.p2p.Path(); got != "direct, local network" {
		t.Fatalf("path is %q", got)
	}
	if got := w.macPeerAddr(phone); got != wifi.Addr() {
		t.Fatalf("the Mac reaches the phone at %s, expected its Wi-Fi address", got)
	}
	for i := 0; i < 20; i++ {
		if err := echo(c, "still over the Wi-Fi", 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if n := leaked.Load(); n != 0 {
		t.Fatalf("%d datagrams meant for the local network went out over mobile data", n)
	}
}

// bursts counts the groups of datagrams, at least gap apart, that a device sent straight to the Mac's network.
type bursts struct {
	mu   sync.Mutex
	last time.Time
	n    int
}

func (b *bursts) saw(gap time.Duration) {
	b.mu.Lock()
	if time.Since(b.last) > gap {
		b.n++
	}
	b.last = time.Now()
	b.mu.Unlock()
}

func (b *bursts) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.n
}

func TestDeviceOnTheRelayKeepsTryingAndTakesAPathThatAppearsLater(t *testing.T) {
	shorten(t, func() {
		p2p.T.RetryMin, p2p.T.RetryMax = 2*time.Second, 4*time.Second
		p2p.T.Round = []time.Duration{0, 200 * time.Millisecond, 400 * time.Millisecond}
	})
	sim := natsim.New()
	phone := newKeypair(t)
	macNAT := home(sim)
	carrier := sim.NAT("198.51.100.20", natsim.EndpointIndependent, natsim.PortRestricted)
	var tries bursts
	blocked := between(macNAT.Public(), carrier.Public())
	sim.Drop(func(src, dst netip.AddrPort, size int) bool {
		if !blocked(src, dst, size) {
			return false
		}
		if src.Addr() == carrier.Public() {
			tries.saw(1200 * time.Millisecond)
		}
		return true
	})
	w := newWorld(t, sim, macNAT.Host("192.168.50.39"), phone)
	d := w.device(phone, 2, carrier.Host("10.20.30.40"))
	c := d.dial(10 * time.Second)
	ch := chat(t, c)
	time.Sleep(13 * time.Second)
	if got := d.p2p.Path(); got != "relay" {
		t.Fatalf("path is %q while the direct path is blocked", got)
	}
	// Tries at about 0, 2, 6, 10 s: the wait doubles to its limit and the device goes on asking.
	if n := tries.count(); n < 3 || n > 6 {
		t.Fatalf("%d attempts at a direct path in 13 s on the relay", n)
	} else {
		t.Logf("%d attempts in 13 s while no direct path existed", n)
	}
	for _, line := range w.ph.status() {
		if strings.Contains(line, "10.77.77.2") && !strings.Contains(line, "last asked for a path") {
			t.Fatalf("the Mac's status does not say when the device last asked: %s", line)
		}
	}
	sim.Drop(nil)
	t.Logf("direct %v after a path became possible", d.waitPath("direct", 12*time.Second).Round(10*time.Millisecond))
	ch.end()
	if worst := ch.longest(); worst > 5*time.Second {
		t.Fatalf("the conversation stalled for %v", worst)
	}
}

func TestChangeOfNetworkOnTheRelayIsTriedAtOnce(t *testing.T) {
	// Intervals so long that only the change of network itself can explain a path being found.
	shorten(t, func() {
		p2p.T.RetryMin, p2p.T.RetryMax = 10*time.Minute, 10*time.Minute
		p2p.T.LocalEvery = 500 * time.Millisecond
	})
	hard := func(sim *natsim.Net, public string) *natsim.NAT {
		return sim.NAT(public, natsim.PerDestination, natsim.PortRestricted)
	}
	t.Run("the device moves", func(t *testing.T) {
		sim := natsim.New()
		phone := newKeypair(t)
		w := newWorld(t, sim, hard(sim, "198.51.100.10").Host("192.168.50.39"), phone)
		host := hard(sim, "198.51.100.20").Host("10.20.30.40")
		d := w.device(phone, 2, host)
		c := d.dial(10 * time.Second)
		ch := chat(t, c)
		time.Sleep(7 * time.Second)
		if got := d.p2p.Path(); got != "relay" {
			t.Fatalf("path is %q between two symmetric NATs", got)
		}
		host.MoveToPublic("198.51.100.77")
		t.Logf("direct %v after the device changed network", d.waitPath("direct", 12*time.Second).Round(10*time.Millisecond))
		ch.end()
	})
	t.Run("the Mac moves", func(t *testing.T) {
		sim := natsim.New()
		phone := newKeypair(t)
		mac := hard(sim, "198.51.100.10").Host("192.168.50.39")
		w := newWorld(t, sim, mac, phone)
		d := w.device(phone, 2, hard(sim, "198.51.100.20").Host("10.20.30.40"))
		c := d.dial(10 * time.Second)
		ch := chat(t, c)
		time.Sleep(7 * time.Second)
		if got := d.p2p.Path(); got != "relay" {
			t.Fatalf("path is %q between two symmetric NATs", got)
		}
		mac.MoveBehind(sim.NAT("198.51.100.99", natsim.EndpointIndependent, natsim.Open), "172.16.5.5")
		t.Logf("direct %v after the Mac changed network", d.waitPath("direct", 20*time.Second).Round(10*time.Millisecond))
		ch.end()
	})
}
