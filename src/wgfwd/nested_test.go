package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wgfwd/internal/nest"
	wgrelay "wgfwd/internal/relay"
)

type keypair struct{ private, public [32]byte }

func newKeypair(t *testing.T) (k keypair) {
	t.Helper()
	rand.Read(k.private[:])
	pub, err := curve25519.X25519(k.private[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(k.public[:], pub)
	return k
}

func hx(b [32]byte) string { return hex.EncodeToString(b[:]) }

// movable is a UDP socket that can change its local port under a live WireGuard device, which is what a NAT
// rebinding or a change of network looks like from the other end.
type movable struct {
	mu   sync.Mutex
	cur  *net.UDPConn
	in   chan datagram
	done chan struct{}
}

type datagram struct {
	data []byte
	from net.Addr
}

func newMovable(t *testing.T) *movable {
	m := &movable{in: make(chan datagram, 64), done: make(chan struct{})}
	m.move(t)
	return m
}

func (m *movable) move(t *testing.T) {
	t.Helper()
	if err := m.listen(); err != nil {
		t.Fatal(err)
	}
}

func (m *movable) listen() error {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	m.mu.Lock()
	old, done := m.cur, m.done
	m.cur = c
	m.mu.Unlock()
	if old != nil {
		old.Close()
	}
	go func() {
		for {
			buf := make([]byte, 2048)
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case m.in <- datagram{buf[:n], from}:
			case <-done:
				return
			}
		}
	}()
	return nil
}

// open follows a Close the way a real socket would, with a new port: WireGuard closes and opens its sockets
// again when it rebinds.
func (m *movable) open() (net.PacketConn, error) {
	m.mu.Lock()
	select {
	case <-m.done:
		m.done = make(chan struct{})
	default:
		m.mu.Unlock()
		return m, nil
	}
	m.mu.Unlock()
	return m, m.listen()
}

func (m *movable) socket() *net.UDPConn {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur
}

func (m *movable) ReadFrom(p []byte) (int, net.Addr, error) {
	m.mu.Lock()
	done := m.done
	m.mu.Unlock()
	select {
	case d := <-m.in:
		return copy(p, d.data), d.from, nil
	case <-done:
		return 0, nil, net.ErrClosed
	}
}
func (m *movable) WriteTo(p []byte, to net.Addr) (int, error) { return m.socket().WriteTo(p, to) }
func (m *movable) LocalAddr() net.Addr                        { return m.socket().LocalAddr() }
func (m *movable) SetDeadline(time.Time) error                { return nil }
func (m *movable) SetReadDeadline(time.Time) error            { return nil }
func (m *movable) SetWriteDeadline(time.Time) error           { return nil }
func (m *movable) Close() error {
	m.mu.Lock()
	select {
	case <-m.done:
	default:
		close(m.done)
	}
	c := m.cur
	m.mu.Unlock()
	return c.Close()
}

func (m *movable) transport(name string) nest.Transport {
	return nest.Transport{Name: name, Open: func(uint16) (net.PacketConn, error) { return m.open() }}
}

type rig struct {
	t                     *testing.T
	relayKey, macOuter    keypair
	macInner              keypair
	srv                   *wgrelay.Server
	outerPort, clientPort uint16
	outer                 *nested
	macSocket             *movable
	macDev                *device.Device
}

func quiet() *device.Logger {
	return &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
}

func (r *rig) startRelay(limits wgrelay.Limits) {
	r.t.Helper()
	srv, err := wgrelay.Start(wgrelay.Config{
		PrivateKey: r.relayKey.private, MacOuterPub: r.macOuter.public, MacInnerPub: r.macInner.public,
		ListenIP: net.IPv4(127, 0, 0, 1), OuterPort: r.outerPort, ClientPort: r.clientPort, Limits: limits, Logger: quiet(),
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.srv, r.outerPort, r.clientPort = srv, srv.OuterPort(), srv.ClientPort()
}

// newRig builds the whole relay path on loopback: relay, the Mac's outer and inner tunnels, and an echo service
// on the Mac's tunnel address. Devices are added with addDevice.
func newRig(t *testing.T, limits wgrelay.Limits, peers ...keypair) *rig {
	t.Helper()
	return newRigWith(t, limits, nil, peers...)
}

// newRigWith gives the Mac's inner tunnel further transports beside the relay one.
func newRigWith(t *testing.T, limits wgrelay.Limits, extra []nest.Transport, peers ...keypair) *rig {
	t.Helper()
	r := &rig{t: t, relayKey: newKeypair(t), macOuter: newKeypair(t), macInner: newKeypair(t)}
	r.startRelay(limits)
	t.Cleanup(func() { r.srv.Close() })

	path := filepath.Join(t.TempDir(), "relay.conf")
	conf := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\n",
		hx(r.macOuter.private), hx(r.relayKey.public), r.outerPort, nest.RelayAddr)
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	r.macSocket = newMovable(t)
	outerTransport = func() nest.Transport { return r.macSocket.transport("outer") }
	t.Cleanup(func() { outerTransport = defaultOuterTransport })
	outer, err := newNested(path, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	r.outer = outer
	t.Cleanup(outer.dev.Close)
	if err := outer.dev.Up(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go outer.watch(ctx)

	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.77.1")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	r.macDev = device.NewDevice(nest.QuietTUN{Device: tdev}, nest.NewBind(append(extra, outer.transport())...), quiet())
	t.Cleanup(r.macDev.Close)
	uapi := "private_key=" + hx(r.macInner.private) + "\n"
	for i, p := range peers {
		uapi += fmt.Sprintf("public_key=%s\nallowed_ip=10.77.77.%d/32\n", hx(p.public), i+2)
	}
	if err := r.macDev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := r.macDev.Up(); err != nil {
		t.Fatal(err)
	}
	ln, err := tnet.ListenTCPAddrPort(netip.MustParseAddrPort("10.77.77.1:443"))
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
	return r
}

type testDevice struct {
	socket *movable
	tnet   *netstack.Net
	dev    *device.Device
}

// addDevice starts a device the way a phone is configured: the Mac's inner public key and the relay's device
// port as its endpoint.
func (r *rig) addDevice(key keypair, serverPub [32]byte, octet int) *testDevice {
	r.t.Helper()
	return r.addDeviceAt(key, serverPub, octet, r.clientPort)
}

func (r *rig) addDeviceAt(key keypair, serverPub [32]byte, octet int, port uint16) *testDevice {
	r.t.Helper()
	d := &testDevice{socket: newMovable(r.t)}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.AddrFrom4([4]byte{10, 77, 77, byte(octet)})}, nil, mtu)
	if err != nil {
		r.t.Fatal(err)
	}
	d.tnet = tnet
	dev := device.NewDevice(nest.QuietTUN{Device: tdev}, nest.NewBind(d.socket.transport("direct")), quiet())
	d.dev = dev
	r.t.Cleanup(dev.Close)
	uapi := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=10.77.77.1/32\npersistent_keepalive_interval=25\n",
		hx(key.private), hx(serverPub), port)
	if err := dev.IpcSet(uapi); err != nil {
		r.t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		r.t.Fatal(err)
	}
	return d
}

func (d *testDevice) dial(t *testing.T, timeout time.Duration) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := d.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.77.77.1:443"))
	if err != nil {
		t.Fatalf("dial through the relay: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func echo(c net.Conn, msg string, timeout time.Duration) error {
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != msg {
		return fmt.Errorf("echoed %q, sent %q", buf, msg)
	}
	return nil
}

func TestRelayPathServesSeveralDevices(t *testing.T) {
	phone, laptop := newKeypair(t), newKeypair(t)
	r := newRig(t, wgrelay.Limits{}, phone, laptop)
	a := r.addDevice(phone, r.macInner.public, 2).dial(t, 10*time.Second)
	b := r.addDevice(laptop, r.macInner.public, 3).dial(t, 10*time.Second)
	for i, c := range []net.Conn{a, b, a} {
		if err := echo(c, fmt.Sprintf("hello %d", i), 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if s := r.srv.Stats(); !strings.Contains(s, "flows 2 (2 answered)") {
		t.Fatalf("expected one answered flow per device: %s", s)
	}
}

func TestRelayIgnoresStrangers(t *testing.T) {
	phone := newKeypair(t)
	r := newRig(t, wgrelay.Limits{}, phone)

	// A device that does not know the Mac's public key cannot produce the MAC that opens a flow.
	wrong := newKeypair(t)
	stranger := r.addDevice(newKeypair(t), wrong.public, 9)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if c, err := stranger.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.77.77.1:443")); err == nil {
		c.Close()
		t.Fatal("a stranger connected")
	}
	if s := r.srv.Stats(); !strings.Contains(s, "flows 0 ") || !strings.Contains(s, "datagrams to Mac 0,") {
		t.Fatalf("the relay passed a stranger's packets on: %s", s)
	}

	// A device that knows the Mac's public key but is not enrolled gets a flow, and nothing through it: the
	// Mac's WireGuard stays silent, so the flow is reaped.
	unenrolled := r.addDevice(newKeypair(t), r.macInner.public, 8)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if c, err := unenrolled.tnet.DialContextTCPAddrPort(ctx2, netip.MustParseAddrPort("10.77.77.1:443")); err == nil {
		c.Close()
		t.Fatal("an unenrolled device connected")
	}
	if s := r.srv.Stats(); !strings.Contains(s, "(0 answered)") || !strings.Contains(s, "to devices 0,") {
		t.Fatalf("the Mac answered an unenrolled device: %s", s)
	}
}

func TestDeviceChangesNetworkMidSession(t *testing.T) {
	phone := newKeypair(t)
	r := newRig(t, wgrelay.Limits{}, phone)
	d := r.addDevice(phone, r.macInner.public, 2)
	c := d.dial(t, 10*time.Second)
	if err := echo(c, "before", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	d.socket.move(t)
	// Well inside the 15 s WireGuard waits before it gives up on a session and handshakes again: the relay has
	// to let the existing session through from the new address.
	if err := echo(c, "after", 4*time.Second); err != nil {
		t.Fatalf("session did not survive the device's change of address: %v", err)
	}
	if s := r.srv.Stats(); !strings.Contains(s, "flows 2 (2 answered)") {
		t.Fatalf("expected the old and the new flow: %s", s)
	}
}

func TestMacChangesNetwork(t *testing.T) {
	phone := newKeypair(t)
	r := newRig(t, wgrelay.Limits{}, phone)
	c := r.addDevice(phone, r.macInner.public, 2).dial(t, 10*time.Second)
	if err := echo(c, "before", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	r.macSocket.move(t)
	// The relay learns the Mac's new address from the Mac's next authenticated packet; here that is the echo's
	// reply being retransmitted or the next liveness query, whichever comes first.
	if err := echo(c, "after", probeEvery+10*time.Second); err != nil {
		t.Fatalf("connection did not survive the Mac's change of address: %v", err)
	}
}

func TestRelayRestart(t *testing.T) {
	old := probeEvery
	probeEvery = 2 * time.Second
	t.Cleanup(func() { probeEvery = old })

	phone := newKeypair(t)
	r := newRig(t, wgrelay.Limits{}, phone)
	d := r.addDevice(phone, r.macInner.public, 2)
	if err := echo(d.dial(t, 10*time.Second), "before", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	r.srv.Close()
	r.startRelay(wgrelay.Limits{})

	// The restarted relay knows neither the Mac's address nor any session. The Mac handshakes again as soon as
	// a query goes unanswered; the device has only WireGuard's own timer, which takes 15 s to decide that.
	deadline := time.Now().Add(60 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := d.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.77.77.1:443"))
		cancel()
		if err == nil {
			err = echo(c, "after", 5*time.Second)
			c.Close()
			if err == nil {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no recovery after the relay restarted: %v", err)
		}
	}
}

func TestSessionTheRelayNoLongerHoldsIsReplacedAtOnce(t *testing.T) {
	old := probeEvery
	probeEvery = 2 * time.Second
	t.Cleanup(func() { probeEvery = old })

	r := newRig(t, wgrelay.Limits{})
	for deadline := time.Now().Add(10 * time.Second); r.outer.state.Load() != "up"; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("relay path %s", r.outer.state.Load())
		}
	}

	// A relay that restarted stands for one whose session with the Mac ran out while the Mac slept: either way
	// the Mac still believes in a session the relay drops packets for, and nothing tells it so. Left to
	// WireGuard's own timer that costs 15 s; a laptop is in this state every time its lid is opened.
	// Such a session is minutes old, and WireGuard starts no second handshake within 5 s of the first.
	time.Sleep(device.RekeyTimeout)
	r.srv.Close()
	r.startRelay(wgrelay.Limits{})
	start := time.Now()
	for strings.Contains(r.srv.Stats(), "outer handshake never") {
		if time.Since(start) > 9*time.Second {
			t.Fatalf("no new handshake %v after the relay lost the session: %s", time.Since(start).Round(time.Second), r.srv.Stats())
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("new outer handshake %v after the relay lost the session", time.Since(start).Round(100*time.Millisecond))
	for deadline := time.Now().Add(5 * time.Second); r.outer.state.Load() != "up"; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("relay path %s after the new handshake", r.outer.state.Load())
		}
	}
}

func TestFlowLimitEvictsTheStalestFlow(t *testing.T) {
	phone := newKeypair(t)
	r := newRig(t, wgrelay.Limits{MaxFlows: 2, Unanswered: time.Minute, Idle: time.Minute, Index: time.Minute}, phone)
	d := r.addDevice(phone, r.macInner.public, 2)
	c := d.dial(t, 10*time.Second)
	for i := 0; i < 4; i++ {
		if err := echo(c, fmt.Sprintf("round %d", i), 4*time.Second); err != nil {
			t.Fatalf("after %d changes of address: %v", i, err)
		}
		d.socket.move(t)
	}
	if s := r.srv.Stats(); !strings.Contains(s, "flows 2 ") {
		t.Fatalf("flow limit not kept: %s", s)
	}
}

func TestFlowsAreReaped(t *testing.T) {
	phone := newKeypair(t)
	r := newRig(t, wgrelay.Limits{MaxFlows: 4, Unanswered: time.Second, Idle: 2 * time.Second, Index: time.Minute}, phone)
	c := r.addDevice(phone, r.macInner.public, 2).dial(t, 10*time.Second)
	if err := echo(c, "x", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(r.srv.Stats(), "flows 0 ") {
		if time.Now().After(deadline) {
			t.Fatalf("idle flow still open: %s", r.srv.Stats())
		}
		time.Sleep(500 * time.Millisecond)
	}
	// The device still holds its session; the session index lets it back in without a handshake.
	if err := echo(c, "y", 4*time.Second); err != nil {
		t.Fatalf("device could not resume after its flow was reaped: %v", err)
	}
}
