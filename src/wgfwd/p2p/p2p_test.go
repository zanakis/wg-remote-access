package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

type sent struct {
	to  netip.AddrPort
	pkt []byte
}

// wire is a socket that goes nowhere: it records what is written to it.
type wire struct {
	mu   sync.Mutex
	out  []sent
	port int
}

func (w *wire) ReadFrom([]byte) (int, net.Addr, error) { select {} }
func (w *wire) WriteTo(b []byte, to net.Addr) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.out = append(w.out, sent{addrPort(to), append([]byte(nil), b...)})
	return len(b), nil
}
func (w *wire) Close() error                     { return nil }
func (w *wire) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(192, 168, 7, 7), Port: w.port} }
func (w *wire) SetDeadline(time.Time) error      { return nil }
func (w *wire) SetReadDeadline(time.Time) error  { return nil }
func (w *wire) SetWriteDeadline(time.Time) error { return nil }

func (w *wire) take() []sent {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.out
	w.out = nil
	return out
}

type fakeTUN struct {
	in      chan []byte
	written [][]byte
}

func (f *fakeTUN) File() *os.File { return nil }
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt, ok := <-f.in
	if !ok {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], pkt)
	return 1, nil
}
func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		f.written = append(f.written, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}
func (f *fakeTUN) MTU() (int, error)        { return 1280, nil }
func (f *fakeTUN) Name() (string, error)    { return "fake", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) Close() error             { close(f.in); return nil }
func (f *fakeTUN) BatchSize() int           { return 1 }

var (
	relayAddr = netip.MustParseAddrPort("203.0.113.1:4500")
	hostIP    = netip.MustParseAddr("10.77.77.1")
	devIP     = netip.MustParseAddr("10.77.77.2")
	hostPub   = netip.MustParseAddrPort("198.51.100.10:51820")
	devPub    = netip.MustParseAddrPort("198.51.100.20:40000")
	stranger  = netip.MustParseAddrPort("192.0.2.66:6666")
)

// pair is a device and a host with nothing between them: the test carries each datagram across by hand, and
// so decides what arrives, from where, and what a third party does with it.
type pair struct {
	t       *testing.T
	d       *Device
	h       *Host
	devWire *wire
	lanWire *wire
	hostOut *wire
	signal  *wire
	tap     *tap
	// The local networks the device says it is on; none unless a test sets them.
	nets  []Net
	local netip.Addr
}

var lookKey = bytes.Repeat([]byte{9}, KeySize)

func newPair(t *testing.T) *pair { return newPairWith(t, nil) }

func newPairWith(t *testing.T, tune func(*pair, *DeviceConfig)) *pair {
	t.Helper()
	old := T
	T.Round = []time.Duration{0}
	t.Cleanup(func() { T = old })
	p := &pair{t: t, devWire: &wire{port: 40000}, lanWire: &wire{port: 41000}, hostOut: &wire{}, signal: &wire{},
		local: netip.MustParseAddr("192.168.7.7")}
	cfg := DeviceConfig{Relay: relayAddr, HostIP: hostIP, LookupKey: lookKey,
		Open:  func(uint16) (net.PacketConn, error) { return p.devWire, nil },
		Local: func() netip.Addr { return p.local },
		Nets:  func() []Net { return p.nets }}
	if tune != nil {
		tune(p, &cfg)
	}
	p.d = NewDevice(cfg)
	if _, _, err := p.d.Bind().Open(0); err != nil {
		t.Fatal(err)
	}
	p.tap = p.d.WrapTUN(&fakeTUN{in: make(chan []byte)}).(*tap)
	p.h = NewHost(HostConfig{Signal: p.signal, Send: func(dst netip.AddrPort, pkt []byte) {
		p.hostOut.WriteTo(pkt, net.UDPAddrFromAddrPort(dst))
	}})
	p.h.SetPeers([]Peer{{IP: devIP, LookupKey: lookKey}})
	p.h.SetCandidates([]netip.AddrPort{hostPub})
	return p
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// offer makes the host offer and hands the offer to the device, which answers and starts probing.
func (p *pair) offer() {
	p.t.Helper()
	p.h.Observe(devIP, true, 1234)
	var offers []sent
	wait(p.t, "the offer", func() bool { offers = append(offers, p.signal.take()...); return len(offers) > 0 })
	p.d.handleSignal(offers[0].pkt, devIP)
}

func (p *pair) devicePings(to netip.AddrPort) []sent {
	p.t.Helper()
	return p.devicePingsOn(p.devWire, to)
}

func (p *pair) devicePingsOn(w *wire, to netip.AddrPort) []sent {
	p.t.Helper()
	var pings []sent
	wait(p.t, "a probe from the device", func() bool {
		for _, s := range w.take() {
			if s.to == to && IsProbe(s.pkt) {
				pings = append(pings, s)
			}
		}
		return len(pings) > 0
	})
	return pings
}

func (p *pair) hostAnswers(ping []byte, from netip.AddrPort) []byte {
	p.t.Helper()
	p.hostOut.take()
	if !p.h.HandleProbe(ping, from) {
		p.t.Fatal("the host did not recognise a probe")
	}
	for _, s := range p.hostOut.take() {
		if s.to == from {
			return s.pkt
		}
	}
	return nil
}

// prove walks the pair through the whole exchange and leaves the device on the direct path.
func (p *pair) prove() {
	p.t.Helper()
	p.offer()
	small := p.devicePings(hostPub)[0].pkt
	p.d.handleProbe(p.hostAnswers(small, devPub), hostPub)
	full := p.devicePings(hostPub)[0].pkt
	if len(full) != FullProbe {
		p.t.Fatalf("the confirming probe is %d bytes, expected %d", len(full), FullProbe)
	}
	if p.d.Path() != "relay" {
		p.t.Fatal("the path changed before a full-size probe was answered")
	}
	p.d.handleProbe(p.hostAnswers(full, devPub), hostPub)
	if got := p.d.Path(); got != "direct, internet" {
		p.t.Fatalf("path is %q after a full-size probe was answered", got)
	}
}

func TestProbeSealing(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	aead, _ := newAEAD(key)
	tag := [TagSize]byte{1, 2, 3}
	for _, size := range []int{0, 200, FullProbe, 5000} {
		in := probe{kind: pongFromHost, txid: newTxid()}
		pkt := sealProbe(aead, tag, in, size)
		want := min(max(size, minProbe), FullProbe)
		if len(pkt) != want {
			t.Fatalf("size %d gave a packet of %d bytes, expected %d", size, len(pkt), want)
		}
		if pkt[0] >= 1 && pkt[0] <= 4 {
			t.Fatal("a probe could be taken for a WireGuard message")
		}
		out, ok := openProbe(aead, pkt)
		if !ok || out != in || probeTag(pkt) != tag {
			t.Fatalf("round trip failed: %+v", out)
		}
		for _, i := range []int{4, 12, 40, len(pkt) - 1} {
			bad := append([]byte(nil), pkt...)
			bad[i] ^= 1
			if _, ok := openProbe(aead, bad); ok {
				t.Fatalf("a probe altered at byte %d was accepted", i)
			}
		}
	}
	other, _ := newAEAD(bytes.Repeat([]byte{8}, KeySize))
	if _, ok := openProbe(other, sealProbe(aead, tag, probe{kind: pingFromDevice}, 0)); ok {
		t.Fatal("a probe opened under another key")
	}
	if _, ok := openProbe(aead, append(sealProbe(aead, tag, probe{kind: pingFromDevice}, FullProbe), 0)); ok {
		t.Fatal("an oversized probe was accepted")
	}
}

func TestDirectPathNeedsAFullSizeAnswer(t *testing.T) {
	newPair(t).prove()
}

func TestForgedAndReplayedAnswersChangeNothing(t *testing.T) {
	p := newPair(t)
	p.offer()
	small := p.devicePings(hostPub)[0].pkt
	pong := p.hostAnswers(small, devPub)

	// Someone who saw the answer on the wire sends it from an address of their own.
	p.d.handleProbe(pong, stranger)
	// Someone without the key makes one up, with the right tag.
	forged := append([]byte(nil), pong...)
	forged[len(forged)-1] ^= 1
	p.d.handleProbe(forged, hostPub)
	// The device's own probe comes back at it.
	p.d.handleProbe(small, hostPub)
	if len(p.devWire.take()) != 0 || p.d.Path() != "relay" {
		t.Fatal("the device reacted to a forged, misdirected or reflected probe")
	}

	p.d.handleProbe(pong, hostPub)
	full := p.devicePings(hostPub)
	// The same answer a second time: its probe has been answered already.
	p.d.handleProbe(pong, hostPub)
	if len(p.devWire.take()) != 0 {
		t.Fatal("a replayed answer set off another probe")
	}
	fullPong := p.hostAnswers(full[0].pkt, devPub)
	p.d.handleProbe(fullPong, stranger)
	if p.d.Path() != "relay" {
		t.Fatal("an answer arriving from the wrong address was taken as proof of the path")
	}
	p.d.handleProbe(fullPong, hostPub)
	if p.d.Path() != "direct, internet" {
		t.Fatal("the genuine answer was not accepted")
	}
	// Replayed after the path is up, from elsewhere: no move to that address.
	p.d.handleProbe(fullPong, stranger)
	buf := [][]byte{{4, 0, 0, 0, 9, 9, 9, 9}}
	p.devWire.take()
	p.d.send(buf)
	for _, s := range p.devWire.take() {
		if s.to == stranger {
			t.Fatal("WireGuard's packets went to a stranger's address")
		}
	}
}

func TestAnAnswerTooLateIsNotProof(t *testing.T) {
	p := newPair(t)
	T.PongWindow = 50 * time.Millisecond
	p.offer()
	small := p.devicePings(hostPub)[0].pkt
	pong := p.hostAnswers(small, devPub)
	time.Sleep(80 * time.Millisecond)
	p.d.handleProbe(pong, hostPub)
	if len(p.devWire.take()) != 0 {
		t.Fatal("a late answer was followed up")
	}
}

func TestHostAnswersOnlyTheDevicesProbesAndNeverWithMore(t *testing.T) {
	p := newPair(t)
	p.offer()
	small := p.devicePings(hostPub)[0].pkt

	pong := p.hostAnswers(small, stranger)
	if pong == nil || len(pong) != len(small) {
		t.Fatalf("answer to a %d-byte probe: %d bytes", len(small), len(pong))
	}
	// A replayed probe from a forged source gets one answer of the same size: nothing to amplify with.
	if again := p.hostAnswers(small, stranger); len(again) != len(small) {
		t.Fatalf("replayed probe answered with %d bytes", len(again))
	}

	// Its own probes and answers reflected at it, an unknown tag, a damaged probe: silence, and WireGuard
	// never sees any of them.
	p.hostOut.take()
	wrongTag := append([]byte(nil), small...)
	wrongTag[5] ^= 1
	damaged := append([]byte(nil), small...)
	damaged[len(damaged)-3] ^= 1
	for _, pkt := range [][]byte{pong, wrongTag, damaged} {
		if !p.h.HandleProbe(pkt, stranger) {
			t.Fatal("a probe-shaped datagram was passed on to WireGuard")
		}
	}
	if out := p.hostOut.take(); len(out) != 0 {
		t.Fatalf("the host sent %d datagram(s) in reply to junk", len(out))
	}
	if p.h.HandleProbe([]byte{1, 0, 0, 0, 5, 6, 7, 8}, stranger) {
		t.Fatal("a WireGuard message was swallowed")
	}
}

func TestHostLimitsItsAnswers(t *testing.T) {
	p := newPair(t)
	p.offer()
	small := p.devicePings(hostPub)[0].pkt
	p.hostOut.take()
	for i := 0; i < 500; i++ {
		p.h.HandleProbe(small, stranger)
	}
	if n := len(p.hostOut.take()); n > 60 {
		t.Fatalf("%d answers to 500 replayed probes in one burst", n)
	}
}

func TestRevokedDeviceGetsNoAnswer(t *testing.T) {
	p := newPair(t)
	p.offer()
	small := p.devicePings(hostPub)[0].pkt
	p.h.SetPeers(nil)
	if pong := p.hostAnswers(small, devPub); pong != nil {
		t.Fatal("a device that is no longer enrolled was answered")
	}
}

func TestSignallingIsTakenOnlyFromTheHostInsideTheTunnel(t *testing.T) {
	p := newPair(t)
	p.h.Observe(devIP, true, 1234)
	var offer []byte
	wait(t, "the offer", func() bool {
		if out := p.signal.take(); len(out) > 0 {
			offer = out[0].pkt
		}
		return offer != nil
	})
	under := p.tap.Device.(*fakeTUN)
	deliver := func(src netip.Addr, sport, dport uint16) int {
		under.written = nil
		pkt := udp4(src, devIP, sport, dport, offer)
		buf := append(make([]byte, 16), pkt...)
		if n, err := p.tap.Write([][]byte{buf}, 16); n != 1 || err != nil {
			t.Fatalf("write: %d %v", n, err)
		}
		return len(under.written)
	}
	// From another address inside the tunnel, or from the host on another port: an ordinary packet for the
	// operating system, and no offer.
	if deliver(netip.MustParseAddr("10.77.77.9"), SigPort, SigPort) != 1 || deliver(hostIP, 443, SigPort) != 1 || deliver(hostIP, SigPort, 53) != 1 {
		t.Fatal("a packet that is not signalling was withheld from the operating system")
	}
	if len(p.devWire.take()) != 0 {
		t.Fatal("the device acted on an offer that did not come from the host's signalling port")
	}
	if deliver(hostIP, SigPort, SigPort) != 0 {
		t.Fatal("signalling was passed to the operating system")
	}
	p.devicePings(hostPub)

	// The answer comes out of the tunnel interface's read side as a well-formed datagram to the host.
	bufs, sizes := [][]byte{make([]byte, 2000)}, []int{0}
	if n, err := p.tap.Read(bufs, sizes, 16); n != 1 || err != nil {
		t.Fatalf("read: %d %v", n, err)
	}
	pkt := bufs[0][16 : 16+sizes[0]]
	if fold(checksum(0, pkt[:20])) != 0 {
		t.Fatal("bad IPv4 header checksum")
	}
	sum := checksum(0, pkt[12:20])
	sum += 17 + uint32(len(pkt)-20)
	if fold(checksum(sum, pkt[20:])) != 0 {
		t.Fatal("bad UDP checksum")
	}
	if netip.AddrFrom4([4]byte(pkt[12:16])) != devIP || netip.AddrFrom4([4]byte(pkt[16:20])) != hostIP ||
		binary.BigEndian.Uint16(pkt[22:24]) != SigPort {
		t.Fatal("the answer is not addressed from the device to the host's signalling port")
	}
	m, ok := decodeMessage(pkt[28:])
	if !ok || m.T != msgAnswer || len(m.Cands) != 1 || m.Cands[0] != "192.168.7.7:40000" || len(m.Key) != 0 {
		t.Fatalf("unexpected answer: %+v", m)
	}
}

func TestOfferedAddressesAreFiltered(t *testing.T) {
	p := newPair(t)
	p.h.SetCandidates([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:51820"),
		netip.MustParseAddrPort("224.0.0.1:51820"),
		netip.MustParseAddrPort("10.77.77.1:51820"),
		relayAddr,
		netip.MustParseAddrPort("169.254.3.3:51820"),
		netip.MustParseAddrPort("[2001:db8::1]:51820"),
		netip.MustParseAddrPort("198.51.100.10:0"),
		hostPub,
	})
	p.offer()
	time.Sleep(50 * time.Millisecond)
	for _, s := range p.devWire.take() {
		if s.to != hostPub {
			t.Fatalf("the device probed %s", s.to)
		}
	}
}

func TestPrivateAddressesAreNotProbedFromMobileData(t *testing.T) {
	p := newPair(t)
	p.d.cfg.Local = func() netip.Addr { return netip.MustParseAddr("100.70.1.2") }
	home := netip.MustParseAddrPort("192.168.50.39:51820")
	p.h.SetCandidates([]netip.AddrPort{home, hostPub})
	p.offer()
	time.Sleep(50 * time.Millisecond)
	for _, s := range p.devWire.take() {
		if s.to == home {
			t.Fatal("the host's home address was probed from a network that has no private addresses")
		}
	}
}

func TestHostProbeTeachesTheDeviceAnAddressButProvesNothing(t *testing.T) {
	p := newPair(t)
	p.offer()
	p.devicePings(hostPub)
	// The host's probe arrives from an address nobody announced: its side of a NAT that maps per destination.
	p.h.mu.Lock()
	hp := p.h.peers[devIP]
	ping := sealProbe(hp.aead, hp.tag, probe{kind: pingFromHost, txid: newTxid(), seq: hp.seq}, 0)
	old := sealProbe(hp.aead, hp.tag, probe{kind: pingFromHost, txid: newTxid(), seq: hp.seq - 1}, 0)
	p.h.mu.Unlock()
	natted := netip.MustParseAddrPort("198.51.100.10:23456")
	// One from an earlier offer, as someone who recorded it would send: no answer, nothing learnt.
	p.devWire.take()
	p.d.handleProbe(old, stranger)
	if out := p.devWire.take(); len(out) != 0 {
		t.Fatalf("a probe from an earlier offer was answered (%d datagrams)", len(out))
	}
	p.d.handleProbe(ping, natted)
	var pong, probeBack bool
	for _, s := range p.devWire.take() {
		if s.to != natted {
			continue
		}
		aead, _ := newAEAD(hp.key)
		if pr, ok := openProbe(aead, s.pkt); ok && pr.kind == pongFromDevice && len(s.pkt) == len(ping) {
			pong = true
		} else if ok && pr.kind == pingFromDevice {
			probeBack = true
		}
	}
	if !pong || !probeBack {
		t.Fatalf("answered: %v, probed the new address: %v", pong, probeBack)
	}
	if p.d.Path() != "relay" {
		t.Fatal("a probe from the host was taken as proof of a path")
	}
}

func TestHostProbeIsWorthlessOnceItsOfferIsOld(t *testing.T) {
	p := newPair(t)
	T.OfferWindow = 50 * time.Millisecond
	p.offer()
	p.devicePings(hostPub)
	p.h.mu.Lock()
	hp := p.h.peers[devIP]
	ping := sealProbe(hp.aead, hp.tag, probe{kind: pingFromHost, txid: newTxid(), seq: hp.seq}, 0)
	p.h.mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	p.devWire.take()
	p.d.handleProbe(ping, stranger)
	if out := p.devWire.take(); len(out) != 0 {
		t.Fatalf("a recorded probe of the host's was answered after its offer had aged (%d datagrams)", len(out))
	}
}

func TestStaleDirectPathIsUsedTogetherWithTheRelay(t *testing.T) {
	p := newPair(t)
	p.prove()
	p.devWire.take()
	data := [][]byte{{4, 0, 0, 0, 1, 1, 1, 1}}
	dests := func() (direct, relay int) {
		for _, s := range p.devWire.take() {
			switch {
			case IsProbe(s.pkt):
			case s.to == hostPub:
				direct++
			case s.to == relayAddr:
				relay++
			}
		}
		return
	}
	p.d.send(data)
	if d, r := dests(); d != 1 || r != 0 {
		t.Fatalf("fresh path: %d direct, %d relay", d, r)
	}
	// A handshake goes both ways round even on a fresh path.
	p.d.send([][]byte{{2, 0, 0, 0, 1, 1, 1, 1}})
	if d, r := dests(); d != 1 || r != 1 {
		t.Fatalf("handshake: %d direct, %d relay", d, r)
	}
	// The device slept, or sat idle: the last answer is old.
	p.d.mu.Lock()
	p.d.lastPong = time.Now().Add(-time.Minute)
	p.d.mu.Unlock()
	p.d.send(data)
	if d, r := dests(); d != 1 || r != 1 {
		t.Fatalf("aged path: %d direct, %d relay", d, r)
	}
}

func TestSecondHandshakeInitiationGivesUpTheDirectPath(t *testing.T) {
	p := newPair(t)
	p.prove()
	init := [][]byte{{1, 0, 0, 0, 1, 1, 1, 1}}
	p.d.send(init)
	if !strings.HasPrefix(p.d.Path(), "direct") {
		t.Fatal("one handshake initiation ended the direct path")
	}
	p.devWire.take()
	p.d.send(init)
	if p.d.Path() != "relay" {
		t.Fatal("a repeated handshake initiation left the direct path in use")
	}
	for _, s := range p.devWire.take() {
		if s.to == hostPub && !IsProbe(s.pkt) {
			t.Fatal("the repeated initiation still went out on the direct path")
		}
	}
}

func TestUnansweredProbesGiveUpThePathWithoutTraffic(t *testing.T) {
	p := newPair(t)
	T.SuspectAfter, T.DeadAfter, T.ProbeEvery = 20*time.Millisecond, 100*time.Millisecond, 10*time.Millisecond
	p.prove()
	time.Sleep(20 * time.Millisecond)
	// One packet, then silence: the verdict must not wait for WireGuard to send again.
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	wait(t, "the path to be given up", func() bool { return p.d.Path() == "relay" })
}

func TestHostProbesOnlyOncePerOfferAndOnlyUsableAddresses(t *testing.T) {
	p := newPair(t)
	p.h.Observe(devIP, true, 1234)
	var offer message
	wait(t, "the offer", func() bool {
		for _, s := range p.signal.take() {
			offer, _ = decodeMessage(s.pkt)
		}
		return offer.T == msgOffer
	})
	go p.h.Run()
	answer := message{T: msgAnswer, Seq: offer.Seq, Cands: []string{"192.168.7.7:40000", "127.0.0.1:1", "224.0.0.9:9", "nonsense",
		"192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1", "192.0.2.4:1", "192.0.2.5:1"}}.encode()
	p.h.mu.Lock()
	hp := p.h.peers[devIP]
	p.h.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	p.hostOut.take()
	// Run reads from a socket that never delivers here, so the answers are applied the way Run applies them.
	for i := 0; i < 20; i++ {
		p.h.mu.Lock()
		fresh := offer.Seq == hp.seq && hp.answered != offer.Seq
		if fresh {
			hp.answered = offer.Seq
			m, _ := decodeMessage(answer)
			hp.cands = parseCands(m.Cands)
			if len(hp.cands) > 4 {
				hp.cands = hp.cands[:4]
			}
		}
		p.h.mu.Unlock()
		if fresh {
			p.h.punch(hp)
		}
	}
	out := p.hostOut.take()
	if len(out) == 0 || len(out) > 4 {
		t.Fatalf("%d probes for one answer repeated 20 times", len(out))
	}
	for _, s := range out {
		if !usable(s.to) || len(s.pkt) != minProbe {
			t.Fatalf("probe of %d bytes to %s", len(s.pkt), s.to)
		}
	}
}

func TestFromUAPI(t *testing.T) {
	cfg, ok := FromUAPI("private_key=aa\nlisten_port=0\npublic_key=bb\npreshared_key=cc\nendpoint=203.0.113.1:4500\nallowed_ip=10.77.77.1/32\npersistent_keepalive_interval=25\n")
	if !ok || cfg.Relay != netip.MustParseAddrPort("203.0.113.1:4500") || cfg.HostIP != hostIP {
		t.Fatalf("%+v %v", cfg, ok)
	}
	for _, s := range []string{
		"private_key=aa\npublic_key=bb\nallowed_ip=10.77.77.1/32\n",
		"private_key=aa\npublic_key=bb\nendpoint=203.0.113.1:4500\nallowed_ip=0.0.0.0/0\n",
		"private_key=aa\npublic_key=bb\nendpoint=[2001:db8::1]:4500\nallowed_ip=10.77.77.1/32\n",
	} {
		if _, ok := FromUAPI(s); ok {
			t.Fatalf("accepted %q", s)
		}
	}
	cfg, ok = FromUAPI("private_key=aa\npublic_key=bb\nallowed_ip=10.0.0.0/8\npublic_key=dd\nendpoint=192.0.2.1:1\nallowed_ip=10.77.77.1/32\n")
	if !ok || cfg.Relay != netip.MustParseAddrPort("192.0.2.1:1") {
		t.Fatalf("second peer not found: %+v %v", cfg, ok)
	}
}

// flaky is a socket that fails every read if broken, and otherwise delivers the same datagram on every read.
type flaky struct {
	port   int
	broken bool
	once   sync.Once
	done   chan struct{}
}

func newFlaky(port int, broken bool) *flaky {
	return &flaky{port: port, broken: broken, done: make(chan struct{})}
}

func (c *flaky) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	default:
	}
	if c.broken {
		// Not temporary: wireguard-go stops reading on it.
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: syscall.ENETDOWN}
	}
	return copy(p, "datagram"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, nil
}
func (c *flaky) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *flaky) Close() error                              { c.once.Do(func() { close(c.done) }); return nil }
func (c *flaky) LocalAddr() net.Addr                       { return &net.UDPAddr{Port: c.port} }
func (c *flaky) SetDeadline(time.Time) error               { return nil }
func (c *flaky) SetReadDeadline(time.Time) error           { return nil }
func (c *flaky) SetWriteDeadline(time.Time) error          { return nil }

func TestReadErrorDoesNotEndReceiving(t *testing.T) {
	type socket struct {
		name string
		port int
	}
	for i, s := range []socket{{"the first socket", 40000}, {"the second socket", 41000}} {
		t.Run(s.name, func(t *testing.T) {
			var (
				mu    sync.Mutex
				opens []*flaky
				ports []uint16
			)
			open := func(mine bool, other int) func(uint16) (net.PacketConn, error) {
				return func(port uint16) (net.PacketConn, error) {
					mu.Lock()
					defer mu.Unlock()
					if !mine {
						return newFlaky(other, false), nil
					}
					ports = append(ports, port)
					if len(ports) == 2 {
						return nil, errors.New("port in use")
					}
					c := newFlaky(s.port, len(ports) == 1)
					if port != 0 {
						c.port = int(port)
					}
					opens = append(opens, c)
					return c, nil
				}
			}
			d := NewDevice(DeviceConfig{Relay: relayAddr, HostIP: hostIP,
				Open:    open(i == 0, 40000),
				OpenLAN: open(i == 1, 41000),
				Local:   func() netip.Addr { return netip.MustParseAddr("192.168.7.7") },
				Nets:    func() []Net { return nil }})
			fns, _, err := d.Bind().Open(0)
			if err != nil || len(fns) != 2 {
				t.Fatalf("open: %d receive functions, %v", len(fns), err)
			}
			pkts, sizes, eps := [][]byte{make([]byte, 64)}, []int{0}, []conn.Endpoint{nil}
			got := make(chan error, 1)
			go func() {
				n, err := fns[i](pkts, sizes, eps)
				if err == nil && n != 1 {
					err = errors.New("no datagram")
				}
				got <- err
			}()
			select {
			case err := <-got:
				if err != nil {
					t.Fatalf("the receive function returned %v, which ends wireguard-go's reading for good", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("nothing received from the socket that replaced the failing one")
			}
			mu.Lock()
			if len(opens) != 2 || ports[0] != 0 || ports[1] != uint16(s.port) || ports[2] != uint16(s.port) {
				t.Fatalf("expected the socket to be opened again on its port %d, after one failed try; opened on %v", s.port, ports)
			}
			select {
			case <-opens[0].done:
			default:
				t.Fatal("the failing socket was left open")
			}
			mu.Unlock()

			d.Bind().Close()
			if _, err := fns[i](pkts, sizes, eps); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("after Close the receive function returned %v, want net.ErrClosed", err)
			}
		})
	}
}
