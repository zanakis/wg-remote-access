package p2p

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"
)

var (
	hostLAN  = netip.MustParseAddrPort("192.168.7.39:51820")
	devLAN   = netip.MustParseAddrPort("192.168.7.7:40000")
	lanBcast = netip.MustParseAddrPort("192.168.7.255:51820")
	lanNet   = Net{Prefix: netip.MustParsePrefix("192.168.7.7/24")}
)

// onLAN puts the device and the host on one local network, with short waits.
func (p *pair) onLAN() {
	T.LookAfter, T.LookRound = 20*time.Millisecond, []time.Duration{0}
	p.nets = []Net{lanNet}
	p.h.SetCandidates([]netip.AddrPort{hostLAN, hostPub})
}

func initiation(index byte) []byte {
	b := make([]byte, 148)
	b[0], b[4] = 1, index
	return b
}

func response(index byte) []byte {
	b := make([]byte, 92)
	b[0], b[8] = 2, index
	return b
}

// lookups waits for the device's questions to one address.
func (p *pair) lookups(w *wire, to netip.AddrPort) []sent {
	p.t.Helper()
	var out []sent
	wait(p.t, "a lookup from the device", func() bool {
		for _, s := range w.take() {
			if s.to == to && IsLookup(s.pkt) {
				out = append(out, s)
			}
		}
		return len(out) > 0
	})
	return out
}

// found hands a question to the host and returns its answer to that address, if it gave one.
func (p *pair) found(question []byte, from netip.AddrPort) []byte {
	p.t.Helper()
	p.hostOut.take()
	if !p.h.HandleProbe(question, from) {
		p.t.Fatal("the host passed a lookup on to WireGuard")
	}
	for _, s := range p.hostOut.take() {
		if s.to == from && IsLookup(s.pkt) {
			return s.pkt
		}
	}
	return nil
}

// question is a lookup as a device would send it from the address self.
func question(key []byte, at time.Time, self netip.AddrPort) []byte {
	aead, _ := newAEAD(key)
	return sealLookup(aead, lookup{kind: lookAsk, txid: newTxid(), body: askBody(at.UnixMilli(), self)})
}

func probesTo(out []sent, to netip.AddrPort) (n int) {
	for _, s := range out {
		if s.to == to && IsProbe(s.pkt) {
			n++
		}
	}
	return n
}

func TestLookupSealing(t *testing.T) {
	aead, _ := newAEAD(lookKey)
	other, _ := newAEAD(bytes.Repeat([]byte{1}, KeySize))
	var cands []string
	for i := 0; i < maxCands; i++ {
		cands = append(cands, "255.255.255.255:65535")
	}
	largest := message{T: msgOffer, Seq: 1<<32 - 1, Key: make([]byte, KeySize), Tag: make([]byte, TagSize), Cands: cands}.encode()
	for _, body := range [][]byte{nil, make([]byte, 8), largest} {
		in := lookup{kind: lookFound, txid: newTxid(), body: body}
		pkt := sealLookup(aead, in)
		if len(pkt) != LookSize || !IsLookup(pkt) || IsProbe(pkt) {
			t.Fatalf("a body of %d bytes gave a datagram of %d", len(body), len(pkt))
		}
		if pkt[0] >= 1 && pkt[0] <= 4 {
			t.Fatal("a lookup could be taken for a WireGuard message")
		}
		out, ok := openLookup(aead, pkt)
		if !ok || out.kind != in.kind || out.txid != in.txid || !bytes.Equal(out.body, body) {
			t.Fatalf("round trip failed: %+v", out)
		}
		if _, ok := openLookup(other, pkt); ok {
			t.Fatal("opened with another key")
		}
		pkt[len(pkt)-1] ^= 1
		if _, ok := openLookup(aead, pkt); ok {
			t.Fatal("opened after being altered")
		}
	}
	if sealLookup(aead, lookup{body: make([]byte, maxLook+1)}) != nil {
		t.Fatal("a body that does not fit was sealed")
	}
}

func TestLookupKeyIsTheSameOnBothEndsAndOnlyThere(t *testing.T) {
	key := func() (priv, pub []byte) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k.Bytes(), k.PublicKey().Bytes()
	}
	devPriv, devPub := key()
	hostPriv, hostPub := key()
	otherPriv, otherPub := key()
	psk := bytes.Repeat([]byte{5}, 32)
	onDevice, err1 := LookupKey(devPriv, hostPub, psk, true)
	onHost, err2 := LookupKey(hostPriv, devPub, psk, false)
	if err1 != nil || err2 != nil || len(onDevice) != KeySize || !bytes.Equal(onDevice, onHost) {
		t.Fatalf("the two ends derive different keys: %v %v", err1, err2)
	}
	for what, k := range map[string]func() ([]byte, error){
		"another preshared key":   func() ([]byte, error) { return LookupKey(devPriv, hostPub, bytes.Repeat([]byte{6}, 32), true) },
		"no preshared key":        func() ([]byte, error) { return LookupKey(devPriv, hostPub, nil, true) },
		"another device":          func() ([]byte, error) { return LookupKey(otherPriv, hostPub, psk, true) },
		"another host":            func() ([]byte, error) { return LookupKey(devPriv, otherPub, psk, true) },
		"the roles the other way": func() ([]byte, error) { return LookupKey(devPriv, hostPub, psk, false) },
	} {
		got, err := k()
		if err != nil || bytes.Equal(got, onDevice) {
			t.Fatalf("%s gives the same key (%v)", what, err)
		}
	}
	if _, err := LookupKey([]byte{1}, hostPub, psk, true); err == nil {
		t.Fatal("a malformed key was accepted")
	}
	if cfg, ok := FromUAPI("private_key=aa\npublic_key=bb\nendpoint=192.0.2.1:1\nallowed_ip=10.77.77.1/32\n"); !ok || cfg.LookupKey != nil {
		t.Fatal("a configuration without usable keys must still be served, without a lookup key")
	}
}

func TestNothingIsAskedOnTheLocalNetworkWhileTheRelayAnswers(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	p.d.send([][]byte{initiation(7)})
	if !p.d.inbound(response(7), relayAddr) {
		t.Fatal("a datagram from the relay was not taken as the host's")
	}
	time.Sleep(4 * T.LookAfter)
	for _, s := range p.devWire.take() {
		if IsLookup(s.pkt) || s.to != relayAddr {
			t.Fatalf("with the relay answering, %d bytes went to %s", len(s.pkt), s.to)
		}
	}
	// An answer to some other initiation, or one from an address that is not the host's, leaves this one
	// unanswered.
	p.d.send([][]byte{initiation(8)})
	p.d.inbound(response(7), relayAddr)
	p.d.inbound(response(8), stranger)
	p.lookups(p.devWire, lanBcast)
}

func TestHostIsFoundOnTheLocalNetworkWhenTheRelayIsSilent(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	p.d.send([][]byte{initiation(7)})
	ask := p.lookups(p.devWire, lanBcast)[0].pkt
	if p.d.Path() != "relay" {
		t.Fatal("the path changed before anything answered")
	}
	answer := p.found(ask, devLAN)
	if len(answer) != len(ask) {
		t.Fatalf("a question of %d bytes was answered with %d", len(ask), len(answer))
	}
	// The host also sends probes of its own to where the question came from, which is what lets the
	// device's in through a firewall that passes only answers.
	wait(t, "the host's probes", func() bool { return probesTo(p.hostOut.take(), devLAN) > 0 })
	if again := p.found(ask, devLAN); again != nil {
		t.Fatal("the same question was answered twice")
	}
	p.devWire.take()
	p.d.handleLookup(answer, hostLAN)
	if p.d.Path() != "relay" {
		t.Fatal("an answer to a lookup was taken as proof of a path")
	}
	small := p.devicePings(hostLAN)[0].pkt
	p.d.handleProbe(p.hostAnswers(small, devLAN), hostLAN)
	full := p.devicePings(hostLAN)[0].pkt
	if len(full) != FullProbe {
		t.Fatalf("the confirming probe is %d bytes", len(full))
	}
	p.d.handleProbe(p.hostAnswers(full, devLAN), hostLAN)
	if got := p.d.Path(); got != "direct, local network" {
		t.Fatalf("path is %q", got)
	}
	// WireGuard's pending initiation follows at once, so connecting does not wait for its retry.
	var resent bool
	for _, s := range p.devWire.take() {
		resent = resent || (s.to == hostLAN && bytes.Equal(s.pkt, initiation(7)))
	}
	if !resent {
		t.Fatal("the pending handshake initiation was not sent over the new path")
	}
	if !p.d.inbound(response(7), hostLAN) {
		t.Fatal("the host's answer on the new path was not taken as the host's")
	}
}

func TestHostAnswersOnlyFreshLookupsOfItsDevicesFromALocalAddress(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	now := time.Now()
	shared := netip.MustParseAddrPort("100.64.3.3:40000")
	for what, from := range map[string]netip.AddrPort{"a public address": devPub, "a carrier's shared range": shared} {
		if p.found(question(lookKey, now, from), from) != nil {
			t.Fatalf("a lookup from %s was answered", what)
		}
	}
	// Recorded on the network where the device asked, and sent again from an address on the Mac's.
	other := netip.MustParseAddrPort("192.168.7.66:6666")
	recorded := question(lookKey, now, netip.MustParseAddrPort("192.168.50.50:40000"))
	if p.found(recorded, other) != nil {
		t.Fatal("a lookup that names another address than it comes from was answered")
	}
	q := question(lookKey, now, devLAN)
	if p.found(q, devLAN) == nil {
		t.Fatal("a fresh lookup from the local network was not answered")
	}
	for what, pkt := range map[string][]byte{
		"a replay of one already taken":    q,
		"one older than the last taken":    question(lookKey, now.Add(-time.Second), devLAN),
		"one from a clock far ahead":       question(lookKey, now.Add(T.LookSkew+time.Minute), devLAN),
		"one from a clock far behind":      question(lookKey, now.Add(-T.LookSkew-time.Minute), devLAN),
		"one sealed with another key":      question(bytes.Repeat([]byte{3}, KeySize), now.Add(time.Second), devLAN),
		"an answer sent back at the host":  p.found(question(lookKey, now.Add(2*time.Second), devLAN), devLAN),
		"noise of the right size and head": append([]byte(lookMagic), make([]byte, LookSize-len(lookMagic))...),
	} {
		if pkt == nil {
			t.Fatalf("%s: nothing to send", what)
		}
		if p.found(pkt, devLAN) != nil {
			t.Fatalf("%s was answered", what)
		}
	}
	// The device was enrolled anew with another key and kept its address inside the tunnel.
	p.h.SetPeers([]Peer{{IP: devIP, PublicKey: []byte{1}, LookupKey: bytes.Repeat([]byte{8}, KeySize)}})
	if p.found(question(lookKey, now.Add(time.Minute), devLAN), devLAN) != nil {
		t.Fatal("the key of an enrolment that was replaced still got an answer")
	}
	p.h.SetPeers(nil)
	if p.found(question(bytes.Repeat([]byte{8}, KeySize), now.Add(time.Minute), devLAN), devLAN) != nil {
		t.Fatal("a device that is no longer enrolled was answered")
	}
}

func TestClockSetBackDoesNotStopLookups(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	// The device asked while its clock was an hour ahead; the host refused that, and the clock was put right.
	p.d.mu.Lock()
	p.d.lastAsk = time.Now().Add(time.Hour).UnixMilli()
	p.d.mu.Unlock()
	p.d.send([][]byte{initiation(7)})
	if p.found(p.lookups(p.devWire, lanBcast)[0].pkt, devLAN) == nil {
		t.Fatal("after its clock was set back the device asks with a time the host refuses")
	}
}

func TestHostLimitsItsAnswersToLookups(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	answered := 0
	for i := 0; i < 40; i++ {
		if p.found(question(lookKey, time.Now().Add(time.Duration(i)*time.Millisecond), devLAN), devLAN) != nil {
			answered++
		}
	}
	if answered < 1 || answered > 6 {
		t.Fatalf("40 lookups in a row got %d answers", answered)
	}
}

func TestAnswerToALookupIsTakenOnlyOnceAndOnlyFromTheNetworkAsked(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	p.d.send([][]byte{initiation(7)})
	ask := p.lookups(p.devWire, lanBcast)[0].pkt
	answer := p.found(ask, devLAN)
	aead, _ := newAEAD(lookKey)
	q, _ := openLookup(aead, ask)
	offer, _ := openLookup(aead, answer)
	unasked := sealLookup(aead, lookup{kind: lookFound, txid: newTxid(), body: offer.body})
	notAnOffer := sealLookup(aead, lookup{kind: lookFound, txid: q.txid, body: message{T: msgHello}.encode()})
	p.devWire.take()
	ignored := func(what string, pkt []byte, from netip.AddrPort) {
		t.Helper()
		p.d.handleLookup(pkt, from)
		time.Sleep(20 * time.Millisecond)
		if out := p.devWire.take(); len(out) != 0 {
			t.Fatalf("%s: the device sent %d datagram(s), the first to %s", what, len(out), out[0].to)
		}
	}
	ignored("the answer from a public address", answer, stranger)
	ignored("the answer from another local network", answer, netip.MustParseAddrPort("192.168.99.5:51820"))
	ignored("an answer to a question nobody asked", unasked, hostLAN)
	ignored("the question itself, sent back", ask, hostLAN)
	ignored("an answer that holds no offer", notAnOffer, hostLAN)
	p.d.handleLookup(answer, hostLAN)
	p.devicePings(hostLAN)
	time.Sleep(20 * time.Millisecond)
	p.devWire.take()
	ignored("the same answer a second time", answer, netip.MustParseAddrPort("192.168.7.66:51820"))
}

func TestAnswerToALookupThatComesTooLateIsIgnored(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	T.PongWindow = 30 * time.Millisecond
	p.d.send([][]byte{initiation(7)})
	answer := p.found(p.lookups(p.devWire, lanBcast)[0].pkt, devLAN)
	time.Sleep(60 * time.Millisecond)
	p.devWire.take()
	p.d.handleLookup(answer, hostLAN)
	time.Sleep(20 * time.Millisecond)
	if n := probesTo(p.devWire.take(), hostLAN); n != 0 {
		t.Fatal("an answer older than its window was acted on")
	}
}

func TestLookupsBackOffAndStartAgainOnAnotherNetwork(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	T.LookMin, T.LookMax = time.Second, 5*time.Second
	count := func(to netip.AddrPort) (n int) {
		for _, s := range p.devWire.take() {
			if s.to == to && IsLookup(s.pkt) {
				n++
			}
		}
		return n
	}
	// WireGuard retries its handshake for as long as nothing answers; here much faster than it really does.
	var here int
	for i := 0; i < 10; i++ {
		p.d.send([][]byte{initiation(byte(i))})
		time.Sleep(60 * time.Millisecond)
		here += count(lanBcast)
	}
	if here != 1 {
		t.Fatalf("%d lookups in the first 600 ms, expected the one of the first attempt", here)
	}
	elsewhere := netip.MustParseAddrPort("192.168.8.255:51820")
	p.nets = []Net{{Prefix: netip.MustParsePrefix("192.168.8.7/24")}}
	p.d.NetworkChanged()
	p.d.send([][]byte{initiation(99)})
	deadline := time.Now().Add(600 * time.Millisecond)
	for n := 0; n == 0; n = count(elsewhere) {
		if time.Now().After(deadline) {
			t.Fatal("on another network the device waited out the interval of the old one")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRememberedAddressIsAskedOnlyOnANetworkWithItsNumbers(t *testing.T) {
	p := newPair(t)
	p.onLAN()
	home := netip.MustParseAddrPort("192.168.50.39:51820")
	p.h.SetCandidates([]netip.AddrPort{home, hostPub})
	p.offer()
	time.Sleep(30 * time.Millisecond)
	p.devWire.take()

	// Somewhere else: the address the host had at home is not on this network, and is not asked.
	p.d.send([][]byte{initiation(1)})
	p.lookups(p.devWire, lanBcast)
	time.Sleep(30 * time.Millisecond)
	for _, s := range p.devWire.take() {
		if IsLookup(s.pkt) && s.to != lanBcast {
			t.Fatalf("a lookup went to %s", s.to)
		}
	}

	// A network numbered like home, where that address may be a stranger's: it gets the question the
	// broadcast carries to it anyway, and nothing of WireGuard's.
	p.nets = []Net{{Prefix: netip.MustParsePrefix("192.168.50.77/24")}}
	p.d.NetworkChanged()
	p.d.send([][]byte{initiation(2)})
	broadcast := p.lookups(p.devWire, netip.MustParseAddrPort("192.168.50.255:51820"))[0].pkt
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	p.d.send([][]byte{initiation(3)})
	time.Sleep(3 * T.LookAfter)
	var asked bool
	for _, s := range append(p.devWire.take(), sent{home, broadcast}) {
		if s.to != home {
			continue
		}
		if !IsLookup(s.pkt) && !IsProbe(s.pkt) {
			t.Fatalf("%d bytes that are neither a lookup nor a probe went to the remembered address", len(s.pkt))
		}
		asked = asked || bytes.Equal(s.pkt, broadcast)
	}
	if !asked {
		t.Fatal("the remembered address was not asked on a network with its numbers")
	}
}

func TestSecondSocketCarriesWhatGoesToItsNetwork(t *testing.T) {
	p := newPairWith(t, func(p *pair, cfg *DeviceConfig) {
		cfg.OpenLAN = func(uint16) (net.PacketConn, error) { return p.lanWire, nil }
	})
	p.onLAN()
	// A phone whose Wi-Fi has no internet: the system sends everything over mobile data, and only the
	// second socket is tied to the Wi-Fi.
	p.local = netip.MustParseAddr("100.70.1.2")
	p.nets = nil
	lanSide := netip.MustParseAddrPort("192.168.7.7:41000")

	p.d.send([][]byte{initiation(7)})
	// The platform reports the Wi-Fi a moment after the tunnel came up, while the handshake is already
	// waiting for its answer: the lookup that follows must know of it.
	p.nets = []Net{{Prefix: lanNet.Prefix, Split: true}}
	p.d.NetworkChanged()
	ask := p.lookups(p.lanWire, lanBcast)[0].pkt
	p.d.handleLookup(p.found(ask, lanSide), hostLAN)
	small := p.devicePingsOn(p.lanWire, hostLAN)[0].pkt
	p.d.handleProbe(p.hostAnswers(small, lanSide), hostLAN)
	full := p.devicePingsOn(p.lanWire, hostLAN)[0].pkt
	p.d.handleProbe(p.hostAnswers(full, lanSide), hostLAN)
	if got := p.d.Path(); got != "direct, local network" {
		t.Fatalf("path is %q", got)
	}
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	time.Sleep(20 * time.Millisecond)
	var data bool
	for _, s := range p.lanWire.take() {
		if !lanNet.Prefix.Masked().Contains(s.to.Addr()) {
			t.Fatalf("the second socket sent to %s", s.to)
		}
		data = data || (s.to == hostLAN && s.pkt[0] == 4)
	}
	if !data {
		t.Fatal("WireGuard's packets did not take the second socket to the host")
	}
	for _, s := range p.devWire.take() {
		if lanNet.Prefix.Masked().Contains(s.to.Addr()) || IsLookup(s.pkt) {
			t.Fatalf("the first socket sent %d bytes to %s", len(s.pkt), s.to)
		}
	}
	p.d.mu.Lock()
	cands := p.d.localCandsLocked()
	p.d.mu.Unlock()
	if len(cands) != 2 || cands[0] != "100.70.1.2:40000" || cands[1] != lanSide.String() {
		t.Fatalf("the device names itself as %v", cands)
	}
}

func TestHotspotThePhoneProvidesIsReachedFromTheFirstSocket(t *testing.T) {
	p := newPairWith(t, func(p *pair, cfg *DeviceConfig) {
		cfg.OpenLAN = func(uint16) (net.PacketConn, error) { return p.lanWire, nil }
	})
	p.onLAN()
	// A phone that is itself the hotspot, with no internet: it has joined no Wi-Fi, so the second socket
	// is open but tied to nothing, there is no default network, and the hotspot is not marked Split.
	p.local = netip.Addr{}
	p.nets = []Net{lanNet}

	p.d.send([][]byte{initiation(7)})
	ask := p.lookups(p.devWire, lanBcast)[0].pkt
	answer := p.found(ask, devLAN)
	if answer == nil {
		t.Fatal("the host did not answer a question asked from the hotspot address and the first socket's port")
	}
	p.d.handleLookup(answer, hostLAN)
	small := p.devicePings(hostLAN)[0].pkt
	p.d.handleProbe(p.hostAnswers(small, devLAN), hostLAN)
	full := p.devicePings(hostLAN)[0].pkt
	p.d.handleProbe(p.hostAnswers(full, devLAN), hostLAN)
	if got := p.d.Path(); got != "direct, local network" {
		t.Fatalf("path is %q", got)
	}
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	time.Sleep(20 * time.Millisecond)
	var data bool
	for _, s := range p.devWire.take() {
		data = data || (s.to == hostLAN && s.pkt[0] == 4)
	}
	if !data {
		t.Fatal("WireGuard's packets did not take the first socket to the host")
	}
	if out := p.lanWire.take(); len(out) != 0 {
		t.Fatalf("the second socket, tied to nothing, sent %d datagram(s), the first to %s", len(out), out[0].to)
	}
	p.d.mu.Lock()
	cands := p.d.localCandsLocked()
	p.d.mu.Unlock()
	if len(cands) != 1 || cands[0] != devLAN.String() {
		t.Fatalf("the device names itself as %v", cands)
	}
}

func TestNetworkChangeKeepsWireGuardOffTheOldPathUntilItAnswers(t *testing.T) {
	p := newPair(t)
	p.prove()
	p.devWire.take()
	p.local = netip.MustParseAddr("192.168.44.4")
	p.d.NetworkChanged()
	for _, pkt := range [][]byte{{4, 0, 0, 0, 1, 1, 1, 1}, initiation(1), {4, 0, 0, 0, 1, 1, 1, 1}} {
		p.d.send([][]byte{pkt})
	}
	var probe []byte
	for _, s := range p.devWire.take() {
		if s.to != hostPub {
			continue
		}
		if !IsProbe(s.pkt) {
			t.Fatalf("%d bytes of WireGuard's went to the old path's address from a new network", len(s.pkt))
		}
		probe = s.pkt
	}
	if probe == nil {
		t.Fatal("the old path was not probed from the new network")
	}
	p.d.handleProbe(p.hostAnswers(probe, devPub), hostPub)
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	var direct bool
	for _, s := range p.devWire.take() {
		direct = direct || (s.to == hostPub && !IsProbe(s.pkt))
	}
	if !direct {
		t.Fatal("the path was not taken up again after it answered")
	}
}

// hellos drains what the device has queued for the tunnel and counts its requests for an offer.
func (p *pair) hellos() (n int) {
	for {
		select {
		case pkt := <-p.tap.inject:
			if m, ok := decodeMessage(pkt[28:]); ok && m.T == msgHello {
				n++
			}
		default:
			return n
		}
	}
}

func TestDeviceOnTheRelayKeepsAskingAtGrowingIntervals(t *testing.T) {
	p := newPair(t)
	T.RetryMin, T.RetryMax, T.HelloEvery = 100*time.Millisecond, 800*time.Millisecond, time.Millisecond
	p.offer()
	p.hellos()
	start := time.Now()
	var at []time.Duration
	for time.Since(start) < 3200*time.Millisecond {
		// WireGuard's keepalive, much more often than it really is.
		p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
		if p.hellos() > 0 {
			at = append(at, time.Since(start))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// 0.1, 0.3, 0.7, 1.5, 2.3, 3.1 s: the wait doubles up to its limit and stays there.
	if len(at) < 5 || len(at) > 7 {
		t.Fatalf("%d requests in 3.2 s, at %v", len(at), at)
	}
	if first, second, third := at[0], at[1]-at[0], at[2]-at[1]; first < 90*time.Millisecond || second < 180*time.Millisecond || third < 360*time.Millisecond {
		t.Fatalf("the intervals do not grow: %v", at)
	}
	if last := at[len(at)-1] - at[len(at)-2]; last < 700*time.Millisecond || last > 1200*time.Millisecond {
		t.Fatalf("the interval does not settle at its limit: %v", at)
	}
}

func TestNetworkChangeAsksAtOnceAndStartsTheIntervalsAgain(t *testing.T) {
	p := newPair(t)
	T.RetryMin, T.RetryMax, T.HelloEvery = time.Minute, time.Hour, time.Millisecond
	p.offer()
	p.d.mu.Lock()
	p.d.retryFrom, p.d.retryWait = time.Now(), T.RetryMax
	p.d.mu.Unlock()
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	if p.hellos() != 0 {
		t.Fatal("asked before the interval was over")
	}
	// From mobile data to a Wi-Fi.
	p.local = netip.MustParseAddr("192.168.44.4")
	p.d.NetworkChanged()
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	if p.hellos() != 1 {
		t.Fatal("a change of network did not ask the host for an offer at once")
	}
	p.d.mu.Lock()
	wait := p.d.retryWait
	p.d.mu.Unlock()
	if wait != T.RetryMin {
		t.Fatalf("after a change of network the next try is %v away, expected %v", wait, T.RetryMin)
	}
	// A local network appearing beside an unchanged address counts as well: a phone on mobile data that
	// joins a Wi-Fi without internet keeps its mobile address.
	time.Sleep(5 * time.Millisecond)
	p.d.mu.Lock()
	p.d.retryFrom, p.d.retryWait = time.Now(), T.RetryMax
	p.d.mu.Unlock()
	p.nets = []Net{lanNet}
	p.d.NetworkChanged()
	p.d.send([][]byte{{4, 0, 0, 0, 1, 1, 1, 1}})
	if p.hellos() != 1 {
		t.Fatal("a new local network did not ask the host for an offer")
	}
}

func TestHostOnAnotherNetworkStartsTheIntervalsAgain(t *testing.T) {
	p := newPair(t)
	T.RetryMin, T.RetryMax = time.Minute, time.Hour
	p.h.SetCandidates([]netip.AddrPort{netip.MustParseAddrPort("192.168.50.39:51820"), hostPub})
	p.offer()
	next := func(cands ...string) time.Duration {
		p.d.mu.Lock()
		p.d.retryFrom, p.d.retryWait = time.Now(), T.RetryMax
		p.d.mu.Unlock()
		var list []netip.AddrPort
		for _, c := range cands {
			list = append(list, netip.MustParseAddrPort(c))
		}
		p.signal.take()
		p.h.SetCandidates(list)
		p.h.Observe(devIP, true, 4321+uint16(len(cands)))
		var offers []sent
		wait(t, "an offer", func() bool { offers = append(offers, p.signal.take()...); return len(offers) > 0 })
		p.d.handleSignal(offers[len(offers)-1].pkt, devIP)
		p.d.mu.Lock()
		defer p.d.mu.Unlock()
		return p.d.retryWait
	}
	// Only its public side differs, as when a NAT gives it another port: the interval stays.
	if got := next("192.168.50.39:51820", "198.51.100.10:40404"); got != T.RetryMax {
		t.Fatalf("a new public port alone changed the interval to %v", got)
	}
	if got := next("10.38.5.1:51820", "198.51.100.10:40404", "203.0.113.200:1"); got != T.RetryMin {
		t.Fatalf("the host on another network left the interval at %v", got)
	}
}
