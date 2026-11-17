package p2p

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

type HostConfig struct {
	// Signal is a UDP socket inside the tunnel, on the host's tunnel address and SigPort.
	Signal net.PacketConn
	// Send writes a datagram from the socket devices reach directly.
	Send func(dst netip.AddrPort, pkt []byte)
	// Flow returns the public address a device's relayed packets come from, given the relay-side port
	// WireGuard knows the device by. It may block for a couple of seconds. Nil: unknown.
	Flow func(port uint16) (netip.AddrPort, bool)
	Logf func(format string, args ...any)
}

// Peer is an enrolled device: its address inside the tunnel, its WireGuard public key, and the key that
// seals its lookups.
type Peer struct {
	IP        netip.Addr
	PublicKey []byte
	LookupKey []byte
}

type hostPeer struct {
	ip   netip.Addr
	key  []byte
	aead cipher.AEAD
	tag  [TagSize]byte

	public  []byte
	lookKey []byte
	look    cipher.AEAD
	// The time, on the device's clock, of the last lookup taken from it. A lookup is taken only if its
	// time is later, so none is taken twice.
	lookTime int64
	lookups  bucket
	skewed   time.Time
	heard    time.Time

	capable   bool
	seq       uint32
	answered  uint32
	offers    int
	lastOffer time.Time
	dirty     bool

	relayPort uint16
	seen      netip.AddrPort
	cands     []netip.AddrPort
	path      string
	direct    bool
	lastPing  time.Time
	round     uint64
	pongs     bucket
}

// Host is the half on the machine devices tunnel to. It tells each device, inside the tunnel, where the
// machine might be reached, answers the device's probes on the direct socket, and sends probes of its own so
// that this side's NAT has an opening for the device. It never moves WireGuard's traffic itself: WireGuard
// follows the device to whichever path the device's authenticated packets arrive on.
type Host struct {
	cfg HostConfig

	mu    sync.Mutex
	peers map[netip.Addr]*hostPeer
	tags  map[[TagSize]byte]*hostPeer
	cands []netip.AddrPort
	// What all lookups together may cost: each one is tried against every device's key.
	looks bucket
}

func NewHost(cfg HostConfig) *Host {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Host{cfg: cfg, peers: map[netip.Addr]*hostPeer{}, tags: map[[TagSize]byte]*hostPeer{}, looks: bucket{rate: 200}}
}

// SetPeers gives the enrolled devices. One that is no longer listed, or is listed with another key, loses
// its probe key and its lookup key at once.
func (h *Host) SetPeers(peers []Peer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	listed := make(map[netip.Addr]Peer, len(peers))
	for _, peer := range peers {
		listed[peer.IP] = peer
	}
	for ip, p := range h.peers {
		if peer, ok := listed[ip]; !ok || !bytes.Equal(peer.PublicKey, p.public) || !bytes.Equal(peer.LookupKey, p.lookKey) {
			delete(h.tags, p.tag)
			delete(h.peers, ip)
		}
	}
	for _, peer := range peers {
		if h.peers[peer.IP] == nil {
			p := &hostPeer{ip: peer.IP, pongs: bucket{rate: 50}, lookups: bucket{rate: 4}, public: peer.PublicKey, lookKey: peer.LookupKey}
			p.look, _ = newAEAD(peer.LookupKey)
			h.peers[peer.IP] = p
		}
	}
}

// SetCandidates gives the addresses this machine may be reachable at, best first.
func (h *Host) SetCandidates(c []netip.AddrPort) {
	if len(c) > maxCands {
		c = c[:maxCands]
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if slices.Equal(c, h.cands) {
		return
	}
	h.cands = slices.Clone(c)
	for _, p := range h.peers {
		if p.capable {
			h.offerSoonLocked(p)
		}
	}
}

func (h *Host) offerSoonLocked(p *hostPeer) {
	if since(p.lastOffer) >= time.Second {
		h.offerLocked(p)
	} else {
		p.dirty = true
	}
}

// Observe reports what WireGuard knows about a device: whether it has a session, and whether its packets
// arrive through the relay (and on which relay-side port) or directly. Call it every few seconds.
func (h *Host) Observe(ip netip.Addr, connected bool, relayPort uint16) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.peers[ip]
	if p == nil {
		return
	}
	p.direct = connected && relayPort == 0
	if !connected {
		return
	}
	limit := 3
	if p.capable {
		limit = 6
	}
	switch {
	case relayPort != 0 && relayPort != p.relayPort:
		// A relay flow we have not seen: the device has just connected, or it moved to another network.
		p.relayPort, p.seen, p.offers = relayPort, netip.AddrPort{}, 0
		h.offerLocked(p)
	case p.seq == 0, p.dirty && since(p.lastOffer) >= time.Second:
		h.offerLocked(p)
	case p.answered != p.seq && p.offers < limit && since(p.lastOffer) >= time.Duration(p.offers)*2*time.Second:
		// Unanswered: lost, or the device is a stock WireGuard client, which never answers. A few tries, then quiet.
		h.offerLocked(p)
	}
}

// newOfferLocked numbers a new offer for a device.
func (h *Host) newOfferLocked(p *hostPeer) {
	if p.aead == nil {
		p.key = make([]byte, KeySize)
		rand.Read(p.key)
		rand.Read(p.tag[:])
		p.aead, _ = newAEAD(p.key)
		h.tags[p.tag] = p
	}
	p.seq++
	p.lastOffer, p.dirty = time.Now(), false
}

// offerMessageLocked is the current offer for a device, with at most n of this machine's addresses.
func (h *Host) offerMessageLocked(p *hostPeer, n int) []byte {
	return message{T: msgOffer, Seq: p.seq, Key: p.key, Tag: p.tag[:], Cands: formatCands(h.cands[:min(n, len(h.cands))])}.encode()
}

func (h *Host) offerLocked(p *hostPeer) {
	h.newOfferLocked(p)
	msg := h.offerMessageLocked(p, maxCands)
	p.offers++
	port := p.relayPort
	go func() {
		h.cfg.Signal.WriteTo(msg, &net.UDPAddr{IP: p.ip.AsSlice(), Port: SigPort})
		if port != 0 && h.cfg.Flow != nil {
			if ap, ok := h.cfg.Flow(port); ok {
				h.mu.Lock()
				if p.relayPort == port {
					p.seen = ap
				}
				h.mu.Unlock()
			}
		}
		h.punch(p)
	}()
}

// punch sends probes to every address the device may have. Their first purpose is not the answer: a packet
// sent to the device's address is what makes this side's NAT, and the macOS firewall, let the device's own
// probes in.
func (h *Host) punch(p *hostPeer) {
	h.mu.Lock()
	p.round++
	round := p.round
	h.mu.Unlock()
	var at time.Duration
	for _, next := range T.Round {
		time.Sleep(next - at)
		at = next
		h.mu.Lock()
		if p.round != round || h.peers[p.ip] != p {
			h.mu.Unlock()
			return
		}
		targets := slices.Clone(p.cands)
		if p.seen.IsValid() && !contains(targets, p.seen) {
			targets = append(targets, p.seen)
		}
		for _, ap := range targets {
			h.cfg.Send(ap, sealProbe(p.aead, p.tag, probe{kind: pingFromHost, txid: newTxid(), seq: p.seq}, 0))
		}
		h.mu.Unlock()
	}
}

// Run reads the devices' signalling until the socket is closed.
func (h *Host) Run() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := h.cfg.Signal.ReadFrom(buf)
		if err != nil {
			return
		}
		from := addrPort(addr)
		m, ok := decodeMessage(buf[:n])
		if !ok || from.Port() != SigPort {
			continue
		}
		h.mu.Lock()
		// WireGuard only delivers a packet whose source address belongs to the key that sealed it, so the
		// source address identifies the device.
		p := h.peers[from.Addr()]
		if p == nil || (m.T != msgAnswer && m.T != msgHello) {
			h.mu.Unlock()
			continue
		}
		if !p.capable {
			h.cfg.Logf("p2p: device %s speaks the direct-path protocol", p.ip)
		}
		p.capable, p.path, p.heard = true, m.Path, time.Now()
		p.cands = parseCands(m.Cands)
		if len(p.cands) > 4 {
			p.cands = p.cands[:4]
		}
		if m.T == msgHello {
			h.offerSoonLocked(p)
			h.mu.Unlock()
			continue
		}
		// One round of probes per offer, however many answers arrive: the device chooses the addresses they
		// go to, and an offer is made at most once a second.
		fresh := m.Seq == p.seq && p.answered != m.Seq
		if fresh {
			p.answered = m.Seq
		}
		h.mu.Unlock()
		if fresh {
			go h.punch(p)
		}
	}
}

// HandleProbe is given every datagram that arrives on the direct socket and reports whether it was one of
// this protocol's, in which case WireGuard must not see it.
func (h *Host) HandleProbe(pkt []byte, from netip.AddrPort) bool {
	if IsLookup(pkt) {
		h.handleLookup(pkt, from)
		return true
	}
	if !IsProbe(pkt) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.tags[probeTag(pkt)]
	if p == nil {
		return true
	}
	pr, ok := openProbe(p.aead, pkt)
	if !ok || pr.kind != pingFromDevice {
		return true
	}
	p.lastPing = time.Now()
	// Never larger than the ping it answers, and never more than a fixed number a second, so a captured ping
	// replayed from a forged address makes this machine send that address no more than it was sent.
	if p.pongs.take() {
		h.cfg.Send(from, sealProbe(p.aead, p.tag, probe{kind: pongFromHost, txid: pr.txid}, len(pkt)))
	}
	return true
}

// handleLookup answers a device that asks for this machine on the local network because the relay did not
// answer it. The answer is an offer, the same as is otherwise sent inside the tunnel, sealed with a key that
// only this machine and that device can derive.
func (h *Host) handleLookup(pkt []byte, from netip.AddrPort) {
	// A device asks from the network it shares with this machine, so from a private address. A question
	// from anywhere else is a recording sent in from outside, through a mapped port, to learn whether this
	// machine is here.
	if !from.Addr().IsPrivate() && !from.Addr().IsLoopback() || from.Port() == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.looks.take() {
		return
	}
	var p *hostPeer
	var l lookup
	for _, peer := range h.peers {
		if peer.look == nil {
			continue
		}
		if got, ok := openLookup(peer.look, pkt); ok {
			p, l = peer, got
			break
		}
	}
	if p == nil || l.kind != lookAsk {
		return
	}
	// The question names the address it was asked from. One that arrives from another was recorded
	// somewhere and sent again from here.
	at, self, ok := parseAsk(l.body)
	if !ok || self != from {
		return
	}
	if skew := time.Duration(time.Now().UnixMilli()-at) * time.Millisecond; skew.Abs() > T.LookSkew {
		if since(p.skewed) > 10*time.Minute {
			p.skewed = time.Now()
			h.cfg.Logf("p2p: device %s asked for this machine on the local network with a clock %s away from this one; not answered", p.ip, skew.Abs().Round(time.Minute))
		}
		return
	}
	if at <= p.lookTime || !p.lookups.take() {
		return
	}
	p.lookTime = at
	if !p.capable {
		h.cfg.Logf("p2p: device %s speaks the direct-path protocol", p.ip)
	}
	p.capable, p.heard = true, time.Now()
	if !contains(p.cands, from) {
		p.cands = append([]netip.AddrPort{from}, p.cands[:min(len(p.cands), 3)]...)
	}
	h.newOfferLocked(p)
	var answer []byte
	for n := maxCands; answer == nil && n >= 0; n-- {
		answer = sealLookup(p.look, lookup{kind: lookFound, txid: l.txid, body: h.offerMessageLocked(p, n)})
	}
	if answer == nil {
		return
	}
	// The device cannot answer inside a tunnel it does not have yet; where it is, is already known.
	p.answered = p.seq
	h.cfg.Send(from, answer)
	go h.punch(p)
}

// Status describes each device that speaks the protocol, without any address of a device.
func (h *Host) Status() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	out = append(out, fmt.Sprintf("p2p: offering %d address(es) of this machine", len(h.cands)))
	for _, p := range h.peers {
		if !p.capable {
			continue
		}
		probed := "never probed the direct socket"
		if !p.lastPing.IsZero() {
			probed = "last probe " + since(p.lastPing).Round(time.Second).String() + " ago"
		}
		via := "through the relay"
		if p.direct {
			via = "directly"
		}
		asked := "never asked for a path"
		if !p.heard.IsZero() {
			asked = "last asked for a path " + since(p.heard).Round(time.Second).String() + " ago"
		}
		out = append(out, fmt.Sprintf("p2p: device %s speaks the protocol, is reached %s, %s, %s", p.ip, via, asked, probed))
	}
	slices.Sort(out[1:])
	return out
}
