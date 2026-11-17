package p2p

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

// Timing holds every interval the protocol uses, in one place so tests can shorten them.
type Timing struct {
	// While WireGuard is sending over a direct path, the path is probed this often.
	ProbeEvery time.Duration
	// A direct path whose last answer is older than this is used together with the relay until it answers
	// again. That covers a device that slept, changed network, or sat idle past a NAT's patience.
	FreshFor time.Duration
	// A probe unanswered for this long takes WireGuard's packets off the path until it answers.
	SuspectAfter time.Duration
	// Three probes unanswered over at least this long: the path is given up.
	DeadAfter time.Duration
	// A second handshake initiation within this time means the first went unanswered (WireGuard retries after 5 s).
	InitRetryWindow time.Duration
	// How long a path that failed stays unused, doubling each time it fails again soon after coming back.
	HoldMin, HoldMax, StableFor time.Duration
	// On the relay, the host is asked for a fresh offer after RetryMin, then at doubling intervals up to
	// RetryMax, and only while WireGuard has something to send.
	RetryMin, RetryMax time.Duration
	// The host is asked for an offer no more often than this, whatever the reason.
	HelloEvery time.Duration
	// When probes go out after an offer. Both ends repeat for a few seconds because either side's first
	// packets may arrive before the other side's NAT has an opening for them.
	Round []time.Duration
	// How long after a probe its answer is still accepted.
	PongWindow time.Duration
	// How long after an offer the host's probes for it are accepted. Longer than a round.
	OfferWindow time.Duration
	// How often the device checks whether its own address changed.
	LocalEvery time.Duration
	// With no direct path, a handshake initiation unanswered for LookAfter, or a request for an offer
	// unanswered for LookAfterHello, means the relay path is not working: the host is then asked for on the
	// local network. The second is longer because the host may hold an offer back for a couple of seconds.
	LookAfter, LookAfterHello time.Duration
	// When the questions of one such attempt go out, and how long until the next attempt may start: LookMin,
	// doubling up to LookMax, from the start again when the network changes.
	LookRound        []time.Duration
	LookMin, LookMax time.Duration
	// How far the asker's clock may be from the host's. A recorded question is worth nothing after this.
	LookSkew time.Duration
	// A handshake initiation WireGuard sent less than this long ago is sent again over a path that has just
	// proven itself, so that connecting does not wait for WireGuard's own retry.
	InitFresh time.Duration
}

var T = Timing{
	ProbeEvery:      time.Second,
	FreshFor:        5 * time.Second,
	SuspectAfter:    500 * time.Millisecond,
	DeadAfter:       3 * time.Second,
	InitRetryWindow: 8 * time.Second,
	HoldMin:         10 * time.Second,
	HoldMax:         5 * time.Minute,
	StableFor:       2 * time.Minute,
	RetryMin:        15 * time.Second,
	RetryMax:        5 * time.Minute,
	HelloEvery:      2 * time.Second,
	Round:           []time.Duration{0, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 3500 * time.Millisecond, 5 * time.Second},
	PongWindow:      5 * time.Second,
	OfferWindow:     15 * time.Second,
	LocalEvery:      5 * time.Second,
	LookAfter:       time.Second,
	LookAfterHello:  4 * time.Second,
	LookRound:       []time.Duration{0, 300 * time.Millisecond, time.Second},
	LookMin:         5 * time.Second,
	LookMax:         10 * time.Minute,
	LookSkew:        5 * time.Minute,
	InitFresh:       4 * time.Second,
}

const forever = time.Duration(1<<63 - 1)

// since counts time a sleeping machine spent asleep. Go's monotonic clock stands still during sleep on macOS
// and on Android without the app's runtime patch; the wall clock does not, but it can be set back.
func since(t time.Time) time.Duration {
	if t.IsZero() {
		return forever
	}
	now := time.Now()
	return max(now.Sub(t), now.Round(0).Sub(t.Round(0)))
}

// bucket is a token bucket: rate per second, with a burst of the same size.
type bucket struct {
	rate   float64
	tokens float64
	last   time.Time
}

func (b *bucket) take() bool {
	now := time.Now()
	if b.last.IsZero() {
		b.tokens = b.rate
	} else {
		b.tokens = min(b.rate, b.tokens+b.rate*now.Sub(b.last).Seconds())
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type DeviceConfig struct {
	// The peer's configured endpoint. Everything goes there until a direct path has proven itself.
	Relay netip.AddrPort
	// The peer's address inside the tunnel.
	HostIP netip.Addr
	// Open returns the socket WireGuard uses; nil means a UDP socket of this machine.
	Open func(port uint16) (net.PacketConn, error)
	// Local returns this machine's address on the network it is using; nil asks the routing table.
	Local func() netip.Addr
	// Nets returns the local networks this machine is attached to; nil reads the interfaces.
	Nets func() []Net
	// OpenLAN, if set, opens a second socket, which carries everything sent to a network that Nets marks
	// Split. The platform is expected to tie that socket to that network. Port 0 means any.
	//
	// Both are called again, with the port the socket had, for a socket that failed to read: a platform that
	// exempts its sockets from a VPN or ties them to a network must do that inside these functions too.
	OpenLAN func(port uint16) (net.PacketConn, error)
	// LookupKey seals the questions by which the host is found on a local network when the relay does not
	// answer. Without it there are none, and every connection starts on the relay.
	LookupKey []byte
	// LookupPort is the host's port for those questions; 0 means the default.
	LookupPort uint16
	// Lookup lists further addresses to ask at, for a host that a broadcast does not reach.
	Lookup []netip.AddrPort
	Logf   func(format string, args ...any)
}

// FromUAPI finds, in WireGuard's configuration text, the first peer this package can serve: one with an IPv4
// endpoint and a single IPv4 address routed to it.
func FromUAPI(settings string) (cfg DeviceConfig, ok bool) {
	var relay netip.AddrPort
	var host netip.Addr
	var private, public, preshared []byte
	done := func() bool { return relay.IsValid() && host.IsValid() }
	result := func() DeviceConfig {
		c := DeviceConfig{Relay: relay, HostIP: host}
		// A configuration whose keys cannot be read still gets the transport, without lookups.
		c.LookupKey, _ = LookupKey(private, public, preshared, true)
		return c
	}
	for _, line := range strings.Split(settings, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "private_key":
			private, _ = hex.DecodeString(v)
		case "preshared_key":
			preshared, _ = hex.DecodeString(v)
		case "public_key":
			if done() {
				return result(), true
			}
			relay, host, preshared = netip.AddrPort{}, netip.Addr{}, nil
			public, _ = hex.DecodeString(v)
		case "endpoint":
			if ap, err := netip.ParseAddrPort(v); err == nil && ap.Addr().Unmap().Is4() {
				relay = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			}
		case "allowed_ip":
			if p, err := netip.ParsePrefix(v); err == nil && p.Addr().Is4() && p.Bits() == 32 && !host.IsValid() {
				host = p.Addr()
			}
		}
	}
	return result(), done()
}

// The bridges of containers and virtual machines: networks on which the host is not going to be.
var virtual = []string{"docker", "br-", "virbr", "veth", "vmnet", "bridge", "vnet", "lxc", "cni", "podman"}

// InterfaceNets lists the local networks of this machine's interfaces. Point-to-point interfaces are VPNs.
func InterfaceNets() []Net {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []Net
next:
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		for _, prefix := range virtual {
			if strings.HasPrefix(ifc.Name, prefix) {
				continue next
			}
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
			ip, ok := netip.AddrFromSlice(ipn.IP.To4())
			if ones, bits := ipn.Mask.Size(); ok && bits == 32 {
				out = append(out, Net{Prefix: netip.PrefixFrom(ip, ones)})
			}
		}
	}
	return out
}

type pendingPing struct {
	addr netip.AddrPort
	sent time.Time
	full bool
}

type hold struct {
	at   time.Time
	wait time.Duration
}

// ask is a question sent to find the host on the local network.
type ask struct {
	sent time.Time
	to   []netip.AddrPort
	nets []netip.Prefix
}

// Device is the device's half: a conn.Bind that sends WireGuard's packets to the relay until a direct path to
// the host has answered a full-size sealed probe, and goes back to the relay when that path stops answering.
type Device struct {
	cfg      DeviceConfig
	bind     *deviceBind
	tap      atomic.Pointer[tap]
	loopback bool

	mu      sync.Mutex
	self    netip.Addr
	key     []byte
	aead    cipher.AEAD
	tag     [TagSize]byte
	seq     uint32
	offered time.Time
	cands   []netip.AddrPort
	prflx   []netip.AddrPort
	known   map[netip.AddrPort]bool
	pending map[[txidSize]byte]pendingPing
	holds   map[netip.AddrPort]*hold

	direct netip.AddrPort
	// Set when this machine's network changes under a direct path, until the path answers from the new one.
	moved           bool
	up              time.Time
	lastPong        time.Time
	lastPing        time.Time
	firstUnanswered time.Time
	unanswered      int
	chasing         uint64
	lastInit        time.Time

	round      uint64
	retryFrom  time.Time
	retryWait  time.Duration
	lastHello  time.Time
	lastLocal  time.Time
	placed     bool
	local      netip.Addr
	nets       []Net
	pongs      bucket
	promotions int

	// WireGuard's latest handshake initiation, and whether its answer is still awaited.
	initPkt  []byte
	initAt   time.Time
	awaiting bool
	awaitGen uint64

	look      cipher.AEAD
	asks      map[[txidSize]byte]ask
	lastAsk   int64
	lookFrom  time.Time
	lookWait  time.Duration
	lookRound uint64
	lookups   int
}

func NewDevice(cfg DeviceConfig) *Device {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Open == nil {
		cfg.Open = func(port uint16) (net.PacketConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
		}
	}
	if cfg.Local == nil {
		relay := cfg.Relay
		cfg.Local = func() netip.Addr { return routeSource(relay) }
	}
	if cfg.Nets == nil {
		cfg.Nets = InterfaceNets
	}
	if cfg.LookupPort == 0 {
		cfg.LookupPort = LookupPort
	}
	d := &Device{cfg: cfg, loopback: cfg.Relay.Addr().IsLoopback(),
		known: map[netip.AddrPort]bool{}, pending: map[[txidSize]byte]pendingPing{}, holds: map[netip.AddrPort]*hold{},
		asks: map[[txidSize]byte]ask{}, pongs: bucket{rate: 50}}
	d.look, _ = newAEAD(cfg.LookupKey)
	d.bind = &deviceBind{d: d}
	return d
}

// NetworkChanged makes the device look at its networks again now, without waiting for WireGuard to send.
func (d *Device) NetworkChanged() {
	d.mu.Lock()
	d.lastLocal = time.Time{}
	d.housekeepLocked()
	d.mu.Unlock()
}

// Lookups counts the questions sent to find the host on a local network.
func (d *Device) Lookups() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lookups
}

// LANSocketFd is the descriptor of the second socket, for the platform to exempt from a VPN.
func (d *Device) LANSocketFd() (int, error) {
	d.bind.mu.RLock()
	c := d.bind.lan
	d.bind.mu.RUnlock()
	return socketFd(c)
}

// WithLANSocket calls f with the descriptor of the second socket, which stays open for as long as f runs.
func (d *Device) WithLANSocket(f func(fd int)) error {
	d.bind.mu.RLock()
	c := d.bind.lan
	d.bind.mu.RUnlock()
	uc, ok := c.(*net.UDPConn)
	if !ok {
		return net.ErrClosed
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	return raw.Control(func(fd uintptr) { f(int(fd)) })
}

// routeSource asks the routing table which address a datagram to dst would leave from; nothing is sent.
func routeSource(dst netip.AddrPort) netip.Addr {
	c, err := net.Dial("udp4", dst.String())
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return addrPort(c.LocalAddr()).Addr()
}

func (d *Device) Bind() conn.Bind { return d.bind }

// WrapTUN must be given the interface WireGuard is about to use; signalling travels through what it returns.
func (d *Device) WrapTUN(dev tun.Device) tun.Device {
	t := newTap(dev, d.cfg.HostIP, d.handleSignal, d.sawSource)
	d.tap.Store(t)
	return t
}

// Path reports where WireGuard's packets go now: "relay", or "direct" with the kind of network.
func (d *Device) Path() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pathLocked()
}

func (d *Device) pathLocked() string {
	if !d.direct.IsValid() {
		return "relay"
	}
	return "direct, " + class(d.direct)
}

// Promotions counts how often a direct path has been taken into use.
func (d *Device) Promotions() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.promotions
}

func (d *Device) sawSource(a netip.Addr) {
	if !a.IsValid() || a == d.cfg.HostIP {
		return
	}
	d.mu.Lock()
	if !d.self.IsValid() {
		d.self = a
	}
	d.mu.Unlock()
}

func (d *Device) acceptable(ap netip.AddrPort) bool {
	if ap == d.cfg.Relay || ap.Addr() == d.cfg.HostIP {
		return false
	}
	return usable(ap) || (d.loopback && ap.Addr().IsLoopback() && ap.Port() != 0)
}

// inbound is told of every WireGuard datagram that arrives and reports whether it came from the host.
func (d *Device) inbound(pkt []byte, from netip.AddrPort) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if from != d.cfg.Relay && from != d.direct && !d.known[from] {
		return false
	}
	// A handshake response, or a cookie reply, that names the initiation WireGuard is waiting on: the path
	// it was sent over works. Nothing but the search of the local network depends on this, so it need not
	// be authentic.
	if d.awaiting && len(d.initPkt) >= 8 && len(pkt) >= 12 &&
		(pkt[0] == 2 && bytes.Equal(pkt[8:12], d.initPkt[4:8]) || pkt[0] == 3 && bytes.Equal(pkt[4:8], d.initPkt[4:8])) {
		d.awaiting = false
	}
	return true
}

// send decides, per WireGuard packet, between the direct path, the relay, and both.
func (d *Device) send(bufs [][]byte) {
	for _, buf := range bufs {
		direct, relay := d.route(buf)
		if direct.IsValid() {
			d.bind.write(direct, buf)
		}
		if relay {
			d.bind.write(d.cfg.Relay, buf)
		}
	}
}

func (d *Device) route(buf []byte) (direct netip.AddrPort, relay bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.housekeepLocked()
	if len(buf) >= 8 && buf[0] == 1 {
		d.initPkt, d.initAt, d.awaiting = append(d.initPkt[:0], buf...), time.Now(), true
		d.awaitGen++
		if gen := d.awaitGen; !d.direct.IsValid() && d.look != nil {
			time.AfterFunc(T.LookAfter, func() {
				d.mu.Lock()
				defer d.mu.Unlock()
				if d.awaiting && d.awaitGen == gen {
					d.lookLocked()
				}
			})
		}
	}
	if !d.direct.IsValid() {
		return direct, true
	}
	handshake := len(buf) > 0 && buf[0] >= 1 && buf[0] <= 3
	if len(buf) > 0 && buf[0] == 1 {
		retry := since(d.lastInit) < T.InitRetryWindow
		d.lastInit = time.Now()
		if retry {
			// Probes are answered and WireGuard is not: whatever the reason, this path does not carry the tunnel.
			d.demoteLocked("a WireGuard handshake went unanswered")
			return direct, true
		}
	}
	if d.unanswered >= 3 && since(d.firstUnanswered) >= T.DeadAfter {
		d.demoteLocked("it stopped answering")
		return direct, true
	}
	aged := since(d.lastPong) >= T.FreshFor
	suspect := d.unanswered > 0 && since(d.firstUnanswered) >= T.SuspectAfter
	every := T.ProbeEvery
	if aged || suspect {
		every = T.SuspectAfter
	}
	if since(d.lastPing) >= every {
		d.pingLocked(d.direct, false)
	}
	switch {
	case d.moved:
		// The address of the path may belong to someone else on the network this machine has just joined.
		// Until it answers a probe from here it gets probes and nothing of WireGuard's.
		return direct, true
	case handshake:
		// Handshakes always travel both ways round, so a direct path that died a moment ago cannot delay one.
		return d.direct, true
	case suspect:
		// The relay alone, so that the host answers through the relay too: a path that is dead in the
		// host's direction only would otherwise keep swallowing its answers until the path is given up.
		return direct, true
	}
	return d.direct, aged
}

// placeLocked reads this machine's address and local networks and reports whether they changed.
func (d *Device) placeLocked() (moved bool) {
	d.lastLocal = time.Now()
	local := d.cfg.Local()
	var nets []Net
	var split []netip.Prefix
	all := d.cfg.Nets()
	// The network this machine reaches everything else over comes first, so that the limit below never
	// leaves it out in favour of a virtual one.
	slices.SortStableFunc(all, func(a, b Net) int {
		switch ina, inb := a.Prefix.Masked().Contains(local), b.Prefix.Masked().Contains(local); {
		case ina && !inb:
			return -1
		case inb && !ina:
			return 1
		}
		return 0
	})
	for _, n := range all {
		// A rehearsal on loopback keeps off the networks this machine really is on.
		if d.loopback || len(nets) == 4 || !localNet(n.Prefix) {
			continue
		}
		nets = append(nets, n)
		if n.Split {
			split = append(split, n.Prefix.Masked())
		}
	}
	moved = d.placed && (local != d.local || !slices.Equal(nets, d.nets))
	d.local, d.nets, d.placed = local, nets, true
	d.bind.split.Store(&split)
	return moved
}

func (d *Device) housekeepLocked() {
	if since(d.lastLocal) >= T.LocalEvery && d.placeLocked() {
		d.lastPong = time.Time{}
		d.prflx = nil
		if d.moved = d.direct.IsValid(); d.moved {
			d.pingLocked(d.direct, false)
		}
		// Another network is another chance: both searches start from their shortest interval again.
		d.lookFrom, d.lookWait = time.Time{}, 0
		if !d.direct.IsValid() {
			d.retryFrom, d.retryWait = time.Now(), T.RetryMin
		}
		d.helloLocked()
	}
	if !d.direct.IsValid() && d.aead != nil && since(d.retryFrom) >= d.retryWait {
		d.retryFrom, d.retryWait = time.Now(), min(2*d.retryWait, T.RetryMax)
		d.helloLocked()
	}
}

func (d *Device) pingLocked(to netip.AddrPort, full bool) {
	if d.aead == nil {
		return
	}
	now := time.Now()
	if len(d.pending) >= 64 {
		for id, p := range d.pending {
			if since(p.sent) > T.PongWindow {
				delete(d.pending, id)
			}
		}
		if len(d.pending) >= 64 {
			return
		}
	}
	id := newTxid()
	d.pending[id] = pendingPing{to, now, full}
	if to == d.direct {
		if d.unanswered == 0 {
			d.firstUnanswered = now
			d.chasing++
			go d.chase(to, d.chasing)
		}
		d.unanswered++
		d.lastPing = now
	}
	size := 0
	if full {
		size = FullProbe
	}
	d.bind.write(to, sealProbe(d.aead, d.tag, probe{kind: pingFromDevice, txid: id}, size))
}

// chase follows up a probe of the path in use until it is answered or the path is given up. WireGuard only
// sends when it has something to send, and a stalled conversation sends less and less, so the verdict on a
// path that has gone quiet cannot wait for the next packet.
func (d *Device) chase(path netip.AddrPort, id uint64) {
	for {
		time.Sleep(T.SuspectAfter)
		d.mu.Lock()
		if d.direct != path || d.chasing != id || d.unanswered == 0 {
			d.mu.Unlock()
			return
		}
		if d.unanswered >= 3 && since(d.firstUnanswered) >= T.DeadAfter {
			d.demoteLocked("it stopped answering")
			d.mu.Unlock()
			return
		}
		d.pingLocked(path, false)
		d.mu.Unlock()
	}
}

func (d *Device) handleProbe(pkt []byte, from netip.AddrPort) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.aead == nil || probeTag(pkt) != d.tag {
		return
	}
	p, ok := openProbe(d.aead, pkt)
	if !ok {
		return
	}
	switch p.kind {
	case pingFromHost:
		// Only while the offer it belongs to is fresh. A probe of the host's that someone recorded could
		// otherwise be sent to this device at any later time, from an address of theirs, to have the device
		// consider that address as the host's.
		if p.seq != d.seq || since(d.offered) > T.OfferWindow || !d.pongs.take() {
			return
		}
		d.bind.write(from, sealProbe(d.aead, d.tag, probe{kind: pongFromDevice, txid: p.txid}, len(pkt)))
		// The host's address as this device sees it. Behind a NAT that maps per destination it is the only
		// address of the host that works, and no one could have told us beforehand.
		if from != d.direct && !contains(d.cands, from) && !contains(d.prflx, from) && d.acceptable(from) {
			if len(d.prflx) == 4 {
				d.prflx = d.prflx[1:]
			}
			d.prflx = append(d.prflx, from)
			d.pingLocked(from, false)
		}
	case pongFromHost:
		pp, ok := d.pending[p.txid]
		if !ok || pp.addr != from || since(pp.sent) > T.PongWindow {
			return
		}
		delete(d.pending, p.txid)
		if len(d.known) < 32 {
			d.known[from] = true
		}
		switch {
		case from == d.direct:
			d.lastPong = time.Now()
			d.unanswered = 0
			d.moved = false
		case pp.full:
			d.promoteLocked(from)
		default:
			d.pingLocked(from, true)
		}
	}
}

func (d *Device) promoteLocked(addr netip.AddrPort) {
	if h := d.holds[addr]; h != nil && since(h.at) < h.wait {
		round := d.round
		time.AfterFunc(h.wait-since(h.at)+100*time.Millisecond, func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.round == round && !d.direct.IsValid() {
				d.startRoundLocked()
			}
		})
		return
	}
	// A working path is kept unless the new one is on the local network and the current one is not.
	if d.direct.IsValid() && !(lan(addr.Addr()) && !lan(d.direct.Addr())) {
		return
	}
	now := time.Now()
	d.direct, d.up, d.lastPong, d.lastPing, d.unanswered, d.moved = addr, now, now, now, 0, false
	d.promotions++
	d.lookFrom, d.lookWait = time.Time{}, 0
	d.cfg.Logf("p2p: direct path up over the %s", class(addr))
	if d.awaiting && since(d.initAt) < T.InitFresh {
		d.bind.write(addr, d.initPkt)
	}
}

func (d *Device) demoteLocked(why string) {
	addr := d.direct
	d.direct = netip.AddrPort{}
	d.unanswered = 0
	d.moved = false
	h := d.holds[addr]
	switch {
	case h == nil:
		if len(d.holds) >= 32 {
			d.holds = map[netip.AddrPort]*hold{}
		}
		h = &hold{wait: T.HoldMin}
		d.holds[addr] = h
	case since(d.up) >= T.StableFor:
		h.wait = T.HoldMin
	default:
		h.wait = min(2*h.wait, T.HoldMax)
	}
	h.at = time.Now()
	d.retryFrom, d.retryWait = h.at, h.wait+500*time.Millisecond
	d.cfg.Logf("p2p: direct path down (%s); using the relay", why)
	d.helloLocked()
}

func (d *Device) localCandsLocked() []string {
	d.bind.mu.RLock()
	port, lanPort := d.bind.port, d.bind.lanPort
	d.bind.mu.RUnlock()
	var out []string
	add := func(a netip.Addr, port uint16) {
		if s := netip.AddrPortFrom(a, port).String(); a.IsValid() && port != 0 && len(out) < 4 && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(d.local, port)
	for _, n := range d.nets {
		if n.Split && lanPort != 0 {
			add(n.Prefix.Addr(), lanPort)
		} else {
			add(n.Prefix.Addr(), port)
		}
	}
	return out
}

func (d *Device) onLinkLocked(a netip.Addr) bool {
	for _, n := range d.nets {
		if n.Prefix.Masked().Contains(a) {
			return true
		}
	}
	return false
}

// helloLocked asks the host for a fresh offer and tells it where this device can be reached.
func (d *Device) helloLocked() {
	t := d.tap.Load()
	if t == nil || !d.self.IsValid() || since(d.lastHello) < T.HelloEvery {
		return
	}
	d.lastHello = time.Now()
	t.send(d.self, message{T: msgHello, Cands: d.localCandsLocked(), Path: d.pathLocked()}.encode())
	if at := d.lastHello; !d.direct.IsValid() && d.look != nil {
		time.AfterFunc(T.LookAfterHello, func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if !d.offered.After(at) {
				d.lookLocked()
			}
		})
	}
}

// lookLocked starts asking for the host on the local network. It is called when the host has just failed to
// answer, through the relay, something it always answers. That is the relay out of reach, and it is also
// the host asleep or off while the relay is fine, which the device cannot tell apart: hence the growing
// interval between attempts.
func (d *Device) lookLocked() {
	// This runs on a timer, up to seconds after the networks were last read.
	d.housekeepLocked()
	if to, _ := d.lookTargetsLocked(); d.look == nil || d.direct.IsValid() || since(d.lookFrom) < d.lookWait || len(to) == 0 {
		return
	}
	d.lookFrom, d.lookWait = time.Now(), min(max(2*d.lookWait, T.LookMin), T.LookMax)
	d.lookRound++
	round, start := d.lookRound, d.lookFrom
	go func() {
		var at time.Duration
		for _, next := range T.LookRound {
			time.Sleep(next - at)
			at = next
			d.mu.Lock()
			if d.lookRound != round || d.direct.IsValid() || d.offered.After(start) {
				d.mu.Unlock()
				return
			}
			d.askLocked()
			d.mu.Unlock()
		}
	}()
}

// lookTargetsLocked is where a question goes: the broadcast address of each local network, the addresses the
// host last offered that lie on one of them, and those given in the configuration. An address remembered
// from another network is only ever asked when this network has the same numbers, where the broadcast
// reaches whoever holds it anyway.
func (d *Device) lookTargetsLocked() (to []netip.AddrPort, nets []netip.Prefix) {
	add := func(ap netip.AddrPort) {
		if len(to) < 8 && !contains(to, ap) {
			to = append(to, ap)
		}
	}
	for _, n := range d.nets {
		nets = append(nets, n.Prefix.Masked())
		add(netip.AddrPortFrom(broadcastOf(n.Prefix), d.cfg.LookupPort))
	}
	for _, list := range [][]netip.AddrPort{d.cands, d.prflx} {
		for _, ap := range list {
			if d.onLinkLocked(ap.Addr()) {
				add(ap)
			}
		}
	}
	for _, ap := range d.cfg.Lookup {
		if d.acceptable(ap) {
			add(ap)
		}
	}
	return to, nets
}

// askLocked sends one question to every target. It is the same datagram each time, so a host that hears
// it twice answers once.
func (d *Device) askLocked() {
	to, nets := d.lookTargetsLocked()
	if len(to) == 0 {
		return
	}
	for id, a := range d.asks {
		if since(a.sent) > T.PongWindow {
			delete(d.asks, id)
		}
	}
	if len(d.asks) >= 16 {
		return
	}
	// The host takes a question only if its time is later than that of the last one it took. A clock that
	// was set back far must not leave this device asking with times the host refuses.
	now := time.Now().UnixMilli()
	if d.lastAsk-now > T.LookSkew.Milliseconds() {
		d.lastAsk = 0
	}
	d.lastAsk = max(now, d.lastAsk+1)
	id := newTxid()
	d.asks[id] = ask{sent: time.Now(), to: to, nets: nets}
	sealed := map[netip.AddrPort][]byte{}
	for _, ap := range to {
		self := d.sourceLocked(ap.Addr())
		if !self.IsValid() || !self.Addr().Is4() {
			continue
		}
		if sealed[self] == nil {
			sealed[self] = sealLookup(d.look, lookup{kind: lookAsk, txid: id, body: askBody(d.lastAsk, self)})
		}
		d.bind.write(ap, sealed[self])
		d.lookups++
	}
}

// sourceLocked is the address and port a datagram to dst leaves this machine from.
func (d *Device) sourceLocked(dst netip.Addr) netip.AddrPort {
	d.bind.mu.RLock()
	port, lanPort := d.bind.port, d.bind.lanPort
	d.bind.mu.RUnlock()
	for _, n := range d.nets {
		if n.Prefix.Masked().Contains(dst) {
			if n.Split && lanPort != 0 {
				return netip.AddrPortFrom(n.Prefix.Addr(), lanPort)
			}
			return netip.AddrPortFrom(n.Prefix.Addr(), port)
		}
	}
	if dst.IsLoopback() {
		return netip.AddrPortFrom(dst, port)
	}
	return netip.AddrPortFrom(d.local, port)
}

// handleLookup takes the host's answer to a question: an offer, as the host otherwise sends inside the
// tunnel. Like that one it proves no path; the probes that follow it do.
func (d *Device) handleLookup(pkt []byte, from netip.AddrPort) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// With no question out there is nothing to answer, and no reason to spend a decryption on what arrives.
	if d.look == nil || len(d.asks) == 0 {
		return
	}
	l, ok := openLookup(d.look, pkt)
	if !ok || l.kind != lookFound {
		return
	}
	a, ok := d.asks[l.txid]
	if !ok || since(a.sent) > T.PongWindow || !d.acceptable(from) {
		return
	}
	// Only from where the question went: an address that was asked, or one on a network it was broadcast
	// on. The host in turn answers a question only at the address the question names as its own.
	near := contains(a.to, from)
	for _, n := range a.nets {
		near = near || n.Contains(from.Addr())
	}
	m, ok := decodeMessage(l.body)
	if !near || !ok || m.T != msgOffer {
		return
	}
	delete(d.asks, l.txid)
	if !d.takeOfferLocked(m) {
		return
	}
	if !contains(d.cands, from) && !contains(d.prflx, from) {
		if len(d.prflx) == 4 {
			d.prflx = d.prflx[1:]
		}
		d.prflx = append(d.prflx, from)
	}
	d.startRoundLocked()
}

// handleSignal is given every datagram the host sent to SigPort inside the tunnel.
func (d *Device) handleSignal(payload []byte, to netip.Addr) {
	m, ok := decodeMessage(payload)
	if !ok || m.T != msgOffer {
		return
	}
	t := d.tap.Load()
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.takeOfferLocked(m) {
		return
	}
	d.self = to
	if t != nil {
		t.send(d.self, message{T: msgAnswer, Seq: m.Seq, Cands: d.localCandsLocked(), Path: d.pathLocked()}.encode())
	}
	d.startRoundLocked()
}

// takeOfferLocked adopts an offer: the key and tag for probes, and the host's addresses.
func (d *Device) takeOfferLocked(m message) bool {
	aead, err := newAEAD(m.Key)
	if err != nil || len(m.Tag) != TagSize {
		return false
	}
	if !d.placed {
		d.placeLocked()
	}
	if !bytes.Equal(m.Key, d.key) {
		// The host started again. Probes under the old key go unanswered, so the path it proved is suspect now.
		d.key, d.aead = append([]byte(nil), m.Key...), aead
		d.pending = map[[txidSize]byte]pendingPing{}
		d.lastPong = time.Time{}
	}
	copy(d.tag[:], m.Tag)
	d.seq, d.offered = m.Seq, time.Now()
	before := slices.Clone(d.cands)
	d.cands = d.cands[:0]
	for _, ap := range parseCands(m.Cands) {
		if d.acceptable(ap) {
			d.cands = append(d.cands, ap)
		}
	}
	if d.loopback {
		for _, s := range m.Cands {
			if ap, err := netip.ParseAddrPort(s); err == nil && d.acceptable(ap) && !contains(d.cands, ap) {
				d.cands = append(d.cands, ap)
			}
		}
	}
	if d.direct.IsValid() && !contains(d.cands, d.direct) && !contains(d.prflx, d.direct) {
		d.lastPong = time.Time{}
	}
	// The host is on another network than it was: what failed before may work now, so asking again starts
	// from the shortest interval. Its public address and port are left out of the comparison, because a NAT
	// may change those at any time and each change would otherwise keep the interval short for good.
	if !d.direct.IsValid() && len(before) > 0 && !slices.Equal(localAddrs(before), localAddrs(d.cands)) {
		d.retryWait = 0
	}
	return true
}

func localAddrs(list []netip.AddrPort) (out []netip.Addr) {
	for _, ap := range list {
		if lan(ap.Addr()) && !slices.Contains(out, ap.Addr()) {
			out = append(out, ap.Addr())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

func (d *Device) targetsLocked() []netip.AddrPort {
	if d.direct.IsValid() && lan(d.direct.Addr()) {
		return nil
	}
	var out []netip.AddrPort
	for _, list := range [][]netip.AddrPort{d.cands, d.prflx} {
		for _, ap := range list {
			switch {
			case ap == d.direct:
			case d.direct.IsValid() && !lan(ap.Addr()):
			// A private address means something only on a network that uses private addresses itself; on
			// mobile data it would only tell the carrier which address the host has at home.
			case ap.Addr().IsPrivate() && !d.onLinkLocked(ap.Addr()) && d.local.IsValid() && !d.local.IsPrivate() && !d.local.IsLoopback():
			default:
				out = append(out, ap)
			}
		}
	}
	return out
}

func (d *Device) startRoundLocked() {
	d.round++
	round := d.round
	if !d.direct.IsValid() && d.retryWait < T.RetryMin {
		d.retryFrom, d.retryWait = time.Now(), T.RetryMin
	}
	go func() {
		var at time.Duration
		for _, next := range T.Round {
			time.Sleep(next - at)
			at = next
			d.mu.Lock()
			if d.round != round {
				d.mu.Unlock()
				return
			}
			for _, ap := range d.targetsLocked() {
				d.pingLocked(ap, false)
			}
			d.mu.Unlock()
		}
	}()
}

// Endpoint is a peer address as WireGuard holds it.
type Endpoint struct{ dst netip.AddrPort }

func (Endpoint) ClearSrc()             {}
func (Endpoint) SrcToString() string   { return "" }
func (Endpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e Endpoint) DstToString() string { return e.dst.String() }
func (e Endpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e Endpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}

func addrPort(a net.Addr) netip.AddrPort {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

type deviceBind struct {
	d       *Device
	mu      sync.RWMutex
	conn    net.PacketConn
	port    uint16
	lan     net.PacketConn
	lanPort uint16
	// The networks reached through the second socket.
	split atomic.Pointer[[]netip.Prefix]
}

func (b *deviceBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := b.d.cfg.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.conn, b.port = c, addrPort(c.LocalAddr()).Port()
	fns := []conn.ReceiveFunc{b.receive(false, c)}
	if b.d.cfg.OpenLAN != nil {
		// Without the second socket everything goes through the first, as before there was one.
		if lan, err := b.d.cfg.OpenLAN(0); err == nil {
			b.lan, b.lanPort = lan, addrPort(lan.LocalAddr()).Port()
			fns = append(fns, b.receive(true, lan))
		}
	}
	return fns, b.port, nil
}

func (b *deviceBind) receive(lan bool, c net.PacketConn) conn.ReceiveFunc {
	var pause time.Duration
	return func(pkts [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, addr, err := c.ReadFrom(pkts[0])
			if err != nil {
				b.mu.RLock()
				cur := b.conn
				if lan {
					cur = b.lan
				}
				b.mu.RUnlock()
				if cur == nil {
					return 0, net.ErrClosed
				}
				if cur == c {
					// wireguard-go stops reading for good after a read error that is not temporary, or after ten
					// errors in a row of any kind, so none is passed on while the bind is open.
					if pause == 0 {
						which := "first"
						if lan {
							which = "second"
						}
						b.d.cfg.Logf("p2p: %s socket: %v; opening it again", which, err)
					}
					time.Sleep(pause)
					pause = min(max(2*pause, 100*time.Millisecond), time.Second)
					if cur = b.reopen(lan, c); cur == nil {
						return 0, net.ErrClosed
					}
				}
				c = cur
				continue
			}
			pause = 0
			from := addrPort(addr)
			if IsProbe(pkts[0][:n]) {
				b.d.handleProbe(pkts[0][:n], from)
				continue
			}
			if IsLookup(pkts[0][:n]) {
				b.d.handleLookup(pkts[0][:n], from)
				continue
			}
			// WireGuard keeps one endpoint for the host whatever path its packets arrive on; which path to
			// send on is decided here, not by WireGuard's roaming.
			if b.d.inbound(pkts[0][:n], from) {
				from = b.d.cfg.Relay
			}
			sizes[0], eps[0] = n, Endpoint{from}
			return 1, nil
		}
	}
}

// reopen closes old and opens it again on the same port. If that fails, old stays in place, closed, so that
// its reader comes back here to try again. It returns nil once the bind is closed.
func (b *deviceBind) reopen(lan bool, old net.PacketConn) net.PacketConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	slot, port, open := &b.conn, b.port, b.d.cfg.Open
	if lan {
		slot, port, open = &b.lan, b.lanPort, b.d.cfg.OpenLAN
	}
	if *slot != old {
		return *slot
	}
	old.SetReadDeadline(time.Unix(1, 0))
	old.Close()
	c, err := open(port)
	if err != nil {
		return old
	}
	*slot = c
	return c
}

func (b *deviceBind) Close() error {
	b.mu.Lock()
	c, lan := b.conn, b.lan
	b.conn, b.lan, b.lanPort = nil, nil, 0
	b.mu.Unlock()
	if lan != nil {
		lan.SetReadDeadline(time.Unix(1, 0))
		lan.Close()
	}
	if c == nil {
		return nil
	}
	c.SetReadDeadline(time.Unix(1, 0))
	return c.Close()
}

func (b *deviceBind) SetMark(uint32) error { return nil }
func (b *deviceBind) BatchSize() int       { return 1 }

func (b *deviceBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return Endpoint{netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

// Send reports no write errors: a datagram that could not be sent is a lost datagram, which WireGuard's
// timers handle, and wireguard-go would log every one of them while the device is offline.
func (b *deviceBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(Endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	if e.dst == b.d.cfg.Relay {
		b.d.send(bufs)
		return nil
	}
	for _, buf := range bufs {
		b.write(e.dst, buf)
	}
	return nil
}

func (b *deviceBind) write(dst netip.AddrPort, pkt []byte) {
	b.mu.RLock()
	c := b.conn
	if split := b.split.Load(); b.lan != nil && split != nil {
		for _, n := range *split {
			if n.Contains(dst.Addr()) {
				c = b.lan
			}
		}
	}
	b.mu.RUnlock()
	if c != nil {
		c.WriteTo(pkt, net.UDPAddrFromAddrPort(dst))
	}
}

// PeekLookAtSocketFd4 is what the Android app uses to exempt WireGuard's socket from its own VPN.
func (b *deviceBind) PeekLookAtSocketFd4() (fd int, err error) {
	b.mu.RLock()
	c := b.conn
	b.mu.RUnlock()
	return socketFd(c)
}

func socketFd(c net.PacketConn) (fd int, err error) {
	uc, ok := c.(*net.UDPConn)
	if !ok {
		return -1, net.ErrClosed
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	if cerr := raw.Control(func(f uintptr) { fd = int(f) }); cerr != nil {
		return -1, cerr
	}
	return fd, nil
}

func (b *deviceBind) PeekLookAtSocketFd6() (int, error) { return -1, net.ErrClosed }
