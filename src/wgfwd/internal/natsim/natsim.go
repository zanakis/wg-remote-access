// Package natsim is a small internet for tests: hosts with UDP sockets, behind address translators that map
// and filter the way real ones do, so that what a pair of NATs lets through is decided here and not by the
// machine the tests run on.
package natsim

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

type Mapping int

const (
	// One public port per inside socket, whatever the destination ("easy").
	EndpointIndependent Mapping = iota
	// A public port per inside socket and destination ("symmetric", "hard").
	PerDestination
)

type Filtering int

const (
	// Anyone may send to a mapped port (full cone).
	Open Filtering = iota
	// Only addresses the inside socket has sent to (restricted cone).
	AddressRestricted
	// Only address:port pairs the inside socket has sent to (port-restricted cone).
	PortRestricted
)

type packet struct {
	src, dst netip.AddrPort
	data     []byte
}

type node interface {
	fromInternet(p packet)
}

// Net is the public internet.
type Net struct {
	mu    sync.Mutex
	nodes map[netip.Addr]node
	drop  func(src, dst netip.AddrPort, size int) bool
}

func New() *Net { return &Net{nodes: map[netip.Addr]node{}} }

// Drop installs a rule consulted for every datagram crossing the public internet or a local network, with
// the addresses it carries at that point. Returning true loses the datagram. Nil removes the rule.
func (n *Net) Drop(rule func(src, dst netip.AddrPort, size int) bool) {
	n.mu.Lock()
	n.drop = rule
	n.mu.Unlock()
}

func (n *Net) dropped(p packet) bool {
	n.mu.Lock()
	rule := n.drop
	n.mu.Unlock()
	return rule != nil && rule(p.src, p.dst, len(p.data))
}

func (n *Net) route(p packet) {
	if n.dropped(p) {
		return
	}
	n.mu.Lock()
	dst := n.nodes[p.dst.Addr()]
	n.mu.Unlock()
	if dst != nil {
		dst.fromInternet(p)
	}
}

// Host is a machine with one address, public or on a NAT's local network. It can be moved.
type Host struct {
	net *Net

	mu    sync.Mutex
	addr  netip.Addr
	nat   *NAT
	socks map[uint16]*Conn
	next  uint16
}

// Host adds a machine with a public address.
func (n *Net) Host(addr string) *Host {
	h := &Host{net: n, addr: netip.MustParseAddr(addr), socks: map[uint16]*Conn{}, next: 40000}
	n.mu.Lock()
	n.nodes[h.addr] = h
	n.mu.Unlock()
	return h
}

func (h *Host) Addr() netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.addr
}

func (h *Host) fromInternet(p packet) { h.deliver(p) }

func (h *Host) deliver(p packet) {
	h.mu.Lock()
	c := h.socks[p.dst.Port()]
	h.mu.Unlock()
	if c == nil {
		return
	}
	select {
	case c.in <- p:
	default:
	}
}

// Listen opens a UDP socket; port 0 picks one.
func (h *Host) Listen(port uint16) (net.PacketConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if port == 0 {
		for h.socks[h.next] != nil {
			h.next++
		}
		port = h.next
		h.next++
	}
	if h.socks[port] != nil {
		return nil, errors.New("natsim: port in use")
	}
	c := &Conn{host: h, port: port, in: make(chan packet, 512), done: make(chan struct{})}
	h.socks[port] = c
	return c, nil
}

func (h *Host) send(port uint16, dst netip.AddrPort, data []byte) {
	h.mu.Lock()
	src, nat := netip.AddrPortFrom(h.addr, port), h.nat
	h.mu.Unlock()
	p := packet{src, dst, append([]byte(nil), data...)}
	if nat == nil {
		h.net.route(p)
		return
	}
	nat.fromInside(p)
}

// MoveBehind takes the machine to a NAT's local network; its sockets stay open, as a laptop's do.
func (h *Host) MoveBehind(r *NAT, private string) {
	h.detach()
	addr := netip.MustParseAddr(private)
	h.mu.Lock()
	h.addr, h.nat = addr, r
	h.mu.Unlock()
	r.mu.Lock()
	r.inside[addr] = h
	r.mu.Unlock()
}

// MoveToPublic gives the machine a public address of its own.
func (h *Host) MoveToPublic(addr string) {
	h.detach()
	a := netip.MustParseAddr(addr)
	h.mu.Lock()
	h.addr, h.nat = a, nil
	h.mu.Unlock()
	h.net.mu.Lock()
	h.net.nodes[a] = h
	h.net.mu.Unlock()
}

func (h *Host) detach() {
	h.mu.Lock()
	addr, nat := h.addr, h.nat
	h.mu.Unlock()
	if nat != nil {
		nat.mu.Lock()
		delete(nat.inside, addr)
		nat.mu.Unlock()
		return
	}
	h.net.mu.Lock()
	if h.net.nodes[addr] == node(h) {
		delete(h.net.nodes, addr)
	}
	h.net.mu.Unlock()
}

type mapKey struct {
	inside netip.AddrPort
	// Zero for an endpoint-independent mapping.
	dst netip.AddrPort
}

type mapping struct {
	inside netip.AddrPort
	dst    netip.AddrPort
	// Whom the inside socket has sent to through this mapping; for a port forward, who has come in through it.
	sentTo map[netip.AddrPort]bool
	static bool
}

// NAT is a router with one public address and a local network behind it.
type NAT struct {
	net       *Net
	public    netip.Addr
	mapping   Mapping
	filtering Filtering

	mu     sync.Mutex
	inside map[netip.Addr]*Host
	byKey  map[mapKey]uint16
	byPort map[uint16]*mapping
	next   uint16
}

func (n *Net) NAT(public string, m Mapping, f Filtering) *NAT {
	if m == PerDestination {
		f = PortRestricted
	}
	r := &NAT{net: n, public: netip.MustParseAddr(public), mapping: m, filtering: f,
		inside: map[netip.Addr]*Host{}, byKey: map[mapKey]uint16{}, byPort: map[uint16]*mapping{}, next: 20000}
	n.mu.Lock()
	n.nodes[r.public] = r
	n.mu.Unlock()
	return r
}

func (r *NAT) Public() netip.Addr { return r.public }

// Host adds a machine on this NAT's local network.
func (r *NAT) Host(private string) *Host {
	h := &Host{net: r.net, addr: netip.MustParseAddr(private), nat: r, socks: map[uint16]*Conn{}, next: 40000}
	r.mu.Lock()
	r.inside[h.addr] = h
	r.mu.Unlock()
	return h
}

// Forward is a port mapping as UPnP or a manual rule makes it: anyone may send to the public port.
func (r *NAT) Forward(public uint16, to netip.AddrPort) {
	r.mu.Lock()
	r.byPort[public] = &mapping{inside: to, static: true, sentTo: map[netip.AddrPort]bool{}}
	r.mu.Unlock()
}

// Unforward removes a port mapping.
func (r *NAT) Unforward(public uint16) {
	r.mu.Lock()
	delete(r.byPort, public)
	r.mu.Unlock()
}

// Forget drops every mapping that is not a port forward, as a NAT does to idle ones or when it restarts.
func (r *NAT) Forget() {
	r.mu.Lock()
	for port, m := range r.byPort {
		if !m.static {
			delete(r.byPort, port)
		}
	}
	r.byKey = map[mapKey]uint16{}
	r.mu.Unlock()
}

// Prefix is the network a machine behind a NAT is on, with its own address; local networks here are /24.
// It is the zero value for a machine with a public address.
func (h *Host) Prefix() netip.Prefix {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.nat == nil {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(h.addr, 24)
}

func broadcast(src, dst netip.Addr) bool {
	s, d := src.As4(), dst.As4()
	return d == [4]byte{255, 255, 255, 255} || (d[3] == 255 && s[0] == d[0] && s[1] == d[1] && s[2] == d[2])
}

func (r *NAT) fromInside(p packet) {
	r.mu.Lock()
	if broadcast(p.src.Addr(), p.dst.Addr()) {
		var all []*Host
		for addr, peer := range r.inside {
			if addr != p.src.Addr() {
				all = append(all, peer)
			}
		}
		r.mu.Unlock()
		if !r.net.dropped(p) {
			for _, peer := range all {
				peer.deliver(p)
			}
		}
		return
	}
	if peer := r.inside[p.dst.Addr()]; peer != nil {
		r.mu.Unlock()
		if !r.net.dropped(p) {
			peer.deliver(p)
		}
		return
	}
	// A reply to someone who came in through a port forward leaves from the forwarded port, as connection
	// tracking makes it do on a real router.
	for port, m := range r.byPort {
		if m.static && m.inside == p.src && m.sentTo[p.dst] {
			r.mu.Unlock()
			p.src = netip.AddrPortFrom(r.public, port)
			r.net.route(p)
			return
		}
	}
	key := mapKey{inside: p.src}
	if r.mapping == PerDestination {
		key.dst = p.dst
	}
	port, ok := r.byKey[key]
	if !ok {
		for r.byPort[r.next] != nil {
			r.next++
		}
		port = r.next
		r.next++
		r.byKey[key] = port
		r.byPort[port] = &mapping{inside: p.src, dst: key.dst, sentTo: map[netip.AddrPort]bool{}}
	}
	r.byPort[port].sentTo[p.dst] = true
	r.mu.Unlock()
	p.src = netip.AddrPortFrom(r.public, port)
	r.net.route(p)
}

func (r *NAT) fromInternet(p packet) {
	r.mu.Lock()
	m := r.byPort[p.dst.Port()]
	var to *Host
	if m != nil && r.admits(m, p.src) {
		to = r.inside[m.inside.Addr()]
		p.dst = m.inside
		if m.static {
			m.sentTo[p.src] = true
		}
	}
	r.mu.Unlock()
	if to != nil {
		to.deliver(p)
	}
}

func (r *NAT) admits(m *mapping, src netip.AddrPort) bool {
	if m.static || r.filtering == Open {
		return true
	}
	if r.filtering == PortRestricted {
		return m.sentTo[src]
	}
	for dst := range m.sentTo {
		if dst.Addr() == src.Addr() {
			return true
		}
	}
	return false
}

// Conn is a UDP socket of a Host.
type Conn struct {
	host *Host
	port uint16
	in   chan packet
	done chan struct{}
	once sync.Once

	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{}
}

func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	deadline := c.deadline
	if c.wake == nil {
		c.wake = make(chan struct{})
	}
	wake := c.wake
	c.mu.Unlock()
	var timer <-chan time.Time
	if !deadline.IsZero() {
		wait := time.Until(deadline)
		if wait <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(wait)
		defer t.Stop()
		timer = t.C
	}
	select {
	case p := <-c.in:
		return copy(b, p.data), net.UDPAddrFromAddrPort(p.src), nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-timer:
		return 0, nil, os.ErrDeadlineExceeded
	case <-wake:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *Conn) WriteTo(b []byte, to net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	ua, ok := to.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("natsim: not a UDP address")
	}
	ap := ua.AddrPort()
	c.host.send(c.port, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), b)
	return len(b), nil
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.host.mu.Lock()
		if c.host.socks[c.port] == c {
			delete(c.host.socks, c.port)
		}
		c.host.mu.Unlock()
	})
	return nil
}

func (c *Conn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: c.host.Addr().AsSlice(), Port: int(c.port)}
}

func (c *Conn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	if c.wake != nil && !t.IsZero() && !t.After(time.Now()) {
		close(c.wake)
		c.wake = nil
	}
	c.mu.Unlock()
	return nil
}

func (c *Conn) SetWriteDeadline(time.Time) error { return nil }
