// Package nest holds what wgfwd and wgrelay must agree on: the addresses inside the outer tunnel, the control
// datagram, and a conn.Bind that carries WireGuard over any set of packet connections.
package nest

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	// A full inner packet (1280) plus WireGuard's 32 bytes, UDP and IPv4 headers. On the wire the outer tunnel
	// adds 60 more, so nothing exceeds 1400 bytes.
	MTU = 1340

	InnerPort = 51820
	CtlPort   = 9

	NonceSize  = 16
	ProbeMagic = "wgnc"
	ProbeSize  = len(ProbeMagic) + NonceSize

	CtlQuery       = 'q'
	CtlExpectProbe = 'e'
	CtlFlow        = 'f'
	CtlSession     = 'i'
)

var (
	RelayAddr = netip.MustParseAddr("10.88.0.1")
	MacAddr   = netip.MustParseAddr("10.88.0.2")
)

// QuietTUN withholds netstack's "up" event, which would otherwise make wireguard-go bind a socket on a random
// port before the configuration is applied. dev.Up() is then the only way up.
type QuietTUN struct{ tun.Device }

func (QuietTUN) Events() <-chan tun.Event { return nil }

type Transport struct {
	Name string
	Open func(port uint16) (net.PacketConn, error)
	// Intercept sees every datagram before WireGuard and returns true to consume it.
	Intercept func(pkt []byte, from netip.AddrPort) bool
	// Sent sees every datagram WireGuard sends over this transport.
	Sent func(pkt []byte)
}

func UDP4(name string, ip net.IP) Transport {
	return Transport{Name: name, Open: func(port uint16) (net.PacketConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: int(port)})
	}}
}

// Bind carries one WireGuard device over several transports at once. A peer is reached over whichever transport
// its last authenticated packet arrived on, so moving between them is WireGuard's ordinary roaming.
type Bind struct {
	transports []Transport
	received   []atomic.Uint64
	mu         sync.RWMutex
	conns      []net.PacketConn
	port       uint16
	// Logf, when set, hears of a socket that failed to read and was opened again.
	Logf func(format string, args ...any)
}

func NewBind(transports ...Transport) *Bind {
	return &Bind{transports: transports, received: make([]atomic.Uint64, len(transports))}
}

// Received reports, per transport, how many datagrams have arrived, from anyone. It answers whether a path
// delivers anything at all, which WireGuard's own counters cannot: they only count authenticated traffic.
func (b *Bind) Received() map[string]uint64 {
	out := make(map[string]uint64, len(b.transports))
	for i, t := range b.transports {
		out[t.Name] = b.received[i].Load()
	}
	return out
}

type Endpoint struct {
	via int
	dst netip.AddrPort
}

func (Endpoint) ClearSrc()             {}
func (Endpoint) SrcToString() string   { return "" }
func (Endpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e Endpoint) DstToString() string { return e.dst.String() }
func (e Endpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e Endpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}

// Port is the port WireGuard was opened on, 0 while it is closed.
func (b *Bind) Port() uint16 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.port
}

// Index returns the position of the named transport, for SendRaw.
func (b *Bind) Index(name string) int {
	for i, t := range b.transports {
		if t.Name == name {
			return i
		}
	}
	return -1
}

func AddrPort(a net.Addr) netip.AddrPort { return addrPort(a) }

func addrPort(a net.Addr) netip.AddrPort {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	conns := make([]net.PacketConn, 0, len(b.transports))
	for _, t := range b.transports {
		c, err := t.Open(port)
		if err != nil {
			for _, c := range conns {
				c.Close()
			}
			return nil, 0, err
		}
		if port == 0 {
			port = addrPort(c.LocalAddr()).Port()
		}
		conns = append(conns, c)
	}
	fns := make([]conn.ReceiveFunc, len(conns))
	for i, c := range conns {
		fns[i] = b.receive(i, c)
	}
	b.conns, b.port = conns, port
	return fns, port, nil
}

func (b *Bind) receive(via int, c net.PacketConn) conn.ReceiveFunc {
	intercept := b.transports[via].Intercept
	var pause time.Duration
	return func(pkts [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, addr, err := c.ReadFrom(pkts[0])
			if err != nil {
				b.mu.RLock()
				var cur net.PacketConn
				if b.conns != nil {
					cur = b.conns[via]
				}
				b.mu.RUnlock()
				if cur == nil {
					// netstack reports a closed socket with its own error type; wireguard-go stops only on this one.
					return 0, net.ErrClosed
				}
				if cur == c {
					// wireguard-go stops reading for good after a read error that is not temporary, or after ten
					// errors in a row of any kind, so none is passed on while the bind is open.
					if pause == 0 && b.Logf != nil {
						b.Logf("%s socket: %v; opening it again on port %d", b.transports[via].Name, err, b.Port())
					}
					time.Sleep(pause)
					pause = min(max(2*pause, 100*time.Millisecond), time.Second)
					if cur, _ = b.reopen(via, c); cur == nil {
						return 0, net.ErrClosed
					}
				}
				c = cur
				continue
			}
			pause = 0
			b.received[via].Add(1)
			from := addrPort(addr)
			if intercept != nil && intercept(pkts[0][:n], from) {
				continue
			}
			sizes[0], eps[0] = n, Endpoint{via, from}
			return 1, nil
		}
	}
}

// Reopen replaces one transport's socket with a new one on the same port, for a socket that has stopped
// working although nothing reported an error. WireGuard's sessions and endpoints are not touched.
func (b *Bind) Reopen(via int) error {
	b.mu.RLock()
	var c net.PacketConn
	if b.conns != nil && via < len(b.conns) {
		c = b.conns[via]
	}
	b.mu.RUnlock()
	if c == nil {
		return net.ErrClosed
	}
	_, err := b.reopen(via, c)
	return err
}

// reopen closes old and opens its transport again on the bind's port. If that fails, old stays in place,
// closed, so that its reader comes back here to try again.
func (b *Bind) reopen(via int, old net.PacketConn) (net.PacketConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns == nil {
		return nil, net.ErrClosed
	}
	if b.conns[via] != old {
		return b.conns[via], nil
	}
	// A netstack read does not return when its socket is closed; an expired deadline wakes it.
	old.SetReadDeadline(time.Unix(1, 0))
	old.Close()
	c, err := b.transports[via].Open(b.port)
	if err != nil {
		return old, err
	}
	b.conns[via] = c
	return c, nil
}

func (b *Bind) Close() error {
	b.mu.Lock()
	conns := b.conns
	b.conns, b.port = nil, 0
	b.mu.Unlock()
	var first error
	for _, c := range conns {
		// A netstack read does not return when its socket is closed; an expired deadline wakes it.
		c.SetReadDeadline(time.Unix(1, 0))
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (b *Bind) SetMark(uint32) error { return nil }
func (b *Bind) BatchSize() int       { return 1 }

func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return Endpoint{0, ap}, nil
}

// Send reports no write errors. A send that fails is a lost datagram, which WireGuard's timers already handle,
// and wireguard-go would otherwise log one line per attempt for as long as the machine is offline.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(Endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	var sent func([]byte)
	if e.via < len(b.transports) {
		sent = b.transports[e.via].Sent
	}
	for _, buf := range bufs {
		b.SendRaw(e.via, e.dst, buf)
		if sent != nil {
			sent(buf)
		}
	}
	return nil
}

func (b *Bind) SendRaw(via int, dst netip.AddrPort, pkt []byte) error {
	b.mu.RLock()
	var c net.PacketConn
	if via < len(b.conns) {
		c = b.conns[via]
	}
	b.mu.RUnlock()
	if c == nil {
		return net.ErrClosed
	}
	_, err := c.WriteTo(pkt, net.UDPAddrFromAddrPort(dst))
	return err
}

// The control datagram travels inside the outer tunnel, so both ends are already authenticated. The Mac sends a
// nonce; the relay answers with the nonce, the Mac's public address as the outer tunnel sees it, and the source
// address of a probe carrying that nonce if one reached the relay's client port.

func CtlRequest(nonce [NonceSize]byte) []byte {
	return append([]byte{CtlQuery}, nonce[:]...)
}

// CtlExpect announces a probe: one that was announced cannot be pushed out of the relay's memory by probes
// from strangers. There is no reply.
func CtlExpect(nonce [NonceSize]byte) []byte {
	return append([]byte{CtlExpectProbe}, nonce[:]...)
}

// CtlFlowRequest asks which public address is behind the relay-side port WireGuard on the Mac knows a device
// by. The reply has the layout of CtlReply, with that address first and nothing second.
func CtlFlowRequest(nonce [NonceSize]byte, port uint16) []byte {
	return binary.BigEndian.AppendUint16(append([]byte{CtlFlow}, nonce[:]...), port)
}

// CtlIndex announces a WireGuard session the Mac set up over another path, so that a device falling back to
// the relay in the middle of that session is let in without a new handshake. There is no reply.
func CtlIndex(index uint32) []byte {
	return binary.LittleEndian.AppendUint32([]byte{CtlSession}, index)
}

// ParseCtl splits a control message into its kind, its nonce if it has one, and the port or session index.
func ParseCtl(pkt []byte) (kind byte, nonce [NonceSize]byte, arg uint32, ok bool) {
	if len(pkt) < 1 {
		return 0, nonce, 0, false
	}
	switch kind = pkt[0]; {
	case (kind == CtlQuery || kind == CtlExpectProbe) && len(pkt) == 1+NonceSize:
		copy(nonce[:], pkt[1:])
	case kind == CtlFlow && len(pkt) == 1+NonceSize+2:
		copy(nonce[:], pkt[1:])
		arg = uint32(binary.BigEndian.Uint16(pkt[1+NonceSize:]))
	case kind == CtlSession && len(pkt) == 5:
		arg = binary.LittleEndian.Uint32(pkt[1:])
	default:
		return 0, nonce, 0, false
	}
	return kind, nonce, arg, true
}

func CtlReply(nonce [NonceSize]byte, outer, probe netip.AddrPort) []byte {
	out := append([]byte{}, nonce[:]...)
	for _, ap := range []netip.AddrPort{outer, probe} {
		b, _ := ap.MarshalBinary()
		out = append(out, byte(len(b)))
		out = append(out, b...)
	}
	return out
}

func ParseCtlReply(pkt []byte) (nonce [NonceSize]byte, outer, probe netip.AddrPort, err error) {
	bad := errors.New("malformed control reply")
	if len(pkt) < NonceSize {
		return nonce, outer, probe, bad
	}
	copy(nonce[:], pkt)
	rest := pkt[NonceSize:]
	for _, ap := range []*netip.AddrPort{&outer, &probe} {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nonce, outer, probe, bad
		}
		if err := ap.UnmarshalBinary(rest[1 : 1+int(rest[0])]); err != nil {
			return nonce, outer, probe, bad
		}
		rest = rest[1+int(rest[0]):]
	}
	return nonce, outer, probe, nil
}

func Probe(nonce [NonceSize]byte) []byte { return append([]byte(ProbeMagic), nonce[:]...) }

func ParseProbe(pkt []byte) (nonce [NonceSize]byte, ok bool) {
	if len(pkt) != ProbeSize || string(pkt[:len(ProbeMagic)]) != ProbeMagic {
		return nonce, false
	}
	copy(nonce[:], pkt[len(ProbeMagic):])
	return nonce, true
}
