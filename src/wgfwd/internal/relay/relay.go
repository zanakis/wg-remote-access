// Package relay is the server half of the tunnel-in-tunnel path. It terminates the outer WireGuard tunnel the Mac
// dials, and passes the devices' own WireGuard datagrams into it unread. It holds no key of the inner tunnel.
package relay

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"wgfwd/internal/nest"
)

const (
	typeInitiation = 1
	typeResponse   = 2
	typeTransport  = 4

	initiationSize = 148
	responseSize   = 92
	transportMin   = 32
	macSize        = 16
)

type Limits struct {
	MaxFlows int
	// Datagrams per second passed on, in total, for flows the Mac has not answered. One handshake needs one.
	UnansweredRate int
	// A flow the Mac never answered was opened by a packet its WireGuard rejected.
	Unanswered time.Duration
	// Longer than the 180 s a WireGuard session lives, so a device that still holds a session still has its flow.
	Idle time.Duration
	// How long a session index announced by the Mac admits packets from a new address.
	Index time.Duration
}

var DefaultLimits = Limits{MaxFlows: 64, UnansweredRate: 100, Unanswered: 30 * time.Second, Idle: 5 * time.Minute, Index: 4 * time.Minute}

type Config struct {
	PrivateKey  [32]byte
	MacOuterPub [32]byte
	// The inner tunnel's public key. Every handshake message addressed to the Mac carries a MAC keyed with it,
	// which lets the relay ignore strangers the way the Mac's own WireGuard port does.
	MacInnerPub [32]byte
	ListenIP    net.IP
	OuterPort   uint16
	ClientPort  uint16
	Limits      Limits
	Logger      *device.Logger
	// Open replaces the two UDP sockets of this machine, for tests that put the relay on a simulated network.
	Open func(port uint16) (net.PacketConn, error)
}

type flow struct {
	client  netip.AddrPort
	conn    *gonet.UDPConn
	created time.Time
	lastIn  atomic.Int64
	lastOut atomic.Int64
}

type expectation struct {
	at   time.Time
	from netip.AddrPort
}

const (
	maxExpected = 32
	expectedFor = time.Minute
)

type Server struct {
	cfg     Config
	mac1Key [blake2s.Size]byte
	dev     *device.Device
	tnet    *netstack.Net
	pub     net.PacketConn
	ctl     *gonet.UDPConn
	closed  chan struct{}

	mu      sync.Mutex
	flows   map[netip.AddrPort]*flow
	indices map[uint32]time.Time
	probes  map[[nest.NonceSize]byte]netip.AddrPort
	order   [][nest.NonceSize]byte
	// Probes the Mac announced through the tunnel, and where each came from once it arrived.
	expected map[[nest.NonceSize]byte]*expectation

	forwarded, returned, ignored atomic.Uint64

	// Touched by serveClients only.
	window int64
	spent  int
}

func Start(cfg Config) (*Server, error) {
	if cfg.Limits == (Limits{}) {
		cfg.Limits = DefaultLimits
	}
	if cfg.Limits.UnansweredRate == 0 {
		cfg.Limits.UnansweredRate = DefaultLimits.UnansweredRate
	}
	s := &Server{
		cfg:      cfg,
		closed:   make(chan struct{}),
		flows:    map[netip.AddrPort]*flow{},
		indices:  map[uint32]time.Time{},
		probes:   map[[nest.NonceSize]byte]netip.AddrPort{},
		expected: map[[nest.NonceSize]byte]*expectation{},
	}
	h, _ := blake2s.New256(nil)
	h.Write([]byte("mac1----"))
	h.Write(cfg.MacInnerPub[:])
	h.Sum(s.mac1Key[:0])

	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{nest.RelayAddr}, nil, nest.MTU)
	if err != nil {
		return nil, err
	}
	s.tnet = tnet
	outer := nest.UDP4("outer", cfg.ListenIP)
	if cfg.Open != nil {
		outer.Open = cfg.Open
	}
	bind := nest.NewBind(outer)
	bind.Logf = cfg.Logger.Errorf
	s.dev = device.NewDevice(nest.QuietTUN{Device: tdev}, bind, cfg.Logger)
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(cfg.PrivateKey[:]), cfg.OuterPort, hex.EncodeToString(cfg.MacOuterPub[:]), nest.MacAddr)
	if err := s.dev.IpcSet(uapi); err != nil {
		s.dev.Close()
		return nil, fmt.Errorf("outer tunnel configuration rejected")
	}
	if err := s.dev.Up(); err != nil {
		s.dev.Close()
		return nil, err
	}
	if s.ctl, err = tnet.ListenUDPAddrPort(netip.AddrPortFrom(nest.RelayAddr, nest.CtlPort)); err != nil {
		s.dev.Close()
		return nil, err
	}
	if cfg.Open != nil {
		s.pub, err = cfg.Open(cfg.ClientPort)
	} else {
		s.pub, err = net.ListenUDP("udp4", &net.UDPAddr{IP: cfg.ListenIP, Port: int(cfg.ClientPort)})
	}
	if err != nil {
		s.dev.Close()
		return nil, err
	}
	go s.serveClients()
	go s.serveCtl()
	go s.reap()
	return s, nil
}

func (s *Server) Close() {
	close(s.closed)
	s.pub.Close()
	s.ctl.Close()
	s.mu.Lock()
	for _, f := range s.flows {
		s.drop(f)
	}
	s.mu.Unlock()
	s.dev.Close()
}

func (s *Server) ClientPort() uint16 { return nest.AddrPort(s.pub.LocalAddr()).Port() }

func (s *Server) OuterPort() uint16 {
	port, _ := strconv.ParseUint(s.outerField("listen_port"), 10, 16)
	return uint16(port)
}

func (s *Server) outerField(key string) string {
	state, _ := s.dev.IpcGet()
	for _, line := range strings.Split(state, "\n") {
		if k, v, _ := strings.Cut(line, "="); k == key {
			return v
		}
	}
	return ""
}

// kind returns the WireGuard message type if pkt has the shape of one, else 0.
func kind(pkt []byte) byte {
	if len(pkt) < transportMin || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
		return 0
	}
	switch {
	case pkt[0] == typeInitiation && len(pkt) == initiationSize,
		pkt[0] == typeResponse && len(pkt) == responseSize,
		pkt[0] == typeTransport:
		return pkt[0]
	}
	return 0
}

// admits decides whether a packet from an address without a flow may open one. Handshake messages must carry
// the MAC every WireGuard sender computes from the recipient's public key. Data must name a session the Mac
// announced recently, which is how a device that changed network mid-session gets back in without a new handshake.
func (s *Server) admits(pkt []byte, k byte) bool {
	switch k {
	case typeInitiation, typeResponse:
		mac, _ := blake2s.New128(s.mac1Key[:])
		mac.Write(pkt[:len(pkt)-2*macSize])
		return subtle.ConstantTimeCompare(mac.Sum(nil), pkt[len(pkt)-2*macSize:len(pkt)-macSize]) == 1
	case typeTransport:
		s.mu.Lock()
		seen, ok := s.indices[binary.LittleEndian.Uint32(pkt[4:8])]
		s.mu.Unlock()
		return ok && time.Since(seen) < s.cfg.Limits.Index
	}
	return false
}

func (s *Server) serveClients() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := s.pub.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}
		pkt := buf[:n]
		from := nest.AddrPort(addr)
		if nonce, ok := nest.ParseProbe(pkt); ok {
			s.noteProbe(nonce, from)
			continue
		}
		k := kind(pkt)
		if k == 0 {
			s.ignored.Add(1)
			continue
		}
		s.mu.Lock()
		f := s.flows[from]
		s.mu.Unlock()
		if f == nil {
			if !s.admits(pkt, k) {
				s.ignored.Add(1)
				continue
			}
			if f = s.open(from); f == nil {
				s.ignored.Add(1)
				continue
			}
		}
		now := time.Now()
		if f.lastOut.Load() == 0 && !s.withinRate(now) {
			s.ignored.Add(1)
			continue
		}
		f.lastIn.Store(now.UnixNano())
		f.conn.Write(pkt)
		s.forwarded.Add(1)
	}
}

// withinRate bounds what anyone who merely knows the Mac's public key can make the relay send to the Mac.
func (s *Server) withinRate(now time.Time) bool {
	if sec := now.Unix(); sec != s.window {
		s.window, s.spent = sec, 0
	}
	s.spent++
	return s.spent <= s.cfg.Limits.UnansweredRate
}

func (s *Server) open(client netip.AddrPort) *flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.flows) >= s.cfg.Limits.MaxFlows {
		// An unanswered flow goes first; failing that, the one that has been quiet longest, which for a device
		// that keeps changing address is one of its own stale flows.
		var victim *flow
		rank := func(f *flow) int64 {
			if f.lastOut.Load() == 0 {
				return 0
			}
			return max(f.lastIn.Load(), f.lastOut.Load())
		}
		for _, f := range s.flows {
			if victim == nil || rank(f) < rank(victim) {
				victim = f
			}
		}
		s.drop(victim)
	}
	c, err := s.tnet.DialUDPAddrPort(netip.AddrPortFrom(nest.RelayAddr, 0), netip.AddrPortFrom(nest.MacAddr, nest.InnerPort))
	if err != nil {
		return nil
	}
	f := &flow{client: client, conn: c, created: time.Now()}
	s.flows[client] = f
	s.cfg.Logger.Verbosef("flow opened for %s (%d open)", client, len(s.flows))
	go s.serveFlow(f)
	return f
}

// drop is called with s.mu held, from the reaper and from the flow's own reader; only the first call closes.
func (s *Server) drop(f *flow) {
	if s.flows[f.client] != f {
		return
	}
	delete(s.flows, f.client)
	s.cfg.Logger.Verbosef("flow closed for %s (%d open)", f.client, len(s.flows))
	// A netstack read does not return when its socket is closed; an expired deadline wakes it.
	f.conn.SetReadDeadline(time.Unix(1, 0))
	f.conn.Close()
}

func (s *Server) serveFlow(f *flow) {
	buf := make([]byte, 2048)
	for {
		n, err := f.conn.Read(buf)
		if err != nil {
			s.mu.Lock()
			s.drop(f)
			s.mu.Unlock()
			return
		}
		pkt := buf[:n]
		if k := kind(pkt); k == typeInitiation || k == typeResponse {
			s.mu.Lock()
			if len(s.indices) < 4096 {
				s.indices[binary.LittleEndian.Uint32(pkt[4:8])] = time.Now()
			}
			s.mu.Unlock()
		}
		f.lastOut.Store(time.Now().UnixNano())
		s.pub.WriteTo(pkt, net.UDPAddrFromAddrPort(f.client))
		s.returned.Add(1)
	}
}

func (s *Server) reap() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.closed:
			return
		case now := <-tick.C:
			s.mu.Lock()
			for _, f := range s.flows {
				last := max(f.lastIn.Load(), f.lastOut.Load())
				unanswered := f.lastOut.Load() == 0 && now.Sub(f.created) > s.cfg.Limits.Unanswered
				if unanswered || now.Sub(time.Unix(0, last)) > s.cfg.Limits.Idle {
					s.drop(f)
				}
			}
			for idx, seen := range s.indices {
				if now.Sub(seen) > s.cfg.Limits.Index {
					delete(s.indices, idx)
				}
			}
			for nonce, e := range s.expected {
				if now.Sub(e.at) > expectedFor {
					delete(s.expected, nonce)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) noteProbe(nonce [nest.NonceSize]byte, from netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.expected[nonce]; e != nil {
		e.from = from
		return
	}
	// Unannounced probes are what a wgfwd from before announcements sends. Strangers can fill this table, and
	// only this one.
	if _, ok := s.probes[nonce]; !ok {
		if len(s.order) >= 64 {
			delete(s.probes, s.order[0])
			s.order = s.order[1:]
		}
		s.order = append(s.order, nonce)
	}
	s.probes[nonce] = from
}

func (s *Server) serveCtl() {
	buf := make([]byte, 64)
	for {
		n, from, err := s.ctl.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}
		kind, nonce, arg, ok := nest.ParseCtl(buf[:n])
		if !ok {
			continue
		}
		switch kind {
		case nest.CtlQuery:
			outer, _ := netip.ParseAddrPort(s.outerField("endpoint"))
			s.mu.Lock()
			probe := s.probes[nonce]
			if e := s.expected[nonce]; e != nil && e.from.IsValid() {
				probe = e.from
			}
			s.mu.Unlock()
			s.ctl.WriteTo(nest.CtlReply(nonce, outer, probe), from)
		case nest.CtlExpectProbe:
			s.mu.Lock()
			if len(s.expected) < maxExpected {
				s.expected[nonce] = &expectation{at: time.Now()}
			}
			s.mu.Unlock()
		case nest.CtlFlow:
			s.ctl.WriteTo(nest.CtlReply(nonce, s.flowClient(uint16(arg)), netip.AddrPort{}), from)
		case nest.CtlSession:
			s.mu.Lock()
			if len(s.indices) < 4096 {
				s.indices[arg] = time.Now()
			}
			s.mu.Unlock()
		}
	}
}

// flowClient is the public address of the device whose packets enter the outer tunnel from the given port.
func (s *Server) flowClient(port uint16) netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.flows {
		if nest.AddrPort(f.conn.LocalAddr()).Port() == port {
			return f.client
		}
	}
	return netip.AddrPort{}
}

// Stats carries counts and ages only, never an address.
func (s *Server) Stats() string {
	s.mu.Lock()
	open, answered := len(s.flows), 0
	for _, f := range s.flows {
		if f.lastOut.Load() != 0 {
			answered++
		}
	}
	s.mu.Unlock()
	handshake := "never"
	if sec, _ := strconv.ParseInt(s.outerField("last_handshake_time_sec"), 10, 64); sec > 0 {
		handshake = time.Since(time.Unix(sec, 0)).Round(time.Second).String() + " ago"
	}
	return fmt.Sprintf("outer handshake %s; flows %d (%d answered); datagrams to Mac %d, to devices %d, ignored %d",
		handshake, open, answered, s.forwarded.Load(), s.returned.Load(), s.ignored.Load())
}
