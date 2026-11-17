package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"wgfwd/internal/nest"
)

const (
	probeTimeout = 2 * time.Second
	retryMin     = 3 * time.Second
	retryMax     = 30 * time.Second
)

var (
	pollEvery = 2 * time.Second
	// Under the 30 s after which the least patient NATs forget a UDP mapping.
	probeEvery = 20 * time.Second
)

func defaultOuterTransport() nest.Transport { return nest.UDP4("outer", nil) }

// Replaced by tests that put this machine on a simulated network.
var (
	outerTransport = defaultOuterTransport
	localAddrOf    = localAddr
)

// ctlClient is this end of the control channel inside the outer tunnel. Several parts of wgfwd ask the relay
// questions at once, so one reader hands each reply to whoever sent the nonce it carries.
type ctlClient struct {
	conn    *gonet.UDPConn
	closed  atomic.Bool
	mu      sync.Mutex
	waiting map[[nest.NonceSize]byte]chan []byte
}

func (c *ctlClient) run() {
	buf := make([]byte, 128)
	for {
		m, err := c.conn.Read(buf)
		if c.closed.Load() {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if m < nest.NonceSize {
			continue
		}
		var nonce [nest.NonceSize]byte
		copy(nonce[:], buf)
		c.mu.Lock()
		ch := c.waiting[nonce]
		c.mu.Unlock()
		if ch != nil {
			select {
			case ch <- append([]byte(nil), buf[:m]...):
			default:
			}
		}
	}
}

func (c *ctlClient) close() {
	c.closed.Store(true)
	// A netstack read does not return when its socket is closed; an expired deadline wakes it.
	c.conn.SetReadDeadline(time.Unix(1, 0))
	c.conn.Close()
}

func (c *ctlClient) tell(msg []byte) { c.conn.Write(msg) }

// ask sends a request and waits for the reply that carries its nonce. Replies to earlier requests can
// arrive late, queued behind a handshake; they go to nobody.
func (c *ctlClient) ask(req []byte, nonce [nest.NonceSize]byte) (first, second netip.AddrPort, ok bool) {
	ch := make(chan []byte, 1)
	c.mu.Lock()
	c.waiting[nonce] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiting, nonce)
		c.mu.Unlock()
	}()
	if _, err := c.conn.Write(req); err != nil {
		return first, second, false
	}
	select {
	case reply := <-ch:
		_, first, second, err := nest.ParseCtlReply(reply)
		return first, second, err == nil
	case <-time.After(probeTimeout):
		return first, second, false
	}
}

// nested is the outer tunnel: this machine dials the relay, and the devices' WireGuard packets arrive inside it.
type nested struct {
	dev      *device.Device
	tnet     *netstack.Net
	bind     *nest.Bind
	relay    netip.AddrPort
	relayKey device.NoisePublicKey
	natPort  uint16
	state    atomic.Value
	ctl      *ctlClient
	mu       sync.Mutex
	sessions map[uint32]time.Time
	sockErr  atomic.Value
	// The local address of the last network on which the relay's device port received the natcheck probe.
	probesFrom atomic.Value
}

// errorKeeper remembers the last error of a socket, which WireGuard and Bind do not report. Closing a socket,
// and the expired deadline that wakes its reader, are this process's doing and not recorded.
type errorKeeper struct {
	net.PacketConn
	last *atomic.Value
}

func (c errorKeeper) keep(what string, err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrDeadlineExceeded) {
		c.last.Store(what + err.Error())
	}
}

func (c errorKeeper) WriteTo(p []byte, to net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, to)
	c.keep("send: ", err)
	return n, err
}

func (c errorKeeper) ReadFrom(p []byte) (int, net.Addr, error) {
	n, from, err := c.PacketConn.ReadFrom(p)
	c.keep("receive: ", err)
	return n, from, err
}

func newNested(path string, natPort uint16, verbose bool) (*nested, error) {
	cfg, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	n := &nested{natPort: natPort, sessions: map[uint32]time.Time{}}
	t := outerTransport()
	open := t.Open
	t.Open = func(port uint16) (net.PacketConn, error) {
		c, err := open(port)
		if err != nil {
			return nil, err
		}
		return errorKeeper{c, &n.sockErr}, nil
	}
	n.bind = nest.NewBind(t)
	n.bind.Logf = func(format string, args ...any) { log.Printf("relay tunnel: "+format, args...) }
	n.sockErr.Store("")
	n.probesFrom.Store("")
	n.state.Store("not tried yet")
	for _, line := range strings.Split(cfg.peers, "\n") {
		if v, ok := strings.CutPrefix(line, "endpoint="); ok {
			if n.relay, err = netip.ParseAddrPort(v); err != nil {
				return nil, errors.New("endpoint must be IP:PORT")
			}
		}
		if v, ok := strings.CutPrefix(line, "public_key="); ok && n.relayKey.FromHex(v) != nil {
			return nil, errors.New("public_key must be 64 hexadecimal digits")
		}
	}
	if cfg.npeers != 1 || !n.relay.IsValid() {
		return nil, errors.New("expected exactly one peer, the relay, with an endpoint")
	}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{nest.MacAddr}, nil, nest.MTU)
	if err != nil {
		return nil, err
	}
	n.tnet = tnet
	n.dev = device.NewDevice(nest.QuietTUN{Device: tdev}, n.bind, logger(verbose, "relay tunnel: "))
	if err := ipcSet(n.dev, cfg.device+cfg.peers); err != nil {
		n.dev.Close()
		return nil, err
	}
	conn, err := tnet.DialUDPAddrPort(netip.AddrPortFrom(nest.MacAddr, 0), netip.AddrPortFrom(nest.RelayAddr, nest.CtlPort))
	if err != nil {
		n.dev.Close()
		return nil, err
	}
	n.ctl = &ctlClient{conn: conn, waiting: map[[nest.NonceSize]byte]chan []byte{}}
	go n.ctl.run()
	return n, nil
}

func newNonce() (nonce [nest.NonceSize]byte) {
	rand.Read(nonce[:])
	return nonce
}

// flowAddr asks the relay which public address is behind the relay-side port WireGuard knows a device by.
func (n *nested) flowAddr(port uint16) (netip.AddrPort, bool) {
	nonce := newNonce()
	ap, _, ok := n.ctl.ask(nest.CtlFlowRequest(nonce, port), nonce)
	return ap, ok && ap.IsValid()
}

// A WireGuard session lives three minutes at most.
const sessionLife = 3 * time.Minute

// sawHandshake is given every handshake message the inner WireGuard sends, on any path. Bytes 4 to 8 are the
// index the device will address that session's packets to. The relay lets a device in from a new address if
// it names such an index, and it learns them from the handshakes it carries; told is false for one that went
// out on a direct path, which the relay never saw. All of them are kept for as long as the session can live,
// to be repeated to a relay that has restarted and forgotten.
func (n *nested) sawHandshake(pkt []byte, told bool) {
	if len(pkt) < 8 || (pkt[0] != 1 && pkt[0] != 2) {
		return
	}
	index := binary.LittleEndian.Uint32(pkt[4:8])
	n.mu.Lock()
	if len(n.sessions) >= 64 {
		for idx, at := range n.sessions {
			if wall().Sub(at) > sessionLife {
				delete(n.sessions, idx)
			}
		}
	}
	if len(n.sessions) < 64 {
		n.sessions[index] = wall()
	}
	n.mu.Unlock()
	if !told {
		n.announce(index)
	}
}

// announce is sent twice, because nothing confirms it and what it saves is a 15 s wait when a device falls
// back to the relay.
func (n *nested) announce(index uint32) {
	go func() {
		n.ctl.tell(nest.CtlIndex(index))
		time.Sleep(300 * time.Millisecond)
		n.ctl.tell(nest.CtlIndex(index))
	}()
}

func (n *nested) announceAll() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for index, at := range n.sessions {
		if wall().Sub(at) <= sessionLife {
			n.ctl.tell(nest.CtlIndex(index))
		}
	}
}

// reflexive finds the public address of one of this machine's sockets: send puts a probe on the wire from
// that socket to the relay's device port, and the relay reports, through the tunnel, where it came from.
func (n *nested) reflexive(send func(to netip.AddrPort, pkt []byte)) (netip.AddrPort, bool) {
	if n.natPort == 0 {
		return netip.AddrPort{}, false
	}
	nonce := newNonce()
	n.ctl.tell(nest.CtlExpect(nonce))
	for try := 0; try < 3; try++ {
		// The announcement travels through the tunnel and the probe outside it; the pause lets the first win.
		time.Sleep(time.Duration(100+200*try) * time.Millisecond)
		send(netip.AddrPortFrom(n.relay.Addr(), n.natPort), nest.Probe(nonce))
		time.Sleep(150 * time.Millisecond)
		if _, ap, ok := n.ctl.ask(nest.CtlRequest(nonce), nonce); ok && ap.IsValid() {
			return ap, true
		}
	}
	return netip.AddrPort{}, false
}

// transport hands the inner WireGuard device a socket that exists only inside the outer tunnel, so the relay
// path opens no port on this machine.
func (n *nested) transport() nest.Transport {
	return nest.Transport{Name: "relay", Open: func(uint16) (net.PacketConn, error) {
		return n.tnet.ListenUDPAddrPort(netip.AddrPortFrom(nest.MacAddr, nest.InnerPort))
	}, Sent: func(pkt []byte) { n.sawHandshake(pkt, true) }}
}

// localAddr asks the routing table which address a packet to the relay would leave from; nothing is sent.
func localAddr(to netip.AddrPort) string {
	c, err := net.Dial("udp4", to.String())
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

func (n *nested) setState(s string) {
	if n.state.Swap(s) != s {
		log.Printf("relay path %s", s)
	}
}

func (n *nested) query(nonce [nest.NonceSize]byte) (outer, probe netip.AddrPort, ok bool) {
	return n.ctl.ask(nest.CtlRequest(nonce), nonce)
}

// wall is the time without Go's monotonic reading, which stands still while a Mac sleeps: a deadline kept on it
// would still be most of probeEvery away after a night with the lid closed.
func wall() time.Time { return time.Now().Round(0) }

func (n *nested) lastHandshake() (nsec int64) {
	state, _ := n.dev.IpcGet()
	for _, line := range strings.Split(state, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "last_handshake_time_sec":
			sec, _ := strconv.ParseInt(v, 10, 64)
			nsec += sec * int64(time.Second)
		case "last_handshake_time_nsec":
			ns, _ := strconv.ParseInt(v, 10, 64)
			nsec += ns
		}
	}
	return nsec
}

// rekey starts a new handshake with the relay and reports whether it completed. An unanswered query usually
// means the relay no longer holds this session: it restarted, or the session ran out during a sleep that this
// side's clock did not count, so WireGuard here still sends under it. WireGuard would find out by itself only
// after 15 s. The current session stays in use until the new one exists, so a query that was merely lost costs
// nothing.
func (n *nested) rekey() bool {
	peer := n.dev.LookupPeer(n.relayKey)
	if peer == nil {
		return false
	}
	before := n.lastHandshake()
	for deadline := time.Now().Add(probeTimeout); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		// Repeated because WireGuard declines to start a handshake within 5 s of the previous one.
		peer.SendHandshakeInitiation(false)
		if n.lastHandshake() != before {
			return true
		}
	}
	return false
}

// rebind gives the outer tunnel a new socket: one can stop working after a change of network while a new one
// works at once. listen_port=0 asks for a new port as well; a rebind on the old one would keep whatever state the
// path holds for it.
func (n *nested) rebind() bool {
	err := ipcSet(n.dev, "listen_port=0\n")
	// Closing the old socket makes its pending read fail; that error is ours, not the path's.
	n.sockErr.Store("")
	return err == nil
}

// watch keeps the outer tunnel alive. A query that expects an answer does what a bare keepalive cannot: it
// shows when the relay has restarted, or this machine has moved or slept, and an unanswered one is followed by
// a new handshake at once, and by a new socket if that goes unanswered too. A change of local address or a wake
// triggers a query at once, so the relay learns the new path without waiting.
func (n *nested) watch(ctx context.Context) {
	defer n.ctl.close()

	var (
		local     string
		public    netip.Addr
		next      time.Time
		retry     = retryMin
		natDone   bool
		natLast   string
		handshake int64
		rebound   bool
	)
	for ctx.Err() == nil {
		now := wall()
		if cur := localAddrOf(n.relay); cur != local {
			local, next, retry, natDone = cur, now, retryMin, false
		}
		switch {
		case local == "":
			n.setState("down: no network")
		// The second condition is for a wall clock that was set back.
		case !now.Before(next) || next.Sub(now) > retryMax:
			nonce := newNonce()
			natCheck := n.natPort != 0 && !natDone
			if natCheck {
				n.ctl.tell(nest.CtlExpect(nonce))
				n.sendProbe(nonce)
			}
			outer, probe, ok := n.query(nonce)
			if ctx.Err() != nil {
				return
			}
			if !ok && n.rekey() {
				outer, probe, ok = n.query(nonce)
			}
			if !ok {
				if !rebound {
					last, _ := n.sockErr.Load().(string)
					if last == "" {
						last = "none"
					}
					log.Printf("relay path: no handshake with the relay, moving the outer tunnel to a new socket (last error of the old one: %s)", last)
				}
				rebound = true
				if n.rebind() {
					outer, probe, ok = n.query(nonce)
				}
			}
			if ok && natCheck && !probe.IsValid() {
				// The probe travels outside the tunnel and may simply have lost the race.
				n.sendProbe(nonce)
				time.Sleep(300 * time.Millisecond)
				outer, probe, ok = n.query(nonce)
			}
			if !ok {
				n.setState("down: no answer from the relay")
				next = wall().Add(retry)
				retry = min(2*retry, retryMax)
				break
			}
			n.setState("up")
			next, retry, rebound = wall().Add(probeEvery), retryMin, false
			// A new handshake of the outer tunnel may mean the relay restarted, and then it has forgotten
			// every device's session. Repeating them to a relay that still knows them costs a few datagrams.
			if hs := n.lastHandshake(); hs != handshake {
				handshake = hs
				n.announceAll()
			}
			switch {
			case natCheck:
				natDone, public = true, outer.Addr()
				if probe.IsValid() {
					n.probesFrom.Store(local)
				} else {
					n.probesFrom.Store("")
				}
				// Once per network, not once per wake: the same place gives the same answer apart from the port.
				if key, text := natVerdict(local, outer, probe); key != natLast {
					natLast = key
					log.Print(text)
				}
			case n.natPort != 0 && outer.Addr() != public:
				// Another network behind the same local address: a phone's hotspot that went from Wi-Fi to
				// mobile data, or the same private range in a different place.
				natDone, next = false, wall()
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(pollEvery):
		}
	}
}

// sendProbe goes out of the outer tunnel's own socket, so the relay sees the mapping that socket has towards a
// second port.
func (n *nested) sendProbe(nonce [nest.NonceSize]byte) {
	n.bind.SendRaw(0, netip.AddrPortFrom(n.relay.Addr(), n.natPort), nest.Probe(nonce))
}

// natVerdict compares the public address the relay saw on its two ports. key identifies the network and the
// outcome without the port, which changes every time.
func natVerdict(local string, outer, probe netip.AddrPort) (key, text string) {
	head := fmt.Sprintf("natcheck: local %s, public %s", local, outer)
	switch {
	case !probe.IsValid():
		key, text = "blocked", head+"; the relay's device port did not receive the probe, so this network blocks it or lost it"
	case outer == probe && outer.Addr().String() == local:
		key, text = "none", head+"; no address translation on this network"
	case outer == probe:
		key, text = "one", head+" towards both relay ports; one mapping per socket, so direct connections are plausible from here"
	default:
		key, text = "many", head+fmt.Sprintf(" and %s; a mapping per destination (symmetric NAT), so direct connections need the other side to be reachable", probe)
	}
	return local + " " + outer.Addr().String() + " " + key, text
}

// logStatus writes one line per device: tunnel address, age of the last handshake, and which path it arrived on.
// Addresses of devices are left out.
func logStatus(dev *device.Device, bind *nest.Bind, outer *nested, ph *p2pHost) {
	state, err := dev.IpcGet()
	if err != nil {
		return
	}
	log.Print("status: begin")
	if outer != nil {
		log.Printf("status: relay path %s", outer.state.Load())
		last, _ := outer.sockErr.Load().(string)
		if last == "" {
			last = "none"
		}
		log.Printf("status: outer tunnel's socket has received %d datagram(s), last error %s", outer.bind.Received()["outer"], last)
	}
	for name, n := range bind.Received() {
		log.Printf("status: %s path has received %d datagram(s)", name, n)
	}
	var ip, via, handshake string
	var rx, tx uint64
	flush := func() {
		if ip != "" {
			log.Printf("status: device %s handshake %s via %s rx %d tx %d", ip, handshake, via, rx, tx)
		}
		ip, via, handshake, rx, tx = "", "-", "never", 0, 0
	}
	for _, line := range strings.Split(state, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "public_key":
			flush()
		case "allowed_ip":
			ip = strings.TrimSuffix(v, "/32")
		case "endpoint":
			via = "direct"
			if ap, err := netip.ParseAddrPort(v); err == nil && ap.Addr() == nest.RelayAddr {
				via = "relay"
			}
		case "last_handshake_time_sec":
			if sec, _ := strconv.ParseInt(v, 10, 64); sec > 0 {
				handshake = time.Since(time.Unix(sec, 0)).Round(time.Second).String() + " ago"
			}
		case "rx_bytes":
			rx, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			tx, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	flush()
	if ph != nil {
		for _, line := range ph.status() {
			log.Print("status: " + line)
		}
	}
	log.Print("status: end")
}
