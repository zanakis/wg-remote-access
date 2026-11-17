// wgfwd terminates WireGuard in-process (gVisor netstack, no TUN device, no root) and forwards TCP between the
// tunnel and loopback. Modelled on wireguard-go's tun/netstack/examples/http_server.go.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wgfwd/internal/nest"
	"wgfwd/p2p"
)

const (
	// The WireGuard Android app defaults to 1280; matching it keeps encapsulated packets below every common
	// path MTU instead of relying on fragmentation.
	mtu = 1280

	dialTimeout    = 5 * time.Second
	maxConfigBytes = 1 << 20
)

type timeouts struct {
	// Longer than httpd's 1800 s proxy timeout, so a live but silent request is ended by httpd and never here.
	// This only reaps connections whose peer vanished without a FIN: gVisor's TCP has no keepalive by default.
	idle time.Duration
	// Once one side has finished sending, the other gets this long between bytes to finish too.
	halfClosed time.Duration
}

var defaults = timeouts{idle: 35 * time.Minute, halfClosed: 2 * time.Minute}

type peerBlock struct {
	key  device.NoisePublicKey
	uapi string
	ips  []netip.Prefix
}

type config struct {
	device string
	peers  string
	npeers int
	blocks []peerBlock
}

// readConfig returns the file's UAPI lines, split at the first peer so a reload can change peers without
// touching the private key or rebinding the listen port. Blank lines and # comments are dropped.
//
// A peer's lines are also kept per peer, because a reload applies only the difference between two files. That
// is sound only if a file means the same whatever was applied before it, so what would make it depend on order
// or on earlier state is refused here: a key that appears twice, an address given to two peers (WireGuard
// moves it to the later one, and taking that one away again would not give it back), and UAPI's commands.
// Everything else is interpreted by wireguard-go alone.
func readConfig(path string) (config, error) {
	var c config
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return c, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !st.Mode().IsRegular():
		return c, fmt.Errorf("%s is not a regular file", path)
	case !ok || sys.Uid != uint32(os.Getuid()):
		return c, fmt.Errorf("%s is not owned by the user running wgfwd", path)
	case st.Mode().Perm()&0o077 != 0:
		return c, fmt.Errorf("%s has mode %04o; it holds private keys and must not be accessible to group or others (chmod 600)", path, st.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return c, err
	}
	if len(data) > maxConfigBytes {
		return c, fmt.Errorf("%s is larger than %d bytes", path, maxConfigBytes)
	}
	var dev, peers strings.Builder
	holder := map[netip.Prefix]int{}
	seen := map[device.NoisePublicKey]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// No message below quotes the line: wireguard-go does in its own errors, and the line could be a key.
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return c, fmt.Errorf("%s line %d: expected key=value", path, i+1)
		}
		if key == "public_key" {
			var b peerBlock
			if b.key.FromHex(value) != nil {
				return c, fmt.Errorf("%s line %d: public_key must be 64 hexadecimal digits", path, i+1)
			}
			if seen[b.key] {
				return c, fmt.Errorf("%s line %d: this public_key appears a second time", path, i+1)
			}
			seen[b.key] = true
			c.blocks = append(c.blocks, b)
		}
		if len(c.blocks) == 0 {
			dev.WriteString(line + "\n")
			continue
		}
		n := len(c.blocks) - 1
		switch key {
		case "allowed_ip":
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return c, fmt.Errorf("%s line %d: allowed_ip must be ADDRESS/BITS", path, i+1)
			}
			prefix = prefix.Masked()
			if other, taken := holder[prefix]; !taken {
				holder[prefix] = n
				c.blocks[n].ips = append(c.blocks[n].ips, prefix)
			} else if other != n {
				return c, fmt.Errorf("%s line %d: %s is already another peer's allowed_ip", path, i+1, prefix)
			}
		case "remove", "update_only", "replace_allowed_ips":
			return c, fmt.Errorf("%s line %d: %s is a command, not a setting", path, i+1, key)
		}
		c.blocks[n].uapi += line + "\n"
		peers.WriteString(line + "\n")
	}
	c.device, c.peers, c.npeers = dev.String(), peers.String(), len(c.blocks)
	return c, nil
}

var keyLike = regexp.MustCompile(`[0-9A-Za-z+/]{32,}=*`)

// redact keeps anything key-shaped out of the log, whatever wireguard-go chooses to quote from the configuration.
func redact(s string) string { return keyLike.ReplaceAllString(s, "[redacted]") }

func ipcSet(dev *device.Device, uapi string) error {
	if err := dev.IpcSet(uapi); err != nil {
		return errors.New(redact(err.Error()))
	}
	return nil
}

// delta returns the UAPI operations that turn prev's peers into next's and leave alone every peer whose lines
// are the same in both, so that peer keeps its session. A peer whose lines differ is removed and added again
// rather than updated: an update would keep whatever the new lines no longer mention, such as a preshared key
// or an address.
func delta(prev, next []peerBlock) (ops string, added, removed, changed int) {
	was := make(map[device.NoisePublicKey]string, len(prev))
	for _, b := range prev {
		was[b.key] = b.uapi
	}
	is := make(map[device.NoisePublicKey]string, len(next))
	for _, b := range next {
		is[b.key] = b.uapi
	}
	// Removals come first: wireguard-go applies line by line and stops at the first it refuses, and a
	// revocation must be in force by then.
	var drop, add strings.Builder
	for _, b := range prev {
		now, stays := is[b.key]
		switch {
		case !stays:
			removed++
		case now != b.uapi:
			changed++
		default:
			continue
		}
		drop.WriteString("public_key=" + hex.EncodeToString(b.key[:]) + "\nremove=true\n")
	}
	for _, b := range next {
		old, known := was[b.key]
		if known && old == b.uapi {
			continue
		}
		if !known {
			added++
		}
		add.WriteString(b.uapi)
	}
	return drop.String() + add.String(), added, removed, changed
}

// audit compares wireguard-go's own list of peers and their addresses with the file's. A reload is worked out
// from the previous file and not from that list, so this is what notices if the two have come apart.
func audit(dev *device.Device, want []peerBlock) error {
	differs := errors.New("the peers wireguard-go holds are not the ones in the configuration")
	state, err := dev.IpcGet()
	if err != nil {
		return differs
	}
	got := map[device.NoisePublicKey]map[netip.Prefix]bool{}
	var ips map[netip.Prefix]bool
	for _, line := range strings.Split(state, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "public_key":
			var key device.NoisePublicKey
			if key.FromHex(v) != nil {
				return differs
			}
			ips = map[netip.Prefix]bool{}
			got[key] = ips
		case "allowed_ip":
			prefix, err := netip.ParsePrefix(v)
			if err != nil || ips == nil {
				return differs
			}
			ips[prefix.Masked()] = true
		}
	}
	if len(got) != len(want) {
		return differs
	}
	for _, b := range want {
		ips, ok := got[b.key]
		if !ok || len(ips) != len(b.ips) {
			return differs
		}
		for _, prefix := range b.ips {
			if !ips[prefix] {
				return differs
			}
		}
	}
	return nil
}

// reload applies the file's peers to a running device. After an error the device may be anywhere between the
// old list and the new one, and the caller must not carry on with it.
func reload(dev *device.Device, path string, cur config) (next config, summary string, err error) {
	if next, err = readConfig(path); err != nil {
		return cur, "", err
	}
	if next.device != cur.device {
		return cur, "", errors.New("interface settings changed, which takes a restart")
	}
	ops, added, removed, changed := delta(cur.blocks, next.blocks)
	if ops != "" {
		if err := ipcSet(dev, ops); err != nil {
			return cur, "", err
		}
	}
	if err := audit(dev, next.blocks); err != nil {
		return cur, "", err
	}
	return next, fmt.Sprintf("%d added, %d removed, %d changed, %d kept", added, removed, changed, next.npeers-added-changed), nil
}

func logger(verbose bool, prefix string) *device.Logger {
	logf := func(format string, args ...any) { log.Print(prefix + redact(fmt.Sprintf(format, args...))) }
	l := &device.Logger{Verbosef: device.DiscardLogf, Errorf: logf}
	if verbose {
		l.Verbosef = logf
	}
	return l
}

type dialFunc func(ctx context.Context) (net.Conn, error)

type forward struct {
	listener net.Listener
	dial     dialFunc
}

type pairs []string

func (p *pairs) String() string     { return strings.Join(*p, " ") }
func (p *pairs) Set(s string) error { *p = append(*p, s); return nil }

func loopback(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return ap, err
	}
	if !ap.Addr().IsLoopback() {
		return ap, fmt.Errorf("%s is not a loopback address", s)
	}
	return ap, nil
}

// listen opens every configured forward. With tnet == nil nothing is opened and the mappings are only validated.
func listen(tnet *netstack.Net, addr netip.Addr, serverSide, clientSide pairs) ([]forward, error) {
	var fwds []forward
	for _, s := range serverSide {
		from, to, _ := strings.Cut(s, "=")
		port, err := strconv.ParseUint(from, 10, 16)
		if err != nil || port == 0 {
			return fwds, fmt.Errorf("-forward %q: want PORT=LOOPBACK_IP:PORT", s)
		}
		target, err := loopback(to)
		if err != nil {
			return fwds, fmt.Errorf("-forward %q: %v", s, err)
		}
		if tnet == nil {
			continue
		}
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(addr, uint16(port)))
		if err != nil {
			return fwds, fmt.Errorf("-forward %q: %v", s, err)
		}
		dialer := net.Dialer{Timeout: dialTimeout}
		fwds = append(fwds, forward{ln, func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", target.String())
		}})
	}
	for _, s := range clientSide {
		from, to, _ := strings.Cut(s, "=")
		local, err := loopback(from)
		if err != nil {
			return fwds, fmt.Errorf("-client-forward %q: %v", s, err)
		}
		target, err := netip.ParseAddrPort(to)
		if err != nil {
			return fwds, fmt.Errorf("-client-forward %q: want LOOPBACK_IP:PORT=TUNNEL_IP:PORT", s)
		}
		if tnet == nil {
			continue
		}
		ln, err := net.Listen("tcp", local.String())
		if err != nil {
			return fwds, fmt.Errorf("-client-forward %q: %v", s, err)
		}
		fwds = append(fwds, forward{ln, func(ctx context.Context) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()
			return tnet.DialContextTCPAddrPort(ctx, target)
		}})
	}
	return fwds, nil
}

// serve takes a slot before accepting, so at the limit new connections wait in the listener's backlog
// instead of being accepted and held.
func serve(ctx context.Context, f forward, slots chan struct{}, t timeouts) error {
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		c, err := f.listener.Accept()
		if err != nil {
			<-slots
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept on %s: %w", f.listener.Addr(), err)
		}
		go func() {
			defer func() { <-slots }()
			relay(ctx, c, f.dial, t)
		}()
	}
}

var lastDropLogged atomic.Int64

func relay(ctx context.Context, in net.Conn, dial dialFunc, t timeouts) {
	defer in.Close()
	out, err := dial(ctx)
	if err != nil {
		// At most one line a second: a device retrying against a dead backend must not be able to fill the disk.
		if now := time.Now().Unix(); ctx.Err() == nil && lastDropLogged.Swap(now) != now {
			log.Printf("connection to %s dropped: %v", in.LocalAddr(), err)
		}
		return
	}
	defer out.Close()
	stop := context.AfterFunc(ctx, func() { in.Close(); out.Close() })
	defer stop()

	// One deadline for both connections, pushed forward by bytes in either direction. Every blocking read and
	// write is therefore bounded, which is what guarantees both pumps return.
	var mu sync.Mutex
	idle := t.idle
	touch := func() {
		mu.Lock()
		defer mu.Unlock()
		deadline := time.Now().Add(idle)
		in.SetDeadline(deadline)
		out.SetDeadline(deadline)
	}
	touch()

	done := make(chan error, 2)
	go func() { done <- pump(out, in, touch) }()
	go func() { done <- pump(in, out, touch) }()
	if err := <-done; err != nil {
		in.Close()
		out.Close()
	} else {
		mu.Lock()
		idle = t.halfClosed
		mu.Unlock()
		touch()
	}
	<-done
}

// pump copies src to dst until EOF, then passes the half-close on.
func pump(dst, src net.Conn, touch func()) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			touch()
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			if hc, ok := dst.(interface{ CloseWrite() error }); ok {
				return hc.CloseWrite()
			}
			return dst.Close()
		}
		if err != nil {
			return err
		}
	}
}

func run() error {
	var serverSide, clientSide pairs
	configPath := flag.String("config", "", "WireGuard configuration in UAPI format (wg's key=value lines); must be mode 0600")
	addrFlag := flag.String("addr", "", "this endpoint's IP address inside the tunnel")
	check := flag.Bool("check", false, "validate the configuration and the forwards, then exit without opening any socket")
	verbose := flag.Bool("v", false, "log WireGuard handshake and peer events")
	maxConns := flag.Int("max-conns", 128, "forwarded connections allowed at once")
	relayConfig := flag.String("relay-config", "", "outer tunnel to a wgrelay server, in the same format and mode as -config; devices then reach this endpoint through the relay")
	direct := flag.Bool("direct", true, "also use a UDP socket of this machine (listen_port), for devices that reach it without the relay")
	natPort := flag.Uint("natcheck-port", 0, "the relay's device port; with it, each new network is tested once for how it maps addresses, and the result is logged")
	p2pMode := flag.Bool("p2p", false, "look for direct paths. With -relay-config this is the machine devices tunnel to, and it needs -direct and -natcheck-port; without, this is a device whose configured endpoint is the relay")
	useUPnP := flag.Bool("upnp", false, "with -p2p and -relay-config: ask the router for a port mapping to the direct socket")
	var static, lookups pairs
	flag.Var(&static, "p2p-candidate", "IP:PORT  an address that reaches the direct socket, such as a port forward made by hand (repeatable)")
	flag.Var(&lookups, "p2p-lookup", "IP:PORT  as a device: a further address at which to ask for the host when the relay does not answer (repeatable)")
	flag.Var(&serverSide, "forward", "PORT=LOOPBACK_IP:PORT  accept TCP on the tunnel address and forward it to loopback (repeatable)")
	flag.Var(&clientSide, "client-forward", "LOOPBACK_IP:PORT=TUNNEL_IP:PORT  accept TCP on loopback and forward it into the tunnel (repeatable)")
	flag.Parse()
	addr, err := netip.ParseAddr(*addrFlag)
	if err != nil || *configPath == "" || flag.NArg() != 0 || *maxConns < 1 || *natPort > 65535 {
		flag.Usage()
		return errors.New("-config and -addr are required")
	}
	if !*direct && *relayConfig == "" {
		return errors.New("-direct=false leaves no transport without -relay-config")
	}
	hostMode, deviceMode := *p2pMode && *relayConfig != "", *p2pMode && *relayConfig == ""
	if hostMode && !*direct {
		return errors.New("-p2p needs the direct socket: remove -direct=false")
	}
	var candidates []netip.AddrPort
	for _, s := range static {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return fmt.Errorf("-p2p-candidate %q: want IP:PORT", s)
		}
		candidates = append(candidates, ap)
	}
	var lookupAt []netip.AddrPort
	for _, s := range lookups {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return fmt.Errorf("-p2p-lookup %q: want IP:PORT", s)
		}
		lookupAt = append(lookupAt, ap)
	}

	// Registered before the file is read, so a SIGHUP sent right after a change is never lost or fatal.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg, err := readConfig(*configPath)
	if err != nil {
		return err
	}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, mtu)
	if err != nil {
		return err
	}
	var outer *nested
	if *relayConfig != "" {
		if outer, err = newNested(*relayConfig, uint16(*natPort), *verbose); err != nil {
			return fmt.Errorf("%s: %w", *relayConfig, err)
		}
		defer outer.dev.Close()
	}
	var transports []nest.Transport
	var ph *p2pHost
	switch {
	case hostMode:
		if ph, err = newP2PHost(tnet, addr, outer, candidates); err != nil {
			return err
		}
		ph.private = uapiValue(cfg.device, "private_key")
		ph.setPeers(cfg.blocks)
		transports = append(transports, ph.transport())
	case *direct:
		transports = append(transports, nest.UDP4("direct", nil))
	}
	if outer != nil {
		transports = append(transports, outer.transport())
	}
	bind := nest.NewBind(transports...)
	bind.Logf = func(format string, args ...any) { log.Printf("wireguard: "+format, args...) }
	if ph != nil {
		ph.attach(bind)
	}
	var wgBind conn.Bind = bind
	var wgTun tun.Device = nest.QuietTUN{Device: tdev}
	var self *p2p.Device
	if deviceMode {
		dcfg, ok := p2p.FromUAPI(cfg.device + cfg.peers)
		if !ok {
			return errors.New("-p2p without -relay-config needs a peer with an IPv4 endpoint and one IPv4 address routed to it")
		}
		dcfg.Logf, dcfg.Lookup = log.Printf, lookupAt
		self = p2p.NewDevice(dcfg)
		wgBind, wgTun = self.Bind(), self.WrapTUN(wgTun)
	}
	dev := device.NewDevice(wgTun, wgBind, logger(*verbose, "wireguard: "))
	defer dev.Close()
	if err := ipcSet(dev, cfg.device+cfg.peers); err != nil {
		return fmt.Errorf("%s: %w", *configPath, err)
	}
	if self != nil {
		// WireGuard keeps the configured endpoint; which path a packet takes is the transport's decision.
		dev.DisableSomeRoamingForBrokenMobileSemantics()
	}
	if err := audit(dev, cfg.blocks); err != nil {
		return fmt.Errorf("%s: %w", *configPath, err)
	}
	if *check {
		_, err := listen(nil, addr, serverSide, clientSide)
		return err
	}
	if outer != nil {
		if err := outer.dev.Up(); err != nil {
			return err
		}
		go outer.watch(ctx)
	}
	if err := dev.Up(); err != nil {
		return err
	}
	if ph != nil {
		ph.start(ctx, dev, bind, *useUPnP)
		defer ph.close()
	}

	fwds, err := listen(tnet, addr, serverSide, clientSide)
	for _, f := range fwds {
		defer f.listener.Close()
		context.AfterFunc(ctx, func() { f.listener.Close() })
	}
	if err != nil {
		return err
	}
	slots := make(chan struct{}, *maxConns)
	failed := make(chan error, len(fwds))
	for _, f := range fwds {
		go func() { failed <- serve(ctx, f, slots, defaults) }()
	}
	paths := make([]string, len(transports))
	for i, t := range transports {
		paths[i] = t.Name
	}
	if self != nil {
		paths = []string{"the relay, and a direct path when one answers"}
	}
	log.Printf("up: %d peer(s), %d forward(s), reachable over: %s", cfg.npeers, len(fwds), strings.Join(paths, ", "))

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			if err != nil {
				return err
			}
		case <-usr1:
			logStatus(dev, bind, outer, ph)
			if self != nil {
				log.Printf("status: path to the host: %s", self.Path())
			}
		case <-hup:
			next, summary, err := reload(dev, *configPath, cfg)
			if err != nil {
				// Exiting is the fail-closed choice: carrying on would keep serving a peer the file may have just
				// revoked. Under launchd a fresh process follows and reads the whole file.
				return fmt.Errorf("reload: %w", err)
			}
			cfg = next
			if ph != nil {
				ph.setPeers(cfg.blocks)
			}
			log.Printf("reloaded: %d peer(s): %s", cfg.npeers, summary)
		}
	}
}

func main() {
	if err := run(); err != nil {
		log.Fatalf("wgfwd: %v", err)
	}
}
