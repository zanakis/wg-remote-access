package upnp

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

const mappingDescription = "wgfwd"

var (
	keeperLease      = 30 * time.Minute
	permanentRecheck = 10 * time.Minute
	pollInterval     = 15 * time.Second
	backoffMin       = time.Minute
	// An hour, because most networks a laptop visits have no gateway to find, and repeating the multicast
	// search there every few minutes would make it a noisy guest.
	backoffMax      = time.Hour
	renewRetry      = time.Minute
	closeTimeout    = 2 * time.Second
	discoverTimeout = 10 * time.Second
	opTimeout       = 10 * time.Second
	discover        = Discover
	wallNow         = func() time.Time { return time.Now().Round(0) }
)

// Keeper holds one mapping for as long as it lives and the machine stays on a network that grants one.
type Keeper struct {
	port     uint16
	onChange func(public netip.AddrPort)
	logf     func(format string, args ...any)

	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	wake      chan struct{}
	closeOnce sync.Once

	mu        sync.Mutex
	local     netip.Addr
	gen       uint64
	netCancel context.CancelFunc
}

type session struct {
	local  netip.Addr
	ctx    context.Context
	cancel context.CancelFunc

	gw       *Gateway
	external uint16
	lease    time.Duration
	next     time.Time
	backoff  time.Duration
	failures int

	loggedNoGateway bool
	loggedFailure   bool
	loggedDoubleNAT bool
}

// NewKeeper starts the keeper. port is the local UDP port to expose. onChange is called (from the keeper's
// goroutine, never concurrently with itself) with the public address:port that now reaches the socket, or with
// the zero AddrPort when there is none any more. logf may be nil.
func NewKeeper(port uint16, onChange func(public netip.AddrPort), logf func(format string, args ...any)) *Keeper {
	if onChange == nil {
		onChange = func(netip.AddrPort) {}
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	k := &Keeper{
		port:     port,
		onChange: onChange,
		logf:     logf,
		ctx:      ctx,
		cancel:   cancel,
		done:     make(chan struct{}),
		wake:     make(chan struct{}, 1),
	}
	go k.run()
	return k
}

// NetworkChanged tells the keeper which local IPv4 address the machine now has on its default route
// (zero value: no network). Safe to call from any goroutine, cheap, idempotent for an unchanged address.
func (k *Keeper) NetworkChanged(local netip.Addr) {
	local = local.Unmap()
	k.mu.Lock()
	if local == k.local {
		k.mu.Unlock()
		return
	}
	k.local = local
	k.gen++
	if k.netCancel != nil {
		k.netCancel()
		k.netCancel = nil
	}
	k.mu.Unlock()
	select {
	case k.wake <- struct{}{}:
	default:
	}
}

// Close removes the mapping if one is held (bounded to about two seconds) and stops the keeper.
func (k *Keeper) Close() {
	k.closeOnce.Do(k.cancel)
	<-k.done
}

func (k *Keeper) run() {
	defer close(k.done)
	var (
		s        *session
		gen      uint64
		reported netip.AddrPort
	)
	report := func(p netip.AddrPort) {
		if p == reported || k.ctx.Err() != nil {
			return
		}
		reported = p
		k.onChange(p)
	}
	for {
		if s != nil && s.ctx.Err() == nil && !wallNow().Before(s.next) {
			k.step(s, report)
		}
		d := pollInterval
		if s != nil {
			d = min(d, max(s.next.Sub(wallNow()), 0))
		}
		t := time.NewTimer(d)
		select {
		case <-k.ctx.Done():
			t.Stop()
			k.release(s)
			return
		case <-k.wake:
		case <-t.C:
		}
		t.Stop()

		k.mu.Lock()
		if k.gen == gen {
			k.mu.Unlock()
			continue
		}
		gen = k.gen
		local := k.local
		s = nil
		if local.Is4() && allowed(local) {
			ctx, cancel := context.WithCancel(k.ctx)
			k.netCancel = cancel
			s = &session{local: local, ctx: ctx, cancel: cancel, next: wallNow(), backoff: backoffMin}
		}
		k.mu.Unlock()
		if reported.IsValid() {
			k.logf("upnp: mapping lost: network changed")
			report(netip.AddrPort{})
		}
	}
}

func (k *Keeper) step(s *session, report func(netip.AddrPort)) {
	if s.gw == nil {
		k.establish(s, report)
	} else {
		k.renew(s, report)
	}
}

func (k *Keeper) findGateway(s *session) (*Gateway, error) {
	var err error
	for range 2 {
		ctx, cancel := context.WithTimeout(s.ctx, discoverTimeout)
		var gw *Gateway
		gw, err = discover(ctx, s.local)
		cancel()
		if err == nil {
			return gw, nil
		}
		if s.ctx.Err() != nil {
			break
		}
	}
	return nil, err
}

func (k *Keeper) obtain(s *session, gw *Gateway, prefer uint16, lease time.Duration) (uint16, time.Duration, netip.Addr, error) {
	ctx, cancel := context.WithTimeout(s.ctx, opTimeout)
	defer cancel()
	ext, got, err := gw.mapPort(ctx, netip.AddrPortFrom(s.local, k.port), prefer, lease, mappingDescription)
	if err != nil {
		return 0, 0, netip.Addr{}, err
	}
	ip, err := gw.ExternalIP(ctx)
	if err != nil {
		return ext, got, netip.Addr{}, err
	}
	return ext, got, ip, nil
}

func (s *session) retryLater() {
	s.next = wallNow().Add(s.backoff)
	s.backoff = min(2*s.backoff, backoffMax)
}

func renewInterval(lease time.Duration) time.Duration {
	if lease > 0 {
		return lease / 3
	}
	return permanentRecheck
}

func leaseText(lease time.Duration) string {
	if lease == 0 {
		return "permanent"
	}
	return lease.String()
}

func (k *Keeper) unmapQuietly(s *session, gw *Gateway, ext uint16) {
	ctx, cancel := context.WithTimeout(s.ctx, closeTimeout)
	defer cancel()
	_ = gw.Unmap(ctx, ext)
}

func (k *Keeper) doubleNAT(s *session, gw *Gateway, ext uint16) {
	k.unmapQuietly(s, gw, ext)
	if !s.loggedDoubleNAT {
		s.loggedDoubleNAT = true
		k.logf("upnp: the router's own external address is not public (double NAT); not using UPnP on this network")
	}
}

func (k *Keeper) establish(s *session, report func(netip.AddrPort)) {
	gw, err := k.findGateway(s)
	if s.ctx.Err() != nil {
		return
	}
	if err != nil {
		if !s.loggedNoGateway {
			s.loggedNoGateway = true
			k.logf("upnp: no gateway on this network")
		}
		s.retryLater()
		return
	}
	ext, got, ip, err := k.obtain(s, gw, k.port, keeperLease)
	if s.ctx.Err() != nil {
		return
	}
	if err != nil {
		if ext != 0 {
			k.unmapQuietly(s, gw, ext)
		}
		if !s.loggedFailure {
			s.loggedFailure = true
			k.logf("upnp: gateway refused the mapping: %v", err)
		}
		s.retryLater()
		return
	}
	if !isPublicIPv4(ip) {
		k.doubleNAT(s, gw, ext)
		s.retryLater()
		return
	}
	s.gw, s.external, s.lease = gw, ext, got
	s.failures = 0
	s.backoff = backoffMin
	s.next = wallNow().Add(renewInterval(got))
	k.logf("upnp: mapping obtained: external UDP port %d, lease %s", ext, leaseText(got))
	report(netip.AddrPortFrom(ip, ext))
}

func (k *Keeper) renew(s *session, report func(netip.AddrPort)) {
	ext, got, ip, err := k.obtain(s, s.gw, s.external, s.lease)
	if s.ctx.Err() != nil {
		return
	}
	if err == nil && !isPublicIPv4(ip) {
		k.doubleNAT(s, s.gw, ext)
		k.lose(s, report, "router's external address is no longer public")
		return
	}
	if err != nil {
		s.failures++
		if s.failures < 2 {
			s.next = wallNow().Add(renewRetry)
			return
		}
		k.lose(s, report, err.Error())
		return
	}
	s.failures = 0
	if ext != s.external || got != s.lease {
		k.logf("upnp: mapping changed: external UDP port %d, lease %s", ext, leaseText(got))
	}
	s.external, s.lease = ext, got
	s.next = wallNow().Add(renewInterval(got))
	report(netip.AddrPortFrom(ip, ext))
}

func (k *Keeper) lose(s *session, report func(netip.AddrPort), why string) {
	k.logf("upnp: mapping lost: %s", why)
	s.gw, s.external, s.lease = nil, 0, 0
	s.failures = 0
	s.backoff = backoffMin
	s.retryLater()
	report(netip.AddrPort{})
}

func (k *Keeper) release(s *session) {
	if s == nil || s.gw == nil || s.external == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	if err := s.gw.Unmap(ctx, s.external); err == nil {
		k.logf("upnp: mapping removed")
	}
}
