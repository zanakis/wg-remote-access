package upnp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const keeperPort = 41641

var (
	netA = netip.MustParseAddr("192.168.1.10")
	netB = netip.MustParseAddr("10.0.0.20")
)

type keeperHarness struct {
	t       *testing.T
	changes chan netip.AddrPort
	mu      sync.Mutex
	logs    []string
	nets    map[netip.Addr]*fakeIGD
	finds   atomic.Int32
	skew    atomic.Int64
	k       *Keeper
}

func setVar[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func newHarness(t *testing.T, nets map[netip.Addr]*fakeIGD) *keeperHarness {
	t.Helper()
	h := &keeperHarness{t: t, changes: make(chan netip.AddrPort, 64), nets: nets}
	allowLoopback(t)
	setVar(t, &pollInterval, 10*time.Millisecond)
	setVar(t, &keeperLease, 300*time.Millisecond)
	setVar(t, &permanentRecheck, 100*time.Millisecond)
	setVar(t, &backoffMin, 30*time.Millisecond)
	setVar(t, &backoffMax, 120*time.Millisecond)
	setVar(t, &renewRetry, 20*time.Millisecond)
	setVar(t, &closeTimeout, 300*time.Millisecond)
	setVar(t, &wallNow, func() time.Time { return time.Now().Round(0).Add(time.Duration(h.skew.Load())) })
	setVar(t, &discover, func(ctx context.Context, local netip.Addr) (*Gateway, error) {
		h.finds.Add(1)
		f := h.nets[local]
		if f == nil {
			return nil, errNoGateway
		}
		return probe(ctx, loopback, responder{src: loopback, location: f.location()})
	})
	h.k = NewKeeper(keeperPort, func(p netip.AddrPort) { h.changes <- p }, h.logf)
	t.Cleanup(h.k.Close)
	return h
}

func (h *keeperHarness) logf(format string, args ...any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, fmt.Sprintf(format, args...))
}

func (h *keeperHarness) logged(substr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, l := range h.logs {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

func (h *keeperHarness) allLogs() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.logs, "\n")
}

func (h *keeperHarness) next() netip.AddrPort {
	h.t.Helper()
	select {
	case p := <-h.changes:
		return p
	case <-time.After(3 * time.Second):
		h.t.Fatalf("no onChange; logs:\n%s", h.allLogs())
		return netip.AddrPort{}
	}
}

func (h *keeperHarness) quiet(d time.Duration) {
	h.t.Helper()
	select {
	case p := <-h.changes:
		h.t.Fatalf("unexpected onChange(%v)", p)
	case <-time.After(d):
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestKeeperMapsAndUnmapsOnClose(t *testing.T) {
	f := newFakeIGD(t)
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.NetworkChanged(netA)
	if p := h.next(); p != netip.MustParseAddrPort("203.0.113.7:41641") {
		t.Fatalf("onChange(%v)", p)
	}
	m, _, _ := f.snapshot()
	if e := m[keeperPort]; e.client != netA.String() || e.internal != keeperPort || e.desc != "wgfwd" {
		t.Fatalf("mapping = %+v", m)
	}
	if h.logged("mapping obtained: external UDP port 41641") != 1 {
		t.Fatalf("logs:\n%s", h.allLogs())
	}
	if strings.Contains(h.allLogs(), "203.0.113.7") {
		t.Fatalf("external IP logged:\n%s", h.allLogs())
	}
	h.k.Close()
	if m, _, _ := f.snapshot(); len(m) != 0 {
		t.Fatalf("mapping left after Close: %v", m)
	}
	h.k.Close()
	select {
	case p := <-h.changes:
		t.Fatalf("onChange(%v) after Close", p)
	default:
	}
}

func TestKeeperRenews(t *testing.T) {
	f := newFakeIGD(t)
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.NetworkChanged(netA)
	h.next()
	eventually(t, "three renewals", func() bool { _, adds, _ := f.snapshot(); return adds >= 4 })
	f.set(func(f *fakeIGD) { f.externalIP = "198.51.100.9" })
	if p := h.next(); p != netip.MustParseAddrPort("198.51.100.9:41641") {
		t.Fatalf("onChange(%v)", p)
	}
	if n := h.logged("upnp:"); n != 1 {
		t.Fatalf("renewals logged:\n%s", h.allLogs())
	}
}

func TestKeeperRenewKeepsRandomPort(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) { f.conflict[keeperPort] = true })
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.NetworkChanged(netA)
	first := h.next()
	if first.Port() == keeperPort {
		t.Fatalf("onChange(%v)", first)
	}
	eventually(t, "renewals", func() bool { _, adds, _ := f.snapshot(); return adds >= 5 })
	h.quiet(50 * time.Millisecond)
	if m, _, _ := f.snapshot(); len(m) != 1 {
		t.Fatalf("mappings = %v", m)
	}
}

func TestKeeperPermanentLease(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) { f.permanentOnly = true })
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.NetworkChanged(netA)
	h.next()
	if h.logged("lease permanent") != 1 {
		t.Fatalf("logs:\n%s", h.allLogs())
	}
	_, before, _ := f.snapshot()
	eventually(t, "re-add of the permanent mapping", func() bool { _, adds, _ := f.snapshot(); return adds >= before+2 })
	if m, _, _ := f.snapshot(); m[keeperPort].lease != 0 {
		t.Fatalf("mapping = %+v", m)
	}
}

func TestKeeperDoubleNAT(t *testing.T) {
	f := newFakeIGD(t)
	f.set(func(f *fakeIGD) { f.externalIP = "192.168.50.2" })
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.NetworkChanged(netA)
	eventually(t, "several attempts", func() bool { _, adds, _ := f.snapshot(); return adds >= 3 })
	h.quiet(20 * time.Millisecond)
	m, adds, deletes := f.snapshot()
	if len(m) != 0 || deletes < adds-1 {
		t.Fatalf("mappings = %v, adds %d, deletes %d", m, adds, deletes)
	}
	if h.logged("double NAT") != 1 {
		t.Fatalf("logs:\n%s", h.allLogs())
	}
}

func TestKeeperNetworkChange(t *testing.T) {
	fa, fb := newFakeIGD(t), newFakeIGD(t)
	fb.set(func(f *fakeIGD) { f.externalIP = "198.51.100.20" })
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: fa, netB: fb})
	h.k.NetworkChanged(netA)
	if p := h.next(); p.Addr() != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("onChange(%v)", p)
	}
	finds := h.finds.Load()
	h.k.NetworkChanged(netA)
	h.quiet(50 * time.Millisecond)
	if h.finds.Load() != finds {
		t.Fatal("unchanged address triggered discovery")
	}
	h.k.NetworkChanged(netB)
	if p := h.next(); p.IsValid() {
		t.Fatalf("onChange(%v), want zero", p)
	}
	if p := h.next(); p != netip.MustParseAddrPort("198.51.100.20:41641") {
		t.Fatalf("onChange(%v)", p)
	}
	_, _, deletesA := fa.snapshot()
	if deletesA != 0 {
		t.Fatal("old router was asked to delete")
	}
	if m, _, _ := fb.snapshot(); m[keeperPort].client != netB.String() {
		t.Fatalf("mapping on B = %v", m)
	}
	h.k.NetworkChanged(netip.Addr{})
	if p := h.next(); p.IsValid() {
		t.Fatalf("onChange(%v), want zero", p)
	}
	h.k.Close()
	if _, _, deletesB := fb.snapshot(); deletesB != 0 {
		t.Fatal("Close deleted a mapping on a network we left")
	}
}

func TestKeeperGatewayStopsAnswering(t *testing.T) {
	f := newFakeIGD(t)
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.NetworkChanged(netA)
	h.next()
	f.srv.Close()
	if p := h.next(); p.IsValid() {
		t.Fatalf("onChange(%v), want zero", p)
	}
	if h.logged("mapping lost") != 1 {
		t.Fatalf("logs:\n%s", h.allLogs())
	}
	finds := h.finds.Load()
	eventually(t, "rediscovery", func() bool { return h.finds.Load() >= finds+4 })
	if n := h.logged("no gateway"); n > 1 {
		t.Fatalf("no-gateway logged %d times", n)
	}
}

func TestKeeperNoGatewayLoggedOnce(t *testing.T) {
	h := newHarness(t, map[netip.Addr]*fakeIGD{})
	h.k.NetworkChanged(netA)
	eventually(t, "retries", func() bool { return h.finds.Load() >= 8 })
	if n := h.logged("no gateway"); n != 1 {
		t.Fatalf("no-gateway logged %d times:\n%s", n, h.allLogs())
	}
	h.k.NetworkChanged(netB)
	eventually(t, "retries on B", func() bool { return h.finds.Load() >= 12 })
	if n := h.logged("no gateway"); n != 2 {
		t.Fatalf("no-gateway logged %d times:\n%s", n, h.allLogs())
	}
}

func TestKeeperIgnoresNonPrivateNetwork(t *testing.T) {
	h := newHarness(t, map[netip.Addr]*fakeIGD{})
	h.k.NetworkChanged(netip.Addr{})
	h.k.NetworkChanged(netip.MustParseAddr("100.64.3.4"))
	h.k.NetworkChanged(netip.MustParseAddr("8.8.4.4"))
	h.quiet(50 * time.Millisecond)
	if h.finds.Load() != 0 {
		t.Fatal("discovery on a non-private network")
	}
}

func TestKeeperRenewsAfterSleep(t *testing.T) {
	f := newFakeIGD(t)
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.Close()
	setVar(t, &keeperLease, 30*time.Minute)
	h.k = NewKeeper(keeperPort, func(p netip.AddrPort) { h.changes <- p }, h.logf)
	t.Cleanup(h.k.Close)
	h.k.NetworkChanged(netA)
	h.next()
	_, adds, _ := f.snapshot()
	time.Sleep(50 * time.Millisecond)
	if _, now, _ := f.snapshot(); now != adds {
		t.Fatal("renewed before it was due")
	}
	h.skew.Store(int64(11 * time.Minute))
	eventually(t, "renewal after wall-clock jump", func() bool { _, now, _ := f.snapshot(); return now > adds })
}

func TestKeeperCloseWithoutMapping(t *testing.T) {
	k := NewKeeper(keeperPort, nil, nil)
	done := make(chan struct{})
	go func() { k.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close hung")
	}
}

func TestKeeperCloseBoundedWhenRouterHangs(t *testing.T) {
	f := newFakeIGD(t)
	h := newHarness(t, map[netip.Addr]*fakeIGD{netA: f})
	h.k.NetworkChanged(netA)
	h.next()
	f.hang.Store(true)
	start := time.Now()
	h.k.Close()
	if d := time.Since(start); d > closeTimeout+time.Second {
		t.Fatalf("Close took %v", d)
	}
	f.hang.Store(false)
}

func TestKeeperCloseDuringDiscovery(t *testing.T) {
	h := newHarness(t, nil)
	h.k.Close()
	started := make(chan struct{}, 1)
	setVar(t, &discover, func(ctx context.Context, _ netip.Addr) (*Gateway, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, errors.Join(errNoGateway, ctx.Err())
	})
	h.k = NewKeeper(keeperPort, func(p netip.AddrPort) { h.changes <- p }, h.logf)
	h.k.NetworkChanged(netA)
	<-started
	start := time.Now()
	h.k.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %v", d)
	}
	if h.logged("no gateway") != 0 {
		t.Fatalf("logs:\n%s", h.allLogs())
	}
}
