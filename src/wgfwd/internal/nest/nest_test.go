package nest

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// fakeConn is a socket that either fails every read or delivers the same datagram on every read.
type fakeConn struct {
	port   uint16
	broken bool
	once   sync.Once
	done   chan struct{}
}

func (c *fakeConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	default:
	}
	if c.broken {
		// Not temporary: wireguard-go stops reading on it.
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: syscall.ENETDOWN}
	}
	return copy(p, "datagram"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, nil
}

func (c *fakeConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *fakeConn) Close() error                              { c.once.Do(func() { close(c.done) }); return nil }
func (c *fakeConn) LocalAddr() net.Addr                       { return &net.UDPAddr{Port: int(c.port)} }
func (c *fakeConn) SetDeadline(time.Time) error               { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error           { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error          { return nil }

func TestReadErrorDoesNotEndReceiving(t *testing.T) {
	var (
		mu    sync.Mutex
		opens []*fakeConn
		ports []uint16
	)
	b := NewBind(Transport{Name: "direct", Open: func(port uint16) (net.PacketConn, error) {
		mu.Lock()
		defer mu.Unlock()
		ports = append(ports, port)
		switch len(ports) {
		case 2:
			return nil, errors.New("port in use")
		}
		c := &fakeConn{port: port, broken: len(ports) == 1, done: make(chan struct{})}
		opens = append(opens, c)
		return c, nil
	}})
	fns, port, err := b.Open(51820)
	if err != nil || port != 51820 {
		t.Fatalf("open: port %d, %v", port, err)
	}
	pkts, sizes, eps := [][]byte{make([]byte, 64)}, []int{0}, []conn.Endpoint{nil}
	got := make(chan error, 1)
	go func() {
		n, err := fns[0](pkts, sizes, eps)
		if err == nil && n != 1 {
			err = errors.New("no datagram")
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("the receive function returned %v, which ends wireguard-go's reading for good", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing received from the socket that replaced the failing one")
	}
	mu.Lock()
	if len(opens) != 2 || ports[1] != 51820 || ports[2] != 51820 {
		t.Fatalf("expected the socket to be opened again on its port, after one failed try; opened on %v", ports)
	}
	select {
	case <-opens[0].done:
	default:
		t.Fatal("the failing socket was left open")
	}
	mu.Unlock()
	if got := b.Received()["direct"]; got != 1 {
		t.Fatalf("received %d, want 1", got)
	}

	b.Close()
	if _, err := fns[0](pkts, sizes, eps); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("after Close the receive function returned %v, want net.ErrClosed", err)
	}
}
