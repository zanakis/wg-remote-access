package main

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

// startRelay returns the two outer ends (device side, backend side) and a channel closed when relay returns.
func startRelay(t *testing.T, limits timeouts) (device, backend *net.TCPConn, returned chan struct{}) {
	t.Helper()
	device, in := tcpPair(t)
	out, backend := tcpPair(t)
	returned = make(chan struct{})
	go func() {
		relay(context.Background(), in, func(context.Context) (net.Conn, error) { return out, nil }, limits)
		close(returned)
	}()
	return device, backend, returned
}

func wait(t *testing.T, returned chan struct{}, what string) {
	t.Helper()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatalf("relay still running: %s", what)
	}
}

func readAll(t *testing.T, c net.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHalfCloseStillDeliversTheReply(t *testing.T) {
	device, backend, returned := startRelay(t, timeouts{time.Hour, time.Hour})
	device.Write([]byte("request"))
	device.CloseWrite()
	if got := readAll(t, backend); got != "request" {
		t.Fatalf("backend got %q", got)
	}
	backend.Write([]byte("reply"))
	backend.Close()
	if got := readAll(t, device); got != "reply" {
		t.Fatalf("device got %q", got)
	}
	wait(t, returned, "both directions finished")
}

func TestSilentConnectionIsReaped(t *testing.T) {
	device, backend, returned := startRelay(t, timeouts{100 * time.Millisecond, time.Hour})
	wait(t, returned, "no bytes in either direction")
	if readAll(t, device) != "" || readAll(t, backend) != "" {
		t.Fatal("expected both ends closed")
	}
}

func TestTrafficInOneDirectionKeepsTheOtherAlive(t *testing.T) {
	device, backend, returned := startRelay(t, timeouts{300 * time.Millisecond, time.Hour})
	buf := make([]byte, 1)
	for i := 0; i < 10; i++ {
		backend.Write([]byte("x"))
		if _, err := io.ReadFull(device, buf); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	select {
	case <-returned:
		t.Fatal("relay ended although bytes were flowing")
	default:
	}
	device.Close()
	backend.Close()
	wait(t, returned, "both ends closed")
}

func TestHalfClosedConnectionIsReaped(t *testing.T) {
	device, _, returned := startRelay(t, timeouts{time.Hour, 100 * time.Millisecond})
	device.CloseWrite()
	wait(t, returned, "one side finished, the other silent")
}

func TestStalledReceiverIsReaped(t *testing.T) {
	device, _, returned := startRelay(t, timeouts{200 * time.Millisecond, time.Hour})
	go func() {
		chunk := make([]byte, 1<<20)
		for {
			if _, err := device.Write(chunk); err != nil {
				return
			}
		}
	}()
	wait(t, returned, "backend never reads")
}

func TestFailedDialClosesTheConnection(t *testing.T) {
	device, in := tcpPair(t)
	relay(context.Background(), in, func(context.Context) (net.Conn, error) { return nil, errors.New("refused") }, defaults)
	if readAll(t, device) != "" {
		t.Fatal("expected the connection closed")
	}
}

func TestServeHoldsAtTheLimitAndLeavesNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	context.AfterFunc(ctx, func() { ln.Close() })
	served := make(chan error, 1)
	go func() {
		served <- serve(ctx, forward{ln, func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", backendLn.Addr().String())
		}}, make(chan struct{}, 1), defaults)
	}()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	first, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	firstBackend := <-accepted
	select {
	case <-accepted:
		t.Fatal("second connection was forwarded beyond the limit of 1")
	case <-time.After(300 * time.Millisecond):
	}
	first.Close()
	firstBackend.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("second connection was never forwarded after the first ended")
	}
	second.Close()

	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	backendLn.Close()
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines: %d before, %d after", before, runtime.NumGoroutine())
		}
	}
}
