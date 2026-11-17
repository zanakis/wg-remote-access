package p2p

import (
	"encoding/binary"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// tap sits between WireGuard and the tunnel interface. It takes the signalling datagrams out of what
// WireGuard has decrypted, and feeds the device's own into what WireGuard is about to encrypt, so signalling
// rides the tunnel without the operating system's network stack being involved: on Android the app has no
// socket inside its own VPN that it could rely on.
type tap struct {
	tun.Device
	host   netip.Addr
	handle func(payload []byte, to netip.Addr)
	// Called with the source address of packets the operating system sends into the tunnel.
	sawSource func(netip.Addr)

	inject chan []byte
	once   sync.Once
	pumped chan []byte
	failed chan struct{}
	err    error
	closed chan struct{}
	closer sync.Once
}

func (t *tap) Close() error {
	t.closer.Do(func() { close(t.closed) })
	return t.Device.Close()
}

func newTap(dev tun.Device, host netip.Addr, handle func([]byte, netip.Addr), sawSource func(netip.Addr)) *tap {
	return &tap{Device: dev, host: host, handle: handle, sawSource: sawSource,
		inject: make(chan []byte, 16), pumped: make(chan []byte, 64), failed: make(chan struct{}), closed: make(chan struct{})}
}

// send queues a signalling datagram for the host; it is dropped if the queue is full.
func (t *tap) send(from netip.Addr, payload []byte) {
	select {
	case t.inject <- udp4(from, t.host, SigPort, SigPort, payload):
	default:
	}
}

// pump reads the real interface in the background, because a blocked read there must not hold up a
// signalling datagram that is ready to go.
func (t *tap) pump(size, offset int) {
	n := t.Device.BatchSize()
	bufs, sizes := make([][]byte, n), make([]int, n)
	for i := range bufs {
		bufs[i] = make([]byte, size)
	}
	for {
		got, err := t.Device.Read(bufs, sizes, offset)
		for i := 0; i < got; i++ {
			if sizes[i] == 0 {
				continue
			}
			pkt := append([]byte(nil), bufs[i][offset:offset+sizes[i]]...)
			if src, ok := ipv4Source(pkt); ok {
				t.sawSource(src)
			}
			select {
			case t.pumped <- pkt:
			case <-t.closed:
			}
		}
		if err != nil {
			t.err = err
			close(t.failed)
			return
		}
	}
}

func (t *tap) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	t.once.Do(func() { go t.pump(len(bufs[0]), offset) })
	var pkt []byte
	select {
	case pkt = <-t.inject:
	case pkt = <-t.pumped:
	case <-t.failed:
		select {
		case pkt = <-t.pumped:
		default:
			return 0, t.err
		}
	}
	n := 1
	sizes[0] = copy(bufs[0][offset:], pkt)
	for n < len(bufs) {
		select {
		case pkt = <-t.pumped:
			sizes[n] = copy(bufs[n][offset:], pkt)
			n++
			continue
		default:
		}
		break
	}
	return n, nil
}

func (t *tap) Write(bufs [][]byte, offset int) (int, error) {
	var keep [][]byte
	taken := 0
	for i, buf := range bufs {
		payload, to, ok := t.signal(buf[offset:])
		if !ok {
			if taken > 0 {
				keep = append(keep, buf)
			}
			continue
		}
		if taken == 0 {
			keep = append(keep, bufs[:i]...)
		}
		taken++
		t.handle(payload, to)
	}
	if taken == 0 {
		return t.Device.Write(bufs, offset)
	}
	if len(keep) > 0 {
		if _, err := t.Device.Write(keep, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// signal returns the payload of a datagram from the host's signalling port, and the address it was sent to.
func (t *tap) signal(pkt []byte) (payload []byte, to netip.Addr, ok bool) {
	if len(pkt) < 28 || pkt[0] != 0x45 || pkt[9] != 17 {
		return nil, to, false
	}
	// More-fragments flag or a fragment offset: a signalling datagram is never fragmented.
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return nil, to, false
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total > len(pkt) || total < 28 || netip.AddrFrom4([4]byte(pkt[12:16])) != t.host {
		return nil, to, false
	}
	if binary.BigEndian.Uint16(pkt[20:22]) != SigPort || binary.BigEndian.Uint16(pkt[22:24]) != SigPort {
		return nil, to, false
	}
	if int(binary.BigEndian.Uint16(pkt[24:26])) != total-20 {
		return nil, to, false
	}
	return pkt[28:total], netip.AddrFrom4([4]byte(pkt[16:20])), true
}

func ipv4Source(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(pkt[12:16])), true
}

func checksum(sum uint32, b []byte) uint32 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func udp4(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	pkt := make([]byte, 28+len(payload))
	s, d := src.As4(), dst.As4()
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:], s[:])
	copy(pkt[16:], d[:])
	binary.BigEndian.PutUint16(pkt[10:], fold(checksum(0, pkt[:20])))
	binary.BigEndian.PutUint16(pkt[20:], sport)
	binary.BigEndian.PutUint16(pkt[22:], dport)
	binary.BigEndian.PutUint16(pkt[24:], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	sum := checksum(0, pkt[12:20])
	sum += 17 + uint32(8+len(payload))
	sum = checksum(sum, pkt[20:])
	ck := fold(sum)
	if ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[26:], ck)
	return pkt
}
