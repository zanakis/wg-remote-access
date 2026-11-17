// Package p2p finds a direct path between a device and the machine it tunnels to, underneath WireGuard, and
// falls back to the relay whenever that path stops proving itself. The protocol and its review are in P2P.md.
//
// It imports nothing of this module, so the same files are compiled into the Android app's Go backend.
package p2p

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// WireGuard's four message types are 1 to 4 in the first byte, so a datagram starting with 'w' is never one.
	magic   = "wgp1"
	TagSize = 8
	KeySize = chacha20poly1305.KeySize

	headerSize = len(magic) + TagSize + chacha20poly1305.NonceSizeX
	txidSize   = 8
	minProbe   = headerSize + 1 + txidSize + 4 + chacha20poly1305.Overhead
	// The largest datagram WireGuard sends for a tunnel MTU of 1280. A path is used only after a probe of this
	// size has crossed it both ways, so a path that passes small packets and drops full ones is never chosen.
	FullProbe = 1280 + 32

	// SigPort is the UDP port, inside the tunnel, on which the two ends exchange candidates.
	SigPort = 51821

	maxSignal = 1200
	maxCands  = 8

	// A lookup is how a device finds the host on a local network when the relay does not answer. Question
	// and answer start with these bytes and have one size, so the answer is never the larger of the two and
	// neither shows what it holds.
	lookMagic  = "wgl1"
	LookSize   = 400
	lookHeader = len(lookMagic) + chacha20poly1305.NonceSizeX
	maxLook    = LookSize - lookHeader - chacha20poly1305.Overhead - 1 - txidSize - 2
	// LookupPort is where a device asks when nothing has told it the host's port: the configuration a device
	// is given names the relay only.
	LookupPort = 51820
)

type kind byte

// The direction is part of the sealed kind, so neither end accepts its own probes reflected back at it.
const (
	pingFromDevice kind = 1
	pongFromHost   kind = 2
	pingFromHost   kind = 3
	pongFromDevice kind = 4
	lookAsk        kind = 5
	lookFound      kind = 6
)

type probe struct {
	kind kind
	txid [txidSize]byte
	// In the host's probes: the number of the offer they belong to. The device takes a probe from the host
	// only for the offer it has just received, so one recorded today is worth nothing tomorrow.
	seq uint32
}

func IsProbe(pkt []byte) bool {
	return len(pkt) >= minProbe && string(pkt[:len(magic)]) == magic
}

func probeTag(pkt []byte) (tag [TagSize]byte) {
	copy(tag[:], pkt[len(magic):])
	return tag
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("wrong key size")
	}
	return chacha20poly1305.NewX(key)
}

// sealProbe pads the packet to size bytes, between the smallest probe and the largest WireGuard datagram. An
// answer is sealed to the size of the probe it answers, so it is never the larger of the two.
func sealProbe(aead cipher.AEAD, tag [TagSize]byte, p probe, size int) []byte {
	size = min(max(size, minProbe), FullProbe)
	plain := make([]byte, size-headerSize-chacha20poly1305.Overhead)
	plain[0] = byte(p.kind)
	copy(plain[1:], p.txid[:])
	binary.BigEndian.PutUint32(plain[1+txidSize:], p.seq)
	out := make([]byte, headerSize, size)
	copy(out, magic)
	copy(out[len(magic):], tag[:])
	nonce := out[len(magic)+TagSize : headerSize]
	rand.Read(nonce)
	return aead.Seal(out, nonce, plain, out[:len(magic)+TagSize])
}

func openProbe(aead cipher.AEAD, pkt []byte) (p probe, ok bool) {
	if !IsProbe(pkt) || len(pkt) > FullProbe {
		return p, false
	}
	plain, err := aead.Open(nil, pkt[len(magic)+TagSize:headerSize], pkt[headerSize:], pkt[:len(magic)+TagSize])
	if err != nil || len(plain) < 1+txidSize+4 {
		return p, false
	}
	p.kind = kind(plain[0])
	copy(p.txid[:], plain[1:])
	p.seq = binary.BigEndian.Uint32(plain[1+txidSize:])
	return p, true
}

// LookupKey derives the key for lookups from what WireGuard already holds on both ends: the two static keys
// and the preshared key. Nothing has to be stored or exchanged for it, a device that is removed from the
// host's configuration loses it with its WireGuard key, and it authenticates exactly whom WireGuard does.
// device says which end is asking; both ends arrive at the same key.
func LookupKey(private, peerPublic, preshared []byte, device bool) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPublic)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	if len(preshared) == 0 {
		preshared = make([]byte, 32)
	}
	if len(preshared) != 32 {
		return nil, errors.New("wrong preshared key size")
	}
	devicePub, hostPub := priv.PublicKey().Bytes(), peerPublic
	if !device {
		devicePub, hostPub = hostPub, devicePub
	}
	info := "wgfwd local lookup v1" + string(devicePub) + string(hostPub)
	return hkdf.Key(sha256.New, append(shared, preshared...), nil, info, KeySize)
}

type lookup struct {
	kind kind
	txid [txidSize]byte
	// A question carries the asker's clock and address; an answer carries an offer.
	body []byte
}

const askSize = 8 + 4 + 2

// askBody is what a question holds: the asker's clock in milliseconds, and the address and port it asks
// from. The host answers only a question that arrives from the address it names, so one recorded on one
// network is of no use on another.
func askBody(at int64, self netip.AddrPort) []byte {
	body := make([]byte, askSize)
	binary.BigEndian.PutUint64(body, uint64(at))
	addr := self.Addr().As4()
	copy(body[8:], addr[:])
	binary.BigEndian.PutUint16(body[12:], self.Port())
	return body
}

func parseAsk(body []byte) (at int64, self netip.AddrPort, ok bool) {
	if len(body) != askSize {
		return 0, self, false
	}
	return int64(binary.BigEndian.Uint64(body)), netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[8:12])), binary.BigEndian.Uint16(body[12:])), true
}

func IsLookup(pkt []byte) bool {
	return len(pkt) == LookSize && string(pkt[:len(lookMagic)]) == lookMagic
}

// sealLookup returns nil for a body that does not fit the one size a lookup has.
func sealLookup(aead cipher.AEAD, l lookup) []byte {
	if len(l.body) > maxLook {
		return nil
	}
	plain := make([]byte, LookSize-lookHeader-chacha20poly1305.Overhead)
	plain[0] = byte(l.kind)
	copy(plain[1:], l.txid[:])
	binary.BigEndian.PutUint16(plain[1+txidSize:], uint16(len(l.body)))
	copy(plain[1+txidSize+2:], l.body)
	out := make([]byte, lookHeader, LookSize)
	copy(out, lookMagic)
	nonce := out[len(lookMagic):lookHeader]
	rand.Read(nonce)
	return aead.Seal(out, nonce, plain, out[:len(lookMagic)])
}

func openLookup(aead cipher.AEAD, pkt []byte) (l lookup, ok bool) {
	if !IsLookup(pkt) {
		return l, false
	}
	plain, err := aead.Open(nil, pkt[len(lookMagic):lookHeader], pkt[lookHeader:], pkt[:len(lookMagic)])
	if err != nil {
		return l, false
	}
	l.kind = kind(plain[0])
	copy(l.txid[:], plain[1:])
	n := int(binary.BigEndian.Uint16(plain[1+txidSize:]))
	if n > maxLook {
		return l, false
	}
	l.body = plain[1+txidSize+2 : 1+txidSize+2+n]
	return l, true
}

func newTxid() (id [txidSize]byte) {
	rand.Read(id[:])
	return id
}

// message is what travels on SigPort inside the tunnel. WireGuard has already authenticated the sender and
// rejects replays, so it carries no protection of its own.
type message struct {
	V int    `json:"v"`
	T string `json:"t"`
	// An answer repeats the offer's number.
	Seq uint32 `json:"seq,omitempty"`
	// Offer only: the key and tag for probes between this pair.
	Key []byte `json:"key,omitempty"`
	Tag []byte `json:"tag,omitempty"`
	// Addresses the sender may be reachable at, best first.
	Cands []string `json:"cands,omitempty"`
	// Device to host: "direct" or "relay", for the host's status output.
	Path string `json:"path,omitempty"`
}

const (
	msgOffer  = "offer"
	msgAnswer = "answer"
	msgHello  = "hello"
)

func (m message) encode() []byte {
	m.V = 1
	b, _ := json.Marshal(m)
	return b
}

func decodeMessage(b []byte) (m message, ok bool) {
	if len(b) > maxSignal || json.Unmarshal(b, &m) != nil || m.V != 1 {
		return m, false
	}
	return m, true
}

func formatCands(c []netip.AddrPort) []string {
	out := make([]string, 0, len(c))
	for _, ap := range c {
		out = append(out, ap.String())
	}
	return out
}

// parseCands keeps what a probe may sensibly be sent to: literal IPv4 unicast addresses with a port.
func parseCands(in []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range in {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || len(out) == maxCands {
			continue
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if usable(ap) && !contains(out, ap) {
			out = append(out, ap)
		}
	}
	return out
}

func usable(ap netip.AddrPort) bool {
	a := ap.Addr()
	return a.Is4() && ap.Port() != 0 && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() &&
		!a.IsLinkLocalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func contains(list []netip.AddrPort, ap netip.AddrPort) bool {
	for _, x := range list {
		if x == ap {
			return true
		}
	}
	return false
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// lan reports whether an address is only meaningful on a local network.
func lan(a netip.Addr) bool { return a.IsPrivate() || cgnat.Contains(a) }

// Net is a local network this machine is attached to.
type Net struct {
	// This machine's address there, with the length of the network's prefix.
	Prefix netip.Prefix
	// The platform reaches this network through the device's second socket and no other way (Android, when
	// the network is not the one the system sends everything else over).
	Split bool
}

// localNet reports whether a lookup may be sent on a network: one with private addresses, an IPv4 broadcast
// address, and room for a second machine.
func localNet(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is4() && p.Addr().IsPrivate() && p.Bits() >= 8 && p.Bits() <= 30
}

func broadcastOf(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	v := binary.BigEndian.Uint32(a[:]) | ^uint32(0)>>p.Bits()
	binary.BigEndian.PutUint32(a[:], v)
	return netip.AddrFrom4(a)
}

func class(ap netip.AddrPort) string {
	if lan(ap.Addr()) {
		return "local network"
	}
	return "internet"
}
