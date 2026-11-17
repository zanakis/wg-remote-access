// wgrelay is the public end of wgfwd's relay path: an outer WireGuard tunnel the Mac dials, and a UDP port whose
// datagrams are passed into that tunnel unread. It needs no privilege and keeps nothing on disk.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"

	"wgfwd/internal/relay"
)

var keyLike = regexp.MustCompile(`[0-9A-Za-z+/]{32,}=*`)

func redact(s string) string { return keyLike.ReplaceAllString(s, "[redacted]") }

func parseKey(s string) (key [32]byte, err error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != 32 {
		return key, errors.New("expected a base64 32-byte key")
	}
	copy(key[:], raw)
	return key, nil
}

func readKey(path string) (key [32]byte, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return key, err
	}
	// Only "others" is checked: systemd hands a credential to the service through an ACL, and the ACL's mask
	// shows up in the group bits.
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o007 != 0 {
		return key, fmt.Errorf("%s must be a regular file that others cannot access", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return key, err
	}
	if key, err = parseKey(string(data)); err != nil {
		return key, fmt.Errorf("%s: %v", path, err)
	}
	return key, nil
}

func publicKey(private [32]byte) (string, error) {
	pub, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

func genKey(path string) error {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	key[0] &= 248
	key[31] = (key[31] & 127) | 64
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key[:]) + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func run() error {
	gen := flag.String("genkey", "", "create a private key in this file (it must not exist) and exit")
	show := flag.String("pubkey", "", "print the public key of the private key in this file and exit")
	keyPath := flag.String("key", "", "private key of the outer tunnel")
	macOuter := flag.String("mac-outer", "", "public key the Mac uses for the outer tunnel")
	macInner := flag.String("mac-inner", "", "public key of the Mac's inner tunnel, the one devices have in their configuration")
	listen := flag.String("listen", "0.0.0.0", "IPv4 address to listen on")
	outerPort := flag.Uint("outer-port", 3478, "UDP port for the Mac's outer tunnel")
	clientPort := flag.Uint("client-port", 4500, "UDP port devices use as their endpoint")
	verbose := flag.Bool("v", false, "log flows with their addresses and WireGuard handshake events")
	flag.Parse()

	if *gen != "" {
		return genKey(*gen)
	}
	if *show != "" {
		key, err := readKey(*show)
		if err != nil {
			return err
		}
		pub, err := publicKey(key)
		if err != nil {
			return err
		}
		fmt.Println(pub)
		return nil
	}

	ip := net.ParseIP(*listen).To4()
	if ip == nil || *keyPath == "" || flag.NArg() != 0 || *outerPort == 0 || *outerPort > 65535 || *clientPort == 0 || *clientPort > 65535 {
		flag.Usage()
		return errors.New("-key, -mac-outer and -mac-inner are required")
	}
	cfg := relay.Config{ListenIP: ip, OuterPort: uint16(*outerPort), ClientPort: uint16(*clientPort)}
	var err error
	if cfg.PrivateKey, err = readKey(*keyPath); err != nil {
		return err
	}
	if cfg.MacOuterPub, err = parseKey(*macOuter); err != nil {
		return fmt.Errorf("-mac-outer: %v", err)
	}
	if cfg.MacInnerPub, err = parseKey(*macInner); err != nil {
		return fmt.Errorf("-mac-inner: %v", err)
	}
	logf := func(format string, args ...any) { log.Print(redact(fmt.Sprintf(format, args...))) }
	cfg.Logger = &device.Logger{Verbosef: device.DiscardLogf, Errorf: logf}
	if *verbose {
		cfg.Logger.Verbosef = logf
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)
	srv, err := relay.Start(cfg)
	if err != nil {
		return err
	}
	defer srv.Close()
	log.Printf("up: outer tunnel on UDP %d, devices on UDP %d", srv.OuterPort(), srv.ClientPort())
	for sig := range sigs {
		if sig != syscall.SIGUSR1 {
			break
		}
		log.Print(srv.Stats())
	}
	return nil
}

func main() {
	// systemd's journal adds the time.
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatalf("wgrelay: %v", err)
	}
}
