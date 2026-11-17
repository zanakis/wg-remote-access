//go:build linux || darwin

// wgp2p is the device side for a Linux machine or a Mac: WireGuard in userspace on a real tunnel interface,
// with the transport that looks for a direct path to the Mac and falls back to the relay. It reads the same
// configuration file as wg-quick. It needs privilege to create and configure the interface and nothing else.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"wgfwd/p2p"
)

var keyLike = regexp.MustCompile(`[0-9A-Za-z+/]{32,}=*`)

func redact(s string) string { return keyLike.ReplaceAllString(s, "[redacted]") }

func command(path string, args ...string) error {
	out, err := exec.Command(path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %s", path, strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

func run() error {
	configPath := flag.String("config", "", "WireGuard configuration as wg-quick reads it; others must not be able to read it")
	name := flag.String("interface", defaultInterface, interfaceUsage)
	check := flag.Bool("check", false, "validate the configuration and exit")
	verbose := flag.Bool("v", false, "log WireGuard handshake and peer events")
	lookup := flag.String("lookup", "", "IP:PORT  a further address at which to ask for the host when the relay does not answer")
	flag.Parse()
	if *configPath == "" || flag.NArg() != 0 {
		flag.Usage()
		return errors.New("-config is required")
	}
	cfg, err := readConfig(*configPath)
	if err != nil {
		return err
	}
	pcfg, ok := p2p.FromUAPI(cfg.uapi)
	if !ok {
		return errors.New("the configuration needs a peer with an IPv4 endpoint and one IPv4 address in AllowedIPs")
	}
	if *check {
		return nil
	}
	logf := func(format string, args ...any) { log.Print(redact(fmt.Sprintf(format, args...))) }
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: logf}
	if *verbose {
		logger.Verbosef = logf
	}
	pcfg.Logf = logf
	if *lookup != "" {
		ap, err := netip.ParseAddrPort(*lookup)
		if err != nil {
			return errors.New("-lookup: want IP:PORT")
		}
		pcfg.Lookup = []netip.AddrPort{ap}
	}
	direct := p2p.NewDevice(pcfg)

	tdev, err := tun.CreateTUN(*name, cfg.mtu)
	if err != nil {
		return fmt.Errorf("creating %s (this needs %s): %w", *name, privilege, err)
	}
	dev := device.NewDevice(direct.WrapTUN(tdev), direct.Bind(), logger)
	defer dev.Close()
	ifname, err := tdev.Name()
	if err != nil {
		return err
	}
	if err := dev.IpcSet(cfg.uapi); err != nil {
		return errors.New(redact(err.Error()))
	}
	// WireGuard keeps the configured endpoint; which path a packet takes is the transport's decision.
	dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := dev.Up(); err != nil {
		return err
	}
	cleanup, err := configure(ifname, cfg)
	defer cleanup()
	if err != nil {
		return err
	}
	log.Printf("up: %s, through the relay, and directly when a direct path answers", ifname)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)
	for sig := range sigs {
		if sig != syscall.SIGUSR1 {
			break
		}
		log.Printf("path to the host: %s", direct.Path())
	}
	return nil
}

func main() {
	log.SetFlags(logFlags)
	if err := run(); err != nil {
		log.Fatalf("wgp2p: %v", err)
	}
}
