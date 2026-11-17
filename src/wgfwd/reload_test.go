package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"wgfwd/internal/nest"
	wgrelay "wgfwd/internal/relay"
)

func block(k keypair, lines ...string) string {
	return "public_key=" + hx(k.public) + "\n" + strings.Join(lines, "\n") + "\n\n"
}

func ip(octet int) string { return fmt.Sprintf("allowed_ip=10.77.77.%d/32", octet) }

func writeConf(t *testing.T, path string, mac keypair, blocks ...string) {
	t.Helper()
	conf := "private_key=" + hx(mac.private) + "\n\n" + strings.Join(blocks, "")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustReload(t *testing.T, dev *device.Device, path string, cur config, want string) config {
	t.Helper()
	next, summary, err := reload(dev, path, cur)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if summary != want {
		t.Fatalf("reload reported %q, expected %q", summary, want)
	}
	return next
}

// reloadRig is the relay path with the Mac's devices coming from a configuration file, enrolled by a reload.
func reloadRig(t *testing.T, blocks ...string) (*rig, string, config) {
	t.Helper()
	r := newRig(t, wgrelay.Limits{})
	path := filepath.Join(t.TempDir(), "wgfwd.conf")
	writeConf(t, path, r.macInner)
	empty, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	writeConf(t, path, r.macInner, blocks...)
	cfg := mustReload(t, r.macDev, path, empty, fmt.Sprintf("%d added, 0 removed, 0 changed, 0 kept", len(blocks)))
	return r, path, cfg
}

type peerState struct {
	handshake int64
	rx        uint64
	ips       []string
}

// peerOf is what wireguard-go itself holds for a key.
func peerOf(t *testing.T, dev *device.Device, k keypair) (p peerState, ok bool) {
	t.Helper()
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	mine := false
	for _, line := range strings.Split(state, "\n") {
		key, v, _ := strings.Cut(line, "=")
		if key == "public_key" {
			mine = v == hx(k.public)
			ok = ok || mine
		}
		if !mine {
			continue
		}
		switch key {
		case "last_handshake_time_sec":
			sec, _ := strconv.ParseInt(v, 10, 64)
			p.handshake += sec * int64(time.Second)
		case "last_handshake_time_nsec":
			nsec, _ := strconv.ParseInt(v, 10, 64)
			p.handshake += nsec
		case "rx_bytes":
			p.rx, _ = strconv.ParseUint(v, 10, 64)
		case "allowed_ip":
			p.ips = append(p.ips, v)
		}
	}
	slices.Sort(p.ips)
	return p, ok
}

func (d *testDevice) cannotDial(t *testing.T, timeout time.Duration, what string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if c, err := d.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.77.77.1:443")); err == nil {
		c.Close()
		t.Fatal(what)
	}
}

func TestReloadLeavesTheOtherDevicesSessionsAlone(t *testing.T) {
	phone, laptop, tablet := newKeypair(t), newKeypair(t), newKeypair(t)
	r, path, cfg := reloadRig(t, block(phone, ip(2)), block(laptop, ip(3)))
	phoneConn := r.addDevice(phone, r.macInner.public, 2).dial(t, 10*time.Second)
	laptopDev := r.addDevice(laptop, r.macInner.public, 3)
	laptopConn := laptopDev.dial(t, 10*time.Second)
	if err := echo(phoneConn, "phone before", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := echo(laptopConn, "laptop before", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	before, _ := peerOf(t, r.macDev, phone)
	if before.handshake == 0 {
		t.Fatal("the phone has no session to keep")
	}

	writeConf(t, path, r.macInner, block(phone, ip(2)), block(tablet, ip(4)))
	cfg = mustReload(t, r.macDev, path, cfg, "1 added, 1 removed, 0 changed, 1 kept")

	// A device whose session was dropped is silent for the 15 s its WireGuard takes to notice and handshake
	// again, so an answer within 3 s can only have come over the session it had.
	if err := echo(phoneConn, "phone after", 3*time.Second); err != nil {
		t.Fatalf("the device that stayed enrolled lost its session to the reload: %v", err)
	}
	after, _ := peerOf(t, r.macDev, phone)
	if after.handshake != before.handshake {
		t.Fatal("the device that stayed enrolled had to handshake again")
	}
	if after.rx <= before.rx {
		t.Fatalf("the Mac counted nothing from the device that stayed enrolled: %d bytes before, %d after", before.rx, after.rx)
	}

	if _, held := peerOf(t, r.macDev, laptop); held {
		t.Fatal("wireguard-go still holds the revoked device")
	}
	if err := echo(laptopConn, "laptop after", 3*time.Second); err == nil {
		t.Fatal("the revoked device was still answered over its open connection")
	}
	laptopDev.dev.Close()
	r.addDevice(laptop, r.macInner.public, 3).cannotDial(t, 4*time.Second, "the revoked device connected again with a new handshake")

	if err := echo(r.addDevice(tablet, r.macInner.public, 4).dial(t, 10*time.Second), "tablet", 5*time.Second); err != nil {
		t.Fatalf("the newly enrolled device: %v", err)
	}
	if err := echo(phoneConn, "phone last", 3*time.Second); err != nil {
		t.Fatal(err)
	}

	mustReload(t, r.macDev, path, cfg, "0 added, 0 removed, 0 changed, 2 kept")
	if last, _ := peerOf(t, r.macDev, phone); last.handshake != before.handshake {
		t.Fatal("a reload of an unchanged file made a device handshake again")
	}
}

func TestReloadAppliesAChangedDevice(t *testing.T) {
	phone, laptop := newKeypair(t), newKeypair(t)
	r, path, cfg := reloadRig(t, block(phone, ip(2)), block(laptop, ip(3)))
	old := r.addDevice(phone, r.macInner.public, 2)
	if err := echo(old.dial(t, 10*time.Second), "at its first address", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	laptopConn := r.addDevice(laptop, r.macInner.public, 3).dial(t, 10*time.Second)
	if err := echo(laptopConn, "laptop before", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	before, _ := peerOf(t, r.macDev, laptop)

	writeConf(t, path, r.macInner, block(phone, ip(9)), block(laptop, ip(3)))
	mustReload(t, r.macDev, path, cfg, "0 added, 0 removed, 1 changed, 1 kept")

	if got, _ := peerOf(t, r.macDev, phone); !slices.Equal(got.ips, []string{"10.77.77.9/32"}) {
		t.Fatalf("the changed device is allowed %v", got.ips)
	}
	if err := echo(laptopConn, "laptop after", 3*time.Second); err != nil {
		t.Fatalf("the device that was not changed lost its session: %v", err)
	}
	if after, _ := peerOf(t, r.macDev, laptop); after.handshake != before.handshake {
		t.Fatal("the device that was not changed had to handshake again")
	}

	// Each stands for the same phone with another Address line; two at once would take the session from each other.
	old.dev.Close()
	moved := r.addDevice(phone, r.macInner.public, 9)
	if err := echo(moved.dial(t, 10*time.Second), "at its new address", 5*time.Second); err != nil {
		t.Fatalf("the new address did not take effect: %v", err)
	}
	moved.dev.Close()
	r.addDevice(phone, r.macInner.public, 2).cannotDial(t, 4*time.Second, "the address the device no longer has was still accepted")
}

func TestDeltaRemovesBeforeItAdds(t *testing.T) {
	a, b, c, d := newKeypair(t), newKeypair(t), newKeypair(t), newKeypair(t)
	parse := func(blocks ...string) []peerBlock {
		path := filepath.Join(t.TempDir(), "wgfwd.conf")
		writeConf(t, path, a, blocks...)
		cfg, err := readConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.blocks
	}
	changed := block(b, "preshared_key="+hx(d.private), ip(3))
	prev := parse(block(a, ip(2)), block(b, ip(3)), block(c, ip(4)))
	next := parse(block(a, ip(2)), changed, block(d, ip(5)))

	ops, added, removed, changes := delta(prev, next)
	want := "public_key=" + hx(b.public) + "\nremove=true\npublic_key=" + hx(c.public) + "\nremove=true\n" +
		strings.TrimSuffix(changed, "\n") + strings.TrimSuffix(block(d, ip(5)), "\n")
	if ops != want || added != 1 || removed != 1 || changes != 1 {
		t.Fatalf("%d added, %d removed, %d changed:\n%s", added, removed, changes, redact(ops))
	}
	if ops, _, _, _ := delta(next, next); ops != "" {
		t.Fatal("an unchanged list produced operations")
	}
}

func TestReloadThatCannotBeAppliedIsAnError(t *testing.T) {
	mac, phone, laptop, tablet := newKeypair(t), newKeypair(t), newKeypair(t), newKeypair(t)
	good := []string{block(phone, ip(2)), block(laptop, ip(3))}
	cases := []struct {
		name string
		edit func(path string)
		// gone is a device the edit revokes: it must be out even though the reload as a whole failed.
		gone *keypair
	}{
		{"a line that is not key=value", func(p string) { writeConf(t, p, mac, good[0], "public_key\n") }, nil},
		{"an address that does not parse", func(p string) { writeConf(t, p, mac, good[0], block(laptop, "allowed_ip=10.77.77.300/32")) }, nil},
		{"a public key that is not hexadecimal", func(p string) { writeConf(t, p, mac, good[0], "public_key=zz\n"+ip(3)+"\n") }, nil},
		{"the same key twice", func(p string) { writeConf(t, p, mac, good[0], good[1], block(laptop, ip(5))) }, nil},
		{"one address for two devices", func(p string) { writeConf(t, p, mac, good[0], good[1], block(tablet, "allowed_ip=10.77.77.2/32")) }, nil},
		{"a command in place of a setting", func(p string) { writeConf(t, p, mac, good[0], block(laptop, ip(3), "remove=true")) }, nil},
		{"a removal written as an address", func(p string) { writeConf(t, p, mac, good[0], block(laptop, "allowed_ip=-10.77.77.3/32")) }, nil},
		{"a preshared key wireguard-go refuses", func(p string) { writeConf(t, p, mac, good[0], block(tablet, "preshared_key=00", ip(4))) }, &laptop},
		{"a setting wireguard-go does not know", func(p string) { writeConf(t, p, mac, good[0], block(tablet, ip(4), "dns=10.77.77.1")) }, &laptop},
		{"another private key", func(p string) { writeConf(t, p, tablet, good...) }, nil},
		{"a file others can read", func(p string) { os.Chmod(p, 0o640) }, nil},
		{"no file", func(p string) { os.Remove(p) }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tdev, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.77.1")}, nil, mtu)
			if err != nil {
				t.Fatal(err)
			}
			dev := device.NewDevice(nest.QuietTUN{Device: tdev}, nest.NewBind(), quiet())
			defer dev.Close()
			path := filepath.Join(t.TempDir(), "wgfwd.conf")
			writeConf(t, path, mac, good...)
			cfg, err := readConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := ipcSet(dev, cfg.device+cfg.peers); err != nil {
				t.Fatal(err)
			}
			tc.edit(path)
			_, _, err = reload(dev, path, cfg)
			if err == nil {
				t.Fatal("the reload was accepted")
			}
			for _, k := range []keypair{mac, phone, laptop, tablet} {
				if strings.Contains(err.Error(), hx(k.private)) || strings.Contains(err.Error(), hx(k.public)) {
					t.Fatal("the error quotes a key")
				}
			}
			if tc.gone != nil {
				if _, held := peerOf(t, dev, *tc.gone); held {
					t.Fatal("a device the file revokes was still held when the reload failed")
				}
			}
		})
	}
}

func TestReloadNoticesPeersTheFileDoesNotAccountFor(t *testing.T) {
	mac, phone, stray := newKeypair(t), newKeypair(t), newKeypair(t)
	for name, behindItsBack := range map[string]string{
		"a peer":     "public_key=" + hx(stray.public) + "\nallowed_ip=10.77.77.7/32\n",
		"an address": "public_key=" + hx(phone.public) + "\nallowed_ip=10.77.77.7/32\n",
	} {
		t.Run(name, func(t *testing.T) {
			tdev, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.77.1")}, nil, mtu)
			if err != nil {
				t.Fatal(err)
			}
			dev := device.NewDevice(nest.QuietTUN{Device: tdev}, nest.NewBind(), quiet())
			defer dev.Close()
			path := filepath.Join(t.TempDir(), "wgfwd.conf")
			writeConf(t, path, mac, block(phone, ip(2)))
			cfg, err := readConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := ipcSet(dev, cfg.device+cfg.peers); err != nil {
				t.Fatal(err)
			}
			if _, _, err := reload(dev, path, cfg); err != nil {
				t.Fatalf("reload of an unchanged file: %v", err)
			}
			if err := dev.IpcSet(behindItsBack); err != nil {
				t.Fatal(err)
			}
			if _, _, err := reload(dev, path, cfg); err == nil {
				t.Fatal("the reload was accepted although wireguard-go holds more than the file gives")
			}
		})
	}
}

// The relay is the only transport in use; this keeps the other one working for the day it is switched on again.
func TestOneDeviceListServesTheRelayAndADirectSocket(t *testing.T) {
	phone, laptop := newKeypair(t), newKeypair(t)
	direct := newMovable(t)
	r := newRigWith(t, wgrelay.Limits{}, []nest.Transport{direct.transport("direct")}, phone, laptop)
	viaRelay := r.addDevice(phone, r.macInner.public, 2).dial(t, 10*time.Second)
	straight := r.addDeviceAt(laptop, r.macInner.public, 3, uint16(direct.socket().LocalAddr().(*net.UDPAddr).Port)).dial(t, 10*time.Second)
	if err := echo(viaRelay, "through the relay", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := echo(straight, "straight to the Mac", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if s := r.srv.Stats(); !strings.Contains(s, "flows 1 (1 answered)") {
		t.Fatalf("expected only the phone at the relay: %s", s)
	}
}
