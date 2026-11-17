package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// settings is a wg-quick configuration: what WireGuard needs, in its own key=value form, and what the
// interface needs.
type settings struct {
	uapi      string
	addresses []netip.Prefix
	routes    []netip.Prefix
	mtu       int
}

func keyHex(v string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("expected a base64 32-byte key")
	}
	return hex.EncodeToString(raw), nil
}

// readConfig accepts the file add-device.sh writes, which is the file wg-quick reads. No message quotes a
// value: it could be a key.
func readConfig(path string) (s settings, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return s, err
	}
	// Only "others" is checked: systemd hands a credential to the service through an ACL, and the ACL's mask
	// shows up in the group bits.
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o007 != 0 {
		return s, fmt.Errorf("%s holds a private key and must be a regular file that others cannot read", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	s.mtu = 1280
	var iface, peers strings.Builder
	section := ""
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		bad := func(what string) error { return fmt.Errorf("%s line %d: %s", path, n, what) }
		if !ok {
			return s, bad("expected Key = Value")
		}
		switch section + " " + k {
		case "[interface] privatekey":
			h, err := keyHex(v)
			if err != nil {
				return s, bad(err.Error())
			}
			iface.WriteString("private_key=" + h + "\n")
		case "[interface] listenport":
			if _, err := strconv.ParseUint(v, 10, 16); err != nil {
				return s, bad("ListenPort must be a port number")
			}
			iface.WriteString("listen_port=" + v + "\n")
		case "[interface] address":
			for _, a := range strings.Split(v, ",") {
				prefix, err := netip.ParsePrefix(strings.TrimSpace(a))
				if err != nil {
					return s, bad("Address must be ADDRESS/BITS")
				}
				s.addresses = append(s.addresses, prefix)
			}
		case "[interface] mtu":
			if s.mtu, err = strconv.Atoi(v); err != nil || s.mtu < 576 || s.mtu > 1500 {
				return s, bad("MTU must be between 576 and 1500")
			}
		case "[peer] publickey":
			h, err := keyHex(v)
			if err != nil {
				return s, bad(err.Error())
			}
			peers.WriteString("public_key=" + h + "\n")
		case "[peer] presharedkey":
			h, err := keyHex(v)
			if err != nil {
				return s, bad(err.Error())
			}
			peers.WriteString("preshared_key=" + h + "\n")
		case "[peer] endpoint":
			if _, err := netip.ParseAddrPort(v); err != nil {
				return s, bad("Endpoint must be a literal IP:PORT")
			}
			peers.WriteString("endpoint=" + v + "\n")
		case "[peer] allowedips":
			for _, a := range strings.Split(v, ",") {
				prefix, err := netip.ParsePrefix(strings.TrimSpace(a))
				if err != nil {
					return s, bad("AllowedIPs must be ADDRESS/BITS")
				}
				s.routes = append(s.routes, prefix.Masked())
				peers.WriteString("allowed_ip=" + prefix.Masked().String() + "\n")
			}
		case "[peer] persistentkeepalive":
			if _, err := strconv.ParseUint(v, 10, 16); err != nil {
				return s, bad("PersistentKeepalive must be a number of seconds")
			}
			peers.WriteString("persistent_keepalive_interval=" + v + "\n")
		default:
			// DNS, Table, PostUp and the like change the machine beyond one interface and one route; this
			// program does neither more nor less than that.
			return s, bad("this setting is not supported")
		}
	}
	if err := sc.Err(); err != nil {
		return s, err
	}
	if iface.Len() == 0 || peers.Len() == 0 || len(s.addresses) == 0 {
		return s, fmt.Errorf("%s: need an [Interface] with PrivateKey and Address, and a [Peer]", path)
	}
	s.uapi = iface.String() + peers.String()
	return s, nil
}
