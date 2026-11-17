RA="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Template: copy to scripts/env.sh (git-ignored) and fill in the values marked "set this". Every script sources
# scripts/env.sh.

# System tools only: the login PATH puts Homebrew and other third-party builds (GNU sed, another swift, another curl) first.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
# The tunnel's private /24. The Mac is .1, devices get .2 upwards. Any RFC 1918 /24 not used on your networks.
NET_PREFIX="10.77.77"
SERVER_IP="${NET_PREFIX}.1"
# Written into wgfwd.conf: the UDP port of the socket devices reach without the relay, once a direct path
# to it has proven itself. The relay path needs no port.
WG_LISTEN_PORT=51820
# Loopback services that wgfwd exposes inside the tunnel as SERVER_IP:443, :80 and :22 (see set_wgfwd_args).
HTTPS_BACKEND="127.0.0.1:8443"
HTTP_BACKEND="127.0.0.1:8480"
SSH_BACKEND="127.0.0.1:8422"
WG_CONF="$RA/secrets/wgfwd.conf"
WGFWD="$RA/bin/wgfwd"

# The relay: a server with a fixed public address that this Mac dials out to. Devices use RELAY_HOST:RELAY_CLIENT_PORT
# as their endpoint. Both ports are chosen to pass restrictive networks: 3478 is what video-call relays use,
# 4500 is what Wi-Fi calling uses.
RELAY_HOST="203.0.113.10"                 # set this: the relay server's public IPv4 address
RELAY_OUTER_PORT=3478
RELAY_CLIENT_PORT=4500
RELAY_PLATFORM="linux-amd64"
# What wgp2p, the device side for Linux machines and Macs, is built for.
CLIENT_PLATFORMS="linux-arm64 linux-amd64 darwin-arm64"
RELAY_CONF="$RA/secrets/relay.conf"
# relay.sh reaches the relay with `az ssh` and opens its ports in an Azure network security group.
RELAY_AZ_GROUP="example-rg"               # set this: the VM's resource group
RELAY_AZ_VM="example-relay-vm"            # set this: the VM's name
RELAY_AZ_NSG="example-relay-vm-nsg"       # set this: the network security group attached to the VM
RELAY_AZ_RULE="allow-wgrelay-udp"         # the inbound rule relay.sh creates in that group

# Keep in step with ProgramArguments in launchd/local.remote-access.wgfwd.plist.
# A function, so that a scratch copy of this file can change ports and derive the arguments again.
set_wgfwd_args() {
  WGFWD_ARGS=(-addr "$SERVER_IP" -forward "443=${HTTPS_BACKEND}" -forward "80=${HTTP_BACKEND}" -forward "22=${SSH_BACKEND}" -relay-config "$RELAY_CONF" -natcheck-port "$RELAY_CLIENT_PORT" -p2p -upnp)
}
set_wgfwd_args
# Pinned to Apple's toolchain: a swiftly or Homebrew swift earlier in PATH fails against the Xcode SDK.
SWIFT=/usr/bin/swift
OPENSSL=/usr/bin/openssl
LABEL_WG="local.remote-access.wgfwd"

# wgfwd.conf is in WireGuard's UAPI format, which carries keys as hex; device configs carry them as base64.
# Both helpers work on stdin/stdout so a key is never a process argument.
b64_to_hex() {
  local hex; hex="$(base64 -D | xxd -p -c 64)"
  [[ "$hex" =~ ^[0-9a-f]{64}$ ]] || { echo "expected a base64 32-byte key" >&2; return 1; }
  echo "$hex"
}
hex_to_b64() { xxd -r -p | base64; }

reload_wgfwd() {
  local target="gui/$(id -u)/${LABEL_WG}"
  launchctl print "$target" >/dev/null 2>&1 || return 0
  # SIGHUP applies what changed in the peer list; a restart is the fallback and has the same end state.
  launchctl kill SIGHUP "$target" || launchctl kickstart -k "$target"
  echo "wgfwd reloaded its devices"
}
