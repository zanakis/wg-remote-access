# remote-access

Reach services on a Mac from your own devices, wherever the Mac and the device are, with no vendor in the path
and nothing running as root on the Mac.

    device (any standard WireGuard client)                      the Mac, on any network
      |                                                           wgfwd (user process, no root)
      |  WireGuard, UDP to RELAY_HOST:4500                          |
      +--> wgrelay on the relay server ====== outer WireGuard tunnel, dialled OUT by the Mac to UDP 3478
      |    (passes the datagrams on unread)                         |
      |                                                             |
      +- - - - - - - - straight to the Mac, once that path has answered a sealed probe - - - - - - - -+
           (devices with the direct-path transport: the Android app built here, wgp2p)                |
                                                                    v
           in-tunnel 10.77.77.1:443 --> 127.0.0.1:8443      (any loopback service; set in scripts/env.sh)
           in-tunnel 10.77.77.1:80  --> 127.0.0.1:8480
           in-tunnel 10.77.77.1:22  --> 127.0.0.1:8422

The Mac needs no inbound port and no fixed address: it dials the relay, and keeps doing so when it changes
network. Devices are ordinary WireGuard clients with an ordinary config whose endpoint is the relay. The
WireGuard tunnel a device opens ends on the Mac, not on the relay: the relay holds no key that can read it or
take part in it.

A connection starts through the relay. A device that runs the direct-path transport underneath WireGuard then
looks for a path straight to the Mac, uses it once it has proven itself, and returns to the relay the moment
it stops answering. When the relay does not answer and the device shares a local network with the Mac (the
internet is down, a travel router, a hotspot), such a device finds the Mac there and connects without the
relay. A stock WireGuard client stays on the relay and notices nothing. `P2P.md` is the protocol and its
security review.

The WireGuard network exists only inside the wgfwd process: there is no TUN device, route or firewall rule on
the Mac, and a device in the tunnel can reach the forwarded ports and nothing else. What listens on those
loopback ports (a reverse proxy, a web app, an sshd) is not part of this repository.

## Pieces

| Piece | Source | Notes |
|---|---|---|
| `bin/wgfwd` | `src/wgfwd/`, built by `scripts/build.sh` | userspace WireGuard endpoint (wireguard-go with gVisor's netstack) and TCP forwarder. Dials the relay, and has a UDP socket (51820) for direct paths |
| `dist/<platform>/wgp2p` | `src/wgfwd/cmd/wgp2p` | the device side for Linux and macOS machines that should get direct paths: WireGuard in userspace on a real tunnel interface. `linux/wgp2p.service`, `macos/` |
| `dist/linux-amd64/wgrelay` | `src/wgfwd/cmd/wgrelay` | the relay. `bin/wgrelay` is the same program for the Mac, for local testing |
| `relay/wgrelay.service`, `relay/README.server` | here | systemd unit and the note left on the server; installed by `scripts/relay.sh` |
| `dist/android/local.remoteaccess.tunnel-*.apk` | the WireGuard project's Android app, patched by `scripts/android-app.sh` with `android/` | "Remote Access": upstream's app with the direct-path transport in its Go backend, no updater, its own name, icon and signing key |
| `launchd/local.remote-access.wgfwd.plist` | here | the user LaunchAgent for wgfwd; `scripts/agents.sh install` fills in the project path and loads it |

Code layout in `src/wgfwd/`: `main.go` (forwarder), `nested.go` (outer tunnel) and `p2phost.go` (direct paths)
for wgfwd; `cmd/wgrelay` and `internal/relay` for the relay; `internal/nest` for what the two share; `p2p` for
the direct-path protocol (both ends; three of its files are also compiled into the Android app);
`internal/upnp` for the router's port mapping; `cmd/wgp2p` for Linux and macOS devices; `internal/natsim`, the
simulated internet the tests run on.

## Setup

Requirements on the Mac: Xcode command line tools (for `swift`, used to generate keys and QR codes), and for
the relay a Linux server with a public IPv4 address. `scripts/relay.sh` as written manages an Azure VM
through the Azure CLI (`az ssh`, network security group rules); on another host, install the same three
files and one firewall rule by hand (see "The relay server").

1. Configure:

        cp scripts/env.example.sh scripts/env.sh

   and set at least `RELAY_HOST` and the `RELAY_AZ_*` names. `NET_PREFIX` is the tunnel's private /24, the
   `*_BACKEND` values are the loopback services forwarded into the tunnel, and the ports are explained in the
   file. `scripts/env.sh` is git-ignored, as are `secrets/`, `bin/`, `dist/`, `toolchain/`, `logs/` and `run/`.
   If you change the forwards or flags, change `launchd/local.remote-access.wgfwd.plist` to match
   (`set_wgfwd_args` in `env.sh` and the plist's `ProgramArguments` must agree).

2. Build: `scripts/build.sh` fetches and verifies the pinned Go toolchain into `toolchain/` on first use, then
   runs `go mod verify`, `go vet` and the tests, and builds wgfwd, wgrelay and wgp2p for every platform in
   `CLIENT_PLATFORMS`. `scripts/go.sh ARGS...` runs the same toolchain, e.g.
   `scripts/go.sh test -run TestNATMatrix -v .`.

3. Enrol the first device (this also creates the Mac's key): `scripts/add-device.sh phone`.

4. Install the relay: `scripts/relay.sh install`. It copies the binary, checks its SHA-256 on the server,
   has the relay generate its own key, opens the ports, and writes `secrets/relay.conf` with the relay's
   public key.

5. Start wgfwd: `scripts/agents.sh install`. `scripts/agents.sh status` shows the job, its sockets, the macOS
   firewall state and the devices.

## Commands

    scripts/add-device.sh NAME [HOST:PORT]   enrol a device; writes a QR code (phones) and a .conf (laptops) into secrets/
    scripts/remove-device.sh NAME            revoke a device
    scripts/devices.sh                       list devices, when each last connected and over which path; state of the relay path
    scripts/agents.sh install|uninstall|status
    scripts/firewall.sh                      whether the macOS firewall lets a device find wgfwd on a local network (reads only)
    scripts/relay.sh install|status|rollback|uninstall
                                             put wgrelay on the server, look at it, put the previous one back, take it away
    scripts/build.sh [toolchain|resolve]     rebuild wgfwd, wgrelay and wgp2p
    scripts/go.sh ARGS...                    the pinned Go toolchain
    scripts/android-app.sh all               fetch, verify, patch, build and sign the Android app
    scripts/phone-wireguard-apk.sh fetch|check|replace
                                             verify the upstream WireGuard APK and compare it with what a phone has

## Devices

`scripts/add-device.sh NAME` is the whole enrolment. The config it writes is a standard WireGuard file with the
relay as its endpoint, so it works from any network. `scripts/remove-device.sh NAME` revokes it. The relay is
not involved in either: it knows no device. Both send wgfwd SIGHUP, which applies only what changed; other
devices keep their sessions. Delete `secrets/NAME.png` and `secrets/NAME.conf` once the device has imported
them: they hold its private key.

### A phone

Two apps take the same QR code. Android runs one VPN at a time, so switching one on switches the other off.

- **Remote Access**, built here (see "The Android app"): relay first, direct when possible.
- **WireGuard**, the official app: relay only. `scripts/phone-wireguard-apk.sh` verifies the upstream APK
  against WireGuard's release key and checks what the phone has installed.

Give each app a device of its own (`scripts/add-device.sh phone-direct`, say): two apps sharing one key would
take each other's place on the Mac every time one of them connects.

### A Linux machine

With the kernel's WireGuard (relay only):

    scp secrets/laptop.conf USER@MACHINE:
    sudo install -m 600 -o root -g root laptop.conf /etc/wireguard/mac.conf && rm laptop.conf
    sudo systemctl enable --now wg-quick@mac

For direct paths use `wgp2p` instead, with the same file. Its one privilege is creating the interface:

    scp dist/linux-arm64/wgp2p linux/wgp2p.service secrets/laptop.conf USER@MACHINE:     # linux-amd64 on Intel/AMD
    sudo install -m 755 wgp2p /usr/local/bin/wgp2p
    sudo install -d -m 700 /etc/wgp2p && sudo install -m 600 laptop.conf /etc/wgp2p/mac.conf && rm laptop.conf
    sudo install -m 644 wgp2p.service /etc/systemd/system/wgp2p.service
    sudo systemctl daemon-reload && sudo systemctl enable --now wgp2p
    journalctl -u wgp2p -f            # "p2p: direct path up over the local network" or "... the internet"

Use one or the other, not both: they would be the same device twice. `wgp2p` accepts exactly the settings
`add-device.sh` writes and refuses a file with anything else in it (DNS, PostUp and the like). `-lookup
IP:PORT` in `ExecStart` adds an address to ask at, for a Mac on another subnet of the same site.
`sudo systemctl kill -s USR1 wgp2p` logs the path in use.

### A Mac as a device

The same `wgp2p`, built for macOS (`dist/darwin-arm64/wgp2p`). It takes the next free `utunN`, gives it the
address, adds a host route to the Mac's tunnel address, and runs as root from a LaunchDaemon:

    ssh USER@OTHERMAC mkdir -p wgp2p-install
    scp dist/darwin-arm64/wgp2p macos/local.remote-access.wgp2p.plist macos/install.sh secrets/laptop.conf USER@OTHERMAC:wgp2p-install/

and on the other Mac:

    sudo bash ~/wgp2p-install/install.sh

`install.sh` installs the binary to `/usr/local/bin/wgp2p` and the configuration to `/etc/wgp2p/mac.conf`
(root only), deletes the staged copy, starts the job and waits for an HTTP answer from behind the tunnel
(any HTTP answer from `http://10.77.77.1/` counts; set `CHECK_URL` to use another address). The log is `/var/log/wgp2p.log`.

### Anything else

Any WireGuard client that takes a standard config works: import the `.conf` or scan the QR code.

## The relay path

Three programs take part, and two tunnels, one inside the other.

- **Outer tunnel.** `wgfwd` holds a WireGuard tunnel to `wgrelay` (10.88.0.2 to 10.88.0.1) that it always
  initiates, to UDP 3478. Its only job is to give the relay a way to deliver packets to a Mac that has no public
  address. The relay learns where the Mac currently is from the Mac's authenticated packets, which is
  WireGuard's own roaming. Both ends exist only inside the two processes; neither machine gets a network
  interface, a route or a forwarding rule.
- **Inner tunnel.** A device sends its WireGuard packets to UDP 4500 on the relay. `wgrelay` gives each device
  address a socket of its own inside the outer tunnel and copies datagrams both ways. `wgfwd` hands those to the
  WireGuard device that serves the tunnel address, which authenticates the device with its key.
- **What the relay admits.** It is silent to strangers, like a WireGuard port. A handshake message opens a flow
  only if it carries the check value every WireGuard sender derives from the recipient's public key, so the
  sender must at least know the Mac's public key. Data from an address without a flow is admitted only if it
  names a session the Mac announced in the last four minutes, which lets a phone move from Wi-Fi to mobile data
  mid-session. Everything else is dropped unanswered. An admitted flow the Mac never answers is closed after
  30 seconds, an idle one after five minutes, at most 64 exist at once, and until the Mac has answered, all
  such flows together may pass 100 datagrams a second.

### Keeping it up

Every 20 seconds `wgfwd` asks the relay a question through the outer tunnel. When no answer comes within two
seconds it has the outer tunnel handshake again and asks once more, which picks up a restarted relay or a
session that ran out while the Mac slept. If that goes unanswered too, `wgfwd` moves the outer tunnel to a new
socket on a new port; while the relay stays silent this is repeated after 3 s, then at doubling intervals up
to every 30 s, each time on a new socket. `wgfwd` also checks every two seconds, without sending anything,
which local address the route to the relay uses, and asks at once when it changes or the Mac has just woken.

The new socket is there because a socket can stop working after a change of network while everything else on
that network works, and only a new socket repairs it. The first change of socket in an outage logs `relay
path: no handshake with the relay, moving the outer tunnel to a new socket` with the old socket's last error.

The inner device's sockets are kept the same way. wireguard-go stops reading from a socket for good after a
read error that is not temporary, so `wgfwd` never passes a read error on and opens that socket again on the
same port instead. The direct socket also gets a health check: the probe it sends to the relay every 20
seconds to learn its public address. When that goes unheard while the outer tunnel's probe is heard, the
direct socket is opened again on port 51820. The port never changes, because the router's UPnP mapping and
the addresses offered to devices are for 51820. The devices' side (the Android app, `wgp2p`) and the relay
do the same for their own sockets.

The `status:` lines SIGUSR1 writes to `logs/wgfwd.log` give, per path, the datagrams received and the last
error, so an outage shows which side stopped receiving.

### What each party can see

| Party | Sees | Cannot see |
|---|---|---|
| The relay server and whoever runs it | The public address of the network the Mac is on, while the Mac is awake; the public address of each device while its tunnel is on; times and volumes | Content; the inner addresses; which services are behind the tunnel. It holds no key of the inner tunnel and cannot open a connection to the Mac's services |
| Each network the Mac is on | One UDP flow to the relay's port 3478, recognisable as WireGuard, with a small exchange every 20 s | Content; the devices |
| A device's carrier or Wi-Fi | UDP to the relay's port 4500 while the tunnel is on | Content; where the Mac is |

The ports are chosen to pass restrictive networks without needing privilege on the server: 3478 is what
video-call relays use and 4500 is what Wi-Fi calling uses. Both are set in `scripts/env.sh`.

With `-natcheck-port`, `wgfwd` tests each network it lands on, once, by sending from the outer tunnel's socket
to both relay ports and asking the relay which public address each arrived from. The result is one `natcheck`
line in `logs/wgfwd.log` saying whether the NAT keeps one mapping per socket (direct paths plausible) or not.

## Direct paths

`wgfwd` runs with `-p2p -upnp`. It has a second UDP socket on port 51820 (`listen_port` in
`secrets/wgfwd.conf`), and when a device connects it tells the device, inside the tunnel, where that socket
might be reachable: the Mac's addresses on the networks it is on, the port the router mapped, and the public
address the relay sees. A device with the transport probes those addresses while the Mac probes the device's,
and moves when one answers with a full-size sealed probe. How, and why it is safe, is `P2P.md`.

| Mac | Device | Path |
|---|---|---|
| Router maps the port (UPnP) | anywhere | Direct |
| Any network | the same local network | Direct over the local network, unless that network keeps its clients apart |
| A network without internet, or the relay out of reach | the same local network | Direct over the local network, found without the relay |
| Easy NAT (one mapping per socket) | easy NAT | Direct |
| Easy NAT | symmetric NAT | Direct if the Mac's NAT lets in any port of an address the Mac has sent to; else relay |
| Symmetric NAT | public address, or a NAT that lets anyone in | Direct |
| Symmetric NAT | symmetric NAT, or one that filters by port | Relay |
| Anywhere | a stock WireGuard client | Relay |

The rows are tested on a simulated internet (`TestNATMatrix`) with real WireGuard on both ends.

    scripts/devices.sh
    phone-direct 10.77.77.3/32 handshake 12s ago via direct
    phone 10.77.77.2/32 handshake 1m9s ago via relay
    relay path up
    p2p: offering 4 address(es) of this machine
    p2p: device 10.77.77.3 speaks the protocol, is reached directly, last asked for a path 40s ago, last probe 3s ago

`wgfwd` asks the router for UDP 51820 with a 30-minute lease, renews every 10 minutes and removes the mapping
when it exits. `-upnp=false` turns that off; `-p2p-candidate IP:PORT` adds a port forward made by hand. To
switch direct paths off, put `-direct=false` in place of `-p2p` and `-upnp` in both the plist and
`set_wgfwd_args`, then `scripts/agents.sh install`.

### Without internet

When a device with the transport gets no answer from the Mac through the relay, it asks for the Mac on the
local network it is on: one sealed datagram to the network's broadcast address, UDP 51820, which only the Mac
can read and only the Mac answers. The answer leads into the same probes as any direct path. It needs both on
one IPv4 network with private addresses that lets its clients talk to each other, and the macOS firewall
letting incoming datagrams reach `bin/wgfwd`. On Android the app ties a socket of its own to the Wi-Fi, so
mobile data being the default network does not matter (`P2P.md`, 6.5 and 6.8).

## The Android app

"Remote Access" is the WireGuard project's Android app, built from its source at a signed release tag, with
these changes, each a file under `android/`:

| Change | Why |
|---|---|
| `patches/0001`, `0002`, `overlay/`, `delete.txt`: application id `local.remoteaccess.tunnel`, name "Remote Access", own icon, own version suffix | The WireGuard trademark policy does not allow its name or logo on a modified build, and another id lets it sit beside the official app |
| `patches/0003`, `delete.txt`: the updater removed, with its permission to install packages | It fetched from download.wireguard.com on a schedule and would refuse to run under another id |
| `patches/0004`, `prepare-extra.sh`: the Go backend creates WireGuard with the direct-path transport (`src/wgfwd/p2p`) when the tunnel has one peer address routed to an IPv4 endpoint | Direct paths. Any other tunnel runs on upstream's own transport, unchanged |
| `patches/0005`, and the rest of `0004`: a second socket, tied to the Wi-Fi or Ethernet network through a network callback; one more permission, `ACCESS_NETWORK_STATE` | Reaching the Mac on a Wi-Fi without internet while the phone's default network is mobile data |
| `patches/0006`: a socket reopened after a read error is exempted from the VPN, and a second socket is tied again to its network | Without it a replacement socket could be routed into the tunnel, or leave over mobile data |
| `prepare-extra.sh`: the version line reads "Remote Access ..., built from WireGuard for Android" | It would otherwise present the build as WireGuard's |

    scripts/android-app.sh all        fetch + verify, apply android/, build, sign
    scripts/android-app.sh fetch | prepare | build [--force] | key | sign

Before the first `fetch`, put the tag signer's public key (Jason A. Donenfeld's, fingerprint
`AB9942E6D4A4CFC3412620A749FC7012A5DE03AE`) at `toolchain/android/keys/zx2c4.asc`; the script checks that file
against the SHA-256 pinned in it before importing it into a keyring of its own. It also needs Android Studio
(for its JDK), the Android SDK at `~/Library/Android/sdk`, and GnuPG at `/opt/homebrew/bin/gpg`.

`key` creates a signing key of your own in `secrets/android-release.p12`, password in
`secrets/android-release.pass`. Back both up: Android accepts an update only if it is signed with the same key.

When the WireGuard project releases a new version: put its tag, commit and tag object in
`scripts/android-app.sh`, set the version in `android/patches/0001`, run `scripts/android-app.sh all`. A patch
that no longer applies stops the script; nothing is applied with fuzz. If anything under `src/wgfwd/p2p`
changed, rebuild the app and `wgp2p` too: a device and a Mac that disagree about the protocol stay on the relay.

## The relay server

`scripts/relay.sh install` reaches the server with `az ssh` and adds:

| Where | What |
|---|---|
| `/opt/wgrelay/wgrelay` | the program, a static binary cross-compiled on the Mac; its SHA-256 is checked on the server |
| `/opt/wgrelay/wgrelay.prev` | the program it replaced; `scripts/relay.sh rollback` swaps the two |
| `/etc/wgrelay/key` | its private key, generated on the server and never copied off it; root-only |
| `/etc/wgrelay/README` | `relay/README.server`: what it is and how to remove it, for whoever else administers the server |
| `/etc/systemd/system/wgrelay.service` | the unit, enabled |
| ufw | one rule: `allow proto udp to 0.0.0.0/0 port 3478,4500` |
| Azure network security group `RELAY_AZ_NSG` | one inbound rule, `RELAY_AZ_RULE`, UDP 3478 and 4500 from anywhere |

No package is installed and no existing file edited. The unit confines it: a throwaway account
(`DynamicUser`), no capabilities, read-only filesystem, IPv4 only, at most 96 MB and 20% of one CPU, and an
`IPAddressDeny` filter that keeps it away from loopback, private networks and Azure's platform address. It logs
one line when it starts and nothing per connection; `scripts/relay.sh status` asks it for counts and ages.
`scripts/relay.sh uninstall` undoes all of it.

On a server that is not an Azure VM, do by hand what the `install` branch of `relay.sh` does over SSH: copy
the binary, `relay/wgrelay.service` and `relay/README.server` with the `@...@` placeholders filled in, run
`wgrelay -genkey /etc/wgrelay/key`, open the two UDP ports, and write `secrets/relay.conf` as the script does.

## What it is built from

| Input | Verified by |
|---|---|
| Go toolchain from go.dev, version pinned in `scripts/build.sh` | SHA-256 of tarball and installer against go.dev's listing; installer signature (Google LLC, notarized); tarball tree identical to the signed installer's payload |
| golang.zx2c4.com/wireguard, gvisor.dev/gvisor, golang.org/x/... | `go.sum`, checked against sum.golang.org; fetched from their own repositories (`GOPROXY=direct`) |
| wireguard-android, git.zx2c4.com, tag pinned in `scripts/android-app.sh` | the tag's PGP signature against a pinned fingerprint, the commit and tag object hashes, submodules at the commits the signed commit pins |

Everything the toolchain downloads or writes stays under `toolchain/`; nothing is added to PATH and Go
telemetry is off. The build is reproducible (`-trimpath`, empty build id).

## macOS firewall

- **The relay path never needs a firewall entry.** The firewall rules on flows that arrive unasked; the relay's
  packets are replies on a flow wgfwd opened itself.
- **Direct paths found through the tunnel mostly do not need it either**, because wgfwd has sent probes to the
  device's address before the device's probes arrive.
- **Finding the Mac without the relay needs it.** The device's lookup arrives unasked, as a broadcast, so
  `bin/wgfwd` needs "Allow incoming connections". `scripts/firewall.sh` reports the state and prints the
  `socketfilterfw` commands that add the entry; they need sudo.

What the entry exposes: UDP 51820, to which wgfwd is silent unless a datagram is sealed with an enrolled
device's key.

## Things to know

- `secrets/` holds private keys (mode 0600). `secrets/wgfwd.conf` is in the key=value format of WireGuard's
  configuration protocol (UAPI; keys in hex), plus `# device: NAME` comments the scripts use.
  `secrets/relay.conf` is the outer tunnel in the same format. wgfwd refuses to read either unless it is mode
  0600 and owned by you. Device configs are standard WireGuard files.
- The outer tunnel has no preshared key, on purpose: no secret ever has to travel between the Mac and the
  server. It carries only traffic the inner tunnel has already encrypted, with a preshared key per device.
- A device config has no `DNS =` line and routes only the Mac's tunnel address, so the device's other traffic
  and DNS never touch the Mac.
- wgfwd refuses a `secrets/wgfwd.conf` in which a `public_key` appears twice, one `allowed_ip` is given to two
  devices, or a UAPI command stands where a setting belongs. If a reload cannot be applied cleanly, wgfwd exits
  rather than keep a list that may contain a revoked device, and launchd restarts it from the whole file.
- `logs/wgfwd.log` records starts, reloads, relay path state, `natcheck`, `p2p:` and `upnp:` lines, and the
  status block `devices.sh` asks for; nothing per connection and no device's address. `-v` adds handshake
  events with peer addresses; leave it off in normal use.
- wgfwd forwards at most 128 connections at once (`-max-conns`) and drops a connection after 35 minutes without
  a byte in either direction.
- The inner tunnel's MTU is 1280. Wrapped twice, the largest packet between the Mac and the relay is 1400
  bytes; on a direct path 1340, and a path is only used after a probe of that size has crossed it both ways.
- A network that blocks outbound UDP to ports 3478 or 4500 blocks the Mac's leg; there is no TCP fallback.
- Direct paths are IPv4 only.

## Licence

Copyright (C) 2026 Olivier Bonde Petersen.

The code in this repository, including the patches under `android/`, is free software: you can redistribute it
and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version. See `LICENSE`.

Third-party work it builds on keeps its own licence: wireguard-go (MIT) and gVisor (Apache-2.0) are Go module
dependencies fetched at build time, and the files under `android/` are patches to and resources for the
WireGuard Android app (Apache-2.0), whose source `scripts/android-app.sh` fetches from upstream. "WireGuard" is a
registered trademark of Jason A. Donenfeld; this project is not affiliated with or endorsed by the WireGuard
project.
