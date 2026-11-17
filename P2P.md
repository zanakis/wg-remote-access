# Direct paths: the protocol and its review

What is built. `README.md` has how to run it. The code is `src/wgfwd/p2p` (both ends), `src/wgfwd/p2phost.go` (the Mac's wiring),
`src/wgfwd/internal/upnp` (the router's port mapping) and three additions to the relay's control channel.

## 1. What it does

A device and the Mac start on the relay, exactly as a stock WireGuard client does. Underneath
WireGuard, a device that has this transport (the rebuilt Android app, `wgp2p` on Linux, `wgfwd -p2p` as a
device) then looks for a path that does not go through the relay. It moves WireGuard's packets to such a path
only after the path has carried a full-size sealed probe both ways, and takes them off it again as soon as it
stops answering. WireGuard itself is not modified and never knows.

One case does not start on the relay: when the relay does not answer, such a device asks for the Mac on the
local network it is on, with a sealed question only the Mac can read. The Mac's answer is the introduction
of step 2 below, and steps 3 to 5 follow unchanged. Section 6.

    device                              relay (public)                      Mac
      |                                                                      |
      |=== WireGuard, as always: device -> relay:4500 -> outer tunnel ======>|   1  connected, on the relay
      |                                                                      |
      |<------- offer, inside that tunnel: key, tag, the Mac's addresses ----|   2  introduction
      |-------- answer, inside that tunnel: the device's own addresses ----->|
      |                                                                      |
      |- - - small sealed probe, straight to each address - - - - - - - - - >|   3  both ends send, which is
      |< - - small sealed probe, straight to each address of the device - - -|      what opens both NATs
      |< - - answer - - - - - - - - - - - - - - - - - - - - - - - - - - - - -|
      |- - - full-size probe to the address that answered - - - - - - - - - >|   4  proof
      |< - - full-size answer - - - - - - - - - - - - - - - - - - - - - - - -|
      |                                                                      |
      |=== WireGuard, straight to that address ==============================|   5  direct; the Mac follows

Three decisions shape everything else.

- **The introduction travels inside the WireGuard tunnel, not through a rendezvous service.** An earlier
  design passed registration and sealed introductions through the server. With the relay already
  carrying an authenticated, encrypted tunnel between exactly the two parties, that would have added a public
  protocol, per-device keys on the server, and replay and spoofing defences of our own, to do what the tunnel
  already does. So the server has no part in the introduction and no new public surface. The cost: that
  introduction needs the relay path to work. An established direct path survives a relay outage, and on a
  network the device and the Mac share, the lookup of section 6 stands in for it.
- **The device decides, the Mac follows.** Only the device moves traffic, and only on proof. The Mac never
  chooses a path: its WireGuard answers on whichever path the device's last authenticated packet arrived on,
  which is WireGuard's ordinary roaming. One side deciding means the two cannot disagree.
- **Doubt means the relay.** Every uncertain state resolves to sending through the relay, alone or as well.
- **The relay is asked first.** A device looks for the Mac on the local network only after the Mac has
  failed to answer, through the relay, something it always answers. While the Mac answers that way, which
  is nearly always, a device sends nothing new, and what it sent before is unchanged.

## 2. Parties and what each knows

| Party | Holds | Learns from this protocol |
|---|---|---|
| Device | Its WireGuard key and preshared key, as before. In memory only: a probe key and tag the Mac gave it, and a lookup key worked out from the WireGuard keys (section 6) | The Mac's addresses: on its local networks, the router's mapped port, its public address as the relay sees it |
| Mac | Its WireGuard keys. In memory only: one probe key and tag per device, new at every start of `wgfwd`, and each device's lookup key | Each device's public address (from the relay) and local address (from the device, or the address a lookup came from) |
| Relay server | Its own outer-tunnel key. No inner key, no probe key | Nothing it did not see before, except: that the Mac asked for a flow's address (which it already had), and the index of each WireGuard session made on a direct path, from which it can tell that a direct path exists |
| Networks on a direct path | | The other end's public address; datagrams recognisable as WireGuard and as this protocol's probes |

## 3. Signalling, inside the tunnel

UDP, port 51821, between the device's tunnel address and the Mac's (10.77.77.1). On the Mac it is a socket of
the in-process network stack. On a device it never touches the operating system: a wrapper around the tunnel
interface (`tap.go`) takes datagrams from 10.77.77.1:51821 out of what WireGuard has decrypted and puts the
device's own into what WireGuard is about to encrypt. That is what makes it work on Android, where the app has
no dependable socket inside its own VPN, and it is the same code on every platform.

Messages are JSON, at most 1200 bytes, `"v":1`. A message with another version or shape is ignored, which
leaves that device on the relay.

| Message | From | Fields | Meaning |
|---|---|---|---|
| `offer` | Mac | `seq`, `key` (32 bytes), `tag` (8 bytes), `cands` (up to 8 `IP:port`) | Here is the key for our probes and where I may be reachable, best first |
| `answer` | device | `seq` of the offer, `cands` (its own local address and port), `path` | Received; probe me here as well |
| `hello` | device | `cands`, `path` | Send me a fresh offer: my network changed, a direct path died, or it is time to try again |

WireGuard authenticates and replay-protects these. The Mac knows which device a message is from by its source
address, because WireGuard delivers a packet only if its source address belongs to the key that sealed it.

The Mac offers when a device appears on a relay flow it has not seen (it has just connected, or moved), when
the Mac's own addresses change, and on `hello`; at most once a second per device. An unanswered offer is
repeated a few times and then not again for that flow, which is all a stock client ever sees: up to three
small datagrams to a port nothing listens on.

The Mac's addresses, in the order offered: its address on the default route and on other real interfaces
(point-to-point interfaces are VPNs and are left out), any given with `-p2p-candidate`, the port the router
mapped over UPnP, and the public address of the direct socket as the relay sees it.

## 4. Probes, outside the tunnel

A probe is one UDP datagram on the socket WireGuard uses. WireGuard's messages start with a byte from 1 to 4;
a probe starts with `wgp1`.

    "wgp1" | tag (8) | nonce (24) | XChaCha20-Poly1305( kind (1) | id (8) | offer number (4) | zero padding )

The tag and the first four bytes are authenticated as associated data. The tag only selects the key on the
Mac, which has one per device. Sizes: 65 bytes, or 1312 bytes, the largest datagram WireGuard sends for the
tunnel MTU of 1280, which stays 1280.

| Kind | Sent by | Answered with |
|---|---|---|
| 1 ping | device | 2 pong from the Mac, same id, same size, to the address the ping came from |
| 3 ping | Mac | 4 pong from the device, same id, same size |

Rules, each of which a test in `src/wgfwd/p2p/p2p_test.go` holds in place:

1. An answer is exactly as long as the probe it answers, and each end answers at most 50 probes a second per
   pair.
2. The device accepts a pong only if it carries the id of a ping the device sent in the last 5 s, arrives
   from the very address that ping was sent to, and has not been accepted before.
3. A pong to a small ping proves nothing; it makes the device send a full-size ping to that address. Only a
   pong to that one promotes the address.
4. The device takes the Mac's pings only for the offer it holds, and only for 15 s after receiving it. From
   a valid one arriving from an address not in the offer it learns that address as a further candidate, and
   pings it. This is the only way to reach a Mac behind a NAT that maps per destination.
5. The Mac's pings change nothing on the Mac. Their purpose is that a packet sent to the device's address
   opens the Mac's NAT, and the macOS firewall, for the device's own probes.
6. The direction is inside the seal, so a probe reflected back at its sender is ignored.

After an offer both ends probe at 0, 0.25, 0.5, 1, 2, 3.5 and 5 s. The device does not probe a private
address from a network that has none itself (mobile data), where it would only show the carrier the Mac's
address at home; unless that address lies on a local network the device is attached to as well, which is
the phone on mobile data and on a Wi-Fi without internet at once.

## 5. Choosing the path, on the device

Per WireGuard packet (`Device.route`):

| State of the direct path | Where the packet goes |
|---|---|
| None | Relay |
| Answered within the last 5 s | Direct. Probed every second while packets flow |
| Last answer older than 5 s (idle, asleep, just woken) | Direct and relay, and probed at once. The first answer makes it direct only |
| A probe unanswered for 0.5 s | Relay only, so that the Mac answers through the relay too; probed every 0.5 s by a timer, whether or not WireGuard sends |
| Three probes unanswered over 3 s | The path is dropped; relay |
| The device's own network has just changed | Relay only, for handshakes too, and probed at once. The first answer from the new network makes it direct again; without one it is dropped after 3 s. On the new network the path's address may be someone else's |
| Any handshake message | Direct and relay, in every other state |
| A second handshake initiation within 8 s | The first went unanswered although probes are answered: the path is dropped |

A dropped path may not be used again for 10 s, doubling up to 5 minutes each time it fails again within two
minutes of coming back.

A path on the local network replaces one over the internet; otherwise a working path is kept. When a path
has just proven itself and WireGuard sent a handshake initiation less than 4 s ago that nothing has
answered, that initiation is sent again over the new path, so connecting does not wait for WireGuard's retry.

Sleep and network changes need nothing special. All decisions are taken when a packet is about to be sent,
elapsed time is measured so that time asleep counts (monotonic and wall clock, whichever is larger), and after
any pause the path is "older than 5 s", so the relay is used alongside until the path answers. The device
also asks the routing table every 5 s, without sending anything, which local address it would use; a change
puts the path under the same doubt and sends a `hello`.

On the Mac nothing chooses. One thing helps the fallback: the relay admits a WireGuard data packet from an
address it has no flow for only if it names a session the relay knows. Sessions made on a direct path never
passed the relay, so the Mac tells it their index, and repeats the indices of all live sessions after every
new handshake of the outer tunnel, which is how a restarted relay learns them again.

### 5.1 Trying again from the relay

A device that is on the relay because no direct path was found does not stay there for good. What starts a
new attempt, each one an offer followed by the probes of section 4:

| Event | What follows |
|---|---|
| The device connects, or its packets reach the relay from an address or port the Mac has not seen (it changed network) | The Mac offers at once |
| The Mac's addresses change: it changed network, woke somewhere else, a router mapped or dropped a port | The Mac offers to every device that speaks the protocol, at once and at most once a second each. An offer nobody answers is repeated up to six times, 2 s further apart each time |
| The device's address or its local networks change. It looks every 5 s when WireGuard sends, and on Android at once when a Wi-Fi or Ethernet network comes or goes | The device asks for an offer at once, and both of its intervals below start again from their shortest |
| The device is on the relay | It asks for an offer after 15 s, then at doubling intervals up to 5 minutes, for as long as it is on the relay |
| An offer names other local addresses of the Mac than the one before | The Mac is on another network: the interval starts again from 15 s. A change of its public address or port alone does not count, because a NAT may change those at any time |
| A direct path failed | The device asks at once; that address may be used again after its hold-down |
| The relay does not answer | Section 6 |

All of this happens when WireGuard has something to send; with the 25 s keepalive that is always, except
while the device sleeps. Time asleep counts, so the first packet after waking asks if the interval has run
out. An attempt on a network where no direct path can exist costs a few dozen small datagrams, most of which
arrive nowhere.

`scripts/devices.sh` shows, per device, `last asked for a path` (the last offer request, answer or lookup the
Mac received) and `last probe` (the last probe that arrived on the direct socket). A device that keeps
asking while no probe arrives is on a network pair with no direct path: a Wi-Fi that keeps its clients
apart and is a symmetric NAT towards the internet, for example, and there the relay is the right answer. A device that has stopped asking is asleep or switched off.

## 6. Without the relay: finding the Mac on a local network

For a device and the Mac on one local network that has no internet, or whose internet has failed: the home
Wi-Fi during an outage, a travel router, a hotspot (the phone's own or someone else's), a switch with no
uplink. Without this section nothing connects there, because the introduction of section 3 travels
through the relay. What it takes is a way to deliver that introduction locally; everything after it is unchanged.

What counts as a good outcome was set before building, and the choices below follow from it:

1. On such a network the device connects by itself, also from a cold start, also when the Mac's address
   there is one the device has never seen.
2. While the Mac answers through the relay, the device behaves as before. When it does not, what the
   device sends to find it identifies neither the device nor the Mac to a network that is not the user's,
   is of no use to anyone who records it, and is little; and nothing of WireGuard's goes to an address that
   has not proven to be the Mac.
3. The Mac advertises nothing and answers nobody but its own devices.
4. Stock clients, and every failure of this layer, land where they landed before: on the relay.

### 6.1 When a device asks

Only when it has no direct path and the Mac has just failed to answer, through the relay, something it
always answers:

- a WireGuard handshake initiation that neither a handshake response nor a cookie reply has followed
  within 1 s. The transport sees them go by: both name the initiation they answer;
- a request for an offer (`hello`) that no offer has followed within 4 s. The Mac may hold an offer back
  for up to about 3 s, hence the longer wait.

The device cannot tell why nothing came: the relay out of reach, which is the case this section is for, or
the Mac asleep, switched off or without its own uplink while the relay is fine. In the second case the
device asks on whatever network it is on, the office or a café included, and nobody answers. That is why
the attempts thin out: one attempt is the same question at 0, 0.3 and 1 s, stopping at the first answer;
the next may start 5 s after the last, then 10, 20, 40 s and so on, doubling up to 10 minutes, and from the
beginning again when the device's network changes or a direct path comes up. In the first two minutes
without the Mac that is five attempts, after that one every ten minutes while the tunnel is switched on.
A Mac that wakes on a network without internet is therefore found within ten minutes at worst, and at
once when the tunnel is switched off and on.

### 6.2 The key

Both ends already share everything needed, so nothing is stored, exchanged or added to a configuration:

    lookup key = HKDF-SHA256( X25519(own WireGuard key, the other's public key) | preshared key,
                              info "wgfwd local lookup v1" | device public key | Mac public key )

It authenticates exactly whom WireGuard authenticates. A device that is removed from `secrets/wgfwd.conf`
loses it in the same reload that removes its WireGuard key. A device configured without a preshared key
gets one derived from the two keys alone. It is used for the two messages below and nothing else; probes
keep the key the Mac makes at each start.

### 6.3 The two messages

One UDP datagram each, on the socket WireGuard uses, to and from the Mac's direct port:

    "wgl1" | nonce (24) | XChaCha20-Poly1305( kind (1) | id (8) | length (2) | body | zero padding )

always 400 bytes, the four leading bytes authenticated as associated data. There is no tag and nothing else
in the clear: the Mac finds the device by trying each device's key, of which it has a handful.

| Kind | From | Body | Meaning |
|---|---|---|---|
| 5 lookup | device | its clock, in milliseconds, and the address and port it asks from | Are you here? |
| 6 found | Mac | an `offer`, as in section 3: key, tag, number, the Mac's addresses | Yes, and this is how to probe me |

The Mac answers a lookup only if all of this holds, and otherwise is silent:

1. it comes from a private (RFC 1918) or loopback address: a device asks from the network it shares with
   the Mac;
2. one of the enrolled devices' keys opens it;
3. the address and port it names are the ones it arrives from, so a question recorded on one network
   cannot be sent again from another;
4. its clock is within 5 minutes of the Mac's;
5. its clock is later than that of the last lookup taken from that device;
6. that device has had fewer than 4 answers in the last second, and all lookups together fewer than 200
   tries.

The answer is as long as the question. The Mac then sends its seven small probes to the address the lookup
came from, as after any offer, and counts the offer as answered: the device cannot answer inside a tunnel
that does not exist yet. A device attached to two networks seals one question per network, with the same
clock value; the Mac takes the first that arrives.

The device takes a `found` only if it carries the id of a lookup sent in the last 5 s, has not been taken
before, and comes from an address the lookup was sent to or one inside a network it was broadcast on; with
no lookup outstanding it does not even try to open one. It then holds an offer, exactly as if it had
arrived through the tunnel. Nothing is proven by that: the probes
of section 4 follow, small then full-size, and only their answer moves WireGuard's packets. The Mac's
address as the answer showed it is probed as well.

    device                                                                   Mac
      |--- WireGuard handshake to the relay --> (no answer for 1 s)           |
      |                                                                       |
      |- - lookup, broadcast on the local network, UDP 51820 - - - - - - - - >|   1  sealed question
      |< - found: the offer, sealed, to the address that asked - - - - - - - -|   2  introduction
      |< - small sealed probe - - - - - - - - - - - - - - - - - - - - - - - - |   3  as in section 1
      |- - small sealed probe - - - - - - - - - - - - - - - - - - - - - - - ->|
      |< - answer - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - |
      |- - full-size probe  - - - - - - - - - - - - - - - - - - - - - - - - ->|   4  proof
      |< - full-size answer - - - - - - - - - - - - - - - - - - - - - - - - - |
      |=== WireGuard handshake (the pending one, sent again) and data ========|   5  direct

Measured in the simulation and on loopback: connected 1.0 s after switching on, the second of which is the
wait for the relay.

### 6.4 Where the question goes

- To the broadcast address of each local network the device is attached to, port 51820: IPv4 networks with
  private addresses and a prefix of 8 to 30 bits, at most four. A broadcast needs no memory of the Mac's
  address, so it also finds a Mac whose address changed, and a Mac never met on this network.
- To the addresses of the Mac's last offer that lie on one of those networks. That adds nothing a stranger
  would not get from the broadcast, and covers a network that passes unicast and filters broadcast. An
  address remembered from elsewhere is never asked on a network with other numbers.
- To addresses given by hand (`wgfwd -p2p-lookup`, `wgp2p -lookup`), for a Mac on another subnet of the
  same site. These are asked from whatever network the device is on.

On Linux and macOS the networks are those of the interfaces that are up and are neither loopback,
point-to-point, nor a bridge of containers or virtual machines; the one the default route uses comes first.

Nothing is remembered across a restart of the app, and nothing is written to the device.

The port is fixed at 51820 because the device's configuration names the relay only; a Mac moved to another
`listen_port` is found through the remembered addresses, which carry their port, or not at all.

### 6.5 Android: a second socket

Android sends an app's packets over the default network. When the Wi-Fi has no internet and mobile data
does, the default network is mobile data, and a packet to 192.168.x.y leaves towards the carrier although
the Wi-Fi is connected. The transport therefore opens a second UDP socket, and the app ties it to the Wi-Fi
or Ethernet network with the system's own call for that (`android_setsocknetwork`), on every change of that
network. Whatever is sent to an address on that network, the lookups included, goes through the second
socket; everything else, the relay first of all, stays on the first, which follows the default network as
before. The device names both sockets to the Mac as its addresses.

Which networks exist the app reads from the interfaces itself. One that the second socket is not tied to
counts only if it is not the default network and the routing table says a packet to it would leave from
its own address there: that is a hotspot the phone provides. The default network counts only as the
network the socket is tied to, so nothing is ever broadcast towards a carrier, whatever its interface is
called; mobile data and VPN interfaces are left out by name as well. If the second socket cannot be opened
or tied, nothing is marked for it: the paths found through the tunnel work as in the build before it, and
lookups are sent on a hotspot's network only.

On the phone's own hotspot that first socket is what carries everything, from the hotspot's address (checked
against AOSP, section 6.8, and tried on a phone: the services behind the tunnel loaded with no internet
anywhere). The hotspot is not a network that the app is told of as a Wi-Fi it
has joined, so the second socket stays tied to nothing and nothing is marked for it. The first socket is
exempted from the VPN and tied to no network. `protect()` sets the exemption and leaves the socket's network
as implicit as it was. The system's routing rules look up the hotspot's routes for every socket that has not
chosen a network, before they look up the default network's. A datagram to a client of the hotspot
therefore leaves over the hotspot and cannot reach mobile data while the hotspot is on. Once it is off, its
network drops out at the next reading of the interfaces, within 5 s. No change to the app was needed for
this. `TestHotspotThePhoneProvidesIsReachedFromTheFirstSocket` runs the case with an untied second socket
and no default network. It has not been run on a phone.

Seen on an emulator with Android 14: the tunnel comes up, the app holds two UDP sockets, the
first marked as exempt from the VPN only and the second tied to the Wi-Fi network as well; with the relay
blocked, 400-byte broadcasts leave on the Wi-Fi interface from the second socket one second after the
handshake, then at the intervals of 6.1. The emulator's network does not carry a broadcast to the Mac, so
the answer has not been seen on an emulator.

The app needs one more permission for this, `ACCESS_NETWORK_STATE` (granted at install, no prompt), to be
told about the Wi-Fi network. It does not ask Android to keep a Wi-Fi without internet connected: if the
phone leaves such a Wi-Fi by itself, "stay connected" in its Wi-Fi settings is what holds it.

A socket that fails to read is opened again on its port (`README.md`, "Keeping it up"). The app exempts
each socket it opens itself from its VPN, through a call into `GoBackend`, and ties a new second socket to
the network the old one was tied to; one that cannot be tied is not used, and the transport tries again
within a second. The reopening path has not been run on a phone or an emulator.

### 6.6 What the Mac needs

A lookup is the one thing in this system that arrives at the Mac unasked: every other datagram on the
direct socket is an answer on a flow `wgfwd` opened by sending first. The macOS application firewall passes
answers and holds back the unasked, so `bin/wgfwd` needs its "Allow incoming connections" entry for this,
and does not need it for anything else (`README.md`, "macOS firewall"; `scripts/firewall.sh` reads the
state). With the entry missing or set to block, lookups die at the firewall and the device stays where it
was before this section existed.

### 6.7 What was considered instead

| Alternative | Why not |
|---|---|
| The device remembers the Mac's local addresses and sends WireGuard handshakes straight to them when the relay is silent | It finds the Mac only where it was before, and it sends WireGuard's packets to an address before that address has proven anything: the transport cannot tell a genuine handshake response from a forged one, and WireGuard's responder cannot speak until the initiator has sent data. To be safe it needs to know that this network is the one the address was learnt on, and on Android the name of a Wi-Fi is behind the location permission and the router's hardware address is not readable at all |
| Announcing the Mac with mDNS or a beacon | The Mac would name itself to every network it joins, all the time, and answer anyone's query. A sealed question that only the Mac can read gives the same result with the Mac silent. A beacon would also need the device to listen on a fixed port, which Android restricts when the screen is off |
| Local network first, always | A broadcast on every network the device joins, to save the one second on the rare network without internet. Where the relay works, the introduction through the tunnel finds the local path in 0.2 s anyway |
| Handshakes to the broadcast address, with no new message | Same weakness as the first row, and every WireGuard port on the network would see handshake attempts for a key that is not theirs |
| A key for lookups handed out inside the tunnel and stored on the device | Needs storage in the app and a first contact through the relay after every new enrolment or key change; the derived key needs neither |
| Changing the relay or the device configuration | Not needed: the server is untouched and a device's `.conf` or QR code is the stock one |

### 6.8 Android: why the phone's own hotspot needs nothing more

From AOSP `main` at the time of writing (not checked against the source of the release on a particular phone):

- `system/netd/server/RouteController.cpp` adds `from all fwmark 0x0/0x10000 lookup local_network` at
  priority 20000 (`RULE_PRIORITY_LOCAL_NETWORK`). The mask is the "explicitly selected" bit alone, so the rule
  matches every socket that has not been tied to a network, whether or not it is exempt from a VPN. It comes
  before the implicit-network (23000), VPN fall-through (28000) and default-network (31000) rules.
- `Tethering/src/android/net/ip/IpServer.java` puts the hotspot's interface into `LOCAL_NET_ID` and adds its
  IPv4 subnet to that table. Since Android 15 it can register the hotspot as a network of its own instead,
  behind the mainline flag `TETHERING_LOCAL_NETWORK_AGENT`. That network is a physical network marked local,
  and `modifyPhysicalNetwork` gives it the same priority-20000 rule on its own table. Such a network carries
  `NET_CAPABILITY_LOCAL_NETWORK` and Wi-Fi transport, with no internet. By the documentation of that
  capability, an app that targets SDK 35 or later (this app targets 36) is shown it, so the app's callback
  may tie the second socket to the hotspot. That works too: the socket is then explicitly on the hotspot
  network, which is what section 6.5 does for a Wi-Fi.
- `system/netd/server/FwmarkServer.cpp`, `PROTECT_FROM_VPN`, sets `protectedFromVpn` and leaves
  `explicitlySelected` as it was. An implicit VPN network id is replaced by the default network's id, which
  the rule above ignores.
- The broadcast address of the hotspot's subnet is in the kernel's own `local` table, rule 0, and Go sets
  `SO_BROADCAST` on every UDP socket.
- The check in `localNets` (`api-android.go`) uses an unexempted socket of the app. The VPN's table is looked
  up first. It has no route to the hotspot's subnet unless that subnet overlaps the tunnel's own addresses
  (`10.77.77.0/24`), so the lookup falls through to the same rule.
- `getifaddrs` in bionic returns the hotspot's IPv4 address to an app. Where `RTM_GETLINK` is refused, it takes
  the interface name from `IFA_LABEL` and the flags from `SIOCGIFFLAGS`.

None of this needs a permission beyond what the app holds.

## 7. The relay's part

Three messages were added to the control channel that exists inside the outer tunnel, where both ends are the
Mac and the relay and nobody else can speak:

| Message | Effect |
|---|---|
| `e` nonce | Expect a probe with this nonce on the device port. Announced probes are kept apart from unannounced ones, so strangers cannot push them out of the relay's memory |
| `f` nonce, port | Reply with the public address behind the relay-side port by which the Mac's WireGuard knows a device |
| `i` index | A WireGuard session exists with this index; admit data that names it |

Nothing was added to what the relay accepts from the internet.

## 8. The router's port mapping

`wgfwd -upnp` looks for an Internet Gateway Device when its local address changes, asks for UDP external
51820 to its own 51820 with a 30-minute lease, renews every 10 minutes, and removes the mapping on exit. It
speaks only to a private address that answered the search and only plain HTTP to that same address; a
gateway whose own external address is not public is given the mapping back. If none is found it looks again
after 1, 2, 4 minutes and so on up to an hour. A mapping left behind by a crash expires with its lease.

## 9. Security review

Adversarial, per attacker. "Stranger" has no key. Findings that led to a change are marked **changed**.
Sections 9.1 to 9.8 review the direct paths found through the tunnel; 9.9 is the review of finding the Mac
without the relay. That one was done twice: while building, and by a second
reader who was given the code and not the reasoning, whose findings are marked as such.

### 9.1 A stranger off the path

| Attempt | Outcome |
|---|---|
| Forge an introduction | There is nothing to send it to. Signalling is accepted only from inside the tunnel, on the device only from the Mac's tunnel address, which only the Mac's key can produce |
| Forge a probe | Without the tag: dropped after one table lookup. With a tag seen on the wire: one failed decryption, no reply |
| Make either end send traffic somewhere (redirect) | The device sends WireGuard's packets only to an address that returned a fresh, unique, sealed answer to a full-size probe. The Mac sends them only where an authenticated, non-replayed WireGuard packet came from |
| Use either end as a reflector or amplifier | Nothing is answered without a valid seal. A captured device ping replayed from a forged source gets a pong of the same size, at most 50 a second: factor 1. **Changed:** the pong first carried the observed address and was 6 bytes longer than its ping; the field had no use and was removed |
| Replay a captured pong | Its id was used or has expired; ignored. Replayed from another address: ignored |
| Replay a captured ping of the Mac's at the device, to be taken for the Mac | **Changed.** As first written, a ping of the Mac's stayed valid for as long as `wgfwd` ran. Someone who had once recorded one could later send it to a device from an address of theirs; the device would probe that address, and if they forwarded the probes to the Mac and the answers back, the device would move its traffic to them. They would hold only ciphertext, but they would have put themselves on the path. Now a ping carries the number of its offer and is accepted only for the current offer and for 15 s, so it is useless to anyone who is not on the path at that moment |
| Flood the Mac's direct socket or a device's socket | A lookup per datagram, a decryption for one with a valid tag. WireGuard's own handshake flood protection is unchanged |
| Learn something | A probe shows that this protocol is in use and a tag that stays the same for one device while `wgfwd` runs. Addresses are exchanged inside the tunnel, or sealed in the answer to a lookup (9.9) |

### 9.2 Someone on the path between device and Mac

They can already drop and delay. Additionally they can re-send a genuine WireGuard packet from another
address ahead of the original, which sends the Mac's next answers there until the device's next packet
arrives: WireGuard's roaming, unchanged, and those answers are ciphertext. They can relay probes and so become
part of a path they are already part of. If they pass probes and drop WireGuard, the repeated handshake drops
the path, and the growing hold-down keeps it from being taken up again every few seconds; each occurrence
costs up to about 20 s, the time WireGuard takes to notice.

### 9.3 The relay server, or whoever controls it

| Attempt | Outcome |
|---|---|
| Read or alter traffic, reach the Mac's services | As before: it holds no inner key |
| Lie about a device's address | The Mac sends up to 7 small probes to the address given. Nothing else changes |
| Lie about the Mac's public address | Devices probe an address of the server's choosing. If it forwards those to the Mac and back it becomes the "direct" path, which gives it what being the relay gives it |
| Refuse the new control messages, or be the old program | No flow address: the Mac cannot send first, so paths that need it are not found; the rest works. No session announcement: a fallback from a new address waits for WireGuard's handshake, about 15 s |
| Learn more | Section 2 |

### 9.4 An enrolled device, or an app on it

It is inside the tunnel already. Through signalling it can name up to four addresses, to each of which the
Mac sends up to 7 probes of 65 bytes per offer, with offers at most once a second: a trickle to addresses of
its choosing, from the Mac's network. Any app on a device can send to the signalling port through the tunnel
and do the same. It learns the Mac's local addresses and mapped port. A revoked device loses its probe key
and its lookup key in the same reload that removes its WireGuard key; a test covers both paths. A device
enrolled anew under the same tunnel address is a new device to the protocol: the Mac tells them apart by
their WireGuard public key (**changed**, second reader: it compared only the derived key, which is the
same, namely none, for two devices whose keys cannot be derived).

### 9.5 Someone on the Mac's local network

Can send to UDP 51820: silence, as from any WireGuard port. Can answer the UPnP search as a gateway and
report any external address; devices then probe it, and the outcome is that of 9.3, second row, for someone
who is on the Mac's network and could interfere with its traffic anyway.

### 9.6 The relay under attack

Its public behaviour is the old one minus one weakness (announced probes). The new messages arrive only
through the outer tunnel, sealed by the Mac's key. An announced index admits packets that name it from new
addresses, as an index seen in a handshake always did; flows remain capped at 64 and unanswered ones at 100
datagrams a second.

### 9.7 Ways it fails, and where each one lands

| Failure | Result |
|---|---|
| No direct path exists (both NATs map per destination, or one does and the other filters by port) | Relay. Tried again at the intervals of section 5 |
| Probes or answers lost | Relay within 0.5 s of the first unanswered probe |
| Path dead in one direction only | Same: after 0.5 s both directions use the relay |
| Path passes small datagrams and drops full ones | Never used: the proof is full-size |
| Path passes probes and not WireGuard | Dropped at the second handshake initiation; hold-down doubles |
| The Mac restarts | The device's probes use a key the Mac no longer has; relay within seconds, then a new offer |
| The Mac or the device changes network | Relay while the old path is in doubt, then a new offer for the new place. Measured in the simulation: 1.6 s without traffic for a Mac moving |
| The relay restarts while a path is direct | Nothing: the path does not depend on it. A fallback during the outage has nothing to fall back to until the Mac is connected to the relay again |
| The relay path and the direct path both gone, the Mac not on the device's network | No connection, as before this existed. The device asks on its local network at the intervals of 6.1 |
| The Mac does not answer through the relay, and is on the device's network | Found by a lookup; direct over the local network (section 6) |
| A lookup is answered and the probes that follow are not | No path is taken; the device is where it was |
| Lookups cannot reach the Mac: the firewall holds them back, the network keeps its clients apart or filters broadcasts, the two are on different subnets | No connection without the relay, as without section 6 |
| The device's clock and the Mac's are more than 5 minutes apart | Lookups are not answered; the Mac logs one line about it every 10 minutes at most. Everything through the relay works as before |
| The device's configuration has keys this code cannot read, or no private key in it | No lookup key: the transport runs as before, without lookups |
| On Android the second socket cannot be opened, or tied to the Wi-Fi | Everything uses the first socket, as in the build before; lookups only on a hotspot's network |
| `wgfwd` is restarted while a device is asking | The first lookups meet a Mac that has its keys but, as first written, not yet its socket (**changed**, second reader: the socket is now attached before WireGuard is brought up) |
| A stock client, or a device with an old or newer protocol version | Relay, as before |
| A bug in this layer | Every decision defaults to the relay; a crash of `wgfwd` is restarted by launchd in 10 s |

### 9.8 Accepted, not fixed

- The tag is constant per device for as long as `wgfwd` runs, so someone who watches several networks can
  tell that the same device was on them. Someone who watches the Mac's network sees the same from the
  WireGuard packets themselves.
- Signalling is not authenticated beyond what WireGuard gives. If a device's WireGuard key is compromised,
  so is its signalling; nothing here makes that worse.
- Direct paths are IPv4 only.
- The device's network sees the Mac's public address when a path is direct, and the reverse. That is what a
  direct path is; with the relay each saw only the relay.
- Every 5 minutes at most, on networks where no direct path can exist, a device and the Mac exchange a few
  dozen small datagrams trying again.
- Between a change of network and the device noticing it (at its next look at its own address, at most 5 s
  later while it is sending; at once on Android when the change is of Wi-Fi or Ethernet), packets for a
  direct path still go to the path's address. On a network where that address is someone else's, they
  receive WireGuard ciphertext until the path's probes go unanswered, about 1.5 s. Once the device has
  noticed, they receive probes only (9.9).
- A change in the device's addresses or networks, also on an interface the path does not use, takes
  WireGuard off a direct path until its next probe is answered: milliseconds normally, 0.5 s if that probe
  is lost. With the relay out of reach nothing flows for that moment.
- What 9.9 lists as accepted.

### 9.9 Finding the Mac without the relay (section 6)

What is new on the wire: the lookup, sent by a device to the local network it is on, and the Mac's answer.
What is new in the Mac: it answers something that arrives unasked. Both are judged against the four
outcomes at the head of section 6.

A stranger on a network the device is on, which need not be the user's:

| Attempt | Outcome |
|---|---|
| See what the device sends | A 400-byte datagram to the broadcast address, UDP 51820, starting `wgl1`: three per attempt, attempts thinning out to one in ten minutes, and only while the Mac does not answer through the relay. It tells every machine on that network that this software is in use there. It carries no identifier: a random nonce and ciphertext, no tag. Two lookups cannot be tied to one device or to each other by their content; the network sees what it sees of any packet, the hardware address and the source port |
| Answer it | Takes the key. A wrong, altered or reflected answer costs the device one failed decryption while a lookup is outstanding and nothing otherwise (**changed**, second reader: it used to decrypt whatever arrived), and changes nothing (tests) |
| Replay a genuine answer recorded earlier | Its id is not that of a lookup of the last 5 s, or was used: ignored |
| Hold the address and port the Mac had on another network | Receives the lookup the broadcast brings everyone, once more by unicast, which shows that the device expects something at that host number and port. Receives no WireGuard packet from a device that arrives there: **changed**, while building. A device that changed network with a direct path in use went on sending WireGuard's packets, handshakes included, to the path's address until the path was given up. Now the path gets probes and nothing else until it answers from the new network. What remains is the first item under 9.8 |
| Carry the question to the Mac and the answer back, to become the path | The Mac answers only a question that arrives from the address it names. As first written it answered any that came from a private address, so someone with a machine on the device's network and another on the Mac's could have carried both ways, had the device probe the carrier's address, carried the probes too, and so been taken as the path: holding ciphertext, like the relay, but uninvited. **Changed**, second reader. To do it now the carrier must send from the device's own address and port on the Mac's network |
| Stop the device from looking | By forging, from the relay's address, a handshake response that names the device's initiation, which takes seeing that initiation: someone on the path, who can drop packets anyway. The device then does not look, as without section 6 |

Someone who can send to the Mac's UDP 51820: on its local network, or from the internet through a mapped port:

| Attempt | Outcome |
|---|---|
| Lookups without a key | One failed decryption per enrolled device each, for at most 200 a second in all; no answer, no state |
| A recorded lookup, from the internet | Not from a private address: dropped before anything is tried. **Changed**, while building: an answer would have told anyone who once recorded a lookup, and knows the home address, whether the Mac is at home |
| A recorded lookup, from the Mac's local network | Names another address than it comes from: dropped (**changed**, second reader; before, it was answered once if under 5 minutes old and not yet seen by the Mac, which told its sender that this device's Mac is here, and moved the Mac's offer number on, so that the device's next attempt found the Mac's probes not matching until its next request for an offer). The sender would have to hold the device's address and port on this network |
| A lookup with a forged source | The forged source must be the address the question names, so the answer and the seven probes that follow go to the device that asked, or to whoever holds its address: 400 bytes and 7 times 65 for 400, once per genuine question. Nothing is aimed at a third party |
| Flood, so that genuine lookups are not tried | More than 200 lookup-shaped datagrams a second from a private address use up the tries. Devices then do not find the Mac locally and are where they were before; the relay path is not affected |
| Learn that the Mac is here | Not from lookups: silence without an enrolled key. The Mac is visible on a local network in other ways that are not this system's to hide |

An enrolled device can have the Mac make four offers a second by lookups, where signalling allows one. Each
is 400 bytes and seven probes to the device's own address. The relay server has no part in any of this; by
not answering, which it always could, it makes devices ask on their local networks.

The key (6.2). It is derived from the WireGuard keys by a different function (HKDF-SHA256, where WireGuard
uses BLAKE2s), with a label and both public keys, and one-way: nothing about the WireGuard keys follows
from it. It is not forward secret. Whoever later obtains a device's WireGuard key and preshared key can
open recorded answers, which hold the Mac's addresses at the time and a probe key that has expired, and
can answer that device's lookups as the Mac. The second gives control over which path the device probes
and proves; WireGuard's handshake then fails on that path and the path is dropped. With those keys the
device's tunnel is lost anyway.

**Changed** while building, besides the above: the answer is exactly as long as the question; the Mac's
clock window, without which a recording would stay usable for as long as the keys live; remembered addresses
are asked only on a network that contains them; on Android a network the second socket is not tied to is
used only if it is not the default network and the routing table sends to it directly, so that nothing
meant for a Wi-Fi leaves over mobile data; a device's retry interval starts again when the Mac's private
addresses change, not its public address or port, which would have kept a device behind an unstable NAT
asking every 15 s for good. **Changed** after the second reader, besides the above: lookups thin out to one
attempt in ten minutes, not one a minute, because the Mac being asleep looks to a device like the relay
being out of reach; a cookie reply counts as an answer from the relay path; a device's clock set back by
more than the window no longer leaves it asking with times the Mac refuses; on Linux and macOS, bridges of
virtual machines are not asked and cannot crowd out the real network; on Android, a callback from a tunnel
that was switched off cannot reach the next one, the socket follows the remaining network when one of two
goes, it is tied inside the call that holds it open, and the reads of the tunnel table that upstream
leaves unlocked are locked.

Accepted:

- A lookup is recognisable, and on a network that is not the user's it reaches every machine there. It
  happens only while the Mac does not answer through the relay; a Mac that is asleep counts.
- Lookups need the two clocks within 5 minutes of each other. A challenge from the Mac instead would have
  it answer old recordings.
- The Mac remembers the time of the last lookup it took in memory only. After a restart of `wgfwd`, a
  lookup up to 5 minutes old is taken once more, from the address it names.
- Only IPv4 networks with private addresses are asked: not self-assigned (169.254) addresses, not a
  carrier's shared range, not IPv6, and no network across a router unless its address is given by hand.
- The port is 51820 on every Mac.
- On Android, what goes to an address on the Wi-Fi now leaves from the second socket, also on a Wi-Fi with
  internet, where the build before used the first. It is the same network either way; it has run on an
  emulator.
- The macOS firewall has to let lookups in (6.6).
- A later Android may put sending to the local network behind a permission of its own for apps that
  target it; this build targets Android 16, where it is not.

## 10. Tests

| Where | What |
|---|---|
| `src/wgfwd/p2p/p2p_test.go` | The rules of section 4 and the states of section 5, with every datagram carried by hand: forged, misdirected, reflected, replayed and late probes; answer size and rate; a revoked device; signalling taken only from the Mac's port inside the tunnel; checksums of injected packets; address filtering |
| `src/wgfwd/p2p_test.go` | The whole system, real WireGuard on both ends and the real relay code, on a simulated internet (`internal/natsim`) whose NATs map per socket or per destination and filter by nothing, address, or address and port. The matrix of eleven NAT pairs; same local network; a path that dies in both directions and in one; a path that drops full-size datagrams; the Mac moving; the device moving; the relay restarting; fallback of a session the relay never saw; a stock client beside one of ours |
| `src/wgfwd/internal/upnp` | The mapping client against a fake gateway: conflicts, permanent-lease routers, double NAT, renewal, wake from sleep, removal on exit, and refusal to talk to anything but a private address |
| `src/wgfwd/p2p/lookup_test.go` | Section 6 and the additions to section 5, by hand as above: the lookup key on both ends and nowhere else; sealing and the one size; nothing asked while the relay answers; the whole exchange up to the path and the initiation sent again; what the Mac refuses (public and shared-range sources, a question that names another address, replays, old and far-off clocks, other keys, reflections, noise, a replaced enrolment, a revoked device) and its limit; what the device refuses (answers from elsewhere, unasked, repeated, late, without an offer); thinning out and starting again on another network; a clock set back; the remembered address asked only where it belongs; the second socket; the phone's own hotspot through the first socket while the second is tied to nothing; no WireGuard packet to the old path after a change of network; the intervals at which a device on the relay asks again, their restart on a change of network, and on the Mac's |
| `src/wgfwd/local_test.go` | The whole system on the simulated internet, which now carries broadcasts: a network without internet from a cold start, and the Mac getting another address there; the internet going away under a direct path, the app restarted, the internet coming back; a stranger at the Mac's address and port on another network numbered like home, who receives lookups and probes and nothing else, and sends everything back; a phone whose default network is mobile data while the Mac is on a Wi-Fi without internet, with nothing for the Wi-Fi leaving over mobile data; a device on the relay that keeps trying and takes a path that appears later; a change of network on either side tried at once |
