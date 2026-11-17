#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
umask 077

# Everything this script changes outside this directory is listed in relay/README.server, which it also installs
# on the server as /etc/wgrelay/README. `relay.sh uninstall` reverses all of it.

# az is an administration tool, not part of what runs; it is the one thing looked up outside the system PATH.
AZ="${AZ:-$(PATH="$PATH:/opt/homebrew/bin:/usr/local/bin" command -v az || true)}"
[ -n "$AZ" ] || { echo "the Azure CLI (az) is needed to reach the relay server" >&2; exit 1; }
keys() { "$SWIFT" "$RA/scripts/wgkeys.swift" "$@"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# az ssh issues a certificate for the signed-in Entra account, valid for an hour. No key is left on the server.
connect() {
  "$AZ" ssh config -g "$RELAY_AZ_GROUP" -n "$RELAY_AZ_VM" --file "$work/ssh_config" --keys-destination-folder "$work/keys" --overwrite >/dev/null 2>&1 \
    || { echo "az ssh config failed; is az logged in (az account show)?" >&2; exit 1; }
}
remote() { /usr/bin/ssh -F "$work/ssh_config" -o BatchMode=yes -o ConnectTimeout=20 "$RELAY_HOST" "$@"; }

render() {
  sed -e "s|@MAC_OUTER@|${mac_outer_pub:-}|g" -e "s|@MAC_INNER@|${mac_inner_pub:-}|g" \
      -e "s|@OUTER_PORT@|$RELAY_OUTER_PORT|g" -e "s|@CLIENT_PORT@|$RELAY_CLIENT_PORT|g" \
      -e "s|@GROUP@|$RELAY_AZ_GROUP|g" -e "s|@NSG@|$RELAY_AZ_NSG|g" -e "s|@RULE@|$RELAY_AZ_RULE|g" "$1"
}
ufw_rule="proto udp to 0.0.0.0/0 port ${RELAY_OUTER_PORT},${RELAY_CLIENT_PORT}"

case "${1:-}" in
  install)
    binary="$RA/dist/$RELAY_PLATFORM/wgrelay"
    [ -x "$binary" ] || { echo "build first: scripts/build.sh" >&2; exit 1; }
    [ -s "$WG_CONF" ] || { echo "add a device first: add-device.sh also creates the Mac's key" >&2; exit 1; }
    mac_inner_pub="$(sed -nE 's/^private_key=(.*)$/\1/p' "$WG_CONF" | hex_to_b64 | keys pubkey)"
    if [ -s "$RELAY_CONF" ]; then
      mac_outer_key="$(sed -nE 's/^private_key=(.*)$/\1/p' "$RELAY_CONF")"
    else
      mac_outer_key="$(keys genkey | b64_to_hex)"
    fi
    mac_outer_pub="$(printf '%s\n' "$mac_outer_key" | hex_to_b64 | keys pubkey)"

    render "$RA/relay/wgrelay.service" > "$work/wgrelay.service"
    render "$RA/relay/README.server" > "$work/README"
    cp "$binary" "$work/wgrelay"
    sum="$(shasum -a 256 "$work/wgrelay" | awk '{print $1}')"

    connect
    remote 'rm -rf ~/.wgrelay-install && mkdir -m 700 ~/.wgrelay-install'
    /usr/bin/scp -q -F "$work/ssh_config" -o BatchMode=yes "$work/wgrelay" "$work/wgrelay.service" "$work/README" "$RELAY_HOST:.wgrelay-install/"
    relay_pub="$(remote "sudo bash -s -- '$sum' '$ufw_rule'" <<'REMOTE'
set -euo pipefail
sum="$1"; ufw_rule="$2"
src="$(getent passwd "${SUDO_USER}" | cut -d: -f6)/.wgrelay-install"
echo "$sum  $src/wgrelay" | sha256sum -c --quiet
install -d -m 755 /opt/wgrelay /etc/wgrelay
# The program being replaced stays beside the new one, so `relay.sh rollback` can put it back.
if [ -f /opt/wgrelay/wgrelay ] && ! cmp -s "$src/wgrelay" /opt/wgrelay/wgrelay; then cp -p /opt/wgrelay/wgrelay /opt/wgrelay/wgrelay.prev; fi
install -m 755 "$src/wgrelay" /opt/wgrelay/wgrelay.new && mv /opt/wgrelay/wgrelay.new /opt/wgrelay/wgrelay
install -m 644 "$src/README" /etc/wgrelay/README
install -m 644 "$src/wgrelay.service" /etc/systemd/system/wgrelay.service
[ -s /etc/wgrelay/key ] || /opt/wgrelay/wgrelay -genkey /etc/wgrelay/key
rm -rf "$src"
ufw allow $ufw_rule comment 'wgrelay: personal WireGuard relay, see /etc/wgrelay/README' >/dev/null
systemctl daemon-reload
systemctl enable --quiet wgrelay
systemctl restart wgrelay
sleep 2
systemctl is-active --quiet wgrelay || { journalctl -u wgrelay -n 20 --no-pager >&2; exit 1; }
/opt/wgrelay/wgrelay -pubkey /etc/wgrelay/key
REMOTE
)"
    [[ "$relay_pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || { echo "the server did not return a public key" >&2; exit 1; }

    if ! "$AZ" network nsg rule show -g "$RELAY_AZ_GROUP" --nsg-name "$RELAY_AZ_NSG" -n "$RELAY_AZ_RULE" >/dev/null 2>&1; then
      "$AZ" network nsg rule create -g "$RELAY_AZ_GROUP" --nsg-name "$RELAY_AZ_NSG" -n "$RELAY_AZ_RULE" \
        --priority 330 --direction Inbound --access Allow --protocol Udp \
        --source-address-prefixes '*' --source-port-ranges '*' --destination-address-prefixes '*' \
        --destination-port-ranges "$RELAY_OUTER_PORT" "$RELAY_CLIENT_PORT" \
        --description "wgrelay: personal WireGuard relay, see /etc/wgrelay/README on the VM" -o none
    fi

    tmp="$(mktemp "$RA/secrets/.relay.conf.XXXXXX")"
    printf 'private_key=%s\n\npublic_key=%s\nendpoint=%s:%s\nallowed_ip=10.88.0.1/32\n' \
      "$mac_outer_key" "$(printf '%s\n' "$relay_pub" | b64_to_hex)" "$RELAY_HOST" "$RELAY_OUTER_PORT" > "$tmp"
    unset mac_outer_key
    mv "$tmp" "$RELAY_CONF"
    "$WGFWD" -check -config "$WG_CONF" "${WGFWD_ARGS[@]}"
    echo "relay installed on $RELAY_HOST (wgrelay sha256 $sum)"
    echo "now restart the Mac side: scripts/agents.sh install"
    ;;
  status)
    connect
    remote "sudo bash -s -- '$RELAY_OUTER_PORT' '$RELAY_CLIENT_PORT'" <<'REMOTE'
echo "service: $(systemctl is-active wgrelay), enabled: $(systemctl is-enabled wgrelay 2>/dev/null), since $(systemctl show wgrelay -p ActiveEnterTimestamp --value)"
echo "binary:  sha256 $(sha256sum /opt/wgrelay/wgrelay | cut -d' ' -f1)"
[ -f /opt/wgrelay/wgrelay.prev ] && echo "previous: sha256 $(sha256sum /opt/wgrelay/wgrelay.prev | cut -d' ' -f1) (relay.sh rollback puts it back)"
echo "memory:  $(systemctl show wgrelay -p MemoryCurrent --value | awk '{printf "%.1f MB", $1/1048576}'), cpu used: $(systemctl show wgrelay -p CPUUsageNSec --value | awk '{printf "%.1f s", $1/1e9}')"
systemctl kill -s USR1 wgrelay && sleep 1
echo "state:   $(journalctl -u wgrelay -n 1 --no-pager -o cat)"
echo "ufw:     $(ufw status | grep -E "^$1,$2/udp" | tr -s ' ')"
REMOTE
    echo "azure:   $("$AZ" network nsg rule show -g "$RELAY_AZ_GROUP" --nsg-name "$RELAY_AZ_NSG" -n "$RELAY_AZ_RULE" \
      --query "join(' ', [name, access, protocol, join(',', destinationPortRanges), 'priority', to_string(priority)])" -o tsv 2>/dev/null || echo "rule $RELAY_AZ_RULE is missing")"
    ;;
  rollback)
    connect
    remote "sudo bash -s" <<'REMOTE'
set -euo pipefail
[ -f /opt/wgrelay/wgrelay.prev ] || { echo "there is no previous wgrelay on this server" >&2; exit 1; }
mv /opt/wgrelay/wgrelay /opt/wgrelay/wgrelay.undone
mv /opt/wgrelay/wgrelay.prev /opt/wgrelay/wgrelay
mv /opt/wgrelay/wgrelay.undone /opt/wgrelay/wgrelay.prev
systemctl restart wgrelay
sleep 2
systemctl is-active --quiet wgrelay || { journalctl -u wgrelay -n 20 --no-pager >&2; exit 1; }
echo "wgrelay is the previous program again: sha256 $(sha256sum /opt/wgrelay/wgrelay | cut -d' ' -f1); the one it replaced is now wgrelay.prev"
REMOTE
    ;;
  uninstall)
    connect
    remote "sudo bash -s -- '$ufw_rule'" <<'REMOTE'
systemctl disable --now wgrelay 2>/dev/null
rm -rf /etc/systemd/system/wgrelay.service /opt/wgrelay /etc/wgrelay
systemctl daemon-reload
ufw delete allow $1 >/dev/null
echo "removed wgrelay, its key, its unit and its ufw rule from $(hostname)"
REMOTE
    "$AZ" network nsg rule delete -g "$RELAY_AZ_GROUP" --nsg-name "$RELAY_AZ_NSG" -n "$RELAY_AZ_RULE" -o none
    echo "removed the Azure rule $RELAY_AZ_RULE from $RELAY_AZ_NSG"
    echo "the Mac's side is still configured: secrets/relay.conf holds a key for a relay that no longer exists"
    ;;
  *) echo "usage: relay.sh install | status | rollback | uninstall" >&2; exit 2 ;;
esac
