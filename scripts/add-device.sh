#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
umask 077

name="${1:-}"; endpoint="${2:-${RELAY_HOST}:${RELAY_CLIENT_PORT}}"
if ! [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]]; then
  echo "usage: add-device.sh NAME [HOST:PORT]   (NAME: lowercase letters, digits, dashes; the endpoint defaults to the relay)" >&2; exit 2
fi
keys() { "$SWIFT" "$RA/scripts/wgkeys.swift" "$@"; }

mkdir -p "$RA/secrets"
if [ -e "$WG_CONF" ] && grep -q "^# device: ${name}\$" "$WG_CONF"; then echo "device '${name}' already exists" >&2; exit 1; fi

# The new configuration is assembled beside the live one and only moved into place once wgfwd accepts it.
tmp="$(mktemp "$RA/secrets/.wgfwd.conf.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
if [ -e "$WG_CONF" ]; then
  cat "$WG_CONF" > "$tmp"
else
  server_key="$(keys genkey | b64_to_hex)"
  printf 'private_key=%s\nlisten_port=%s\n\n' "$server_key" "$WG_LISTEN_PORT" > "$tmp"
  unset server_key
fi

last="$(sed -nE "s/^allowed_ip=${NET_PREFIX//./\\.}\.([0-9]+)\/32\$/\1/p" "$tmp" | sort -n | tail -1)"
octet=$(( ${last:-1} + 1 ))
[ "$octet" -le 254 ] || { echo "address pool exhausted" >&2; exit 1; }

server_pub="$(sed -nE 's/^private_key=(.*)$/\1/p' "$tmp" | hex_to_b64 | keys pubkey)"
device_key="$(keys genkey)"
device_pub="$(printf '%s\n' "$device_key" | keys pubkey)"
psk="$(keys genpsk)"
device_pub_hex="$(printf '%s\n' "$device_pub" | b64_to_hex)"
psk_hex="$(printf '%s\n' "$psk" | b64_to_hex)"

# remove-device.sh deletes from the "# device:" line through the blank line that ends the block.
printf '# device: %s\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s\n\n' \
  "$name" "$device_pub_hex" "$psk_hex" "${NET_PREFIX}.${octet}/32" >> "$tmp"
unset psk_hex
"$WGFWD" -check -config "$tmp" "${WGFWD_ARGS[@]}"

device_conf="$RA/secrets/${name}.conf"
cat > "$device_conf" <<CONF
[Interface]
PrivateKey = ${device_key}
Address = ${NET_PREFIX}.${octet}/32
MTU = 1280

[Peer]
PublicKey = ${server_pub}
PresharedKey = ${psk}
Endpoint = ${endpoint}
AllowedIPs = ${SERVER_IP}/32
PersistentKeepalive = 25
CONF
unset device_key psk

"$SWIFT" "$RA/scripts/qr.swift" "$RA/secrets/${name}.png" < "$device_conf"
mv "$tmp" "$WG_CONF"
reload_wgfwd

cat <<MSG
device '${name}' added as ${NET_PREFIX}.${octet}, endpoint ${endpoint}
  QR code (phones):      $RA/secrets/${name}.png      open it with:  open "$RA/secrets/${name}.png"
  config file (laptops): $device_conf      Linux steps are in README.md, "A Linux machine"
Both contain the device's private key. After importing, delete them:
  rm "$RA/secrets/${name}.png" "$device_conf"
MSG
