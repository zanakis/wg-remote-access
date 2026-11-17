#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
umask 077

name="${1:-}"
[[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]] || { echo "usage: remove-device.sh NAME" >&2; exit 2; }
{ [ -e "$WG_CONF" ] && grep -q "^# device: ${name}\$" "$WG_CONF"; } || { echo "no device '${name}'" >&2; exit 1; }

tmp="$(mktemp "$RA/secrets/.wgfwd.conf.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
awk -v name="$name" '
  /^# device: / { drop = ($0 == "# device: " name) }
  !drop { print }
  drop && /^$/ { drop = 0 }
' "$WG_CONF" > "$tmp"
"$WGFWD" -check -config "$tmp" "${WGFWD_ARGS[@]}"
mv "$tmp" "$WG_CONF"
rm -f "$RA/secrets/${name}.conf" "$RA/secrets/${name}.png"
reload_wgfwd
echo "device '${name}' removed; its key no longer connects"
