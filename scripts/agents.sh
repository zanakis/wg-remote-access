#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
domain="gui/$(id -u)"
agents_dir="$HOME/Library/LaunchAgents"
label="$LABEL_WG"

case "${1:-}" in
  install)
    [ -x "$WGFWD" ] || { echo "build wgfwd first: scripts/build.sh" >&2; exit 1; }
    [ -s "$WG_CONF" ] || { echo "add a device first: add-device.sh also creates the server key" >&2; exit 1; }
    "$WGFWD" -check -config "$WG_CONF" "${WGFWD_ARGS[@]}"
    mkdir -p "$agents_dir" "$RA/logs"
    launchctl bootout "$domain/$label" 2>/dev/null || true
    # bootout returns before the service is gone, and bootstrap fails with an I/O error until it is.
    for _ in $(seq 50); do launchctl print "$domain/$label" >/dev/null 2>&1 || break; sleep 0.2; done
    sed "s|@RA@|$RA|g" "$RA/launchd/$label.plist" > "$agents_dir/$label.plist"
    launchctl bootstrap "$domain" "$agents_dir/$label.plist"
    ;;
  uninstall)
    launchctl bootout "$domain/$label" 2>/dev/null || true
    rm -f "$agents_dir/$label.plist"
    ;;
  status)
    if launchctl print "$domain/$label" >/dev/null 2>&1; then
      echo "$label: loaded, $(launchctl print "$domain/$label" | sed -nE 's/^[[:space:]]*(state|pid) = (.*)$/\1=\2/p' | tr '\n' ' ')"
    else
      echo "$label: not loaded"
    fi
    wg_pid="$(launchctl print "$domain/$label" 2>/dev/null | sed -nE 's/^[[:space:]]*pid = ([0-9]+)$/\1/p')"
    { [ -n "$wg_pid" ] && lsof -nP -a -p "$wg_pid" -iUDP; } 2>/dev/null || true
    "$RA/scripts/firewall.sh" || true
    "$RA/scripts/devices.sh"
    ;;
  *) echo "usage: agents.sh install | uninstall | status" >&2; exit 2 ;;
esac
