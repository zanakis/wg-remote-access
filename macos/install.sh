#!/bin/bash
# Installs wgp2p on a Mac as a LaunchDaemon. Run from the folder it was staged in:
#   sudo bash ~/wgp2p-install/install.sh
# Safe to run again: a loaded job is booted out first, and a config already in /etc/wgp2p is kept when no new
# one was staged.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

LABEL=local.remote-access.wgp2p
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN=/usr/local/bin/wgp2p
CONF=/etc/wgp2p/mac.conf
PLIST=/Library/LaunchDaemons/$LABEL.plist
LOG=/var/log/wgp2p.log

[ "$(id -u)" = 0 ] || { echo "run it with sudo: sudo bash $HERE/install.sh" >&2; exit 1; }
[ -f "$HERE/wgp2p" ] && [ -f "$HERE/$LABEL.plist" ] || { echo "$HERE must hold wgp2p and $LABEL.plist" >&2; exit 1; }

staged=$(ls "$HERE"/*.conf 2>/dev/null || true)
[ "$(printf '%s\n' "$staged" | grep -c .)" -le 1 ] || { echo "more than one .conf in $HERE; leave only the device's own" >&2; exit 1; }
[ -n "$staged" ] || [ -f "$CONF" ] || { echo "no .conf in $HERE and none installed at $CONF" >&2; exit 1; }

# scp leaves no quarantine attribute, but a copy that came by browser or AirDrop has one, and Gatekeeper
# would then stop launchd from running it.
xattr -c "$HERE/wgp2p" 2>/dev/null || true
codesign --verify "$HERE/wgp2p" 2>/dev/null || codesign --force --sign - "$HERE/wgp2p"
chmod 755 "$HERE/wgp2p"

if [ -n "$staged" ]; then
  chmod 600 "$staged"
  "$HERE/wgp2p" -check -config "$staged"
fi
plutil -lint "$HERE/$LABEL.plist" >/dev/null

if launchctl print "system/$LABEL" >/dev/null 2>&1; then
  echo "stopping the running $LABEL"
  launchctl bootout "system/$LABEL" || true
  for _ in $(seq 1 20); do
    launchctl print "system/$LABEL" >/dev/null 2>&1 || break
    sleep 0.5
  done
fi

if ifconfig | grep -q 'inet 10\.77\.77\.3 '; then
  echo "warning: another interface already has 10.77.77.3 (the WireGuard app?). Turn that tunnel off: both at once are the same device twice." >&2
fi

[ -d /usr/local/bin ] || install -d -m 755 -o root -g wheel /usr/local/bin
install -m 755 -o root -g wheel "$HERE/wgp2p" "$BIN"

install -d -m 700 -o root -g wheel /etc/wgp2p
chown root:wheel /etc/wgp2p && chmod 700 /etc/wgp2p
if [ -n "$staged" ]; then
  install -m 600 -o root -g wheel "$staged" "$CONF"
  rm -f "$staged"
  echo "config installed at $CONF; the staged copy is deleted"
fi
chown root:wheel "$CONF" && chmod 600 "$CONF"
"$BIN" -check -config "$CONF"

install -m 644 -o root -g wheel "$HERE/$LABEL.plist" "$PLIST"
touch "$LOG" && chown root:admin "$LOG" && chmod 640 "$LOG"

launchctl bootstrap system "$PLIST"
echo "started $LABEL; log in $LOG"

CHECK_URL="${CHECK_URL:-http://10.77.77.1/}"
code=000
end=$((SECONDS + 30))
while [ "$SECONDS" -lt "$end" ]; do
  code=$(curl -s -o /dev/null -m 2 -w '%{http_code}' "$CHECK_URL" || true)
  [ "$code" != 000 ] && break
  sleep 1
done
if [ "$code" != 000 ]; then
  echo "the host answers through the tunnel: HTTP $code from $CHECK_URL"
else
  echo "$CHECK_URL did not answer within about 30 s (last HTTP code $code). The log so far:" >&2
  tail -n 20 "$LOG" >&2 || true
  launchctl print "system/$LABEL" | grep -E '^\s+(state|last exit code|pid) =' >&2 || true
  exit 1
fi
