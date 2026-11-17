#!/bin/bash
# What the macOS application firewall will do with a device that asks for wgfwd on the local network.
# A lookup arrives unasked on wgfwd's direct socket, so it needs "Allow incoming connections" for bin/wgfwd;
# everything else wgfwd does is an answer on a flow it opened itself and passes without (README, "macOS
# firewall"). This script only reads. It prints the commands that change the entry; they need sudo and are
# for you to run.
set -euo pipefail
source "$(dirname "$0")/env.sh"
FW=/usr/libexec/ApplicationFirewall/socketfilterfw

commands() {
  cat <<TXT
  sudo $FW --add $WGFWD
  sudo $FW --unblockapp $WGFWD
TXT
}

if ! "$FW" --getglobalstate | grep -q 'State = [12]'; then
  echo "firewall: off; nothing stands between a device on the local network and wgfwd"
  exit 0
fi
if "$FW" --getblockall | grep -qi 'enabled'; then
  echo "firewall: on and set to block all incoming connections; a device can then not find wgfwd on a network without internet"
  exit 1
fi
if ! "$FW" --listapps | grep -qF " : $WGFWD"; then
  echo "firewall: on; bin/wgfwd has no entry, so a device cannot find wgfwd on a network without internet. To add it:"
  commands
  exit 1
fi
if "$FW" --getappblocked "$WGFWD" | grep -q 'is permitted'; then
  echo "firewall: on; bin/wgfwd may accept incoming connections (the entry names the file, not one build of it)"
  exit 0
fi
echo "firewall: on; incoming connections to bin/wgfwd are blocked, so a device cannot find wgfwd on a network without internet. To allow them:"
commands
exit 1
