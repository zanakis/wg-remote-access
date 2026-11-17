#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
[ -e "$WG_CONF" ] || { echo "no devices enrolled"; exit 0; }

# wgfwd writes its view of each device to its log on SIGUSR1: last handshake and the path it came in on.
status=""
target="gui/$(id -u)/${LABEL_WG}"
if launchctl print "$target" >/dev/null 2>&1 && launchctl kill SIGUSR1 "$target" 2>/dev/null; then
  sleep 0.5
  status="$(awk '/ status: begin$/ {buf = ""} / status: / {buf = buf $0 "\n"} END {printf "%s", buf}' "$RA/logs/wgfwd.log")"
fi
STATUS="$status" awk -F= '
  BEGIN {
    n = split(ENVIRON["STATUS"], lines, "\n")
    for (i = 1; i <= n; i++) {
      line = lines[i]; sub(/^.* status: /, "", line)
      if (line ~ /^device /) { split(line, f, " "); sub(/^device [^ ]+ /, "", line); sub(/ rx .*$/, "", line); seen[f[2] "/32"] = line }
      else if (line != "" && line != "begin" && line != "end") extra = extra line "\n"
    }
  }
  /^# device: / { name = substr($0, 11) }
  /^allowed_ip=/ { if (name != "") { print name, $2, seen[$2]; name = "" } }
  END { printf "%s", extra }
' "$WG_CONF" | sed -E 's/[[:space:]]+$//'
