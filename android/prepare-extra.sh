#!/bin/bash
# Called by android-app.sh prepare with the work tree. Puts the direct-path transport into the app's Go
# backend: the same source files wgfwd is built from, as a package of the backend's own module, so no module
# is added and go.mod stays upstream's. The host side (host.go) and the tests stay out of the app.
set -euo pipefail
work="$1"
RA="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dst="$work/tunnel/tools/libwg-go/p2p"
mkdir -p "$dst"
for f in wire.go tap.go device.go; do cp "$RA/src/wgfwd/p2p/$f" "$dst/$f"; done

# "WireGuard for Android v..." on the settings screen would name this build as WireGuard's. The translations
# of that one line are dropped so that every language shows the line below.
res="$work/ui/src/main/res"
for f in "$res"/values-*/strings.xml; do
  grep -q 'name="version_title"' "$f" && sed -i '' '/name="version_title"/d' "$f"
done
sed -i '' 's|<string name="version_title">[^<]*</string>|<string name="version_title">Remote Access %s, built from WireGuard for Android</string>|' "$res/values/strings.xml"
grep -q 'Remote Access %s, built from WireGuard for Android' "$res/values/strings.xml"
