#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"

# Release key the WireGuard Android app itself uses to verify updates. It is hard-coded in the app source
# (ui/src/main/java/com/wireguard/android/updater/Updater.kt, RELEASE_PUBLIC_KEY_BASE64), i.e. obtained over a
# different channel than the download server it vouches for.
WG_RELEASE_KEY="RWTAzwGRYr3EC9px0Ia3fbttz8WcVN6wrOwWp2delz4el6SI8XmkKSMp"
BASE="https://download.wireguard.com/android-client"
SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
ADB="$SDK/platform-tools/adb"
# apksigner needs a JVM; use the one bundled with Android Studio rather than whatever java is first in PATH.
STUDIO_JBR="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
[ -x "$STUDIO_JBR/bin/java" ] && export JAVA_HOME="$STUDIO_JBR"
apksigner() { "$(ls -d "$SDK"/build-tools/*/ | sort -V | tail -1)apksigner" "$@"; }
cert_of() { apksigner verify --print-certs "$1" 2>/dev/null | sed -nE 's/^.*certificate SHA-256 digest: //p' | head -1; }

fetch() {
  mkdir -p "$RA/dist/android"; cd "$RA/dist/android"
  curl -fsSL -o latest.sig "$BASE/latest.sig"
  manifest="$("$SWIFT" "$RA/scripts/verify-signify.swift" "$WG_RELEASE_KEY" latest.sig)"
  apk="$(printf '%s\n' "$manifest" | awk 'NR==1 {print $2}')"; want="$(printf '%s\n' "$manifest" | awk 'NR==1 {print $1}')"
  [[ "$apk" =~ ^com\.wireguard\.android-[0-9.]+\.apk$ ]] || { echo "unexpected manifest" >&2; exit 1; }
  [ -s "$apk" ] || curl -fsSL -o "$apk" "$BASE/$apk"
  got="$(shasum -a 256 "$apk" | awk '{print $1}')"
  [ "$got" = "$want" ] || { echo "SHA-256 MISMATCH for $apk" >&2; exit 1; }
  echo "manifest signature: valid (WireGuard release key)"
  echo "apk:                $RA/dist/android/$apk"
  echo "sha256:             $got (matches signed manifest)"
  echo "signer certificate: $(cert_of "$apk")"
}

case "${1:-}" in
  fetch) fetch ;;
  check)
    fetch
    upstream_cert="$(cert_of "$RA/dist/android/$apk")"
    echo
    "$ADB" shell pm list packages -i com.wireguard.android | sed 's/^/phone: /'
    remote="$("$ADB" shell pm path com.wireguard.android | sed -nE 's/^package:(.*base\.apk)\r?$/\1/p' | head -1)"
    [ -n "$remote" ] || { echo "WireGuard is not installed on the phone"; exit 1; }
    pulled="$(mktemp -d)/installed.apk"
    "$ADB" pull "$remote" "$pulled" >/dev/null
    phone_cert="$(cert_of "$pulled")"; rm -f "$pulled"
    echo "phone signer certificate: $phone_cert"
    if [ "$phone_cert" = "$upstream_cert" ]; then echo "RESULT: the installed app is signed with the upstream WireGuard key"
    else echo "RESULT: the installed app is NOT the upstream build (different signer). Replace it: scripts/phone-wireguard-apk.sh replace"; fi
    ;;
  replace)
    fetch
    # A different signer cannot be upgraded in place; Android requires removing the old app, which also drops its tunnels.
    "$ADB" uninstall com.wireguard.android || true
    "$ADB" install "$RA/dist/android/$apk"
    ;;
  *) echo "usage: phone-wireguard-apk.sh fetch | check | replace   (check/replace need the phone on USB with USB debugging on)" >&2; exit 2 ;;
esac
