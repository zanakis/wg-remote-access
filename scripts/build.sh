#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"

# Pinned from https://go.dev/dl/?mode=json. To move to a newer Go: change these three values to the ones in that
# listing, run `build.sh toolchain`, then `build.sh`.
GO_VERSION="go1.27.4"
GO_TGZ_SHA256="91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4"
GO_PKG_SHA256="2c13315bb6e702283547083be8f43803d178355ff74e9e7ff2692175b1655760"

source "$RA/scripts/goenv.sh"

sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }

build_atomic() {
  local out="$1" tmp
  shift
  tmp="$out.new.$$"
  nice -n 10 go build -ldflags=-buildid= -o "$tmp" "$@" && mv -f "$tmp" "$out" || { rm -f "$tmp"; return 1; }
}

fetch_verified() {
  local file="$1" want="$2"
  [ -s "$TC/dl/$file" ] || curl -fsSL --proto '=https' --tlsv1.2 -o "$TC/dl/$file" "https://go.dev/dl/$file"
  [ "$(sha256_of "$TC/dl/$file")" = "$want" ] || { echo "SHA-256 MISMATCH for $file" >&2; exit 1; }
  echo "sha256 ok: $file $want"
}

toolchain() {
  mkdir -p "$TC/dl" "$TC/home"
  curl -fsS --proto '=https' --tlsv1.2 -o "$TC/dl/listing.json" 'https://go.dev/dl/?mode=json'
  for want in "$GO_TGZ_SHA256" "$GO_PKG_SHA256"; do
    grep -q "\"sha256\": \"$want\"" "$TC/dl/listing.json" || { echo "pinned checksum $want is not in go.dev's current listing" >&2; exit 1; }
  done
  fetch_verified "$GO_VERSION.darwin-arm64.tar.gz" "$GO_TGZ_SHA256"
  fetch_verified "$GO_VERSION.darwin-arm64.pkg" "$GO_PKG_SHA256"
  pkgutil --check-signature "$TC/dl/$GO_VERSION.darwin-arm64.pkg" | tee "$TC/dl/pkg-signature.txt"
  grep -q 'Developer ID Installer: Google LLC (EQHXZ8M8AV)' "$TC/dl/pkg-signature.txt" || { echo "unexpected installer signer" >&2; exit 1; }
  grep -q 'Notarization: trusted by the Apple notary service' "$TC/dl/pkg-signature.txt" || { echo "installer is not notarized" >&2; exit 1; }

  rm -rf "$TC/go" "$TC/pkg-expanded"
  tar -xzf "$TC/dl/$GO_VERSION.darwin-arm64.tar.gz" -C "$TC"
  # The tarball is what gets used; the signed installer's payload must be the same tree, so the signature covers it.
  pkgutil --expand-full "$TC/dl/$GO_VERSION.darwin-arm64.pkg" "$TC/pkg-expanded"
  diff -r "$TC/go" "$(dirname "$(find "$TC/pkg-expanded" -type f -path '*/go/VERSION' | head -1)")" \
    && echo "tarball tree is identical to the signed installer's payload"
  rm -rf "$TC/pkg-expanded"
  codesign --verify --strict "$GOROOT/bin/go" && codesign -dvv "$GOROOT/bin/go" 2>&1 | grep -E '^(Authority|TeamIdentifier)' | head -2
  go telemetry off
  [ "$(go env GOTELEMETRY)" = off ] && case "$(go env GOTELEMETRYDIR)" in "$TC"/*) ;; *) echo "telemetry dir escaped the project" >&2; exit 1 ;; esac
  go version
}

case "${1:-build}" in
  toolchain) toolchain ;;
  resolve)
    # Only when changing dependency versions: rewrites go.mod/go.sum. Every module is still checked against sum.golang.org.
    (cd "$SRC" && nice -n 10 go mod tidy)
    ;;
  build)
    [ -x "$GOROOT/bin/go" ] || toolchain
    export GOFLAGS="-mod=readonly -trimpath -buildvcs=false"
    mkdir -p "$RA/bin" "$RA/dist/$RELAY_PLATFORM"
    # bin/wgrelay is the relay for this Mac, used by selftest.sh; the one under dist/ is what runs on the server.
    # wgp2p is the device side, built for every platform in CLIENT_PLATFORMS (Linux machines and this Mac).
    (cd "$SRC" && nice -n 10 go mod verify && nice -n 10 go vet ./... && nice -n 10 go test -count=1 ./... \
      && build_atomic "$RA/bin/wgfwd" . \
      && build_atomic "$RA/bin/wgrelay" ./cmd/wgrelay \
      && GOOS="${RELAY_PLATFORM%-*}" GOARCH="${RELAY_PLATFORM#*-}" build_atomic "$RA/dist/$RELAY_PLATFORM/wgrelay" ./cmd/wgrelay)
    built=(bin/wgfwd bin/wgrelay "dist/$RELAY_PLATFORM/wgrelay")
    for platform in $CLIENT_PLATFORMS; do
      mkdir -p "$RA/dist/$platform"
      (cd "$SRC" && GOOS="${platform%-*}" GOARCH="${platform#*-}" nice -n 10 go vet ./cmd/wgp2p ./p2p \
        && GOOS="${platform%-*}" GOARCH="${platform#*-}" build_atomic "$RA/dist/$platform/wgp2p" ./cmd/wgp2p)
      built+=("dist/$platform/wgp2p")
    done
    go version -m "$RA/bin/wgfwd" | grep -E '^\S|^\s+(path|mod|dep)\s'
    for f in "${built[@]}"; do echo "sha256 $(sha256_of "$RA/$f")  $f"; done
    ;;
  *) echo "usage: build.sh [build] | toolchain | resolve" >&2; exit 2 ;;
esac
