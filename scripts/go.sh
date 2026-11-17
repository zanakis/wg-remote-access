#!/bin/bash
# Runs the pinned Go toolchain in a module of this project, at low priority:
#   scripts/go.sh [-C DIR] ARGS...     DIR is relative to src/ (default wgfwd), e.g. scripts/go.sh test ./internal/nest/
#   GOOS=linux GOARCH=arm64 scripts/go.sh vet ./cmd/wgp2p/     for another platform
set -euo pipefail
source "$(dirname "$0")/env.sh"
# goenv.sh clears GOOS and GOARCH; a target given by the caller is put back.
target_os="${GOOS:-}" target_arch="${GOARCH:-}"
source "$RA/scripts/goenv.sh"
[ -z "$target_os" ] || export GOOS="$target_os" GOARCH="$target_arch"
dir="$SRC"
if [ "${1:-}" = "-C" ]; then dir="$RA/src/$2"; shift 2; fi
[ -x "$GOROOT/bin/go" ] || { echo "no toolchain: run scripts/build.sh toolchain" >&2; exit 1; }
export GOFLAGS="-mod=readonly -trimpath -buildvcs=false"
cd "$dir" && exec nice -n 10 go "$@"
