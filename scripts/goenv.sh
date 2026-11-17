# Sourced by build.sh and go.sh after env.sh: the pinned Go toolchain and nothing from the user's environment.
TC="$RA/toolchain"
SRC="$RA/src/wgfwd"

# HOME moves into the project because Go derives its telemetry directory from it and git reads ~/.gitconfig
# (where a url.insteadOf rule could redirect module fetches).
unset GOFLAGS GOSUMDB GONOSUMDB GONOSUMCHECK GOINSECURE GOPRIVATE GONOPROXY GOWORK GOOS GOARCH GOEXPERIMENT
export HOME="$TC/home"
export GOROOT="$TC/go" GOENV="$TC/home/go.env" GOPATH="$TC/gopath" GOCACHE="$TC/gocache" GOMODCACHE="$TC/gomodcache"
export GOTOOLCHAIN=local GOTELEMETRY=off GOPROXY=direct CGO_ENABLED=0
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export PATH="$GOROOT/bin:$PATH"
