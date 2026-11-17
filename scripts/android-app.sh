#!/bin/bash
set -euo pipefail
source "$(dirname "$0")/env.sh"

# Our build of the WireGuard Android app: upstream source at a signed tag, our patches and overlay on top, our key.
UPSTREAM_URL="https://git.zx2c4.com/wireguard-android"
UPSTREAM_TAG="1.0.20260315"
UPSTREAM_COMMIT="0856e2ecf7f3cce0e9c9014db3ad7665669adce5"
UPSTREAM_TAG_OBJECT="31ba2dbd3ac793f2e2bb386310d837bdc0cd0bfd"
# Jason A. Donenfeld's key, which signs the tags; the key file is checked against this hash before it is imported.
SIGNER_FPR="AB9942E6D4A4CFC3412620A749FC7012A5DE03AE"
SIGNER_KEY_SHA256="f674d7cfe3e6088894a02dc0ca8addc03fb4795e3137fe9ba25c300628637be5"
# The NDK that AGP 9.1.0 selects when the build does not name one (upstream does not).
NDK_VERSION="28.2.13676358"
MAX_LOAD=36

AND="$RA/toolchain/android"
UP="$AND/upstream"
WORK="$AND/work"
SDK="$HOME/Library/Android/sdk"
JBR="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
GPG=/opt/homebrew/bin/gpg
GPGCONF=/opt/homebrew/bin/gpgconf
KS="$RA/secrets/android-release.p12"
KS_PASS="$RA/secrets/android-release.pass"
UNSIGNED="ui/build/outputs/apk/release/ui-release-unsigned.apk"

export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export JAVA_HOME="$JBR"
git() { /usr/bin/git -c gpg.program="$GPG" "$@"; }
sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }
build_tool() { echo "$(ls -d "$SDK"/build-tools/*/ | sort -V | tail -1)$1"; }

fetch() {
  if [ ! -d "$UP/.git" ]; then
    git clone --depth 1 --branch "$UPSTREAM_TAG" "$UPSTREAM_URL" "$UP"
  fi
  [ "$(git -C "$UP" rev-parse HEAD)" = "$UPSTREAM_COMMIT" ] || { echo "upstream HEAD is not $UPSTREAM_COMMIT" >&2; exit 1; }
  [ "$(git -C "$UP" rev-parse "refs/tags/$UPSTREAM_TAG")" = "$UPSTREAM_TAG_OBJECT" ] || { echo "tag object is not $UPSTREAM_TAG_OBJECT" >&2; exit 1; }
  [ "$(git -C "$UP" rev-parse "$UPSTREAM_TAG^{commit}")" = "$UPSTREAM_COMMIT" ] || { echo "tag does not point at $UPSTREAM_COMMIT" >&2; exit 1; }
  [ -z "$(git -C "$UP" status --porcelain --ignore-submodules=none)" ] || { echo "upstream checkout has local changes" >&2; exit 1; }

  export GNUPGHOME="$AND/gnupg"
  mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
  if ! "$GPG" --batch --list-keys "$SIGNER_FPR" >/dev/null 2>&1; then
    [ "$(sha256_of "$AND/keys/zx2c4.asc")" = "$SIGNER_KEY_SHA256" ] || { echo "SHA-256 MISMATCH for keys/zx2c4.asc" >&2; exit 1; }
    "$GPG" --batch --import "$AND/keys/zx2c4.asc"
  fi
  status="$(git -C "$UP" verify-tag --raw "$UPSTREAM_TAG" 2>&1)" || { echo "$status" >&2; echo "tag signature does not verify" >&2; exit 1; }
  "$GPGCONF" --kill all
  # VALIDSIG carries the signing key's fingerprint and, last, its primary key's; both must be the pinned key.
  validsig="$(printf '%s\n' "$status" | awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" {print $3, $NF}')"
  [ "$validsig" = "$SIGNER_FPR $SIGNER_FPR" ] || { echo "tag is not signed by $SIGNER_FPR" >&2; exit 1; }
  ! printf '%s\n' "$status" | grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG)' || { echo "unexpected signature status" >&2; exit 1; }
  echo "tag $UPSTREAM_TAG ($UPSTREAM_TAG_OBJECT) -> $UPSTREAM_COMMIT: good signature by $SIGNER_FPR"

  git -C "$UP" submodule update --init
  git -C "$UP" ls-tree HEAD tunnel/tools/ | awk '$2 == "commit" {print "pinned by superproject: " $3 "  " $4}'
  git -C "$UP" submodule status | sed 's/^/checked out:            /'
  ! git -C "$UP" submodule status | grep -qv '^ ' || { echo "a submodule is not at the pinned commit" >&2; exit 1; }
}

prepare() {
  [ -f "$UP/tunnel/tools/wireguard-tools/src/wg.c" ] || { echo "submodules missing: run fetch" >&2; exit 1; }
  local work="$WORK"
  rm -rf "$work"; mkdir -p "$work"
  # Tracked files only, so nothing stray in the checkout reaches the build.
  (cd "$UP" && git ls-files -z --recurse-submodules | tar --null -T - -cf -) | tar -C "$work" -xf -

  local p
  for p in "$RA"/android/patches/*.patch; do
    [ -e "$p" ] || continue
    echo "patch: $(basename "$p")"
    # -F0: a hunk whose context does not match exactly is refused, not fuzzed in.
    patch -p1 -F0 -N -t -s -V none -d "$work" -i "$p" || { echo "patch failed: $p" >&2; exit 1; }
  done
  if find "$work" \( -name '*.rej' -o -name '*.orig' \) | grep -q .; then echo "patch left .rej/.orig files" >&2; exit 1; fi

  [ -d "$RA/android/overlay" ] && (cd "$RA/android/overlay" && tar -cf - .) | tar -C "$work" -xf -

  if [ -f "$RA/android/delete.txt" ]; then
    local f
    while IFS= read -r f; do
      case "$f" in ''|'#'*) continue ;; *..*|/*) echo "bad path in delete.txt: $f" >&2; exit 1 ;; esac
      [ -e "$work/$f" ] || { echo "delete.txt: $f does not exist" >&2; exit 1; }
      rm -rf "${work:?}/$f"
    done < "$RA/android/delete.txt"
  fi

  # Hook for further changes kept outside this script (the Go backend patch).
  [ -x "$RA/android/prepare-extra.sh" ] && "$RA/android/prepare-extra.sh" "$work"
  echo "work tree: $work"
}

write_shims() {
  local shims="$AND/shims"
  mkdir -p "$shims"
  # libwg-go's Makefile uses util-linux flock(1) as `flock FILE -c CMD`; macOS ships BSD lockf(1) instead.
  cat > "$shims/flock" <<'EOF'
#!/bin/sh
[ "$#" -eq 3 ] && [ "$2" = "-c" ] || { echo "flock shim: only 'flock FILE -c CMD' is supported" >&2; exit 2; }
exec /usr/bin/lockf -k "$1" /bin/sh -c "$3"
EOF
  # macOS's own sha256sum cannot check a list read from stdin, which the Makefile does for the Go tarball.
  cat > "$shims/sha256sum" <<'EOF'
#!/bin/sh
exec /usr/bin/shasum -a 256 "$@"
EOF
  chmod 755 "$shims/flock" "$shims/sha256sum"
}

gradle_env() {
  write_shims
  local gh="$AND/gradle-home"
  mkdir -p "$gh" "$AND/home" "$AND/android-home"
  # Overrides the project's gradle.properties. No Kotlin daemon (it would outlive the build and live under ~/Library),
  # no silent SDK downloads, and more heap since the compiler then runs inside Gradle.
  cat > "$gh/gradle.properties" <<'EOF'
org.gradle.daemon=false
org.gradle.jvmargs=-Xmx3g -XX:MaxMetaspaceSize=1g -Dfile.encoding=UTF-8
kotlin.compiler.execution.strategy=in-process
android.builder.sdkDownload=false
EOF
  export GRADLE_USER_HOME="$gh" ANDROID_HOME="$SDK" ANDROID_USER_HOME="$AND/android-home"
  unset ANDROID_SDK_ROOT GOFLAGS GOSUMDB GONOSUMDB GONOSUMCHECK GOINSECURE GOPRIVATE GONOPROXY GOWORK GOOS GOARCH GOEXPERIMENT GOROOT
  # Go (run by the native build) takes its telemetry and config directories from HOME, and git reads ~/.gitconfig.
  export HOME="$AND/home"
  export GOPATH="$AND/gopath" GOCACHE="$AND/gocache" GOMODCACHE="$AND/gomodcache" GOENV="$AND/home/go.env"
  export GOTOOLCHAIN=local GOTELEMETRY=off GOPROXY=direct GOFLAGS=-modcacherw
  export PATH="$AND/shims:$PATH"
}

check_load() {
  local load
  load="$(uptime | sed -E 's/.*load averages?: *([0-9.]+).*/\1/')"
  if awk -v l="$load" -v m="$MAX_LOAD" 'BEGIN {exit !(l > m)}'; then
    echo "1-minute load average is $load (limit $MAX_LOAD): not starting Gradle. Retry later, or pass --force." >&2
    exit 3
  fi
  echo "load average $load"
}

ensure_sdk() {
  [ -f "$SDK/ndk/$NDK_VERSION/source.properties" ] && return 0
  echo "installing ndk;$NDK_VERSION with sdkmanager"
  nice -n 10 "$SDK/cmdline-tools/latest/bin/sdkmanager" --sdk_root="$SDK" --install "ndk;$NDK_VERSION"
}

build() {
  [ -x "$WORK/gradlew" ] || { echo "no work tree: run prepare" >&2; exit 1; }
  [ "$FORCE" = 1 ] || check_load
  gradle_env
  ensure_sdk
  local start=$SECONDS rc=0
  (cd "$WORK" && nice -n 10 ./gradlew --no-daemon assembleRelease) || rc=$?
  (cd "$WORK" && ./gradlew --stop >/dev/null) || true
  [ "$rc" = 0 ] || { echo "gradle failed ($rc)" >&2; exit "$rc"; }
  echo "build took $((SECONDS - start))s"
  local mk="$WORK/tunnel/tools/libwg-go/Makefile" tgz want
  want="$(sed -nE 's/^GO_HASH_darwin-arm64 := ([0-9a-f]{64})$/\1/p' "$mk")"
  tgz="$(sed -nE 's/^GO_VERSION := (.*)$/go\1.darwin-arm64.tar.gz/p' "$mk")"
  [ "$(sha256_of "$GRADLE_USER_HOME/caches/golang/$tgz")" = "$want" ] && echo "go toolchain: $tgz sha256 $want (pinned in the Makefile)"
  echo "unsigned apk: $WORK/$UNSIGNED"
}

key() {
  if [ -e "$KS" ] || [ -e "$KS_PASS" ]; then
    [ -s "$KS" ] && [ -s "$KS_PASS" ] || { echo "only one of the keystore and its password file exists" >&2; exit 1; }
    echo "release key exists: $KS"; return 0
  fi
  umask 077
  mkdir -p "$RA/secrets"
  # 30 random bytes: a 40-character base64 password, written straight to the file.
  head -c 30 /dev/urandom | base64 > "$KS_PASS"
  "$JBR/bin/keytool" -genkeypair -keystore "$KS" -storetype PKCS12 -storepass:file "$KS_PASS" \
    -alias release -keyalg RSA -keysize 4096 -sigalg SHA256withRSA -validity 10958 -dname "CN=remote-access personal build"
  chmod 600 "$KS" "$KS_PASS"
  echo "release key created: $KS (RSA 4096, alias release)"
}

sign() {
  local in="$WORK/$UNSIGNED"
  [ -s "$in" ] || { echo "no unsigned apk: run build" >&2; exit 1; }
  [ -s "$KS" ] && [ -s "$KS_PASS" ] || { echo "no release key: run key" >&2; exit 1; }
  local aapt2 badging id vname vcode tmp out
  aapt2="$(build_tool aapt2)"
  badging="$("$aapt2" dump badging "$in")"
  id="$(printf '%s\n' "$badging" | sed -nE "s/^package: name='([^']+)'.*/\1/p")"
  vname="$(printf '%s\n' "$badging" | sed -nE "s/^package: .*versionName='([^']+)'.*/\1/p")"
  [[ "$id" =~ ^[a-z][a-z0-9_.]+$ && "$vname" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "cannot read applicationId/versionName" >&2; exit 1; }
  mkdir -p "$RA/dist/android"
  out="$RA/dist/android/$id-$vname.apk"
  tmp="$(mktemp -d)"; trap "rm -rf '$tmp'" EXIT
  if "$(build_tool zipalign)" -c -P 16 4 "$in" >/dev/null; then cp "$in" "$tmp/aligned.apk"
  else echo "zipaligning"; "$(build_tool zipalign)" -P 16 -f 4 "$in" "$tmp/aligned.apk"; fi
  JAVA_HOME="$JBR" "$(build_tool apksigner)" -J-enable-native-access=ALL-UNNAMED sign --ks "$KS" --ks-type PKCS12 --ks-key-alias release --ks-pass "file:$KS_PASS" \
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false \
    --out "$tmp/signed.apk" "$tmp/aligned.apk"
  JAVA_HOME="$JBR" "$(build_tool apksigner)" -J-enable-native-access=ALL-UNNAMED verify -v --print-certs "$tmp/signed.apk" | grep -E '^Verified using|certificate (DN|SHA-256)'
  mv "$tmp/signed.apk" "$out"
  echo "apk:          $out"
  echo "sha256:       $(sha256_of "$out")"
  printf '%s\n' "$badging" | grep -E "^(package|application-label|native-code|minSdkVersion|sdkVersion|targetSdkVersion):"
  "$aapt2" dump permissions "$out"
  echo "size:         $(stat -f %z "$out") bytes"
}

FORCE=0
args=()
for a in "$@"; do [ "$a" = --force ] && FORCE=1 || args+=("$a"); done
set -- "${args[@]+"${args[@]}"}"

case "${1:-}" in
  fetch) fetch ;;
  prepare) prepare ;;
  build) build ;;
  key) key ;;
  sign) sign ;;
  all) fetch; prepare; build; key; sign ;;
  *) echo "usage: android-app.sh fetch | prepare | build [--force] | key | sign | all [--force]" >&2; exit 2 ;;
esac
