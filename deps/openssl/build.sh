#!/usr/bin/env bash
# Builds a static, no-shared OpenSSL for the native CRABS build.
# Source pin: OPENSSL_SHA256 below (3.5.x is the LTS line with ML-KEM/ML-DSA).
# Cross-check: https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz.sha256
#
# Pin-aware rebuild stamping:
# - If build/libcrypto.a exists and build/.pin holds the pinned digest, nothing
#   is re-downloaded or recompiled (safe to re-run any time).
# - If build/libcrypto.a exists but build/.pin is missing or differs from the
#   pinned digest (i.e. the pin was bumped), the entire build/ tree is wiped
#   and rebuilt from scratch against the newly pinned source.
# - The tarball is checksum-verified against OPENSSL_SHA256 before every
#   extraction, including when served from the deps/openssl/ download cache.
set -euo pipefail
DEPS_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$DEPS_DIR/build"
PIN_FILE="$BUILD_DIR/.pin"
OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
TARBALL="openssl-$OPENSSL_VERSION.tar.gz"
URL="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/$TARBALL"

# Invalidate any build produced under a different (or unstamped) pin.
if [ -f "$BUILD_DIR/libcrypto.a" ]; then
  built_digest="$(cat "$PIN_FILE" 2>/dev/null || true)"
  if [ "$built_digest" != "$OPENSSL_SHA256" ]; then
    echo "openssl pin changed (built: '${built_digest:-none}', pinned: '$OPENSSL_SHA256'); wiping $BUILD_DIR"
    rm -rf "$BUILD_DIR"
  fi
fi

mkdir -p "$BUILD_DIR/src"
if [ ! -f "$BUILD_DIR/src/include/openssl/opensslv.h" ]; then
  if [ ! -f "$DEPS_DIR/$TARBALL" ]; then
    # --retry/--connect-timeout so an interrupted download is retried or fails
    # cleanly, never leaving a truncated tarball behind to poison the cache.
    curl --retry 3 --connect-timeout 15 -fL -o "$DEPS_DIR/$TARBALL" "$URL" || {
      rm -f "$DEPS_DIR/$TARBALL"
      echo "error: download failed: $URL" >&2
      exit 1
    }
  fi
  echo "$OPENSSL_SHA256  $DEPS_DIR/$TARBALL" | sha256sum -c -
  tar -xzf "$DEPS_DIR/$TARBALL" -C "$BUILD_DIR/src" --strip-components=1
fi
if [ ! -f "$BUILD_DIR/libcrypto.a" ]; then
  cd "$BUILD_DIR/src"
  # No explicit Configure target: on native hosts Configure auto-detects the
  # host, which also covers macOS rather than hardcoding linux-x86_64.
  # Linux only: --openssldir=/etc/ssl bakes the system trust store into the
  # static build so SSL_CTX_set_default_verify_paths works without a runtime
  # cert dir; macOS has no /etc/ssl, so it keeps OpenSSL's default probing.
  case "$(uname -s)" in
    Linux) ./Configure no-shared no-docs no-tests \
        --prefix="$BUILD_DIR" --openssldir=/etc/ssl -fPIC ;;
    *)     ./Configure no-shared no-docs no-tests \
        --prefix="$BUILD_DIR" -fPIC ;;
  esac
  # Generated headers (opensslv.h etc.) must exist before object compiles —
  # otherwise clang falls back to stale system-era headers under /usr/local.
  make -j"$(nproc)" build_generated
  # libssl too: src/TimeSource/time_source.c and src/Crypto/crypto.c use
  # TLS-secured time sources (SSL_connect et al).
  make -j"$(nproc)" libcrypto.a libssl.a
  cp libcrypto.a "$BUILD_DIR/libcrypto.a"
  cp libssl.a "$BUILD_DIR/libssl.a"
  mkdir -p "$BUILD_DIR/include"
  cp -r include/openssl "$BUILD_DIR/include/openssl"
  echo "$OPENSSL_SHA256" > "$PIN_FILE"
fi
echo "ok: $BUILD_DIR/libcrypto.a $BUILD_DIR/libssl.a"
