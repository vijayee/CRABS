#!/usr/bin/env bash
# Builds a static, no-shared OpenSSL for the native CRABS build.
# Source pin: OPENSSL_SHA256 below (3.5.x is the LTS line with ML-KEM/ML-DSA).
# Cross-check: https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz.sha256
# Re-run only if deps/openssl/build is missing or the pin changes.
set -euo pipefail
DEPS_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$DEPS_DIR/build"
OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
mkdir -p "$BUILD_DIR/src"
if [ ! -f "$BUILD_DIR/src/include/openssl/opensslv.h" ]; then
  TARBALL="openssl-$OPENSSL_VERSION.tar.gz"
  URL="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/$TARBALL"
  if [ ! -f "$DEPS_DIR/$TARBALL" ]; then
    curl -fL -o "$DEPS_DIR/$TARBALL" "$URL"
  fi
  echo "$OPENSSL_SHA256  $DEPS_DIR/$TARBALL" | sha256sum -c -
  tar -xzf "$DEPS_DIR/$TARBALL" -C "$BUILD_DIR/src" --strip-components=1
fi
if [ ! -f "$BUILD_DIR/libcrypto.a" ]; then
  cd "$BUILD_DIR/src"
  # --openssldir=/etc/ssl bakes the system trust store into the static build
  # so SSL_CTX_set_default_verify_paths works without a runtime cert dir.
  ./Configure linux-x86_64 no-shared no-docs no-tests \
      --prefix="$BUILD_DIR" --openssldir=/etc/ssl -fPIC
  # Generated headers (opensslv.h etc.) must exist before object compiles —
  # otherwise clang falls back to stale system-era headers under /usr/local.
  make -j"$(nproc)" build_generated
  # libssl too: src/Time/ uses TLS-secured time sources (SSL_connect et al).
  make -j"$(nproc)" libcrypto.a libssl.a
  cp libcrypto.a "$BUILD_DIR/libcrypto.a"
  cp libssl.a "$BUILD_DIR/libssl.a"
  mkdir -p "$BUILD_DIR/include"
  cp -r include/openssl "$BUILD_DIR/include/openssl"
fi
echo "ok: $BUILD_DIR/libcrypto.a $BUILD_DIR/libssl.a"
