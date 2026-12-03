# PQ Crypto Core (Phase 1a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Opt-in post-quantum cryptography in CRABS via OpenSSL 3.5: ML-KEM-768/ML-DSA-65/P-384 primitive layer, `crypto_config_t` write/accept selection, unified 0x04 key envelope (secp256k1 ECIES / P-384 ECIES / hybrid P-384+ML-KEM), and the dual-split content container.

**Architecture:** New `src/Crypto/pqc.c` (PQ primitives) and `src/Crypto/crypto_config.c` (algorithm selection) sit beside the untouched classic `crypto.c`; the envelope gains a self-describing 0x04 format with three `enc_alg` modes while v3 stays byte-identical; a new `src/Crypto/content_container.c` implements the dual-split `HKDF(K_abe‖K_pq)` CEK. Spec: `docs/superpowers/specs/2026-12-03-post-quantum-crypto-design.md`.

**Tech Stack:** C11, OpenSSL 3.5.x (vendored static `libcrypto.a`, native + wasm), OpenABE/RELIC (unchanged), gtest/ctest, emscripten (rebuild-only in this plan).

**Conventions (apply to every task):** read `docs/STYLE_GUIDE.md` before writing code. No single-letter variable names ever (use `scheme`, `offset`, `pos`, `count`, not `s`, `o`, `i`). Create functions use `get_clear_memory()`. Secret-bearing memory is `OPENSSL_cleanse`d before free. Destroy functions NULL-tolerant. Never add `Co-Authored-By` lines. Commit after each passing task with conventional messages (feat/fix/docs/test).

**Spec reconciliation (error codes):** the design doc names `CRABS_ERR_PQ_KEM_SETUP` and `CRABS_ERR_RECIPIENT_UNREGISTERED`. Constructor-style APIs (envelope/content creation) funnel failures through NULL returns with no error channel, and the spec itself rules that decapsulation failure must be indistinguishable from a tag failure. Therefore this plan maps: malformed keys → `CRABS_ERR_INVALID_PARAM`/`CRABS_ERR_CRYPTOGRAPHIC_ERROR` (existing), missing PQ credentials/hybrid misconfig → NULL constructor returns or `CRABS_ERR_UNAUTHORIZED` on read paths, and adds exactly ONE new code — `CRABS_ERR_ALG_DISABLED = 0x5005` in `crabs.h` — for config accept-mask and write-refusals. Update the design doc's error-handling section to match (do this as part of Task 5's commit).

**Constant reference (used throughout):**

| Primitive | Sizes |
|---|---|
| ML-KEM-768 | pk 1184, sk 2400, ct 1088, ss 32 |
| ML-DSA-65 | pk 1952, sk 4032, sig 3309 |
| P-384 (ECDSA/ECDH) | sk 48, pk 49 (compressed), raw sig 96 (r‖s, 48+48), ECDH out 48 |

**Build/test commands (native):**

```bash
cmake -S . -B build && cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure          # full suite
ctest --test-dir build --output-on-failure -R <name>   # one test
```

New gtest cases live in `test/` and are auto-discovered via `gtest_discover_tests` (test/CMakeLists.txt:92). Any new `test/*.cpp` file must be added to the `add_executable(testcrabs ...)` source list in `test/CMakeLists.txt`.

---

### Task 1: Vendored OpenSSL 3.5 native build + CMake wiring

**Files:**
- Create: `deps/openssl/build.sh`
- Create: `deps/openssl/.gitignore`
- Modify: `CMakeLists.txt:61-67` (OpenSSL discovery), `CMakeLists.txt:87-92` (link block)

- [ ] **Step 1: Write the build script**

Create `deps/openssl/build.sh`:

```bash
#!/usr/bin/env bash
# Builds a static, no-shared OpenSSL for the native CRABS build.
# Source pin: OPENSSL_TARBALL_SHA256 below. Re-run only if deps/openssl/build
# is missing or the pin changes.
set -euo pipefail
DEPS_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$DEPS_DIR/build"
OPENSSL_VERSION="3.5.2"
OPENSSL_SHA256="<f0bea2d61ca6fa8f15c2a0b9d0dc9d6ee9b1e79e00a3f7dcbdb42b5269e6d4bb-or-current>"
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
  ./Configure linux-x86_64 no-shared no-docs no-tests \
    --prefix="$BUILD_DIR" -fPIC
  make -j"$(nproc)" libcrypto.a
  cp libcrypto.a "$BUILD_DIR/libcrypto.a"
  mkdir -p "$BUILD_DIR/include"
  cp -r include/openssl "$BUILD_DIR/include/openssl"
fi
echo "ok: $BUILD_DIR/libcrypto.a"
```

Verify the pinned version+sha256 against https://github.com/openssl/openssl/releases (pick the newest 3.5.x LTS patch) before the first run — replace the placeholder SHA. No-asm build (`no-asm` optional; default Configure auto-detects; keep asm on native for speed — wasm uses no-asm).

Create `deps/openssl/.gitignore`:

```
build/
src/
*.tar.gz
```

- [ ] **Step 2: Run the build script**

Run: `chmod +x deps/openssl/build.sh && deps/openssl/build.sh`
Expected: `ok: .../deps/openssl/build/libcrypto.a`

- [ ] **Step 3: Wire CMake to the vendored archive**

In `CMakeLists.txt`, replace lines 61-67 (the `find_package(OpenSSL REQUIRED)` block) with:

```cmake
# PQ era: system libcrypto (typically 3.0.x) has no ML-KEM/ML-DSA. Link the
# vendored OpenSSL 3.5 static build built by deps/openssl/build.sh.
set(CRABS_OPENSSL_ROOT "${CMAKE_SOURCE_DIR}/deps/openssl/build" CACHE PATH
    "Static OpenSSL 3.5 build produced by deps/openssl/build.sh")
if(NOT EXISTS "${CRABS_OPENSSL_ROOT}/libcrypto.a")
  message(FATAL_ERROR
    "Missing ${CRABS_OPENSSL_ROOT}/libcrypto.a — run deps/openssl/build.sh "
    "first (CRABS requires OpenSSL >= 3.5 for ML-KEM/ML-DSA).")
endif()
set(OPENSSL_INCLUDE_DIR "${CRABS_OPENSSL_ROOT}/include")
set(OPENSSL_LIBRARIES "${CRABS_OPENSSL_ROOT}/libcrypto.a")
```

In the `crabs` target link block (lines 87-92), add `Threads::Threads` already there — no link-order change needed (OpenSSL stays after OpenABE/RELIC); also add `-ldl` next to `${OPENSSL_LIBRARIES}` (static libcrypto needs it on Linux; verify by building, add `${CMAKE_DL_LIBS}` instead of the literal):

```cmake
target_link_libraries(crabs PRIVATE
  ${OPENABE_LIB_FILE} ${RELIC_LIB_FILE} ${GMP_LIBRARY}
  ${OPENSSL_LIBRARIES} ${CMAKE_DL_LIBS})
```

- [ ] **Step 4: Verify the version probe compiles**

Add a temporary probe (delete after this step): `build /tmp/ssl-probe.c`:

```c
#include <openssl/evp.h>
#include <stdio.h>
int main(void) { printf("lib: %s\n", OpenSSL_version(OPENSSL_VERSION)); return 0; }
```

Run: `cc /tmp/ssl-probe.c -I deps/openssl/build/include deps/openssl/build/libcrypto.a -ldl -lpthread -o /tmp/ssl-probe && /tmp/ssl-probe`
Expected: `lib: OpenSSL 3.5.x <date>`
Keep the probe file for Task 2's first compile.

- [ ] **Step 5: Configure + build the whole tree, run the suite**

Run: `rm -rf build && cmake -S . -B build && cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure`
Expected: clean configure (no `find_package` OpenSSL message), entire suite PASS (may take several minutes).

- [ ] **Step 6: Commit**

```bash
git add deps/openssl/build.sh deps/openssl/.gitignore CMakeLists.txt
git commit -m "build: vendor OpenSSL 3.5 static for native (ML-KEM/ML-DSA precondition)"
```

---

### Task 2: HKDF-SHA-256 + ML-KEM-768 primitives (`src/Crypto/pqc.c`)

**Files:**
- Create: `src/Crypto/pqc.h`, `src/Crypto/pqc.c`
- Create: `test/test_crypto_pq.cpp`
- Modify: `test/CMakeLists.txt` (add test source), `build_wasm.sh` (add `src/Crypto/pqc.c` to the wasm source glob — check whether the wasm build lists `src/*/*.c` or an explicit list; if explicit, append the file)

- [ ] **Step 1: Write the failing test**

Create `test/test_crypto_pq.cpp`:

```cpp
#include <gtest/gtest.h>
#include <string.h>
#include "Crypto/pqc.h"

static void require_ok(crabs_error_e rc) { ASSERT_EQ(CRABS_SUCCESS, rc); }

TEST(CryptoPq, MlKemKeypairSizes) {
  uint8_t pk[CRABS_MLKEM768_PK_SIZE];
  uint8_t sk[CRABS_MLKEM768_SK_SIZE];
  require_ok(crypto_mlkem768_keypair(pk, sk));
  // PK starts with one of the two format prefixes; SK differs from PK.
  bool first_two_bytes_nonzero = (pk[0] != 0) || (pk[1] != 0);
  ASSERT_TRUE(first_two_bytes_nonzero);
  ASSERT_TRUE(memcmp(pk, sk, 32) != 0);
}

TEST(CryptoPq, MlKemEncapsulateDecapsulateRoundTrip) {
  uint8_t pk[CRABS_MLKEM768_PK_SIZE], sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(pk, sk));
  uint8_t ct_a[CRABS_MLKEM768_CT_SIZE], ss_a[CRABS_MLKEM768_SS_SIZE];
  uint8_t ct_b[CRABS_MLKEM768_CT_SIZE], ss_b[CRABS_MLKEM768_SS_SIZE];
  // Two encapsulations differ (fresh random keys) but both decapsulate.
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mlkem768_encapsulate(pk, ct_a, ss_a));
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_mlkem768_encapsulate(pk, ct_b, ss_b));
  ASSERT_TRUE(memcmp(ct_a, ct_b, CRABS_MLKEM768_CT_SIZE) != 0);
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_decapsulate(sk, ct_a, ss_b));
  ASSERT_EQ(0, memcmp(ss_a, ss_b, CRABS_MLKEM768_SS_SIZE));
}

TEST(CryptoPq, MlKemWrongKeyFails) {
  uint8_t pk[CRABS_MLKEM768_PK_SIZE], sk[CRABS_MLKEM768_SK_SIZE];
  uint8_t other_sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(pk, sk));
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(pk, other_sk));
  uint8_t ct[CRABS_MLKEM768_CT_SIZE], ss_enc[CRABS_MLKEM768_SS_SIZE];
  uint8_t ss_dec[CRABS_MLKEM768_SS_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_encapsulate(pk, ct, ss_enc));
  // A different secret key must not produce the encapsulated secret. FIPS 203
  // makes decapsulation with a wrong key an explicit implicit-rejection error.
  crabs_error_e rc = crypto_mlkem768_decapsulate(other_sk, ct, ss_dec);
  ASSERT_NE(CRABS_SUCCESS, rc);
}

TEST(CryptoPq, HkdfMatchesKnownVectorRfc5869Case1) {
  // RFC 5869 A.1: SHA-256, ikm 22×0x0b, salt 13 bytes, info 10 bytes.
  const uint8_t ikm[22] = {0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
                           0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b};
  const uint8_t salt[13] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c};
  const uint8_t info[10] = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
  uint8_t out[42];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt),
                               info, sizeof(info), out, sizeof(out)));
  const uint8_t expected_okm[42] = {
    0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,
    0x2f,0x2a,0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,
    0xec,0xc4,0xc5,0xbf,0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65};
  ASSERT_EQ(0, memcmp(out, expected_okm, sizeof(out)));
}
```

Add `test/test_crypto_pq.cpp` to the `add_executable(testcrabs ...)` list in `test/CMakeLists.txt`.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cmake --build build -j"$(nproc)" 2>&1 | tail -5`
Expected: FAIL — `Crypto/pqc.h` not found (missing include). (If the build system skips the new file, check `add_executable` list.)

- [ ] **Step 3: Write `src/Crypto/pqc.h`**

```c
//
// PQC primitives (FIPS 203/204) implemented with OpenSSL 3.5's EVP API,
// plus the HKDF-SHA-256 helper shared by the PQ-era layers.
//

#ifndef CRABS_PQC_H
#define CRABS_PQC_H

#include <stdint.h>
#include <stddef.h>
#include "../CRABS/crabs.h"

// ML-KEM-768 (FIPS 203) wire sizes.
#define CRABS_MLKEM768_PK_SIZE  1184
#define CRABS_MLKEM768_SK_SIZE  2400
#define CRABS_MLKEM768_CT_SIZE  1088
#define CRABS_MLKEM768_SS_SIZE   32

// ML-DSA-65 (FIPS 204) wire sizes.
#define CRABS_MLDSA65_PK_SIZE   1952
#define CRABS_MLDSA65_SK_SIZE   4032
#define CRABS_MLDSA65_SIG_SIZE  3309

// P-384 classical baseline (spec: 2026-12-03-PQC design §decisions).
#define CRABS_P384_SK_SIZE  48
#define CRABS_P384_PK_SIZE  49   // compressed form: 0x02/0x03 prefix + X
#define CRABS_P384_SIG_SIZE 96   // raw r||s

// RFC 5869 HKDF in extract-then-expand mode (SHA-256, salt optional).
crabs_error_e crypto_hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                                 const uint8_t* salt, size_t salt_len,
                                 const uint8_t* info, size_t info_len,
                                 uint8_t* out, size_t out_len);

crabs_error_e crypto_mlkem768_keypair(uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                      uint8_t sk[CRABS_MLKEM768_SK_SIZE]);
// Encapsulate to a validated 768 pk: fresh ct + 32-byte shared secret.
crabs_error_e crypto_mlkem768_encapsulate(const uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                          uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]);
// Decapsulate with the 768 sk. Wrong key / tampered ct -> CRABS_ERR_UNAUTHORIZED
// (implicit rejection; the out buffer is left cleansed either way).
crabs_error_e crypto_mlkem768_decapsulate(const uint8_t sk[CRABS_MLKEM768_SK_SIZE],
                                          const uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]);

#endif // CRABS_PQC_H
```

- [ ] **Step 4: Write `src/Crypto/pqc.c` (HKDF + ML-KEM)**

```c
//
// PQC primitives — OpenSSL 3.5 EVP-based FIPS 203/204 wrappers.
//

#include "pqc.h"
#include "../Util/allocator.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <string.h>

static crabs_error_e _extract_raw_key(EVP_PKEY* pkey, bool is_public,
                                      uint8_t* out, size_t out_len, size_t* out_written) {
  size_t actual_len = 0;
  int ok;
  if (is_public) ok = EVP_PKEY_get_raw_public_key(pkey, NULL, &actual_len);
  else           ok = EVP_PKEY_get_raw_private_key(pkey, NULL, &actual_len);
  if (ok != 1 || actual_len != out_len) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (is_public) ok = EVP_PKEY_get_raw_public_key(pkey, out, &actual_len);
  else           ok = EVP_PKEY_get_raw_private_key(pkey, out, &actual_len);
  if (ok != 1) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (out_written) *out_written = actual_len;
  return CRABS_SUCCESS;
}

static crabs_error_e _ml_kem_keygen(uint8_t* pk, uint8_t* sk) {
  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  crabs_error_e rc = _extract_raw_key(pkey, true, pk, CRABS_MLKEM768_PK_SIZE, NULL);
  if (rc == CRABS_SUCCESS) {
    rc = _extract_raw_key(pkey, false, sk, CRABS_MLKEM768_SK_SIZE, NULL);
  }
  EVP_PKEY_free(pkey);
  return rc;
}

crabs_error_e crypto_mlkem768_keypair(uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                      uint8_t sk[CRABS_MLKEM768_SK_SIZE]) {
  if (!pk || !sk) return CRABS_ERR_INVALID_PARAM;
  return _ml_kem_keygen(pk, sk);
}

crabs_error_e crypto_mlkem768_encapsulate(const uint8_t pk[CRABS_MLKEM768_PK_SIZE],
                                          uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]) {
  if (!pk || !ct || !ss) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ML_KEM, NULL, pk,
                                               CRABS_MLKEM768_PK_SIZE);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, NULL);
  if (!ctx) { EVP_PKEY_free(pkey); return CRABS_ERR_CRYPTOGRAPHIC_ERROR; }
  size_t ct_len = 0, ss_len = 0;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
      EVP_PKEY_encapsulate(ctx, NULL, &ct_len, NULL, &ss_len) == 1 &&
      ct_len == CRABS_MLKEM768_CT_SIZE && ss_len == CRABS_MLKEM768_SS_SIZE &&
      EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) == 1) {
    rc = CRABS_SUCCESS;
  }
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(ct, CRABS_MLKEM768_CT_SIZE);
    OPENSSL_cleanse(ss, CRABS_MLKEM768_SS_SIZE);
  }
  return rc;
}

crabs_error_e crypto_mlkem768_decapsulate(const uint8_t sk[CRABS_MLKEM768_SK_SIZE],
                                          const uint8_t ct[CRABS_MLKEM768_CT_SIZE],
                                          uint8_t ss[CRABS_MLKEM768_SS_SIZE]) {
  if (!sk || !ct || !ss) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ML_KEM, NULL, sk,
                                                CRABS_MLKEM768_SK_SIZE);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, NULL);
  if (!ctx) { EVP_PKEY_free(pkey); return CRABS_ERR_CRYPTOGRAPHIC_ERROR; }
  size_t ss_len = CRABS_MLKEM768_SS_SIZE;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
      EVP_PKEY_decapsulate(ctx, ss, &ss_len, ct, CRABS_MLKEM768_CT_SIZE) == 1 &&
      ss_len == CRABS_MLKEM768_SS_SIZE) {
    rc = CRABS_SUCCESS;
  } else {
    OPENSSL_cleanse(ss, CRABS_MLKEM768_SS_SIZE);
    rc = CRABS_ERR_UNAUTHORIZED;
  }
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  return rc;
}

crabs_error_e crypto_hkdf_sha256(const uint8_t* ikm, size_t ikm_len,
                                 const uint8_t* salt, size_t salt_len,
                                 const uint8_t* info, size_t info_len,
                                 uint8_t* out, size_t out_len) {
  if (!ikm || ikm_len == 0 || ikm_len > INT_MAX || out_len > 255 * 32 ||
      (!info && info_len != 0) || (!salt && salt_len != 0) || !out)
    return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
  if (!ctx) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (EVP_PKEY_derive_init(ctx) == 1 &&
      EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) == 1 &&
      EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) == 1 &&
      EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) == 1 &&
      EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) == 1 &&
      EVP_PKEY_derive(ctx, out, &out_len) == 1) {
    rc = CRABS_SUCCESS;
  }
  EVP_PKEY_CTX_free(ctx);
  return rc;
}
```

Note: NULL salt with len 0 is legal HKDF (zero salt); `set1_hkdf_salt` with len 0 is fine. Include `<limits.h>` for INT_MAX. CSPRNG for CEKs stays `crypto_random_bytes` (crypto.h) — never `RAND_bytes` directly (fail-closed DRBG gate lives there).

- [ ] **Step 5: Build + run these tests**

Run: `cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R "CryptoPq|Hkdf"`
Expected: all CryptoPq/Hkdf tests PASS.

- [ ] **Step 6: Commit**

```bash
git add src/Crypto/pqc.h src/Crypto/pqc.c test/test_crypto_pq.cpp test/CMakeLists.txt
git commit -m "feat(crypto): HKDF-SHA-256 + ML-KEM-768 primitives via OpenSSL 3.5 EVP"
```

---

### Task 3: P-384 classical helpers (keypair, ECDH, raw ECDSA)

**Files:**
- Modify: `src/Crypto/pqc.h`, `src/Crypto/pqc.c`
- Modify: `test/test_crypto_pq.cpp`

- [ ] **Step 1: Write the failing tests** (append to `test/test_crypto_pq.cpp`)

```cpp
TEST(CryptoPq384, KeypairProducesCompressedPublicKey) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  ASSERT_TRUE(pk[0] == 0x02 || pk[0] == 0x03);
  ASSERT_TRUE((sk[0] | sk[1]) != 0);
}

TEST(CryptoPq384, EcdhAgreesBothDirections) {
  uint8_t pk_a[CRABS_P384_PK_SIZE], sk_a[CRABS_P384_SK_SIZE];
  uint8_t pk_b[CRABS_P384_PK_SIZE], sk_b[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk_a, sk_a));
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk_b, sk_b));
  uint8_t secret_ab[CRABS_P384_ECDH_SIZE], secret_ba[CRABS_P384_ECDH_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_ecdh(sk_a, pk_b, secret_ab));
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_ecdh(sk_b, pk_a, secret_ba));
  ASSERT_EQ(0, memcmp(secret_ab, secret_ba, CRABS_P384_ECDH_SIZE));
}

TEST(CryptoPq384, EcdhRejectsInvalidPeerKey) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  uint8_t garbage[CRABS_P384_PK_SIZE];
  memset(garbage, 0x04, sizeof(garbage));   // invalid prefix byte + off-curve X
  uint8_t secret[CRABS_P384_ECDH_SIZE];
  ASSERT_NE(CRABS_SUCCESS, crypto_p384_ecdh(sk, garbage, secret));
}

TEST(CryptoPq384, SignVerifyRoundTripAndRejection) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t message[] = "p384 roundtrip";
  uint8_t sig[CRABS_P384_SIG_SIZE];
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_p384_sign(sk, message, sizeof(message) - 1, sig));
  ASSERT_TRUE(crypto_p384_verify(pk, message, sizeof(message) - 1, sig));
  // Tampered message refuses.
  ASSERT_FALSE(crypto_p384_verify(pk, (const uint8_t*)"tampered", 8, sig));
  // Tampered signature refuses (flip one byte).
  uint8_t damaged[CRABS_P384_SIG_SIZE];
  memcpy(damaged, sig, sizeof(damaged));
  damaged[10] ^= 0x01;
  ASSERT_FALSE(crypto_p384_verify(pk, message, sizeof(message) - 1, damaged));
}
```

- [ ] **Step 2: Verify the tests fail** — `cmake --build build -j"$(nproc)"` fails: missing `crypto_p384_*` declarations.

- [ ] **Step 3: Add to `src/Crypto/pqc.h`**

```c
#define CRABS_P384_ECDH_SIZE 48

typedef struct { uint8_t sk[CRABS_P384_SK_SIZE]; uint8_t pk[CRABS_P384_PK_SIZE]; } crypto_p384_keypair_t;

crabs_error_e crypto_p384_keypair(uint8_t pk[CRABS_P384_PK_SIZE],
                                  uint8_t sk[CRABS_P384_SK_SIZE]);
// ECDH(P-384): 48-byte shared secret from our sk and their compressed pk.
// Invalid/off-curve peer keys fail cleanly (N-3 discipline).
crabs_error_e crypto_p384_ecdh(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t peer_pk[CRABS_P384_PK_SIZE],
                               uint8_t out[CRABS_P384_ECDH_SIZE]);
// SHA-384-digested ECDSA-P-384, raw r||s (48+48), low-S enforced on verify.
crabs_error_e crypto_p384_sign(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t* message, size_t message_len,
                               uint8_t sig[CRABS_P384_SIG_SIZE]);
bool crypto_p384_verify(const uint8_t pk[CRABS_P384_PK_SIZE],
                        const uint8_t* message, size_t message_len,
                        const uint8_t sig[CRABS_P384_SIG_SIZE]);
```

- [ ] **Step 4: Implement in `src/Crypto/pqc.c`** (append)

```c
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>

static EC_KEY* _p384_eckey_from_sk(const uint8_t sk[CRABS_P384_SK_SIZE]) {
  EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp384r1);
  if (!eckey) return NULL;
  BIGNUM* priv = BN_bin2bn(sk, CRABS_P384_SK_SIZE, NULL);
  if (!priv || BN_is_zero(priv) || BN_is_negative(priv)) {
    BN_clear_free(priv); EC_KEY_free(eckey); return NULL;
  }
  BIGNUM* order = BN_new();
  if (!order || EC_KEY_get0_group(eckey) == NULL ||
      EC_GROUP_get_order(EC_KEY_get0_group(eckey), order, NULL) != 1 ||
      BN_cmp(priv, order) >= 0) {
    BN_free(order); BN_clear_free(priv); EC_KEY_free(eckey); return NULL;
  }
  BN_free(order);
  if (EC_KEY_set_private_key(eckey, priv) != 1) {
    BN_clear_free(priv); EC_KEY_free(eckey); return NULL;
  }
  // Derive the public point so ECDSA_sign output is self-consistent.
  EC_POINT* point = EC_POINT_new(EC_KEY_get0_group(eckey));
  if (!point || EC_POINT_mul(EC_KEY_get0_group(eckey), point, priv, NULL, NULL, NULL) != 1 ||
      EC_KEY_set_public_key(eckey, point) != 1) {
    EC_POINT_free(point); BN_clear_free(priv); EC_KEY_free(eckey); return NULL;
  }
  EC_POINT_free(point);
  BN_clear_free(priv);
  return eckey;
}

static EC_KEY* _p384_eckey_from_pk(const uint8_t pk[CRABS_P384_PK_SIZE]) {
  EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp384r1);
  if (!eckey) return NULL;
  const unsigned char* cursor = pk;
  if (o2i_ECPublicKey(&eckey, &cursor, CRABS_P384_PK_SIZE) == NULL) {
    EC_KEY_free(eckey);
    return NULL;
  }
  return eckey;
}

crabs_error_e crypto_p384_keypair(uint8_t pk[CRABS_P384_PK_SIZE],
                                  uint8_t sk[CRABS_P384_SK_SIZE]) {
  if (!pk || !sk) return CRABS_ERR_INVALID_PARAM;
  EC_KEY* eckey = EC_KEY_new_by_curve_name(NID_secp384r1);
  if (!eckey || EC_KEY_generate_key(eckey) != 1) {
    EC_KEY_free(eckey);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const BIGNUM* priv = EC_KEY_get0_private_key(eckey);
  if (BN_num_bytes(priv) > CRABS_P384_SK_SIZE ||
      BN_bn2binpad(priv, sk, CRABS_P384_SK_SIZE) != CRABS_P384_SK_SIZE) {
    EC_KEY_free(eckey);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  size_t written = EC_POINT_point2oct(
    EC_KEY_get0_group(eckey), EC_KEY_get0_public_key(eckey),
    POINT_CONVERSION_COMPRESSED, pk, CRABS_P384_PK_SIZE, NULL);
  EC_KEY_free(eckey);
  return (written == CRABS_P384_PK_SIZE) ? CRABS_SUCCESS : CRABS_ERR_CRYPTOGRAPHIC_ERROR;
}

crabs_error_e crypto_p384_ecdh(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t peer_pk[CRABS_P384_PK_SIZE],
                               uint8_t out[CRABS_P384_ECDH_SIZE]) {
  if (!sk || !peer_pk || !out) return CRABS_ERR_INVALID_PARAM;
  EC_KEY* mine = _p384_eckey_from_sk(sk);
  if (!mine) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EC_KEY* theirs = _p384_eckey_from_pk(peer_pk);
  if (!theirs) { EC_KEY_free(mine); return CRABS_ERR_CRYPTOGRAPHIC_ERROR; }
  const EC_POINT* peer_point = EC_KEY_get0_public_key(theirs);
  const EC_GROUP* group = EC_KEY_get0_group(theirs);
  // N-3 discipline: reject the point at infinity before ECDH.
  if (!peer_point || !group || EC_POINT_is_at_infinity(group, peer_point) ||
      EC_POINT_is_on_curve(group, peer_point, NULL) != 1) {
    EC_KEY_free(mine); EC_KEY_free(theirs);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  int written = ECDH_compute_key(out, CRABS_P384_ECDH_SIZE, peer_point, mine, NULL);
  EC_KEY_free(mine);
  EC_KEY_free(theirs);
  return (written == CRABS_P384_ECDH_SIZE) ? CRABS_SUCCESS : CRABS_ERR_CRYPTOGRAPHIC_ERROR;
}

crabs_error_e crypto_p384_sign(const uint8_t sk[CRABS_P384_SK_SIZE],
                               const uint8_t* message, size_t message_len,
                               uint8_t sig[CRABS_P384_SIG_SIZE]) {
  if (!sk || !message || message_len == 0 || !sig) return CRABS_ERR_INVALID_PARAM;
  uint8_t digest[48];
  unsigned int digest_len = 0;
  if (SHA384(message, message_len, digest) != digest) return CRABS_ERR_INVALID_PARAM;
  (void)digest_len;
  EC_KEY* eckey = _p384_eckey_from_sk(sk);
  if (!eckey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  ECDSA_SIG* der_sig = ECDSA_do_sign(digest, (int)sizeof(digest), eckey);
  EC_KEY_free(eckey);
  if (!der_sig) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  const BIGNUM* r = ECDSA_SIG_get0_r(der_sig);
  const BIGNUM* s = ECDSA_SIG_get0_s(der_sig);
  // Low-S (BIP-62 style) on P-384: if s > order/2 replace with order - s.
  BIGNUM* order = BN_new();
  BIGNUM* half = BN_new();
  BIGNUM* s_out = NULL;
  const BIGNUM* s_final = s;
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
  bool ok = group && order && half &&
            EC_GROUP_get_order(group, order, NULL) == 1;
  if (!ok) {
    BN_free(order); BN_free(half); EC_GROUP_free(group);
    ECDSA_SIG_free(der_sig);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  BN_rshift1(half, order);
  if (BN_cmp(s, half) > 0) {
    s_out = BN_new();
    if (!s_out || !BN_sub(s_out, order, s)) {
      BN_free(order); BN_free(half); EC_GROUP_free(group);
      ECDSA_SIG_free(der_sig);
      return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    }
    s_final = s_out;
  }
  bool padded = BN_bn2binpad(r, sig, 48) == 48 &&
                BN_bn2binpad(s_final, sig + 48, 48) == 48;
  BN_free(order); BN_free(half); BN_clear_free(s_out); EC_GROUP_free(group);
  ECDSA_SIG_free(der_sig);
  memset(digest, 0, sizeof(digest));
  return padded ? CRABS_SUCCESS : CRABS_ERR_CRYPTOGRAPHIC_ERROR;
}

bool crypto_p384_verify(const uint8_t pk[CRABS_P384_PK_SIZE],
                        const uint8_t* message, size_t message_len,
                        const uint8_t sig[CRABS_P384_SIG_SIZE]) {
  if (!pk || !message || message_len == 0 || !sig) return false;
  // Low-S enforcement mirrors crypto_ecdsa_verify's fail-closed rule.
  BIGNUM* order = BN_new();
  BIGNUM* half = BN_new();
  BIGNUM* s = BN_bin2bn(sig + 48, 48, NULL);
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
  bool low_s_checked = false;
  if (group && order && half && s && EC_GROUP_get_order(group, order, NULL) == 1) {
    BN_rshift1(half, order);
    low_s_checked = (BN_cmp(s, half) <= 0);
  }
  BN_free(order); BN_free(half); BN_free(s); EC_GROUP_free(group);
  if (!low_s_checked) return false;

  uint8_t digest[48];
  if (SHA384(message, message_len, digest) != digest) return false;
  EC_KEY* eckey = _p384_eckey_from_pk(pk);
  if (!eckey) return false;
  // Reconstruct a DER ECDSA_SIG from the raw halves.
  BIGNUM* r = BN_bin2bn(sig, 48, NULL);
  BIGNUM* s2 = BN_bin2bn(sig + 48, 48, NULL);
  ECDSA_SIG* decoded = ECDSA_SIG_new();
  bool ok = r && s2 && decoded && ECDSA_SIG_set0(decoded, r, s2) == 1;
  r = NULL; s2 = NULL;  // set0 takes ownership on success; free decoded either way
  if (!ok) { BN_free(r); BN_clear_free(s2); ECDSA_SIG_free(decoded); EC_KEY_free(eckey); return false; }
  ok = (ECDSA_do_verify(digest, (int)sizeof(digest), decoded, eckey) == 1);
  ECDSA_SIG_free(decoded);
  EC_KEY_free(eckey);
  return ok;
}
```

Notes for the implementer: add `#include <limits.h>` where needed; `SHA384` returns a pointer (compare for non-NULL). Drop unused `digest_len`. `crypto_p384_ecdh`'s peer validation mirrors `_ecies_encrypt_to_pub`'s R5-6 defense in depth.

- [ ] **Step 5: Build + tests**

Run: `cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R CryptoPq384`
Expected: PASS (all four).

- [ ] **Step 6: Commit**

```bash
git add src/Crypto/pqc.h src/Crypto/pqc.c test/test_crypto_pq.cpp
git commit -m "feat(crypto): P-384 keypair/ECDH/ECDSA primitives (raw r||s, low-S)"
```

---

### Task 4: ML-DSA-65 + scheme vtables (legacy + PQ)

**Files:**
- Modify: `src/Crypto/pqc.h` (ML-DSA prototypes), `src/Crypto/pqc.c`
- Modify: `src/Crypto/sig_scheme.c` (register 2 new vtables; DILITHIUM_3=0x09 becomes ML-DSA-65; new `ECDSA_P384 = 0x0E`)
- Modify: `src/Crypto/sig_scheme.h` (add `ECDSA_P384` to the enum)
- Create: `test/test_sig_mldsa.cpp`; add to `test/CMakeLists.txt`

- [ ] **Step 1: Failing tests** — `test/test_sig_mldsa.cpp`:

```cpp
#include <gtest/gtest.h>
#include <string.h>
#include "Crypto/pqc.h"
#include "Crypto/sig_scheme.h"

TEST(SigSchemeMlDsa, RegistryExposesMlDsa65) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(DILITHIUM_3);
  ASSERT_NE(nullptr, vtable);
  ASSERT_TRUE(vtable->properties.is_post_quantum);
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, vtable->properties.signature_size);
  ASSERT_EQ(CRABS_MLDSA65_PK_SIZE, vtable->properties.public_key_size);
}

TEST(SigSchemeMlDsa, RegistryExposesEcdsaP384) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(ECDSA_P384);
  ASSERT_NE(nullptr, vtable);
  ASSERT_FALSE(vtable->properties.is_post_quantum);
  ASSERT_EQ(96, vtable->properties.signature_size);
}

TEST(SigVtableMlDsa, SignThenVerifyRoundTrip) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(DILITHIUM_3);
  ASSERT_NE(nullptr, vtable);
  uint8_t pk[CRABS_MLDSA65_PK_SIZE], sk[CRABS_MLDSA65_SK_SIZE];
  uint32_t pk_len = 0, sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, vtable->generate_keypair(pk, &pk_len, sk, &sk_len));
  const uint8_t message[] = "mldsa roundtrip";
  uint8_t sig[CRABS_MLDSA65_SIG_SIZE];
  uint32_t sig_len = 0;
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->sign(sk, sk_len, message, sizeof(message) - 1, sig, &sig_len));
  ASSERT_EQ(CRABS_MLDSA65_SIG_SIZE, sig_len);
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
  sig[0] ^= 0x01;
  ASSERT_NE(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
}

TEST(SigVtableEcdsaP384, SignThenVerifyRoundTrip) {
  crypto_sig_scheme_init();
  const signature_vtable_t* vtable = crypto_sig_scheme_get(ECDSA_P384);
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  uint32_t pk_len = 0, sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, vtable->generate_keypair(pk, &pk_len, sk, &sk_len));
  const uint8_t message[] = "p384 vtable roundtrip";
  uint8_t sig[CRABS_P384_SIG_SIZE];
  uint32_t sig_len = 0;
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->sign(sk, sk_len, message, sizeof(message) - 1, sig, &sig_len));
  ASSERT_EQ(CRABS_P384_SIG_SIZE, sig_len);
  ASSERT_EQ(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, message, sizeof(message) - 1, sig, sig_len));
  ASSERT_NE(CRABS_SUCCESS,
            vtable->verify(pk, pk_len, (const uint8_t*)"nope", 4, sig, sig_len));
}
```

- [ ] **Step 2: Verify failure** — build fails on missing `ECDSA_P384` enum value / ML-DSA prototypes.

- [ ] **Step 3: `src/Crypto/pqc.h` additions**

```c
crabs_error_e crypto_mldsa65_keypair(uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                     uint8_t sk[CRABS_MLDSA65_SK_SIZE]);
// Pure message signing (ML-DSA has no streaming API in OpenSSL; one-shot).
crabs_error_e crypto_mldsa65_sign(const uint8_t sk[CRABS_MLDSA65_SK_SIZE],
                                  const uint8_t* message, size_t message_len,
                                  uint8_t sig[CRABS_MLDSA65_SIG_SIZE]);
crabs_error_e crypto_mldsa65_verify(const uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                    const uint8_t* message, size_t message_len,
                                    const uint8_t sig[CRABS_MLDSA65_SIG_SIZE]);
```

- [ ] **Step 4: `src/Crypto/pqc.c` ML-DSA implementations**

```c
static EVP_PKEY* _mldsa65_pub_from_raw(const uint8_t pk[CRABS_MLDSA65_PK_SIZE]) {
  return EVP_PKEY_new_raw_public_key(EVP_PKEY_ML_DSA, NULL, pk, CRABS_MLDSA65_PK_SIZE);
}
static EVP_PKEY* _mldsa65_priv_from_raw(const uint8_t sk[CRABS_MLDSA65_SK_SIZE]) {
  return EVP_PKEY_new_raw_private_key(EVP_PKEY_ML_DSA, NULL, sk, CRABS_MLDSA65_SK_SIZE);
}

crabs_error_e crypto_mldsa65_keypair(uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                     uint8_t sk[CRABS_MLDSA65_SK_SIZE]) {
  if (!pk || !sk) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  crabs_error_e rc = _extract_raw_key(pkey, true, pk, CRABS_MLDSA65_PK_SIZE, NULL);
  if (rc == CRABS_SUCCESS) {
    rc = _extract_raw_key(pkey, false, sk, CRABS_MLDSA65_SK_SIZE, NULL);
  }
  EVP_PKEY_free(pkey);
  return rc;
}

crabs_error_e crypto_mldsa65_sign(const uint8_t sk[CRABS_MLDSA65_SK_SIZE],
                                  const uint8_t* message, size_t message_len,
                                  uint8_t sig[CRABS_MLDSA65_SIG_SIZE]) {
  if (!sk || !message || message_len == 0 || !sig) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = _mldsa65_priv_from_raw(sk);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  size_t sig_len = CRABS_MLDSA65_SIG_SIZE;
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (md && EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, pkey, NULL) == 1 &&
      EVP_DigestSign(md, sig, &sig_len, message, message_len) == 1 &&
      sig_len == CRABS_MLDSA65_SIG_SIZE) {
    rc = CRABS_SUCCESS;
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  if (rc != CRABS_SUCCESS) OPENSSL_cleanse(sig, CRABS_MLDSA65_SIG_SIZE);
  return rc;
}

crabs_error_e crypto_mldsa65_verify(const uint8_t pk[CRABS_MLDSA65_PK_SIZE],
                                    const uint8_t* message, size_t message_len,
                                    const uint8_t sig[CRABS_MLDSA65_SIG_SIZE]) {
  if (!pk || !message || message_len == 0 || !sig) return CRABS_ERR_INVALID_PARAM;
  EVP_PKEY* pkey = _mldsa65_pub_from_raw(pk);
  if (!pkey) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  crabs_error_e rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (md && EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, pkey, NULL) == 1) {
    rc = (EVP_DigestVerify(md, sig, CRABS_MLDSA65_SIG_SIZE,
                           message, message_len) == 1)
         ? CRABS_SUCCESS : CRABS_ERR_UNAUTHORIZED;
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  return rc;
}
```

- [ ] **Step 5: Registry changes**

`src/Crypto/sig_scheme.h`: add `ECDSA_P384 = 0x0E,` after `SPHINCS_PLUS_128S`.

`src/Crypto/sig_scheme.c` (follow the existing ECDSA-secp256k1 vtable pattern — read `sig_scheme.c:194-228` first to copy the registration idiom exactly):
1. Register an ML-DSA-65 vtable under `DILITHIUM_3` (0x09), name `"ML-DSA-65"`, `is_post_quantum = true`, sizes `public_key_size = CRABS_MLDSA65_PK_SIZE`, `secret_key_size = CRABS_MLDSA65_SK_SIZE`, `signature_size = CRABS_MLDSA65_SIG_SIZE`, all `*_speed` fields 3 (moderate). `generate_keypair/sign/verify` delegate to `crypto_mldsa65_*` (wrapping len args: fixed sizes out, `*sig_len = CRABS_MLDSA65_SIG_SIZE`). `verify_batch/aggregate_signatures/export_*_key/import_*` = NULL (unsupported is legal — the secp256k1 vtable does the same for batch/aggregation).
2. Register `ECDSA_P384` (0x0E), name `"ECDSA-P-384"`, `is_post_quantum = false`, `signature_size = 96`, `public_key_size = 49`, `secret_key_size = 48`, delegating to `crypto_p384_keypair/p384-sign/p384-verify`.

If `crypto_sig_scheme_init()` today only registers secp256k1, add both registrations there (keep registration order stable).

- [ ] **Step 6: Build + tests**

Run: `cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R "Sig|SignThen"`
Expected: PASS including pre-existing sig_scheme tests (registry growth must not break them).

- [ ] **Step 7: Commit**

```bash
git add src/Crypto/pqc.h src/Crypto/pqc.c src/Crypto/sig_scheme.h src/Crypto/sig_scheme.c test/test_sig_mldsa.cpp test/CMakeLists.txt
git commit -m "feat(crypto): ML-DSA-65 (0x09) + ECDSA-P384 (0x0E) scheme vtables"
```

---

### Task 5: `crypto_config_t` write/accept selection

**Files:**
- Create: `src/Crypto/crypto_config.h`, `src/Crypto/crypto_config.c`
- Create: `test/test_crypto_config.cpp`; add to `test/CMakeLists.txt`

- [ ] **Step 1: Failing tests** — `test/test_crypto_config.cpp`:

```cpp
#include <gtest/gtest.h>
#include "Crypto/crypto_config.h"
#include "Crypto/sig_scheme.h"

TEST(CryptoConfig, DefaultsWriteClassicP384) {
  crypto_config_t config = crypto_config_default();
  ASSERT_EQ(CRABS_ENVELOPE_ALG_ECIES_P384,  config.envelope_write);
  ASSERT_EQ(CRABS_CONTENT_ALG_ABE_ONLY,     config.content_write);
  ASSERT_EQ(SCHEME_ECDSA_P384,              config.sig_write_scheme);
  // Accept side: everything implemented is readable.
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x03, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_P384_ECIES));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_HYBRID_MLKEM));
  ASSERT_TRUE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_ABE_ONLY));
  ASSERT_TRUE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_SECP256K1));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_P384));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, DILITHIUM_3));
}

TEST(CryptoConfig, AcceptMasksGateIndividualModes) {
  crypto_config_t config = crypto_config_default();
  config.envelope_accept_mask &= ~(1u << CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM);
  config.sig_accept_mask &= ~(1u << CRABS_SIG_ACCEPT_BIT_MLDSA65);
  ASSERT_FALSE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_HYBRID_MLKEM));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_P384_ECIES));
  ASSERT_FALSE(crypto_config_sig_accepts(&config, DILITHIUM_3));
  ASSERT_TRUE(crypto_config_sig_accepts(&config, ECDSA_P384));
}

TEST(CryptoConfig, ClassicOnlyPinRefusesEverythingPq) {
  crypto_config_t config = crypto_config_classic_only();
  ASSERT_FALSE(crypto_config_envelope_accepts(&config, 0x04, CRABS_ENVELOPE_ENC_HYBRID_MLKEM));
  ASSERT_TRUE(crypto_config_envelope_accepts(&config, 0x03, CRABS_ENVELOPE_ENC_SECP256K1_ECIES));
  ASSERT_FALSE(crypto_config_content_accepts(&config, CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED));
  ASSERT_FALSE(crypto_config_sig_accepts(&config, DILITHIUM_3));
  ASSERT_EQ(CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3, config.envelope_write);
}
```

- [ ] **Step 2: Header** — `src/Crypto/crypto_config.h`:

```c
//
// Cryptography algorithm selection (spec: 2026-12-03 PQC design §config).
// Write/accept split: *_write pick what NEW artifacts use; accept masks pick
// what READS are permitted to process. Config is never serialized in-band;
// wire formats are self-describing (format_version + enc_alg / scheme id).
//

#ifndef CRABS_CRYPTO_CONFIG_H
#define CRABS_CRYPTO_CONFIG_H

#include <stdint.h>
#include <stdbool.h>
#include "../CRABS/crabs.h"
#include <openssl/evp.h>   /* nothing — see crabs.h only; drop if unused */
#include "sig_scheme.h"

typedef enum {
  CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3 = 0,
  CRABS_ENVELOPE_ALG_ECIES_P384         = 1,
  CRABS_ENVELOPE_ALG_HYBRID_MLKEM       = 2,
} crabs_envelope_alg_e;

typedef enum {
  CRABS_CONTENT_ALG_ABE_ONLY          = 0,
  CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED = 1,
} crabs_content_alg_e;

// Envelope accept-mask bits.
typedef enum {
  CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1 = 0,   /* format_version 0x03 */
  CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1 = 1,   /* 0x04 enc_alg 0x00 */
  CRABS_ACCEPT_BIT_ENVELOPE_ECIES_P384   = 2,   /* 0x04 enc_alg 0x01 */
  CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM = 3,   /* 0x04 enc_alg 0x02 */
} crabs_envelope_accept_bit_e;

// Signature accept-mask bits.
typedef enum {
  CRABS_SIG_ACCEPT_BIT_SECP256K1 = 0,
  CRABS_SIG_ACCEPT_BIT_P384      = 1,
  CRABS_SIG_ACCEPT_BIT_MLDSA65   = 2,
} crabs_sig_accept_bit_e;

typedef struct crypto_config_t {
  crabs_envelope_alg_e envelope_write;
  uint32_t             envelope_accept_mask;   /* 1u << accept bit */
  crabs_content_alg_e  content_write;
  uint32_t             content_accept_mask;
  signature_scheme_e   sig_write_scheme;
  uint32_t             sig_accept_mask;
} crypto_config_t;

/* Default: new writes use the classical P-384 baseline; every implemented
 * read path stays accepted. (Spec decision: the classical upgrade is a
 * DEFAULT, PQ remains opt-in.) */
crypto_config_t crypto_config_default(void);

/* Strict pin: v3/ABE-only/secp256k1 write, classic accept only. */
crypto_config_t crypto_config_classic_only(void);

/* Strict pin: PQ writes + classic also accepted on read. */
crypto_config_t crypto_config_pq_preferred(void);

bool crypto_config_envelope_accepts(const crypto_config_t* config,
                                    uint8_t format_version, uint8_t enc_alg);
bool crypto_config_content_accepts(const crypto_config_t* config,
                                   crabs_content_alg_e alg);
bool crypto_config_sig_accepts(const crypto_config_t* config,
                               signature_scheme_e scheme);

#endif // CRABS_CRYPTO_CONFIG_H
```

(Remove the accidental `openssl/evp.h` include — the header needs only `sig_scheme.h`.)

- [ ] **Step 3: Implementation** — `src/Crypto/crypto_config.c`:

```c
#include "crypto_config.h"

static const crypto_config_t _CONFIG_DEFAULT = {
  .envelope_write      = CRABS_ENVELOPE_ALG_ECIES_P384,
  .envelope_accept_mask = (1u << CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1) |
                          (1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1) |
                          (1u << CRABS_ACCEPT_BIT_ENVELOPE_ECIES_P384) |
                          (1u << CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM),
  .content_write       = CRABS_CONTENT_ALG_ABE_ONLY,
  .content_accept_mask = (1u << 0) | (1u << 1),
  .sig_write_scheme    = ECDSA_P384,
  .sig_accept_mask     = (1u << CRABS_SIG_ACCEPT_BIT_SECP256K1) |
                         (1u << CRABS_SIG_ACCEPT_BIT_P384) |
                         (1u << CRABS_SIG_ACCEPT_BIT_MLDSA65),
};

crypto_config_t crypto_config_default(void) { return _CONFIG_DEFAULT; }

crypto_config_t crypto_config_classic_only(void) {
  crypto_config_t config = _CONFIG_DEFAULT;
  config.envelope_write       = CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3;
  config.envelope_accept_mask = (1u << CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1) |
                                (1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1);
  config.content_write       = CRABS_CONTENT_ALG_ABE_ONLY;
  config.content_accept_mask = (1u << 0);
  config.sig_write_scheme    = ECDSA_SECP256K1;
  config.sig_accept_mask     = (1u << CRABS_SIG_ACCEPT_BIT_SECP256K1);
  return config;
}

crypto_config_t crypto_config_pq_preferred(void) {
  crypto_config_t config = _CONFIG_DEFAULT;
  config.envelope_write   = CRABS_ENVELOPE_ALG_HYBRID_MLKEM;
  config.content_write    = CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED;
  config.sig_write_scheme = DILITHIUM_3;   /* ML-DSA-65 */
  return config;
}

static uint32_t _envelope_accept_bit(uint8_t format_version, uint8_t enc_alg) {
  if (format_version == 0x03) return 1u << CRABS_ACCEPT_BIT_ENVELOPE_V3_SECP256K1;
  if (format_version != 0x04) return 0;
  switch (enc_alg) {
    case CRABS_ENVELOPE_ENC_SECP256K1_ECIES: return 1u << CRABS_ACCEPT_BIT_ENVELOPE_V4_SECP256K1;
    case CRABS_ENVELOPE_ENC_P384_ECIES:      return 1u << CRABS_ACCEPT_BIT_ENVELOPE_ECIES_P384;
    case CRABS_ENVELOPE_ENC_HYBRID_MLKEM:    return 1u << CRABS_ACCEPT_BIT_ENVELOPE_HYBRID_MLKEM;
    default: return 0;
  }
}

bool crypto_config_envelope_accepts(const crypto_config_t* config,
                                    uint8_t format_version, uint8_t enc_alg) {
  if (!config) return false;
  return (_envelope_accept_bit(format_version, enc_alg) & config->envelope_accept_mask) != 0;
}

static uint32_t _sig_accept_bit(signature_scheme_e scheme) {
  switch (scheme) {
    case ECDSA_SECP256K1: return 1u << CRABS_SIG_ACCEPT_BIT_SECP256K1;
    case ECDSA_P384:      return 1u << CRABS_SIG_ACCEPT_BIT_P384;
    case DILITHIUM_3:     return 1u << CRABS_SIG_ACCEPT_BIT_MLDSA65;
    default: return 0;
  }
}

bool crypto_config_sig_accepts(const crypto_config_t* config,
                               signature_scheme_e scheme) {
  if (!config) return false;
  return (_sig_accept_bit(scheme) & config->sig_accept_mask) != 0;
}

bool crypto_config_content_accepts(const crypto_config_t* config,
                                   crabs_content_alg_e alg) {
  if (!config) return false;
  return ((1u << (uint32_t)alg) & config->content_accept_mask) != 0;
}
```

Note: this references `CRABS_ENVELOPE_ENC_*` values. Define them where the envelope format lives — in this same task, add to `src/Crypto/crypto.h` (they are the canonical enc_alg byte values, see Task 8):

```c
// Envelope enc_alg byte values (format_version 0x04).
#define CRABS_ENVELOPE_ENC_SECP256K1_ECIES 0x00
#define CRABS_ENVELOPE_ENC_P384_ECIES      0x01
#define CRABS_ENVELOPE_ENC_HYBRID_MLKEM    0x02
```

The tests for Task 5 must compile after adding exactly this constant block to `crypto.h` (the envelope implementation itself lands in Task 8). Remove `#include <openssl/evp.h>` from the config header (it was included by mistake in the draft).

- [ ] **Step 4: Add both new C files to the CMake source list** — the `crabs` target globs `src/*/*.c` (root `CMakeLists.txt:28`), so no CMake change is needed for `crypto_config.c`; only `test/crypto_config.cpp` joins `testcrabs`.

- [ ] **Step 5: Build + tests**

Run: `cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R CryptoConfig`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/Crypto/crypto_config.h src/Crypto/crypto_config.c src/Crypto/crypto.h test/test_crypto_config.cpp test/CMakeLists.txt
git commit -m "feat(crypto): algorithm selection config (write/accept split, P-384 default writes)"
```

---

### Task 6: Envelope v4 — struct extension, parse, secp256k1 passthrough mode

**Files:**
- Modify: `src/Crypto/crypto.h` (envelope struct + constants + new APIs), `src/Crypto/crypto.c`
- Create: `test/test_key_envelope_v4.cpp`; add to `test/CMakeLists.txt`

The **v3 API and bytes stay frozen**: `crypto_key_envelope_create/verify/serialize/deserialize/decrypt_sk` keep their exact signatures and emit/accept format 0x03. New `_v2`/`_ex` entry points carry the config, scheme, and PQ credentials.

- [ ] **Step 1: Extend the envelope struct in `src/Crypto/crypto.h`**

Replace the `KEY_ENVELOPE_FORMAT_V1` define and `key_envelope_t` (crypto.h:270-293) with:

```c
// Envelope formats: v3 = legacy ECIES(secp256k1) envelope (frozen bytes);
// v4 = self-describing unified envelope (enc_alg picks the mode).
#define KEY_ENVELOPE_FORMAT_V3      0x03
#define KEY_ENVELOPE_FORMAT_V4      0x04

// Envelope enc_alg byte values (format_version 0x04).
#define CRABS_ENVELOPE_ENC_SECP256K1_ECIES 0x00
#define CRABS_ENVELOPE_ENC_P384_ECIES      0x01
#define CRABS_ENVELOPE_ENC_HYBRID_MLKEM    0x02

#define CRABS_ENVELOPE_RECIPIENT_ID_SIZE 32
#define CRABS_MLKEM768_CT_SIZE 1088   // (pqc.h also defines it — include pqc.h instead and drop this line)
#define KEY_ENVELOPE_FORMAT_V1 0x03   // legacy alias for the frozen name

// Maximum serialized size of a key envelope (spec: raised for hybrid wraps
// + PQ-signed envelopes; see design §seam-1).
#define CRABS_KEY_ENVELOPE_MAX_SIZE 16384

typedef struct key_envelope_t {
  uint8_t  format_version;                     // 0x03 (legacy) or 0x04
  uint8_t  enc_alg;                            // v4: CRABS_ENVELOPE_ENC_*; v3: 0x00 implicit
  char     user_id[CRABS_MAX_USER_ID];
  uint64_t state_version;
  uint8_t  attributes_hash[CRABS_HASH_SIZE];
  uint64_t issued_at;
  uint64_t expires_at;
  // v4: 32-byte recipient key id (assigned at registration). v3: all zero.
  uint8_t  recipient_key_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE];
  // Encrypted (sealed) serialized ABE key; opaque blob per enc_alg:
  //  v3 / v4-secp256k1 ECIES: eph_pub(33) + iv(12) + ct + tag(16)
  //  v4-p384 ECIES:           eph_pub(49) + iv(12) + ct + tag(16)
  //  v4-hybrid:               eph_pub(49) + iv(12) + ct + tag(16)
  //                            (kem shared secret folded into the KDF)
  uint8_t* sk_abe;
  uint32_t sk_abe_len;
  // v4-hybrid only: ML-KEM-768 encapsulation blob (fixed CRABS_MLKEM768_CT_SIZE).
  uint8_t* kem_ct;
  uint32_t kem_ct_len;
  // Signature over the canonical form (v3: secp256k1 raw 64 B; v4: scheme-prefixed).
  uint8_t* signature;
  uint32_t signature_len;
  uint8_t  signature_scheme;                   // signature_scheme_e id (ECDSA_SECP256K1 in v3)
} key_envelope_t;
```

(`#include "pqc.h"` at the top of crypto.h and use `CRABS_MLKEM768_CT_SIZE` from there — do not duplicate the constant. Keep the legacy name `KEY_ENVELOPE_FORMAT_V1` as an alias because other modules reference it.)

- [ ] **Step 2: Update v3 code paths for pointer-based signature/sk_abe**

In `src/Crypto/crypto.c`, adjust the v3 functions to the new struct field shapes (they now hold pointers + lengths):
1. `crypto_key_envelope_create` (crypto.c:2062): `env->signature` becomes dynamic — allocate `get_clear_memory(CRABS_SIG_SIZE)`, sign into it, set `signature_len = CRABS_SIG_SIZE`, `signature_scheme = ECDSA_SECP256K1`, `enc_alg = CRABS_ENVELOPE_ENC_SECP256K1_ECIES`, `format_version = KEY_ENVELOPE_FORMAT_V3`, zero `recipient_key_id`, leave `kem_ct = NULL / kem_ct_len = 0`. The ECDSA sign call becomes `crypto_ecdsa_sign(node_private_key, sign_data, sign_len, env->signature)`.
2. `_envelope_sign_data_alloc` (read it first — around crypto.c:1780-1858): v3 branch must produce the *identical* byte layout as before (user_id + state_version + attributes_hash + issued_at + expires_at + sk_abe_len + sk_abe), excluding signature. All existing v3 canonical-form tests must stay byte-identical.
3. `crypto_key_envelope_serialize` (crypto.c:2203): v3 branch — same layout as today, but `memcpy(buf + pos, env->signature, CRABS_SIG_SIZE)` uses `env->signature_len` (assert it equals `CRABS_SIG_SIZE` for v3).
4. `crypto_key_envelope_deserialize` (crypto.c:2232): v3 branch allocates `signature` (64 B), sets `signature_len`, `signature_scheme = ECDSA_SECP256K1`, `enc_alg = CRABS_ENVELOPE_ENC_SECP256K1_ECIES`.
5. `crypto_key_envelope_verify` (crypto.c:2168) and `crypto_key_envelope_destroy` (crypto.c:2189): adapt to the pointer fields (`OPENSSL_cleanse(env->signature, env->signature_len)`; destroy frees `signature`, `kem_ct` too, NULL-tolerant).

Existing v3 envelope tests must pass unchanged after this task (wire bytes identical — run `ctest -R` on the existing key-envelope tests: `ctest --test-dir build --output-on-failure -R "Envelope|Key"`).

- [ ] **Step 3: Wire-format constant for v4 in the same task (freeze now)**

Documented v4 layout (parse in Step 4, write in Tasks 7-8):

```
format_version(1)=0x04 | enc_alg(1) | user_id(64) | state_version(8le) |
attributes_hash(32) | issued_at(8le) | expires_at(8le) |
recipient_key_id(32) | kem_ct_len(4le) | kem_ct(0 or 1088) |
sk_abe_len(4le) | sk_abe(...) | sig_scheme(1) | sig_len(4le) | sig(sig_len)
```

- [ ] **Step 4: Commit (refactor step, no new features yet)**

```bash
git add src/Crypto/crypto.h src/Crypto/crypto.c
git commit -m "refactor(crypto): key_envelope_t gains enc_alg/scheme/variable-sig fields; v3 bytes frozen"
```

Run the full suite first: `ctest --test-dir build --output-on-failure` — everything PASS before committing.

---

### Task 7: Envelope v4 — P-384 ECIES mode (`enc_alg 0x01`)

**Files:**
- Modify: `src/Crypto/pqc.h` (ECIES-P384 helpers), `src/Crypto/pqc.c`
- Create: `test/test_key_envelope_v4.cpp` (first real v4 tests)

- [ ] **Step 1: Failing tests**

```cpp
#include <gtest/gtest.h>
#include <string.h>
#include "Crypto/pqc.h"

TEST(EnvelopeP384, EciesP384SealOpenRoundTrip) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t secret[] = "p384 ecies payload";
  uint8_t sealed[64 + CRABS_SEAL_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_encrypt(pk, secret, sizeof(secret) - 1,
                                      sealed, &sealed_len));
  uint8_t opened[64];
  size_t opened_len = 0;
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_decrypt(sk, sealed, sealed_len,
                                      opened, sizeof(opened), &opened_len));
  ASSERT_EQ(sizeof(secret) - 1, opened_len);
  ASSERT_EQ(0, memcmp(opened, secret, opened_len));
}

TEST(EnvelopeP384, EciesP384WrongKeyIsUnauthorized) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  uint8_t other_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, other_sk));
  const uint8_t secret[] = "wrong-key victim";
  uint8_t sealed[64 + CRABS_SEAL_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_encrypt(pk, secret, sizeof(secret) - 1, sealed, &sealed_len));
  uint8_t opened[64];
  size_t opened_len = 0;
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_ecies_p384_decrypt(other_sk, sealed, sealed_len,
                                      opened, sizeof(opened), &opened_len));
}

TEST(EnvelopeP384, EciesP384TamperIsUnauthorized) {
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(pk, sk));
  const uint8_t secret[] = "tamper check";
  uint8_t sealed[64 + CRABS_SEAL_OVERHEAD];
  size_t sealed_len = sizeof(sealed);
  ASSERT_EQ(CRABS_SUCCESS,
            crypto_ecies_p384_encrypt(pk, secret, sizeof(secret) - 1, sealed, &sealed_len));
  sealed[60] ^= 0x01;  // inside the ciphertext (49 + 12 header overhead)
  uint8_t opened[64];
  size_t opened_len = 0;
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED,
            crypto_ecies_p384_decrypt(sk, sealed, sealed_len,
                                      opened, sizeof(opened), &opened_len));
}
```

(Declare `CRABS_SEAL_OVERHEAD` usage by including "Crypto/crypto.h" — the test file already links `crabs`.)

- [ ] **Step 2: `src/Crypto/pqc.h` additions**

```c
// ECIES-P-384 (envelope seam). Layout: eph_pub(49) + iv(12) + ct + tag(16);
// key = HKDF-SHA-256(ecdh_ss ‖ eph_pub ‖ "CRABS-ENVELOPE-ECIES-P384-V1").
#define CRABS_ECIES_P384_OVERHEAD (CRABS_P384_PK_SIZE + 12 + 16)
crabs_error_e crypto_ecies_p384_encrypt(const uint8_t recipient_pk[CRABS_P384_PK_SIZE],
                                        const uint8_t* plain, size_t plain_len,
                                        uint8_t* out, size_t* out_len);
crabs_error_e crypto_ecies_p384_decrypt(const uint8_t sk[CRABS_P384_SK_SIZE],
                                        const uint8_t* sealed, size_t sealed_len,
                                        uint8_t* out, size_t out_cap,
                                        size_t* out_len);
```

- [ ] **Step 3: Implement in `src/Crypto/pqc.c`**

Mirrors `_ecies_encrypt_to_pub` (crypto.c:2020) with P-384 sizes:

```c
static const char _P384_ECIES_LABEL[] = "CRABS-ENVELOPE-ECIES-P384-V1";

crabs_error_e crypto_ecies_p384_encrypt(const uint8_t recipient_pk[CRABS_P384_PK_SIZE],
                                        const uint8_t* plain, size_t plain_len,
                                        uint8_t* out, size_t* out_len) {
  if (!recipient_pk || (!plain && plain_len != 0) || !out || !out_len)
    return CRABS_ERR_INVALID_PARAM;
  if (plain_len == 0 || plain_len > (size_t)INT_MAX)
    return CRABS_ERR_INVALID_PARAM;
  size_t need = CRABS_ECIES_P384_OVERHEAD + plain_len;
  if (*out_len < need) return CRABS_ERR_INVALID_PARAM;
  uint8_t peer_pk_check[CRABS_P384_PK_SIZE];
  memcpy(peer_pk_check, recipient_pk, CRABS_P384_PK_SIZE);
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  crabs_error_e rc = crypto_p384_keypair(pk, sk);
  if (rc != CRABS_SUCCESS) return rc;
  uint8_t shared[CRABS_P384_ECDH_SIZE];
  rc = crypto_p384_ecdh(sk, recipient_pk, shared);
  OPENSSL_cleanse(sk, CRABS_P384_SK_SIZE);
  if (rc != CRABS_SUCCESS) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  memcpy(out, pk, CRABS_P384_PK_SIZE);
  uint8_t* iv = out + CRABS_P384_PK_SIZE;
  rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;   /* replaced below */
  if (crypto_random_bytes(iv, 12) != CRABS_SUCCESS) {
    OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  uint8_t aes_key[32];
  EVP_MD_CTX? -- see note
```

Implement the KDF exactly like `_ecies_derive_key` but SHA-256 over: `shared(48) ‖ eph_pub(49) ‖ label`, and then reuse the AES-256-GCM helpers. **Do not duplicate the GCM code**: move `_aes256_gcm_encrypt`/`_aes256_gcm_decrypt` from `crypto.c` into a small shared internal header `src/Crypto/aes_gcm_internal.h` (declarations `int aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t* pt, size_t pt_len, uint8_t* ct, uint8_t tag[16]);` and matching decrypt), with the two implementations compiled from `crypto.c`'s existing bodies (or relocating them to `pqc.c` and including the header in both files). Same for `crypto_random_bytes` (already public in crypto.h — `pqc.c` includes `crypto.h`, acceptable layering since `pqc.c` sits in the same module). Full body:

```c
static crabs_error_e _ecies_p384_derive_key(const uint8_t shared[CRABS_P384_ECDH_SIZE],
                                            const uint8_t eph_pub[CRABS_P384_PK_SIZE],
                                            uint8_t aes_key[32]) {
  uint8_t kdf_input[CRABS_P384_ECDH_SIZE + CRABS_P384_PK_SIZE];
  memcpy(kdf_input, shared, CRABS_P384_ECDH_SIZE);
  memcpy(kdf_input + CRABS_P384_ECDH_SIZE, eph_pub, CRABS_P384_PK_SIZE);
  crabs_error_e rc = crypto_hkdf_sha256(kdf_input, sizeof(kdf_input),
                                        NULL, 0,
                                        (const uint8_t*)_P384_ECIES_LABEL,
                                        sizeof(_P384_ECIES_LABEL) - 1,
                                        aes_key, 32);
  OPENSSL_cleanse(kdf_input, sizeof(kdf_input));
  return rc;
}

crabs_error_e crypto_ecies_p384_encrypt(const uint8_t recipient_pk[CRABS_P384_PK_SIZE],
                                        const uint8_t* plain, size_t plain_len,
                                        uint8_t* out, size_t* out_len) {
  if (!recipient_pk || (!plain && plain_len != 0) || !out || !out_len)
    return CRABS_ERR_INVALID_PARAM;
  if (plain_len == 0 || plain_len > (size_t)INT_MAX ||
      plain_len > SIZE_MAX - CRABS_ECIES_P384_OVERHEAD)
    return CRABS_ERR_INVALID_PARAM;
  size_t need = CRABS_ECIES_P384_OVERHEAD + plain_len;
  if (*out_len < need) return CRABS_ERR_INVALID_PARAM;
  uint8_t peer_probe[CRABS_P384_PK_SIZE];
  memcpy(peer_probe, recipient_pk, CRABS_P384_PK_SIZE);
  uint8_t pk[CRABS_P384_PK_SIZE], sk[CRABS_P384_SK_SIZE];
  crabs_error_e rc = crypto_p384_keypair(pk, sk);
  if (rc != CRABS_SUCCESS) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  uint8_t shared[CRABS_P384_ECDH_SIZE];
  rc = crypto_p384_ecdh(sk, recipient_pk, shared);
  OPENSSL_cleanse(sk, CRABS_P384_SK_SIZE);
  if (rc != CRABS_SUCCESS) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  memcpy(out, pk, CRABS_P384_PK_SIZE);
  uint8_t* iv = out + CRABS_P384_PK_SIZE;
  if (crypto_random_bytes(iv, 12) != CRABS_SUCCESS) {
    OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  uint8_t aes_key[32];
  if (_ecies_p384_derive_key(shared, pk, aes_key) != CRABS_SUCCESS) {
    OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  uint8_t* ciphertext = out + CRABS_P384_PK_SIZE + 12;
  uint8_t* tag = ciphertext + plain_len;
  int enc_rc = aes256_gcm_encrypt(aes_key, iv, plain, plain_len, ciphertext, tag);
  OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
  OPENSSL_cleanse(aes_key, 32);
  if (enc_rc != 0) {
    OPENSSL_cleanse(out, need);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  *out_len = need;
  return CRABS_SUCCESS;
}

crabs_error_e crypto_ecies_p384_decrypt(const uint8_t sk[CRABS_P384_SK_SIZE],
                                        const uint8_t* sealed, size_t sealed_len,
                                        uint8_t* out, size_t out_cap,
                                        size_t* out_len) {
  if (!sk || !sealed || !out || !out_len) return CRABS_ERR_INVALID_PARAM;
  if (sealed_len < CRABS_ECIES_P384_OVERHEAD) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  const uint8_t* eph_pub = sealed;
  const uint8_t* iv = sealed + CRABS_P384_PK_SIZE;
  size_t cipher_len = sealed_len - CRABS_ECIES_P384_OVERHEAD;
  if (cipher_len > out_cap) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  const uint8_t* ciphertext = sealed + CRABS_P384_PK_SIZE + 12;
  const uint8_t* tag = ciphertext + cipher_len;
  uint8_t shared[CRABS_P384_ECDH_SIZE];
  if (crypto_p384_ecdh(sk, eph_pub, shared) != CRABS_SUCCESS) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  uint8_t aes_key[32];
  crabs_error_e rc = _ecies_p384_derive_key(shared, eph_pub, aes_key);
  OPENSSL_cleanse(shared, CRABS_P384_ECDH_SIZE);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(aes_key, 32);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  int dec_rc = aes256_gcm_decrypt(aes_key, iv, ciphertext, cipher_len, tag, out);
  OPENSSL_cleanse(aes_key, 32);
  if (dec_rc != 0) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  *out_len = cipher_len;
  return CRABS_SUCCESS;
}
```

- [ ] **Step 4: Build + tests** — `cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R EnvelopeP384` → PASS.

- [ ] **Step 5: Commit**

```bash
git add src/Crypto/pqc.h src/Crypto/pqc.c src/Crypto/aes_gcm_internal.h src/Crypto/crypto.c test/test_key_envelope_v4.cpp test/CMakeLists.txt
git commit -m "feat(crypto): ECIES-P-384 envelope transport helpers"
```

---

### Task 8: Envelope v4 — unified create/serialize/deserialize/decrypt (`crypto_key_envelope_*_ex`)

**Files:**
- Modify: `src/Crypto/crypto.h`, `src/Crypto/crypto.c`
- Modify: `test/test_key_envelope_v4.cpp`

- [x] **Step 1: Header API**

Add to `src/Crypto/crypto.h` (after the envelope section):

```c
// Recipient credentials for v4 envelope creation. For enc_alg
// CRABS_ENVELOPE_ENC_P384_ECIES only classical_pub is required (49 B);
// for CRABS_ENVELOPE_ENC_HYBRID_MLKEM classical_pub (49 B) + kem_pub (1184 B);
// CRABS_ENVELOPE_ENC_SECP256K1_ECIES uses the caller's legacy path instead.
typedef struct crypto_recipient_pub_t {
  const uint8_t* classical_pub;    // 33 (secp256k1) or 49 (P-384) compressed
  uint32_t       classical_pub_len;
  const uint8_t* kem_pub;          // CRABS_MLKEM768_PK_SIZE or NULL
} crypto_recipient_pub_t;

// Create a v4 envelope. mk generates the ABE user key; signing uses the
// node signing key + scheme from `config` (sig_write_scheme must be one of
// ECDSA_SECP256K1 / ECDSA_P384 / DILITHIUM_3). Returns NULL on failure
// including: hybrid mode with recipient->kem_pub == NULL.
key_envelope_t* crypto_key_envelope_create_ex(
    const abe_master_key_t* mk,
    signature_scheme_e sig_scheme,
    const uint8_t* signing_sk, uint32_t signing_sk_len,   // 32 secp256k1 | 48 p384 | 4032 mldsa
    crabs_envelope_alg_e enc_alg,
    const crypto_recipient_pub_t* recipient,
    const uint8_t recipient_key_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE],
    const char* user_id,
    const char* attribute_string,       // pre-resolved attrs (envelope v2 API drops the user_t dependency)
    uint32_t state_version,
    uint64_t issued_at, uint64_t expires_at);

// Verify a v4/v3 envelope signature + expiry. Refuses alg/scheme combos the
// envelope itself forbids (e.g. v3 carrying a non-0x00 enc_alg).
bool crypto_key_envelope_verify_ex(
    const uint8_t* node_public_key, uint32_t node_public_key_len,
    signature_scheme_e expected_scheme,
    const key_envelope_t* envelope, uint64_t now_ms);

// Decrypt the sealed ABE key. classical_sk: 32 (secp256k1) or 48 (P-384).
// kem_sk: 2400-byte ML-KEM-768 secret for the hybrid mode, NULL otherwise.
crabs_error_e crypto_key_envelope_decrypt_sk_ex(
    const key_envelope_t* env,
    const uint8_t* classical_sk, uint32_t classical_sk_len,
    const uint8_t* kem_sk, uint32_t kem_sk_len,
    uint8_t* out, size_t out_cap, size_t* out_len);

// v4 serialize (self-describing; see canonical wire layout in Task 6).
size_t crypto_key_envelope_serialize_v4(const key_envelope_t* env,
                                        uint8_t* buf, size_t buf_len);
key_envelope_t* crypto_key_envelope_deserialize_v4(const uint8_t* buf, size_t len);
```

Note `crypto_recipient_pub_t` and `crabs_envelope_alg_e` need `#include "crypto_config.h"` in crypto.h (config defines the alg enum — already available from Task 5).

- [x] **Step 2: Failing tests** (`test/test_key_envelope_v4.cpp`)

```cpp
#include <gtest/gtest.h>
#include <string.h>
#include "Crypto/crypto.h"
#include "Crypto/crypto_config.h"
#include "Crypto/pqc.h"
#include "Attribute/attribute_machine.h"
// (reuse the master-key + attribute-string fixtures by including whatever
//  the existing test/crypto.cpp uses — copy its setup helpers verbatim)

static abe_master_key_t* make_authority(void) {
  /* copy the setup pattern from test/crypto.cpp (crypto_abe_setup) */
}

TEST(EnvelopeV4, P384EciesEnvelopeRoundTrip) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(node_pk, node_sk));
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {0};
  recipient.classical_pub = node_pk; recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1,2,3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      mk, config.sig_write_scheme, node_sk, sizeof(node_sk),
      CRABS_ENVELOPE_ALG_ECIES_P384, &recipient, recipient_id,
      "alice", "role:admin", 7 /* state_version */, 1000, 0);
  ASSERT_NE(nullptr, env);
  ASSERT_EQ(KEY_ENVELOPE_FORMAT_V4, env->format_version);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_P384_ECIES, env->enc_alg);
  // serialize -> deserialize -> decrypt_sk_ex
  uint8_t buf[CRABS_KEY_ENVELOPE_MAX_SIZE];
  size_t wire = crypto_key_envelope_serialize_v4(env, buf, sizeof(buf));
  ASSERT_GT(wire, 0);
  key_envelope_t* loaded = crypto_key_envelope_deserialize_v4(buf, wire);
  ASSERT_NE(nullptr, loaded);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_P384_ECIES, loaded->enc_alg);
  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, crypto_key_envelope_decrypt_sk_ex(
      loaded, node_sk, sizeof(node_sk), NULL, 0,
      plain_sk, sizeof(plain_sk), &plain_sk_len));
  ASSERT_GT(plain_sk_len, 0);
  OPENSSL_cleanse(plain_sk, sizeof(plain_sk));
  crypto_key_envelope_destroy(loaded);
  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, P384EnvelopeWrongRecipientUnauthorized) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  uint8_t other_sk[CRABS_P384_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(node_pk, node_sk));
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(node_pk, other_sk));
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {0};
  recipient.classical_pub = node_pk; recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1,2,3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      mk, config.sig_write_scheme, node_sk, sizeof(node_sk),
      CRABS_ENVELOPE_ALG_ECIES_P384, &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);
  uint8_t plain_sk[4096];
  size_t plain_sk_len = 0;
  ASSERT_EQ(CRABS_ERR_UNAUTHORIZED, crypto_key_envelope_decrypt_sk_ex(
      env, other_sk, sizeof(other_sk), NULL, 0,
      plain_sk, sizeof(plain_sk), &plain_sk_len));
  ASSERT_EQ(0U, plain_sk_len);
  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, LegacyCreateStillEmitsV3Bytes) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  // Minimal active user_t: id + one attribute + secp256k1 key (the legacy
  // envelope path signs with the node key and ECIES-wraps to user->public_key).
  uint8_t user_sk[32], user_pk[33];
  {
    ecdsa_keypair_t* pair = crypto_ecdsa_generate();
    ASSERT_NE(nullptr, pair);
    memcpy(user_sk, pair->private_key, 32);
    memcpy(user_pk, pair->public_key, 33);
    crypto_ecdsa_keypair_destroy(pair);
  }
  user_t user;
  memset(&user, 0, sizeof(user));
  strncpy(user.user_id, "bob", CRABS_MAX_USER_ID - 1);
  user.attributes[0].name = "role";  /* copy the attribute_value_t field names
                                        from attribute_machine.h — build exactly
                                        one attribute the same way the existing
                                        envelope tests in test/crypto.cpp do */
  user.attributes[0].value = "admin";
  user.attribute_count = 1;
  memcpy(user.public_key, user_pk, 33);
  user.status = USER_ACTIVE;
  key_envelope_t* env = crypto_key_envelope_create(
      mk, fixture_node_secp256k1_sk(), &user, 5, 1000, 0);
  ASSERT_NE(nullptr, env);
  ASSERT_EQ(0x03, env->format_version);
  ASSERT_EQ(CRABS_ENVELOPE_ENC_SECP256K1_ECIES, env->enc_alg);
  ASSERT_EQ(CRABS_SIG_SIZE, env->signature_len);
  uint8_t v3_buf[CRABS_KEY_ENVELOPE_MAX_SIZE];
  size_t v3_len = crypto_key_envelope_serialize(env, v3_buf, sizeof(v3_buf));
  ASSERT_GT(v3_len, 0U);
  ASSERT_NE(nullptr, crypto_key_envelope_deserialize(mk, v3_buf, v3_len));
  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}

TEST(EnvelopeV4, DeserializeRefusesTruncated) {
  abe_master_key_t* mk = make_authority();
  ASSERT_NE(nullptr, mk);
  uint8_t node_sk[CRABS_P384_SK_SIZE], node_pk[CRABS_P384_PK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_p384_keypair(node_pk, node_sk));
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  crypto_recipient_pub_t recipient = {0};
  recipient.classical_pub = node_pk; recipient.classical_pub_len = CRABS_P384_PK_SIZE;
  const uint8_t recipient_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE] = {1,2,3};
  key_envelope_t* env = crypto_key_envelope_create_ex(
      mk, config.sig_write_scheme, node_sk, sizeof(node_sk),
      CRABS_ENVELOPE_ALG_ECIES_P384, &recipient, recipient_id,
      "alice", "role:admin", 7, 1000, 0);
  ASSERT_NE(nullptr, env);
  uint8_t buf[CRABS_KEY_ENVELOPE_MAX_SIZE];
  size_t wire = crypto_key_envelope_serialize_v4(env, buf, sizeof(buf));
  ASSERT_GT(wire, 0U);
  ASSERT_EQ(nullptr, crypto_key_envelope_deserialize_v4(buf, wire - 1));
  ASSERT_EQ(nullptr, crypto_key_envelope_deserialize_v4(buf, 0));
  ASSERT_NE(nullptr, crypto_key_envelope_deserialize_v4(buf, wire));
  crypto_key_envelope_destroy(env);
  crypto_abe_master_key_destroy(mk);
}
```

Test-local fixtures (top of `test/test_key_envelope_v4.cpp`, after the includes — copy the master-key setup lines from `test/crypto.cpp`'s envelope tests and wrap them):

```cpp
static abe_master_key_t* make_authority(void) {
  /* verbatim: whatever the existing envelope tests in test/crypto.cpp do to
     obtain an abe_master_key_t* (oabe init + crypto_abe_setup). If
     test/crypto.cpp has no such helper inline, add one here calling
     crypto_abe_setup(). */
  return crypto_abe_setup();
}

static const uint8_t* fixture_node_secp256k1_sk(void) {
  /* a fixed all-probe-free private key for legacy v3 tests — reuse the same
     constant test/crypto.cpp uses for envelope signing. */
  static const uint8_t sk[32] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
                                 17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32};
  return sk;
}
```

The fixture: read `test/crypto.cpp` and copy its master-key creation helper into this test file (tests share no helper library for ABE setup; `test_helpers.c` exists — extend it if a suitable helper belongs there instead).

- [x] **Step 3: Implement in `src/Crypto/crypto.c`**

Key implementation rules (full code follows the v3 shapes already in the file):
1. `_envelope_v4_sign_data_alloc(env, &sign_len)`: canonical bytes = user_id(64) + state_version(8le) + attributes_hash(32) + issued_at(8le) + expires_at(8le) + enc_alg(1) + recipient_key_id(32) + kem_ct_len(4le) + kem_ct + sk_abe_len(4le) + sk_abe. (Signature and scheme byte excluded — scheme id rides the wire, not the canonical form.)
2. `crypto_key_envelope_create_ex`: build attributes hash from `attribute_string` (reuse the v3 block), keygen + serialize sk (≤4096), then per `enc_alg`:
   - `CRABS_ENVELOPE_ALG_ECIES_P384`: `crypto_ecies_p384_encrypt(recipient->classical_pub, plain_sk, sk_len, env->sk_abe, &cap)` with `cap = CRABS_ECIES_P384_OVERHEAD + sk_len`.
   - `CRABS_ENVELOPE_ALG_HYBRID_MLKEM`: require `recipient->kem_pub` else return NULL; `crypto_mlkem768_encapsulate(kem_pub, kem_ct, ss)`; `ecdh = crypto_p384_ecdh(eph_sk, classical_pub, ecdh_ss)`; fold: `ks = HKDF(ecdh_ss(48) ‖ kem_ss(32), info = "CRABS-ENVELOPE-HYBRID-V1")`; then AES-GCM seal sk_abe blob with layout eph_pub(49) + iv(12) + ct + tag(16). Cleanse both secrets after.
   - `CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3` on the `create_ex` path: return NULL — legacy mode uses the frozen v3 entry point (no new-format secp256k1 envelope; keeps the mode count finite... **unless** the executor finds test demand; the default config maps it to the v3 path).
3. `crypto_key_envelope_serialize_v4`: exact layout from Task 6 Step 3 (little-endian packers `_pack_u32_le`/`_pack_u64_le` exist in crypto.c).
4. `crypto_key_envelope_deserialize_v4`: strict parse — every length checked before reads; refuse non-0x04; refuse `kem_ct_len` not in {0, CRABS_MLKEM768_CT_SIZE}; `sig_len` must consume the buffer exactly (`pos + sig_len == len`); set `enc_alg`, `signature_scheme`, sizes; canonical-fit only (no trailing slack).
5. `crypto_key_envelope_decrypt_sk_ex`: dispatch on `enc_alg` (v3 envs keep flowing through the legacy field layout via `env->enc_alg == 0x00` + sk_abe blob prefix detection identical to the legacy decrypt path); P-384 mode delegates to `crypto_ecies_p384_decrypt`; hybrid mode: parse eph_pub/iv/ct/tag, `crypto_p384_ecdh`, `crypto_mlkem768_decapsulate(sk, env->kem_ct, kem_ss)` (decapsulate failure → `CRABS_ERR_UNAUTHORIZED`, never distinguishable from tag failure), fold with HKDF, AES-GCM decrypt into the caller buffer only after tag check.
6. `crypto_key_envelope_verify_ex`: expiry check, then dispatch on `signature_scheme` → `crypto_ecdsa_verify` (33 B pk, 64 B sig), `crypto_p384_verify` (49 B pk, 96 B sig), or `crypto_mldsa65_verify` (1952 B pk, 3309 B sig).

- [x] **Step 4: Build + run the v4 + legacy envelope tests**

Run: `cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R Envelope`
Expected: new v4 tests PASS; every pre-existing envelope test still PASS.

- [x] **Step 5: Commit**

```bash
git add src/Crypto/crypto.h src/Crypto/crypto.c test/test_key_envelope_v4.cpp
git commit -m "feat(crypto): unified 0x04 key envelope (P-384 ECIES + hybrid ML-KEM modes, config-driven)"
```

---

### Task 9: Dual-split content container (`crypto_content_seal` / `crypto_content_open`)

**Files:**
- Create: `src/Crypto/content_container.h`, `src/Crypto/content_container.c`
- Create: `test/test_content_container.cpp`; add to `test/CMakeLists.txt`

- [x] **Step 1: Failing tests**

```cpp
#include <gtest/gtest.h>
#include <string.h>
#include "Crypto/content_container.h"
#include "Crypto/crypto.h"
#include "Crypto/pqc.h"
/* authority fixture: same as test_key_envelope_v4.cpp (ABE setup + a user key) */

TEST(ContentContainer, SealOpenRoundTripWithQualifyingKey) {
  abe_master_key_t* mk = make_authority();
  uint8_t seal_pk[CRABS_MLKEM768_PK_SIZE], seal_sk[CRABS_MLKEM768_SK_SIZE];
  ASSERT_EQ(CRABS_SUCCESS, crypto_mlkem768_keypair(seal_pk, seal_sk));
  abe_user_key_t* reader = crypto_abe_keygen(mk, "role_admin");   /* pipe-form attrs */
  ASSERT_NE(nullptr, reader);
  const uint8_t payload[] = "dual-split protected document";
  uint8_t container[4096];
  size_t container_len = sizeof(container);
  ASSERT_EQ(CRABS_SUCCESS, crypto_content_seal(
      mk, "role_admin", seal_pk, payload, sizeof(payload) - 1,
      container, &container_len));
  uint8_t opened[1024];
  size_t opened_len = 0;
  ASSERT_EQ(CRABS_SUCCESS, crypto_content_open(
      reader, seal_sk, container, container_len,
      opened, sizeof(opened), &opened_len));
  ASSERT_EQ(sizeof(payload) - 1, opened_len);
  ASSERT_EQ(0, memcmp(opened, payload, opened_len));
  crypto_abe_user_key_destroy(reader);
  crypto_abe_master_key_destroy(mk);
}

TEST(ContentContainer, NonQualifyingKeyFails) {
  /* reader with attrs "role_user" against policy "role_admin" =>
     crypto_content_open != CRABS_SUCCESS (ABE decrypt refuses) */
}

TEST(ContentContainer, MissingKemSecretFails) {
  /* crypto_content_open(reader, NULL, ...) => != CRABS_SUCCESS; never a
     partial disclosure (payload only released on AEAD tag success) */
}

TEST(ContentContainer, TamperedContainerFails) {
  /* flip a byte in the payload region => CRABS_ERR_UNAUTHORIZED */
}
```

- [x] **Step 2: Header** — `src/Crypto/content_container.h`:

```c
//
// Dual-split content container (spec §seam-2): the content key is a joint
// function of an ABE-wrapped half (policy layer: WHO) and an ML-KEM-wrapped
// half (PQ confidentiality backstop). Both layers must cooperate; breaking
// either alone (including future Shor on the pairing layer) reveals nothing.
//

#ifndef CRABS_CONTENT_CONTAINER_H
#define CRABS_CONTENT_CONTAINER_H

#include <stdint.h>
#include "../CRABS/crabs.h"
#include "crypto.h"
#include "pqc.h"

// Wire layout (all little-endian):
// magic(4)='C' 'C' 'S' '1' | version(1) | policy_len(2) | policy |
// abe_part_len(4) | abe_part | kem_ct(1088) | half_len(4) |
// sealed_half(iv12 + ct32 + tag16 = 60) | payload_len(4) |
// sealed_payload(iv12 + ct(n) + tag16)
#define CRABS_CONTENT_FORMAT_VERSION 0x01
#define CRABS_CONTENT_HALF_SEALED_SIZE (12 + 32 + 16)

crabs_error_e crypto_content_seal(const abe_master_key_t* mk,
                                  const char* policy,          /* ABE boolean expression */
                                  const uint8_t seal_pub[CRABS_MLKEM768_PK_SIZE],
                                  const uint8_t* plaintext, size_t plaintext_len,
                                  uint8_t* out, size_t* out_len);   /* in: capacity */

crabs_error_e crypto_content_open(const abe_user_key_t* reader_key,
                                  const uint8_t seal_sk[CRABS_MLKEM768_SK_SIZE], /* NULL => fail */
                                  const uint8_t* container, size_t container_len,
                                  uint8_t* out, size_t out_cap, size_t* out_len);

#endif // CRABS_CONTENT_CONTAINER_H
```

- [x] **Step 3: Implement `src/Crypto/content_container.c`**

Little-endian pack/unpack helpers: `crypto.c` has `_pack_u32_le`/`_pack_u64_le` as statics. Promote them into the shared internal header `src/Crypto/aes_gcm_internal.h` (rename it `src/Crypto/crypto_internal.h` in this task and move the two GCM prototypes plus the four LE helpers there; `crypto.c`, `pqc.c`, and `content_container.c` all include it). Do NOT leave static duplicates in two files.

```c
#include "content_container.h"
#include "crypto_internal.h"
#include "../Util/allocator.h"
#include <openssl/evp.h>
#include <string.h>
#include <limits.h>
#include <stdlib.h>

static const char _CONTENT_MAGIC[4] = {'C','C','S','1'};
static const char _INFO_ABE_HALF[] = "CRABS-CONTENT-ABE-HALF-V1";
static const char _INFO_PQ_HALF[]  = "CRABS-CONTENT-PQ-HALF-V1";
static const char _INFO_CEK[]      = "CRABS-CONTENT-CEK-V1";

// HKDF-info-split: each half is an independent KDF output of the SAME CEK
// material, so the two ciphertext halves authenticate and fail independently.
static crabs_error_e _split_cek(const uint8_t cek[32], uint8_t abe_half[32],
                                uint8_t pq_half[32]) {
  crabs_error_e rc = crypto_hkdf_sha256(cek, 32, NULL, 0,
                                        (const uint8_t*)_INFO_ABE_HALF,
                                        sizeof(_INFO_ABE_HALF) - 1, abe_half, 32);
  if (rc != CRABS_SUCCESS) return rc;
  rc = crypto_hkdf_sha256(cek, 32, NULL, 0, (const uint8_t*)_INFO_PQ_HALF,
                          sizeof(_INFO_PQ_HALF) - 1, pq_half, 32);
  if (rc != CRABS_SUCCESS) OPENSSL_cleanse(abe_half, 32);
  return rc;
}

static crabs_error_e _content_cek_from_halves(const uint8_t abe_half[32],
                                              const uint8_t pq_half[32],
                                              uint8_t cek[32]) {
  uint8_t joint[64];
  memcpy(joint, abe_half, 32);
  memcpy(joint + 32, pq_half, 32);
  crabs_error_e rc = crypto_hkdf_sha256(joint, sizeof(joint), NULL, 0,
                                        (const uint8_t*)_INFO_CEK,
                                        sizeof(_INFO_CEK) - 1, cek, 32);
  OPENSSL_cleanse(joint, sizeof(joint));
  return rc;
}

// Wire layout reminder for seal (parsed with the same offsets in open):
// magic(4)+ver(1)+policy_len(2)+policy+abe_len(4)+abe+kem_ct(1088)+
// half_len(4)+sealed_half(60)+payload_len(4)+sealed_payload(iv12+ct+tag16).

crabs_error_e crypto_content_seal(const abe_master_key_t* mk,
                                  const char* policy,
                                  const uint8_t seal_pub[CRABS_MLKEM768_PK_SIZE],
                                  const uint8_t* plaintext, size_t plaintext_len,
                                  uint8_t* out, size_t* out_len) {
  if (!mk || !policy || !seal_pub || (!plaintext && plaintext_len != 0) ||
      !out || !out_len || plaintext_len > (size_t)INT_MAX)
    return CRABS_ERR_INVALID_PARAM;

  uint8_t cek[32];
  crabs_error_e rc = crypto_random_bytes(cek, 32);
  if (rc != CRABS_SUCCESS) return rc;
  uint8_t abe_half[32], pq_half[32];
  rc = _split_cek(cek, abe_half, pq_half);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(cek, 32);
    return rc;
  }

  abe_ciphertext_t* abe_ct = crypto_abe_encrypt(mk, abe_half, 32, policy);
  OPENSSL_cleanse(abe_half, 32);
  if (!abe_ct) {
    OPENSSL_cleanse(cek, 32); OPENSSL_cleanse(pq_half, 32);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }

  size_t abe_data_len = 0;
  const uint8_t* abe_data =
      crypto_abe_ciphertext_get_data(abe_ct, &abe_data_len);
  const char* abe_policy = crypto_abe_ciphertext_get_policy(abe_ct);
  if (!abe_data || abe_data_len == 0 || abe_data_len > (size_t)INT_MAX ||
      !abe_policy || strlen(abe_policy) > 65535) {
    crypto_abe_ciphertext_destroy(abe_ct);
    OPENSSL_cleanse(cek, 32); OPENSSL_cleanse(pq_half, 32);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  size_t policy_len = strlen(abe_policy);

  uint8_t kem_ct[CRABS_MLKEM768_CT_SIZE];
  uint8_t kem_ss[CRABS_MLKEM768_SS_SIZE];
  rc = crypto_mlkem768_encapsulate(seal_pub, kem_ct, kem_ss);
  if (rc != CRABS_SUCCESS) {
    crypto_abe_ciphertext_destroy(abe_ct);
    OPENSSL_cleanse(cek, 32); OPENSSL_cleanse(pq_half, 32);
    return rc;
  }
  // Seal the PQ half: iv(12) + AES-GCM(kem_ss, pq_half) + tag(16).
  uint8_t sealed_half[CRABS_CONTENT_HALF_SEALED_SIZE];
  uint8_t* half_iv = sealed_half;
  uint8_t* half_tag = sealed_half + 12 + 32;
  rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  uint8_t half_ct[32];
  if (crypto_random_bytes(half_iv, 12) == CRABS_SUCCESS &&
      aes256_gcm_encrypt(kem_ss, half_iv, pq_half, 32, half_ct, half_tag) == 0) {
    memcpy(sealed_half + 12, half_ct, 32);
    rc = CRABS_SUCCESS;
  }
  OPENSSL_cleanse(kem_ss, CRABS_MLKEM768_SS_SIZE);
  OPENSSL_cleanse(pq_half, 32);
  if (rc != CRABS_SUCCESS) {
    crypto_abe_ciphertext_destroy(abe_ct);
    OPENSSL_cleanse(cek, 32);
    OPENSSL_cleanse(sealed_half, CRABS_CONTENT_HALF_SEALED_SIZE);
    return rc;
  }

  // Seal the payload with the joint key: iv(12) + AES-GCM(cek, plain) + tag(16).
  size_t sealed_payload_len = 12 + plaintext_len + 16;
  size_t total = 4 + 1 + 2 + policy_len + 4 + abe_data_len +
                 CRABS_MLKEM768_CT_SIZE + 4 + CRABS_CONTENT_HALF_SEALED_SIZE +
                 4 + sealed_payload_len;
  if (*out_len < total) {
    crypto_abe_ciphertext_destroy(abe_ct);
    OPENSSL_cleanse(cek, 32);
    OPENSSL_cleanse(sealed_half, CRABS_CONTENT_HALF_SEALED_SIZE);
    return CRABS_ERR_INVALID_PARAM;
  }

  size_t pos = 0;
  memcpy(out + pos, _CONTENT_MAGIC, 4); pos += 4;
  out[pos++] = CRABS_CONTENT_FORMAT_VERSION;
  _pack_u16_le(out + pos, (uint16_t)policy_len); pos += 2;
  memcpy(out + pos, abe_policy, policy_len); pos += policy_len;
  _pack_u32_le(out + pos, (uint32_t)abe_data_len); pos += 4;
  memcpy(out + pos, abe_data, abe_data_len); pos += abe_data_len;
  memcpy(out + pos, kem_ct, CRABS_MLKEM768_CT_SIZE); pos += CRABS_MLKEM768_CT_SIZE;
  _pack_u32_le(out + pos, CRABS_CONTENT_HALF_SEALED_SIZE); pos += 4;
  memcpy(out + pos, sealed_half, CRABS_CONTENT_HALF_SEALED_SIZE);
  pos += CRABS_CONTENT_HALF_SEALED_SIZE;
  _pack_u32_le(out + pos, (uint32_t)sealed_payload_len); pos += 4;
  payload_iv = out + pos;
  pos += sealed_payload_len;
  (void)pos;

  // Payload encryption writes iv into its final slot directly.
  uint8_t* payload_ct = payload_iv + 12;
  uint8_t* payload_tag = payload_ct + plaintext_len;
  uint8_t iv_scratch[12];
  rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (crypto_random_bytes(iv_scratch, 12) == CRABS_SUCCESS &&
      aes256_gcm_encrypt(cek, iv_scratch, plaintext, plaintext_len,
                         payload_ct, payload_tag) == 0) {
    memcpy(payload_iv, iv_scratch, 12);
    rc = CRABS_SUCCESS;
  }
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(out, total);
    *out_len = 0;
  } else {
    *out_len = total;
  }
  OPENSSL_cleanse(cek, 32);
  OPENSSL_cleanse(iv_scratch, 12);
  OPENSSL_cleanse(sealed_half, CRABS_CONTENT_HALF_SEALED_SIZE);
  crypto_abe_ciphertext_destroy(abe_ct);
  return rc;
}

crabs_error_e crypto_content_open(const abe_user_key_t* reader_key,
                                  const uint8_t seal_sk[CRABS_MLKEM768_SK_SIZE],
                                  const uint8_t* container, size_t container_len,
                                  uint8_t* out, size_t out_cap, size_t* out_len) {
  if (!reader_key || !container || !out || !out_len)
    return CRABS_ERR_INVALID_PARAM;
  if (container_len < 4 || memcmp(container, _CONTENT_MAGIC, 4) != 0)
    return CRABS_ERR_SERIALIZATION_ERROR;
  size_t pos = 4;
  if (container[pos] != CRABS_CONTENT_FORMAT_VERSION)
    return CRABS_ERR_SERIALIZATION_ERROR;
  pos += 1;
  uint16_t policy_len = _unpack_u16_le(container + pos); pos += 2;
  if (policy_len == 0 || policy_len >= CRABS_MAX_POLICY_EXPR ||
      pos + policy_len > container_len)
    return CRABS_ERR_SERIALIZATION_ERROR;
  char policy[CRABS_MAX_POLICY_EXPR];
  memcpy(policy, container + pos, policy_len);
  policy[policy_len] = '\0';
  pos += policy_len;
  uint32_t abe_len = _unpack_u32_le(container + pos); pos += 4;
  if (abe_len == 0 || pos + abe_len > container_len)
    return CRABS_ERR_SERIALIZATION_ERROR;
  const uint8_t* abe_part = container + pos; pos += abe_len;
  if (pos + CRABS_MLKEM768_CT_SIZE > container_len)
    return CRABS_ERR_SERIALIZATION_ERROR;
  const uint8_t* kem_ct = container + pos; pos += CRABS_MLKEM768_CT_SIZE;
  uint32_t half_len = _unpack_u32_le(container + pos); pos += 4;
  if (half_len != CRABS_CONTENT_HALF_SEALED_SIZE ||
      pos + half_len > container_len)
    return CRABS_ERR_SERIALIZATION_ERROR;
  const uint8_t* sealed_half = container + pos; pos += half_len;
  uint32_t payload_len = _unpack_u32_le(container + pos); pos += 4;
  // Canonical form: the container must end exactly at the payload's end.
  if (payload_len < 12 + 16 || pos + payload_len != container_len)
    return CRABS_ERR_SERIALIZATION_ERROR;
  const uint8_t* sealed_payload = container + pos;
  const uint8_t* payload_iv = sealed_payload;
  size_t payload_ct_len = payload_len - 12 - 16;
  const uint8_t* payload_ct = sealed_payload + 12;
  const uint8_t* payload_tag = payload_ct + payload_ct_len;
  if (payload_ct_len > out_cap) return CRABS_ERR_INVALID_PARAM;

  // Half 1: ABE layer (the 'who'). Any ABE failure is UNAUTHORIZED.
  abe_ciphertext_t* abe_ct = crypto_abe_ciphertext_load(policy, abe_part, abe_len);
  if (!abe_ct) return CRABS_ERR_UNAUTHORIZED;
  uint8_t* abe_half_raw = NULL;
  size_t abe_half_len = 0;
  crabs_error_e rc = crypto_abe_decrypt(reader_key, abe_ct, &abe_half_raw,
                                        &abe_half_len);
  crypto_abe_ciphertext_destroy(abe_ct);
  if (rc != CRABS_SUCCESS || abe_half_len != 32) {
    free(abe_half_raw);
    return CRABS_ERR_UNAUTHORIZED;
  }
  uint8_t abe_half[32];
  memcpy(abe_half, abe_half_raw, 32);
  free(abe_half_raw);

  // Half 2: PQ layer (the backstop). NULL seal_sk or decapsulation failure is
  // UNAUTHORIZED — indistinguishable from a tag failure by design.
  if (!seal_sk) {
    OPENSSL_cleanse(abe_half, 32);
    return CRABS_ERR_UNAUTHORIZED;
  }
  uint8_t kem_ss[CRABS_MLKEM768_SS_SIZE];
  rc = crypto_mlkem768_decapsulate(seal_sk, kem_ct, kem_ss);
  if (rc != CRABS_SUCCESS) {   // decapsulate cleanses ss on failure
    OPENSSL_cleanse(abe_half, 32);
    return CRABS_ERR_UNAUTHORIZED;
  }
  uint8_t pq_half[32];
  rc = aes256_gcm_decrypt(kem_ss, sealed_half, sealed_half + 12, 32,
                          sealed_half + 12 + 32, pq_half) == 0
       ? CRABS_SUCCESS : CRABS_ERR_UNAUTHORIZED;
  OPENSSL_cleanse(kem_ss, CRABS_MLKEM768_SS_SIZE);
  if (rc != CRABS_SUCCESS) {
    OPENSSL_cleanse(abe_half, 32);
    return CRABS_ERR_UNAUTHORIZED;
  }

  // Joint content key; released only into the payload decrypt.
  uint8_t cek[32];
  rc = _content_cek_from_halves(abe_half, pq_half, cek);
  OPENSSL_cleanse(abe_half, 32);
  OPENSSL_cleanse(pq_half, 32);
  if (rc != CRABS_SUCCESS) return rc;

  // Payload: released only after the tag verifies.
  uint8_t* scratch = get_clear_memory(payload_ct_len);
  if (!scratch) {
    OPENSSL_cleanse(cek, 32);
    return CRABS_ERR_OOM;
  }
  if (aes256_gcm_decrypt(cek, payload_iv, payload_ct, payload_ct_len,
                         payload_tag, scratch) != 0) {
    // scratch is cleansed + freed inside aes256_gcm_decrypt; cleanse cek here.
    OPENSSL_cleanse(cek, 32);
    OPENSSL_cleanse(scratch, payload_ct_len);
    free(scratch);
    return CRABS_ERR_UNAUTHORIZED;
  }
  memcpy(out, scratch, payload_ct_len);
  OPENSSL_cleanse(scratch, payload_ct_len);
  free(scratch);
  OPENSSL_cleanse(cek, 32);
  *out_len = payload_ct_len;
  return CRABS_SUCCESS;
}
```

Note: `aes256_gcm_decrypt` takes `(key, iv, ct, ct_len, tag, pt)` — pass `sealed_half` as the iv pointer. `_pack_u16_le`/`_unpack_u16_le` are promoted into `crypto_internal.h` in the same way as the u32/u64 helpers (write them alongside — simple two-byte LE pack and unpack). The ABE plaintext released by `crypto_abe_decrypt` is caller-freed (`free`) per the established contract in crypto.h:148.

- [x] **Step 4: Build + tests** — `ctest -R ContentContainer` PASS.

- [x] **Step 5: Commit**

```bash
git add src/Crypto/content_container.h src/Crypto/content_container.c test/test_content_container.cpp test/CMakeLists.txt src/Crypto/crypto_config.c
git commit -m "feat(crypto): dual-split PQ content container (ABE policy + ML-KEM backstop)"
```

---

### Task 10: Config routing in the container + envelope (accept-mask enforcement)

**Files:**
- Modify: `src/Crypto/content_container.h/.c` (take `const crypto_config_t*` on seal + open)
- Modify: `src/Crypto/crypto.c` (`crypto_key_envelope_create_ex` takes `const crypto_config_t*` and refuses non-`config->envelope_write` algs; `decrypt/verify` check accept masks)
- Modify tests from Tasks 8-9 to pass a config + add refusal cases:

```cpp
TEST(ContentContainer, ConfigRefusesDualSplitWhenClassicPinned) {
  crypto_config_t config = crypto_config_classic_only();
  /* crypto_content_seal(cfg, ...) with config.content_write == ABE_ONLY =>
     CRABS_ERR_ALG_DISABLED */
}
TEST(EnvelopeV4, ConfigWriteEnforcement) {
  crypto_config_t config = crypto_config_default();
  config.envelope_write = CRABS_ENVELOPE_ALG_ECIES_P384;
  /* crypto_key_envelope_create_ex(..., CRABS_ENVELOPE_ALG_HYBRID_MLKEM, config ...)
     => NULL (write alg is config-pinned; callers opt in by config, not by
     scattered raw-enum calls) */
}
```

New error code: add `CRABS_ERR_ALG_DISABLED = 0x5005` to `crabs.h` (algorithm disabled by config; grouped with the internal/programming errors).

- [x] **Step 1: Write the two failing tests above.**
- [x] **Step 2: Verify they fail** (currently no config params).
- [x] **Step 3: Thread `crypto_config_t` through the write and read paths.** Exact signature changes:

```c
/* content_container.h */
crabs_error_e crypto_content_seal(const crypto_config_t* config,
                                  const abe_master_key_t* mk, const char* policy,
                                  const uint8_t seal_pub[CRABS_MLKEM768_PK_SIZE],
                                  const uint8_t* plaintext, size_t plaintext_len,
                                  uint8_t* out, size_t* out_len);
crabs_error_e crypto_content_open(const crypto_config_t* config,
                                  const abe_user_key_t* reader_key,
                                  const uint8_t seal_sk[CRABS_MLKEM768_SK_SIZE],
                                  const uint8_t* container, size_t container_len,
                                  uint8_t* out, size_t out_cap, size_t* out_len);

/* crypto.h */
key_envelope_t* crypto_key_envelope_create_ex(
    const crypto_config_t* config,          /* replaces the bare enc_alg+scheme params:
                                               alg = config->envelope_write,
                                               scheme = config->sig_write_scheme;
                                               signing_sk + recipient stay explicit */
    const abe_master_key_t* mk,
    const uint8_t* signing_sk, uint32_t signing_sk_len,
    const crypto_recipient_pub_t* recipient,
    const uint8_t recipient_key_id[CRABS_ENVELOPE_RECIPIENT_ID_SIZE],
    const char* user_id, const char* attribute_string,
    uint32_t state_version, uint64_t issued_at, uint64_t expires_at);
crabs_error_e crypto_key_envelope_decrypt_sk_ex(
    const crypto_config_t* config,
    const key_envelope_t* env,
    const uint8_t* classical_sk, uint32_t classical_sk_len,
    const uint8_t* kem_sk, uint32_t kem_sk_len,
    uint8_t* out, size_t out_cap, size_t* out_len);
bool crypto_key_envelope_verify_ex(
    const crypto_config_t* config,
    const uint8_t* node_public_key, uint32_t node_public_key_len,
    signature_scheme_e expected_scheme,
    const key_envelope_t* envelope, uint64_t now_ms);
```

Enforcement points (implement exactly):
1. `crypto_content_seal`: `if (config->content_write != CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED) return CRABS_ERR_ALG_DISABLED;`
2. `crypto_key_envelope_create_ex`: read `alg = config->envelope_write`; refuse `CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V3` (legacy path only) → NULL; refuse a scheme the registry can't serve → NULL.
3. `crypto_key_envelope_decrypt_sk_ex`: `crypto_config_envelope_accepts(config, env->format_version, env->enc_alg)` false → `CRABS_ERR_ALG_DISABLED`.
4. `crypto_key_envelope_verify_ex`: `crypto_config_sig_accepts(config, expected_scheme)` false → return false.
5. `crypto_content_open`: `crypto_config_content_accepts(config, CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED)` false → `CRABS_ERR_ALG_DISABLED` (containers are dual-split; v1 container always maps to bit 1).
- [x] **Step 4: Full suite green:** `ctest --test-dir build --output-on-failure` → PASS.
- [x] **Step 5: Commit**

```bash
git add -A src test
git commit -m "feat(crypto): config write/accept enforcement across envelope + content paths"
```

---

### Task 11: Wasm build bump (OpenSSL 3.5.0 staging) + full artifact rebuild + suites

**Files:**
- Modify: `build_wasm.sh:20` (staging default), `bindings/wasm/README.md` (§"Rebuilding from source" version refs)

**No new exports this plan (bindings parity is Plan 3)** — but the pipeline must build and every existing binding test must stay green on the fresh artifacts (CLAUDE.md freshness rule).

- [ ] **Step 1: Staging**

```bash
if [ ! -d /tmp/openssl-3.5.0 ]; then
  curl -fL -o /tmp/openssl-3.5.2.tar.gz \
    https://github.com/openssl/openssl/releases/download/openssl-3.5.2/openssl-3.5.2.tar.gz
  tar -xzf /tmp/openssl-3.5.2.tar.gz
  # keep the directory name as /tmp/openssl-3.5.0 (the script default), OR
  # update build_wasm.sh's OPENSSL_SRC default instead — do the latter:
fi
```
Extract so the tree lands at `/tmp/openssl-3.5.0` (rename after extraction if the tarball version differs and change `build_wasm.sh:20` accordingly), then do the emcc build exactly as `bindings/wasm/README.md` §"Rebuilding from source" documents for 3.4.0 (no-asm Configure, targets from that README — read it first and mirror every flag). Re-stage `/tmp/wasm-openssl-headers` from the 3.5 tree (`cp -r /tmp/openssl-3.5.0/include/openssl /tmp/wasm-openssl-headers`).

- [ ] **Step 2: Update `build_wasm.sh`** — change `OPENSSL_SRC="${OPENSSL_SRC:-/tmp/openssl-3.4.0}"` to the 3.5 path; leave `export JSON` untouched. Update `bindings/wasm/README.md` version references 3.4.0 → 3.5.0.

- [ ] **Step 3: Rebuild the whole wasm pipeline (CLAUDE.md order)**

```bash
source /home/victor/emsdk/emsdk_env.sh
cd deps/openabe-c && ./build_wasm.sh && cd -            # pinned RELIC + OpenABE archives
OPENABE_DIR="$PWD/deps/openabe-c" ./build_wasm.sh       # CRABS artifacts; auto-copies bindings/wasm
```
(CAUTION: an interrupted fork build leaves half-wiped archives — rerun it cleanly.)
Copy the extra artifact copies:
`cp build-wasm/crabs*.js build-wasm/crabs*.wasm examples/video_platform_p2p/public/` and `cookbook/site/dist/assets/wasm/` (match the exact filenames already present in those dirs — `ls` first).

- [ ] **Step 4: Rerun binding suites on the fresh binaries**

```bash
npm --prefix bindings/wasm test
npm --prefix bindings/node test
```
Expected: all PASS. If a wasm test reveals a size/heap regression (the artifact grows but stays within INITIAL_MEMORY), record the new artifact sizes in the plan's final report (`ls -la build-wasm/`).

- [ ] **Step 5: Commit**

```bash
git add build_wasm.sh bindings/wasm/README.md bindings/wasm bindings/node examples/video_platform_p2p/public cookbook/site/dist/assets/wasm
git commit -m "build(wasm): OpenSSL 3.5 staging bump; rebuilt artifacts with PQ-capable backend"
```

---

### Task 12: Full-suite verification + plan report

- [ ] **Step 1: Full native suite** — `ctest --test-dir build --output-on-failure` → all PASS.
- [ ] **Step 2: Binding suites** — both from Task 11 → PASS.
- [ ] **Step 3: De-wonk** — invoke the de-wonk skill (CLAUDE.md requires it before declaring done): audit the new files for stubs, disabled code, dead helpers (the Task 2 note about `_fill_random` is one), placeholder comments.
- [ ] **Step 4: Report** — artifacts sizes, new test count, any deviations from the spec.

---

## Execution notes (Tasks 8/9/10 — actual signatures as landed)

- `crypto_key_envelope_create_ex(config, mk, signing_sk, signing_sk_len, recipient, recipient_key_id, user_id, attribute_string, state_version(uint64), issued_at, expires_at)`: alg/scheme read FROM the config; legacy v3 write alg refused → NULL; unregistered sig scheme refused → NULL (plan text had `state_version` as uint32_t; landed as uint64_t).
- `crypto_key_envelope_decrypt_sk_ex(config, env, classical_sk, classical_sk_len, kem_sk, kem_sk_len, out, out_cap, out_len)`: accept-mask gate is the first substantive check → CRABS_ERR_ALG_DISABLED.
- `crypto_key_envelope_verify_ex(config, node_public_key, node_public_key_len, expected_scheme, envelope, now_ms)`: sig-accept gate before dispatch, returns false.
- `crypto_content_seal(config, mk, policy, seal_pub, plaintext, plaintext_len, out, out_len)` / `crypto_content_open(config, reader_key, seal_sk, container, container_len, out, out_cap, out_len)`: seal refuses non-DUAL_SPLIT write configs, open gates on the DUAL_SPLIT accept bit — both return CRABS_ERR_ALG_DISABLED and both gates precede all other checks (the seal gate also precedes the `*out_len = 0` reset, so out_len is untouched on that refusal).
- Task 10's `ConfigWriteEnforcement` plan sketch (passing a caller-requested alg to create_ex) is not implementable as written since create_ex has no alg parameter; replaced by `EnvelopeV4.CreateExHonorsConfigWrite` + `EnvelopeV4.DecryptConfigDisabledBeforeCryptoWork` and `ContentContainer.ConfigRefusesDualSplitWhenClassicPinned` / `ContentContainer.ConfigRefusedOpenStillValidWithDefault`.
