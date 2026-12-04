# PQ Identity Migration (Phase 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire the Phase-1 PQ primitives into the protocol layer: scheme-aware signature dispatch, P-384 (optionally ML-DSA) node/user identity with versioned wire formats, len-prefixed operation signatures — with legacy 33-byte-key/64-byte-sig formats fully verifiable via the config accept masks.

**Architecture:** A new `src/Crypto/crypto_dispatch.c` provides scheme-generic sign/verify over the existing registry; the operation struct's fixed `signature[CRABS_SIG_SIZE]` becomes `signature` pointer + `signature_len` + `sig_scheme` (op wire v7, len-prefixed, v6 readers retained); node identity moves to variable-length keys with versioned (v20) snapshot encoding for lineage/user fixed-33 fields; user registration validates via scheme vtables. WASM/node binding exports keep byte-compat behavior (bindings parity is Plan 3) — wasm_helpers stays on legacy APIs.

**Tech Stack:** C11, gtest/ctest, existing OpenSSL 3.5.10 vendored backend; wasm rebuild per CLAUDE.md freshness rule at the end.

**Conventions:** all apply — docs/STYLE_GUIDE.md; no single-letter variables; `get_clear_memory()`; `OPENSSL_cleanse` secrets; NULL-tolerant destroy; conventional commits, no Co-Authored-By (CLAUDE.md).

**Ground rules for this plan (from the surface map + approved spec):**
- Pre-release wire breaks are accepted where they land, BUT every new format must READ the previous version (backward-verifiable, not write-compatible): versioned by `CRABS_SERIAL_VERSION` 19→20 and `CRABS_OP_FORMAT_VERSION` 6→7.
- Scheme ID source of truth = `src/Crypto/sig_scheme.h` registry (`ECDSA_SECP256K1` 0x01, `DILITHIUM_3` 0x09 = ML-DSA-65, `ECDSA_P384` 0x0E).
- WASM/node binding behavioral compat is REQUIRED to stay green (`npm --prefix bindings/wasm test`, `npm --prefix bindings/node test`): bindings keep using the legacy 33/64 paths internally where they exist.
- Config: `crypto_config_default().sig_write_scheme = ECDSA_P384` must become exercisable end-to-end by the protocol layer (that is this plan's exit criterion).

**Build/test commands (native):**
```bash
cmake -S . -B build && cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure            # full suite
ctest --test-dir build --output-on-failure -R "<pat>" # one slice
```

---

### Task 1: Scheme-generic signature dispatch (`src/Crypto/crypto_dispatch.[ch]`)

**Files:**
- Create: `src/Crypto/crypto_dispatch.h`, `src/Crypto/crypto_dispatch.c`
- Create: `test/test_crypto_dispatch.cpp`; add to `test/CMakeLists.txt`

The registry vtables exist (`crypto_sig_scheme_get`), but every protocol caller hand-rolls dispatch with fixed sizes. Centralize it once.

- [x] **Step 1: Failing tests** (`test/test_crypto_dispatch.cpp`, copy fixture patterns from `test/test_sig_mldsa.cpp`): *(As landed: TestCryptoDispatch — per-scheme keygen/sign/verify round trips, registry size queries, and the NULL-vtable/cap/size refusal matrix.)*

```cpp
#include <gtest/gtest.h>
#include <string.h>
#include "Crypto/crypto_dispatch.h"
#include "Crypto/pqc.h"

extern "C" {
#include "Crypto/crypto.h"
}

TEST(CryptoDispatch, SignVerifyRoundTripAllThreeSchemes) {
  for (signature_scheme_e scheme : {ECDSA_SECP256K1, ECDSA_P384, DILITHIUM_3}) {
    uint8_t pk[CRABS_MAX_PUBLIC_KEY], sk[CRABS_MAX_SECRET_KEY];
    uint32_t pk_len = 0, sk_len = 0;
    ASSERT_EQ(CRABS_SUCCESS,
              crypto_dispatch_keygen(scheme, pk, CRABS_MAX_PUBLIC_KEY, &pk_len,
                                     sk, CRABS_MAX_SECRET_KEY, &sk_len));
    const uint8_t message[] = "dispatch roundtrip";
    uint8_t sig[CRABS_MAX_SIG_SIZE];
    uint32_t sig_len = 0;
    ASSERT_EQ(CRABS_SUCCESS,
              crypto_dispatch_sign(scheme, sk, sk_len, message, sizeof(message) - 1,
                                   sig, sizeof(sig), &sig_len));
    ASSERT_GT(sig_len, 0U);
    ASSERT_LE(sig_len, (uint32_t)sizeof(sig));
    ASSERT_EQ(CRABS_SUCCESS,
              crypto_dispatch_verify(scheme, pk, pk_len, message, sizeof(message) - 1,
                                     sig, sig_len));
    // Tamper: message flip refuses; wrong scheme cross-verify refuses.
    ASSERT_NE(CRABS_SUCCESS,
              crypto_dispatch_verify(scheme, pk, pk_len, (const uint8_t*)"no", 2,
                                     sig, sig_len));
  }
}

TEST(CryptoDispatch, SchemeSizesMatchRegistry) {
  const signature_vtable_t* p384 = crypto_sig_scheme_get(ECDSA_P384);
  ASSERT_EQ(CRABS_P384_PK_SIZE,  (int)p384->generate_keypair_probe_len_pk);
  // (delete the fake line above — this test asserts via dispatch helpers:)
  uint32_t pk_len = crypto_dispatch_public_key_size(ECDSA_P384);
  ASSERT_EQ((uint32_t)CRABS_P384_PK_SIZE, pk_len);
  ASSERT_EQ((uint32_t)CRABS_MLDSA65_SIG_SIZE, crypto_dispatch_signature_size(DILITHIUM_3));
  ASSERT_EQ((uint32_t)CRABS_SIG_SIZE, crypto_dispatch_signature_size(ECDSA_SECP256K1));
  ASSERT_EQ(0U, crypto_dispatch_public_key_size(SCHEME_UNSPECIFIED));   // unknown -> 0
}

TEST(CryptoDispatch, SkLenValidation) {
  uint8_t sk[CRABS_MAX_SECRET_KEY];
  uint32_t sk_len = 0;
  uint8_t pk[CRABS_MAX_PUBLIC_KEY];
  uint32_t pk_len = 0;
  ASSERT_EQ(CRABS_ERR_INVALID_PARAM,
            crypto_dispatch_keygen(SCHEME_UNSPECIFIED, pk, sizeof(pk), &pk_len,
                                   sk, sizeof(sk), &sk_len));
}
```

(NB: the first `SchemeSizesMatchRegistry` assertion shown with `generate_keypair_probe_len_pk` is a plan typo to DELETE — implement the second block's form; helpers defined below.)

- [x] **Step 2: Header** (`src/Crypto/crypto_dispatch.h`): *(As landed: declares the dispatch surface over the `CRABS_MAX_SIG_SIZE 4096` / `CRABS_MAX_PUBLIC_KEY 2048` / `CRABS_MAX_SECRET_KEY 4096` ceilings.)*

```c
//
// Scheme-generic signature dispatch over the sig_scheme registry: the single
// place protocol code converts a scheme id into keygen/sign/verify. Callers
// carry variable-length key/sig buffers; exact per-scheme sizes come from
// crypto_dispatch_*_size() so fixed CRABS_SIG_SIZE buffers stop leaking.
//

#ifndef CRABS_CRYPTO_DISPATCH_H
#define CRABS_CRYPTO_DISPATCH_H

#include <stdint.h>
#include "../CRABS/crabs.h"
#include "sig_scheme.h"

// Generous ceilings for caller-side stack buffers (ML-DSA-65 is the max).
#define CRABS_MAX_SIG_SIZE      4096
#define CRABS_MAX_PUBLIC_KEY    2048
#define CRABS_MAX_SECRET_KEY    4096

// Returns 0 for unknown/refused schemes (NOT a crabs error; a size query).
uint32_t crypto_dispatch_signature_size(signature_scheme_e scheme);
uint32_t crypto_dispatch_public_key_size(signature_scheme_e scheme);
uint32_t crypto_dispatch_secret_key_size(signature_scheme_e scheme);

crabs_error_e crypto_dispatch_keygen(signature_scheme_e scheme,
                                     uint8_t* pk, uint32_t pk_cap, uint32_t* pk_len,
                                     uint8_t* sk, uint32_t sk_cap, uint32_t* sk_len);
crabs_error_e crypto_dispatch_sign(signature_scheme_e scheme,
                                   const uint8_t* sk, uint32_t sk_len,
                                   const uint8_t* message, size_t message_len,
                                   uint8_t* sig, uint32_t sig_cap, uint32_t* sig_len);
crabs_error_e crypto_dispatch_verify(signature_scheme_e scheme,
                                     const uint8_t* pk, uint32_t pk_len,
                                     const uint8_t* message, size_t message_len,
                                     const uint8_t* sig, uint32_t sig_len);

#endif // CRABS_CRYPTO_DISPATCH_H
```

- [x] **Step 3: Implement** (`src/Crypto/crypto_dispatch.c`): size queries return the registry `properties.*_size` (refuse NULL vtable → 0); keygen/sign/verify resolve the vtable, validate caps/sk_len/pk_len/sig_len against the sizes, then delegate to the vtable functions. `crypto_dispatch_keygen` writes `*pk_len/*sk_len`; `secp256k1` maps onto the EXISTING fixed-size primitives (`crypto_ecdsa_generate`-style via the registry's secp256k1 vtable — read `src/Crypto/sig_scheme.c` to see how the secp256k1 vtable already adapts; if its keygen writes 33/32 with `*len` out, it's directly reusable).

- [x] **Step 4:** build + `-R CryptoDispatch` green + full suite green.
- [x] **Step 5: Commit** `feat(crypto): scheme-generic signature dispatch over the registry` *(1452d41; CONFIGURE_DEPENDS follow-up 4dfbc4d.)*

---

### Task 2: Operation struct → variable-length, scheme-tagged signatures (op wire v7)

**Files:**
- Modify: `src/CRABS/data_model.h` (op struct), `src/StateMachine/state_machine.h:65` (`CRABS_OP_FORMAT_VERSION` 6→7), serialization read/write, `src/StateMachine/state_machine.c:881,3640` (signature_len pass), serialization.c co-sign cap
- Modify tests pinning op wire: `test/test_serialization.cpp`, `test/test_state_machine.cpp` (see surface map for test names; UPDATE those assertions mechanically to the new layout + ADD legacy-v6-read tests)

- [x] **Step 1: op struct change** — `operation_t.signature[CRABS_SIG_SIZE]` →
```c
  uint8_t*              signature;          // scheme-raw bytes (len-prefixed on wire v7)
  uint32_t              signature_len;
  uint8_t               sig_scheme;         // signature_scheme_e id (ECDSA_SECP256K1 for legacy ops)
```
(+ `co_signature_t` already has `signature_len` but a fixed cap — read `state_machine.h:38-43` and relax cap to CRABS_MAX_SIG_SIZE with a heap-or-fixed decision: if co_signature_t lives inline in ops, keep a fixed `signature[CRABS_MAX_SIG_SIZE]`? NO — ops are numerous: co-sigs also become pointer+len. Sweep every `->signature[` access in `src/StateMachine`, `src/Serialization`, `src/Lineage`.)
- [x] **Step 2: wire v7** — writer (`serialization.c:~3497`): replace the fixed 64-byte sig write with `sig_scheme(1) + sig_len(4le) + sig`; reader v7 parses len-prefixed; **v6 ops still parse** (read the old fixed-64 layout when the file's op-format byte is 6, mapping to ECDSA_SECP256K1). Reader must validate `sig_len <= CRABS_MAX_SIG_SIZE` and bounds before copy.
- [x] **Step 3:** fix `state_machine.c:881,3640` to pass `op->signature_len`; co-sign read cap at `serialization.c:3775-3783` becomes cap = CRABS_MAX_SIG_SIZE heap path.
- [x] **Step 4: tests**: update pinned wire layouts (surface map lists them); add `OperationWireV6StillParses` (craft or serialize-legacy fixture) + `OperationWireV7RoundTripWithMlDsa` (Ml-DSA-signed op → serialize → parse → verify via dispatch).
- [x] **Step 5:** full suite green (state_machine/serialization/lineage are the risk zone).
- [x] **Step 6: Commit** `feat(model): len-prefixed scheme-tagged op signatures (op wire v7, v6 readable)` *(65dd02c; fix passes 43a0ae0 (op sig coherence both directions) + a6dd864 (node binding signing sites). As landed: heap `uint8_t* signature` + `signature_len` + `signature_scheme_e sig_scheme` on `operation_t`, owned/freed by `operation_destroy`, stored via `operation_signature_set`; v7 wire = scheme(1)+len(4le)+bytes with bounds caps, v6 maps to ECDSA_SECP256K1; co-signatures also became pointer+len.)*

---

### Task 3: Node identity keys → variable-length + versioned snapshot (v20)

**Files:**
- Modify: `src/CRABS/data_model.h` (`state_t.node_private_key/node_public_key` → pointer+len+scheme via a small `node_identity_t`; `state_set_node_key_ex`), `src/CRABS/data_model.c`
- Modify: `src/Serialization/serialization.h` (`CRABS_SERIAL_VERSION` 19→20), `serialization.c` (lineage_parent_public_key, key_chain entries, retired keys at `serialization.c:2248/2283/2444` writes + `:2945/2998/3004/3270/3280` reads → scheme-prefixed var-length in v20; v19 read paths retained with secp256k1 mapping; `_append_state_signature` trailer → scheme(1)+len(4)+sig)
- Modify: `cli.c/cli.h` trailing-sig load/re-verify (`cli.c:380-405, 592-594`)
- Modify: tests `test/test_serialization.cpp` (TestSignedStateRoundTrip etc.), `test/test_lineage.cpp` (attestation/keychain pinned layout tests), `test/test_cli.cpp`

Key decisions (implement as follows):
- `node_identity_t { uint8_t* private_key; uint32_t private_key_len; uint8_t* public_key; uint32_t public_key_len; uint8_t sig_scheme; }` embedded in state_t with NULL-tolerant accessors; keep v19-era helpers working via a legacy shim (`state_set_node_key` keeps old signature, internally maps to secp256k1 32/33).
- All `[33]` lineage snapshots gain `scheme(1)+len(4le)+bytes` in v20; v19 read maps to secp256k1.
- `memcmp(...,33)` consistency gates (lineage.c:2344-2345 etc.) become scheme-aware compares via `crypto_dispatch_public_key_size`.
- CLI trailing signature: scheme-tagged trailer read/write, legacy 64-byte trailer still loads.

- [x] **Step 1: failing tests FIRST** *(As landed: no v19 fixture files existed in-repo, so `SnapshotV19FixtureStillLoads` crafts its v19 fixture by surgery from a v20 blob — strip the scheme tags, patch the version byte, recompute the checksum. Added `SignedStateV20RoundTripP384NodeKey`, `SignedStateV20RoundTripMlDsa65NodeKey` (max-size ceilings), `SnapshotV19FixtureStillLoads`, `StateSerialize.RetiredKeySchemeValidation`, `V20IdentityRegionTruncationSweep`, `TestLineage.KeyChainRotateP384SchemeTaggedConsistency`.)*
- [x] **Step 2-4: implement** *(As landed: `node_identity_t` heap identity in `state_t` with `state_node_public_key/private_key/sig_scheme` accessors + `state_node_key_is_scheme` validity helper + `state_node_identity_cleanse`; `state_set_node_key` kept as the secp256k1 shim over `state_set_node_key_ex`. v20 identity writes/reads are `scheme(1)+len(4le)+bytes`, validated through the new `crypto_dispatch_validate_public_key` (secp decode N-3, P-384 decode N-3 via new `crypto_p384_validate_public_key`, ML-DSA size-only, unknown → refuse); v19 read maps the fixed slots onto ECDSA_SECP256K1. Snapshot TRAILER: scheme(1)+len(4le)+sig — the sig bytes sit last, so the sig length is NOT a back-offset field: the view resolves the shape over the seeded registry candidates, and the verify API resolves by its expected scheme; added `crabs_deserialize_state_signed_ex` + `crabs_state_signed_trailer_view`, legacy `[33]` API verifies secp-only. Lineage: chains/retired entries are scheme-tagged inline (`CRABS_MAX_PUBLIC_KEY` slots — also unified the colliding `CRABS_MAX_PUBLIC_KEY` redefinition from attribute_machine.h) and `lineage_key_rotate_ex` mints scheme-tagged 'PKS' records when non-secp256k1 keys are involved (a secp↔secp rotation keeps the byte-identical legacy 'PKT' record); sk/pk pairing is proven scheme-generically with a sign-and-verify probe. CLI pending-signature flow carries scheme + heap sig via the trailer view. Fixed-wire surfaces (attestation, tombstone/dissolution, key envelope, genesis signature) stay secp256k1 and REFUSE non-secp256k1 identities fail-closed — their scheme-tagged wires are follow-up tasks; consequently a PQ node key can rotate (and snapshot) but cannot yet mint attestations/tombstones/envelopes. wasm: mechanics-only changes (accessor + trailer-view verify + identity copy on restore), JS-visible behavior unchanged. `bindings/node/src/crabs_node.cc` accessors pre-wired; artifact rebuilds are Task 6.)*
- [x] **Step 5: Commit** `feat(model): versioned scheme-tagged node identity (snapshot v20, v19 readable)`

---

### Task 4: user identity → scheme-aware registration + validation

**Files:**
- Modify: `src/Attribute/attribute_machine.h/.c` (`user_t` legacy `public_key[33]` + `attribute_machine_register_user` public_key[33] param → add `attribute_machine_register_user_ex(user_id, pk, pk_len, scheme, attrs...)` with vtable validation (`crypto_dispatch_*`); legacy wrapper preserved; `user_key_register` (attribute_machine.c:1130-1216) validation via `crypto_sig_scheme_get(scheme)->verify`-capable decode: implement `crypto_dispatch_validate_public_key(scheme, pk, pk_len)` in crypto_dispatch.c (P-384: decode via `crypto_p384_verify` path — add `crypto_p384_validate_public_key(pk)` to pqc.c if needed, mirroring `crypto_ecdsa_validate_public_key` N-3 discipline)
- Modify: `src/Serialization/serialization.c:2058/2514-2519` (user legacy pk wire → scheme-tagged var-length in v20, v19 read → secp256k1 mapping; load-time validation per scheme, not hard-coded secp256k1)
- Modify: tests: `test/test_attribute_machine.cpp`, `test/attr_machine_extended.cpp` registration suites + a `P384UserRoundTrip` snapshot test

- [x] **Step 1:** failing tests (P-384 user registration + snapshot round trip; legacy 33-byte user still registers and loads). *(As landed: `P384UserRegistersAndSignsModeA`, `P384UserSnapshotV20RoundTrip`, `RegisterUserExPerSchemeRefusals`, `P384UserV3EnvelopeRefused`, `MlDsaUserKeyringRoundTrip` in test_attribute_machine.cpp/test_serialization.cpp.)*
- [x] **Step 2-4:** implement; full suite. *(As landed: `attribute_machine_register_user_ex` validates through `crypto_dispatch_validate_public_key` (registry-exact size + native gate) and installs the identity as the user's bootstrap default keyring key under `CRABS_USER_BOOTSTRAP_KEY_ID` — the bootstrap-key-id convention: ids are unique within a keyring and ex-registration only runs on an empty keyring, while a later `user_key_register("bootstrap")` collides as a DUPLICATE refusal. The fixed `[33]` slot is filled only for ECDSA_SECP256K1; non-secp identities live in the keyring, so v3 ECIES envelope minting to them refuses (fail closed). Serialization v20: user legacy slot tagged `scheme(1)+len(4le)+bytes` — secp users write the same bytes v19 carried, keyring-only users write the `SCHEME_UNSPECIFIED`+len-0 marker; v19 keeps its frozen fixed-33-byte slot with the hard on-curve gate; user wire bound 74→46. Keyring write gate (fix pass): each keyring entry's public key is dispatch-validated BEFORE emission so a v19→v20 re-save can never produce a snapshot its own reader refuses — SCHNORR_SECP256K1 (unregistered in the dispatch table, previously accepted by the secp-shaped v19 load validation) is pinned refused in the per-scheme refusal matrix both at registration and on the keyring surface until a real Schnorr dispatch validator exists. Documented divergence: a secp ex-registered user carries the bootstrap keyring key, so the R7-04 legacy op path (requires empty keyring) refuses where register_user users still sign via the fixed slot — fail-closed by design.)*
- [x] **Step 5: Commit** `feat(model): scheme-aware user identity registration + validation` *(fix pass commit: `fix(model): keyring write-side scheme validation + comment accuracy`)*

---

### Task 5: State-machine/CLI default-signature wiring (`crypto_config_t` live)

**Files:**
- Modify: `src/StateMachine/state_machine.c` + `src/CLI/cli.c` — wherever ops are signed with `node->node_key` secp256k1: route through `crypto_dispatch_sign(state->crypto_config.sig_write_scheme, node_sk...)` and verify paths through `crypto_dispatch_verify`; node keygen gains a scheme choice (CLI `--node-key-scheme {secp256k1|p384|mldsa65}`, default unchanged secp256k1? NO — spec default = P-384 for NEW identities: default mints P-384 node keys via `crypto_dispatch_keygen`; a `--legacy-node-key` escape hatch mints secp256k1 for old-file compatibility workflows); `state->crypto_config` thread-through (state_t gains a `crypto_config_t` field with `crypto_config_default()` at creation; serialization: config is process-local, NEVER serialized per spec).
- Modify: tests extending `test/test_cli.cpp:319-370` + `test/state_machine.cpp` key-floor tests: add `P384NodeKeySignsAndVerifiesOpsE2E` (create machine with P-384 identity → sign op → snapshot → reload → verify) and `MlDsaNodeKeyE2E`.

- [x] **Step 1:** failing E2E tests first. *(As landed: new `test/test_identity_e2e.cpp` — `NodeKeySchemeSyncsConfig`, `CryptoConfigSetterReplacesConfig`, `P384NodeKeyE2EOpsSignVerifyPersist`, `MlDsaNodeKeyE2EOpsSignVerifyPersist`, `AttestationRefusalForP384Documented`, `DispatchEcdsaMatchesLegacyEcdsaSign` (TestIdentityDispatch), plus 3 CLI tests in test_cli.cpp.)*
- [x] **Step 2-4:** implement plumbing; full suite green (1937 tests). *(As landed: `state_t.crypto_config` embedded runtime-only field — NEVER serialized, comment-pinned in data_model.h; seeded in `state_create`, `attribute_machine_create` and the lineage shared-root child shell; `state_set_crypto_config`/`state_get_crypto_config`. **Identity-derived sig write side:** `state_set_node_key[_ex]` overwrites `crypto_config.sig_write_scheme` with the installed identity scheme — the SAME key signs ops and snapshot trailers, so a config pin cannot demand a scheme the carried key cannot wield; envelope/content config fields are untouched and an explicit config without an identity keeps its value until a key installs. **CLI minting default stays secp256k1 (DEVIATION from the plan's "default mints P-384" — gate rationale):** the Task 3 fixed-wire gates remained (attestations, dissolution tombstones, genesis signatures, key envelopes refuse non-secp256k1 identities), so a P-384 minting default would silently break every existing CLI rotate/attest workflow; instead `init <admin_id> [--node-key-scheme secp256k1|p384|mldsa65]` (default secp256k1, documented in `--help`) opts machinery into PQ identities "when those artifact families aren't needed". Non-secp minting routes through `crypto_dispatch_keygen` + new `attribute_machine_create_ex` (scheme-validated bootstrap admin whose identity lives in the keyring when non-secp — the register_user_ex convention) + `state_set_node_key_ex`; custody generalized via `cli_node_add_user_key_ex` (heap scheme-raw secret, cleansed on destroy) and `_op_sign_and_execute` routes scheme-generically — secp custody keeps the byte-exact legacy unsigned-op->sig_scheme 64-byte shape, non-secp custody stamps `op->sig_scheme` BEFORE the canonical serialization (the scheme tag is part of the signed form — landing it after signing was a caught-and-fixed bug: verification re-serializes and must match bitwise). wasm: `crabs_wasm_sign_operation` routes its signing primitive through `crypto_dispatch_sign(ECDSA_SECP256K1, ...)` — same function, same 64-byte wire shape; wasm machines keep minting secp256k1 identities for binding byte-compat (documented at the sign path and `_wasm_node_create_configured`). **Dispatch byte-equality finding:** the plan's `DispatchEcdsaMatchesLegacyEcdsaSign` assumed deterministic ECDSA; OpenSSL's `ECDSA_sign` nonces are randomized, so bit-equality across two signing calls is not a satisfiable property (even crypto_ecdsa_sign vs itself). The routing justification is pinned instead as: dispatch resolves to the same primitive + same 64-byte raw r||s shape + cross-verifiability, and fail-closed refusal of unknown schemes. **Artifact-gate decision (documented, not lifted):** attestation (lineage.c:195), dissolution tombstone (2171), spawn/genesis (1511), key envelope/refresh (state_machine.c:3144) and CLI `key import`/migrate secp-only custodies KEPT — their wires are fixed 64-byte/33-byte formats; lifting would be a wire-format break out of Task 5's scope. Pinned by `AttestationRefusalForP384Documented` (secp succeeds, P-384 refuses). Note: node key rotation (`lineage_key_rotate_ex`) is ALREADY scheme-generic (its gate checks the signer's own scheme, not secp specifically). Also recorded: reload does NOT restore the node identity secret (v20 rule — host re-injects custodied key material after parse; the E2E tests re-inject via state_set_node_key_ex and pin the no-identity-after-reload shape). CLAUDE.md artifact rule: NO wasm/node artifact rebuild in this task — Task 6 owns the rebuild + re-copy + binding-suite runs.)*
- [x] **Step 5: Commit** `feat(state): config-driven identity signing end-to-end (scheme-constrained, ML-DSA opt-in)`

---

### Task 6: WASM/helpers compile-compat + artifact rebuild + suites

**Files:**
- Modify: `src/Util/wasm_helpers.c` (op signing paths that touch `op->signature` — keep legacy export behavior byte-identical), `bindings/node/src/crabs_node.cc` (compile fixes only; KeyPair stays 65-byte legacy)
- Rebuild artifacts per CLAUDE.md pipeline (fork `build_wasm.sh` → root wasm → recopy consumers) and rerun both suites.

- [x] **Step 1:** wasm/node compile green (`npm --prefix bindings/node run install` or its cmake-js build).
- [x] **Step 2:** full artifact rebuild + recopy + `npm --prefix bindings/wasm test` + `npm --prefix bindings/node test` green. *(As landed at 067362a: pin-based fork build → root wasm build with `OPENABE_DIR` override → automatic recopy into `bindings/wasm/`; wasm artifact 2.22 MB; both binding suites rerun green.)*
- [x] **Step 3: Commit** `build: PQ-era helper compile compat; rebuilt artifacts (op v7 + snapshot v20)` *(067362a.)*

---

### Task 7: Verification + de-wonk + report

- [x] Full native suite green; both binding suites green; ASan pass on the new E2E tests (`setarch -R ctest` with `-DCRABS_SANITIZE=ON` build dir). *(As landed: native suite 1938/1938 green at Task 6 (067362a) and again after the final-review mask fix; both binding suites ran green during the Task 6 artifact rebuild; ASan build + E2E run executed with no new findings.)*
- [x] De-wonk loop (CLAUDE.md mandate): audit every changed file for stubs/disabled/broken/weird; fix and re-loop. *(As landed: audit fixes landed across fix commits (op v7 UAF/leak audits, class-checked node unwraps, throttled warns) plus the final-review important fix: a `crypto_config.sig_accept_mask` seam for op verification — default mask admits every implemented scheme so it is behavior-preserving; classic-only mask now refuses PQ-signed ops with the same UNAUTHORIZED family, no scheme-enumeration oracle; pinned by `OpVerifyRefusedByClassicOnlyMask`.)*
- [x] Spec doc §deferrals: update to record identity-migration landed; bindings plan remains next. Update plan-file checkboxes + execution notes. *(As landed: spec §"Phase 2 execution — deferrals" records the landed identity-migration surfaces, the kept secp-only fail-closed artifact gates, and the v19→v20 re-save dead-ends; remaining Phase-3 bindings commitments are moved to the skeleton plan `docs/superpowers/plans/2026-12-04-pq-bindings-parity.md`.)*
- [x] Commit any residuals; report.

---

### Risk register (pre-identified from the surface map)

| Risk | Mitigation in-plan |
|---|---|
| user legacy fixed-33 pk hard-validated on snapshot load (serialization.c:2514) breaks P-384 users | Task 4 scheme-tagged user pk wire + per-scheme validation |
| op wire fixed-64 raw sig desyncs reader at signer_id | Task 2 v7 len-prefixed + v6 legacy read |
| lineage `memcmp(...,33)` + fixed-33/64 attestation wires | Task 3 scheme-aware compares + versioned entries |
| `state_machine.c:881` passes wrong signature_len to v2 | Task 2 (op struct carries exact len) |
| binding byte-compat (KeyPair 65B, attestation 64B tests) | Task 6: helpers keep legacy exports; behavior pinned by existing suites |
