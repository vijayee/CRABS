# PQ Bindings Parity (Phase 3a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reach crypto-capability parity between the native C core (post Phases 1a + 2) and the wasm + node bindings: hosts configure a live `crypto_config` on machine creation, mint/use P-384/ML-DSA-65 identities and hybrid key envelopes through every seam the core exposes, register scheme-tagged users, and interop-KAT the PQ primitives — with every existing binding behavior byte-compatible.

**Architecture:** No new C capability — exports only. The wasm surface grows scheme-parameterized helpers over existing C APIs (`src/Util/wasm_helpers.c` + `build_wasm.sh` EXPORTED_FUNCTIONS + `bindings/wasm/bindings-core.js` wrappers + `index.d.ts`); the node binding mirrors the same seams in `bindings/node/src/crabs_node.cc` + `index.d.ts` while retaining byte-compat for the legacy 65-byte KeyPair and existing flows. Every C-surface change triggers the CLAUDE.md artifact pipeline before its binding suites run.

**Tech Stack:** C11 exports (EMSCRIPTEN_KEEPALIVE + emcc), N-API (C++ wrappers), JS (Node/ESM) suites, gtest, vendored OpenSSL 3.5.10.

**Conventions:** docs/STYLE_GUIDE.md; no single-letter variables (JS loops included — `entry_index`, `scheme_index`); cleanse secrets; NULL-tolerant; conventional commits, no Co-Authored-By. JS test style follows existing suites (plain `node test/*.js` with assert; d.ts updated with every new export).

**Ground rules:**
- Compatibility gate per task: `npm --prefix bindings/wasm test` AND `npm --prefix bindings/node test` stay green; only NEW exports/option objects may be added — no existing export signature/behavior change.
- Default wasm machines keep minting secp256k1 identities (documented byte-compat choice); PQ paths are opt-in parameters.
- Scheme IDs from `crypto_dispatch` sizes (`crypto_dispatch_signature_size` etc.); error surfacing follows each binding's existing error convention (`crabsError` in wasm, `crabs_error` throws in node).
- Wire-break artifacts (attestation/tombstone/genesis/key-envelope-mint/key-import scheme tags) are **Phase 3b** — NOT in this execution (see §Phase 3b below).

**Build/test commands:**
```bash
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure
source /home/victor/emsdk/emsdk_env.sh && (cd deps/openabe-c && ./build_wasm.sh) && OPENABE_DIR="$PWD/deps/openabe-c" ./build_wasm.sh
npm --prefix bindings/wasm test && npm --prefix bindings/node test
# recopy after rebuild: examples/video_platform_p2p/public/ + cookbook/site/dist/assets/wasm/ (gitignored, sha256-verify)
```

---

### Task 1: `crypto_config` exports + `Node.create`/machine-create crypto option

**C:** wasm-helpers export `crabs_wasm_get_crypto_config(state) -> bytes (packed crypto_config_t: envelope_write u8, envelope_accept_mask u32le, content_write u8, content_accept_mask u32le, sig_write_scheme u8, sig_accept_mask u32le)` and `crabs_wasm_set_crypto_config(state, packed bytes) -> rc` bound to `state_get_crypto_config`/`state_set_crypto_config`. Node: same via `State.getCryptoConfig()` / `State.setCryptoConfig(packed)` (Buffer/hex — follow the binding's existing blob conventions; check `crabs_node.cc` for the prevailing pattern).

**JS API:** in BOTH bindings, machine create accepts an optional `crypto` option object and applies it via the setter AFTER creation: wasm `Node.create(id, { crypto: {...} })` (find the wasm create wrapper in bindings-core.js), node options object likewise — map JS fields `{ envelopeWrite, envelopeAcceptMask, contentWrite, contentAcceptMask, sigWrite: schemeName, sigAcceptMask }` where scheme names are the REGISTRY names (`"ecdsa-secp256k1" | "ecdsa-p384" | "mldsa65"`) and accept masks are `u32` numbers (document the bit positions in d.ts: sig accept bits = secp256k1:0, p384:1, mldsa65:2; envelope bits = v3:0, v4-secp:1, p384:2, hybrid:3).

**Tests:** create machine → op verify refusal surfaces when `sigAcceptMask` clears the machine's scheme (UNAUTHORIZED, exactly the native seam's behavior); create with a write config then reload → config reads back default (process-local; document); setter/getter round trip.

**Gates:** both suites green; native suite green. Commit `feat(bindings): crypto_config surfaces`.

### Task 2: PQ key-envelope exports (`_ex` seams)

**C exports (wasm + node):** `crypto_key_envelope_create_ex`, `crypto_key_envelope_verify_ex`, `crypto_key_envelope_decrypt_sk_ex`, `crypto_key_envelope_serialize_v4`, `crypto_key_envelope_deserialize_v4` exposed as scheme-parameterized helpers (params: scheme id, signing sk blob, recipient classical pk blob + optional kem pk blob, recipient_key_id 32B, user_id, attribute string, state_version, issued_at, expires_at). Return/parameter blobs are the binding's standard hex/Blob convention. The envelope accept-mask path: wire these through the machine's config where the C seam already does.
**Tests:** v3 legacy envelope round trip byte-compat (existing suites already pin it); P-384 ECIES round trip; hybrid ML-KEM round trip (P-384 classical + ML-KEM-768 pk); classic-only mask → decrypt surfaces the C seam's error code verbatim; wrong-recipient UNAUTHORIZED.
**Gates:** suites + native. Commit `feat(bindings): PQ key envelope seams`.

### Task 3: Content-container exports (dual-split seal/open)

**C exports:** `crypto_content_seal`/`crypto_content_open` with config + mk/user-key + seal pk blobs (wasm: `crabs_wasm_content_seal/open`; node: `Content.seal/open` wrappers). Machine-scoped conveniences where the existing ABE surface exposes master/user keys (read how bindings expose `crypto_abe_*` today — `OABE` wrappers in bindings-core.js — and follow).
**Tests:** ABE-only legacy path byte-compat; dual-split round trip (policy + seal key); ABE-only content mask → open refusal (ALG_DISABLED); non-qualifying key refusal; missing seal secret refusal.
**Gates + commit** `feat(bindings): dual-split content container seams`.

### Task 4: Dispatch keygen/sign/verify exports

**C exports:** `crypto_dispatch_keygen/sign/verify`, the three size queries, and `crypto_dispatch_validate_public_key` as scheme-parameterized helpers taking a scheme id byte + variable blobs. Node gets a `SignatureScheme` namespace or functions on each scheme; keep it minimal (match Task 1's scheme-name mapping).
**Tests:** round trip per scheme through the JS layer; size queries match C constants; validate_public_key accepts a real P-384 pk and refuses a mutated one.
**Gates + commit** `feat(bindings): scheme-generic signature dispatch seams`.

### Task 5: Scheme-aware user surfaces

**C exports:** `attribute_machine_register_user_ex` (user + pk blob + scheme + attrs) and the v1.3 keyring ops with scheme tags (register/suspend/activate/rotate via `user_key_register` paths — read what the bindings already expose today and add `_ex` parity; v20 user slot accessor for the scheme-tagged public key).
**Tests:** P-384 user registers via JS, signs an op through node/wasm op paths, Mode A verify succeeds cross-binding; ML-DSA user keyring registration; legacy secp registration unchanged (existing tests).
**Gates + commit** `feat(bindings): scheme-aware user identity seams`.

### Task 6: `node_identity` accessors + custody handoff

**C exports:** machine-scope accessors `nodeScheme`, `nodePublicKey` (hex, variable len), node key version, and `setNodeKey(scheme, skHex, pkHex)` (wraps `state_set_node_key_ex`). Reload NEVER restores the secret — document + test the custody handoff (create PQ machine → export ops/snapshot → reload → `nodeScheme`/`nodePublicKey` readable, sign fails fail-closed → `setNodeKey` re-inject → signs again).
**Gates + commit** `feat(bindings): v20 node identity surfaces`.

### Task 7: KeyPair legacy retention + PQ key material types

**Rule:** `KeyPair` (node) and the wasm KeyPair wrapper stay BYTE-EXACT legacy 65-byte for every existing caller; PQ key material is NEW typed surfaces (scheme-tagged `{ scheme, pkHex, skHex }` objects produced/consumed by Task 4's dispatch exports). Pin both decisions in `bindings/node/index.d.ts` + `bindings/wasm/index.d.ts` with version-doc references.
**Tests:** existing KeyPair tests untouched-green; PQ mint via new surface; d.ts compiles (`tsc --noEmit` if the repo type-checks — check package.json scripts).
**Gates + commit** `feat(bindings): PQ key material types (KeyPair frozen)`.

### Task 8: Final artifact pipeline + suites + docs

Full CLAUDE.md pipeline; recopy consumers; both suites; native suite; update `bindings/wasm/README.md` + `bindings/node/README` (if exists) + spec §deferrals (bindings parity landed; Phase 3b remains) + API map docs if the cookbook's api-map references binding seams (check docs/api-map or cookbook recipes for binding tables — update entries for new exports). Commit `docs+build: phase-3a bindings parity pipeline`.

### Task 9: Interop KATs (spec §Phase-1 deferral — lands here)

Generate ML-KEM-768 + ML-DSA-65 known-answer vectors via an INDEPENDENT OpenSSL EVP probe (separate `test/` tool compiled directly against the vendored libcrypto with NO pqc.c involvement; deterministic inputs — for ML-DSA use OpenSSL's deterministic signing context if available, else fixed-message cross-check between probe and `crypto_mldsa65_*`), asserting our primitives agree byte-for-byte on: keypair raw sizes/shape, encapsulate ct+ss, decapsulate ss, sign sig bytes, verify. Store as a gtest that runs the probe inline (test links vendored libcrypto directly + crabs). Commit `test: PQ interop KATs vs independent OpenSSL EVP probe`.

### §Phase 3b — wire-break family (SEPARATE EXECUTION, not this plan's task list)

Scheme-tagged versions of: attestations (33/64 fixed slots), dissolution tombstones, spawn/genesis signatures, v4 key-envelope + refresh minting from PQ identities, CLI `key import` scheme tags. Blocked on this plan's completion; each is a versioned-wire task with vN-readable semantics per the phase-2 conventions (`docs/superpowers/plans/2026-12-03-pq-identity-migration.md` execution notes are the template).

---

### Execution notes (as landed)

- **Task 1 — crypto_config surfaces: DONE** (186e837; de-wonk 23d9853, cross-binding test fix a226c75, skeleton 1405cd0). Create-time `crypto` option + `getCryptoConfig`/`setCryptoConfig` on both bindings; as-landed the packed image carries the live config wholesale (not a partial) — the create option is a PARTIAL override merged over the machine's current config (wasm `applyCryptoConfigOverride` reads the live image, applies the override bytes, writes back).
- **Task 2 — PQ key envelope seams: DONE** (47e2125; review fixes 1cdc5b6 validate-nowMs-before-resolve, 8eca5a4 decrypt plaintext guard + PQ shape refusals). v3 legacy flows byte-compat; verify/decrypt config-gated with verbatim codes.
- **Task 3 — dual-split content container: DONE** (27938a4; review fix 5d4f73a seal outPtr leak + Buffer/Uint8Array parity + named grow constants). Open's packed config REQUIRED (no machine side).
- **Task 4 — scheme-generic dispatch: DONE** (4718fff; review fixes ce3660c staging-inside-try + d.ts parity, 744cf52 keygen refuses shapeless scheme ids). Size queries match C constants.
- **Task 5 — scheme-aware user identity: DONE** (70744ba; fix ffdf923 wasm signEx explicit keyId staging). registerUserEx/keyring scheme tags/getUserIdentity/signEx both bindings.
- **Task 6 — v20 node identity surfaces: DONE** (2454629; docs 9a08a14 restored-identity degradation + PQ-rekey legacy-seam notes). Custody handoff tested (reload → fail-closed sign → setNodeKey re-inject).
- **Task 7 — PQ key material types, KeyPair frozen: DONE** (c4af6d6) + shapeless-id hardening (744cf52). KeyPair byte-exact legacy 65-byte pinned in both d.ts.
- **Task 8 — pipeline + consolidation + docs: DONE** (this commit). **Consolidation:** the 15-byte packed-image encode/decode (drifting private copies in wasm_helpers.c and crabs_node.cc) is now SINGLE-SOURCED in `src/Crypto/crypto_config.{h,c}` as `crypto_config_pack` / `crypto_config_unpack` (layout contract in the header; round-trip + offset + refusal unit tests in `test/test_crypto_config.cpp`). `wasm_helpers.c` is fully `#ifdef __EMSCRIPTEN__`-gated so node cannot call it — the N-API binding calls the Crypto helpers directly instead. The JS wrapper stays thin: `bindings-core.js` keeps its option normalization and 6-byte-field read-modify-write over the fetched image, documented against the same header contract. Full pipeline rerun (root `build_wasm.sh` off the pinned deps archives; consumers recopied: `examples/video_platform_p2p/public/`, `cookbook/site/dist/assets/wasm/` via `build.mjs`); node addon rebuilt; suites: native CryptoConfig 10/10, wasm + node full suites green. Docs: phase-3a sections in both binding READMEs, spec §"Phase 3a execution — deferrals" (parity landed; 3b wire-break family + interop KATs remain). CLAUDE.md's `/tmp/openssl-3.5.0` staging line verified current — no stale reference found.
- **Task 9 — interop KATs: LANDED** (a52a46b + 5cca2ac, off-execution follow-up). The independent OpenSSL EVP probe lives in the gtest `test/test_pq_interop_kat.cpp` (links vendored libcrypto directly, NO pqc.c involvement): ML-KEM-768 cross-encapsulate/decapsulate both directions vs the probe (ct/ss sizes 1088/32 pinned), an implicit-rejection ciphertext-tamper KAT (5cca2ac), and ML-DSA-65 cross-VERIFY both directions plus shared-keypair cross-sign (sizes 1952/4032/3309 static-asserted vs FIPS 204; OpenSSL's ML-DSA signing is randomized, so cross-verify — not signature-equality — is the KAT). Spec §Phase-1 deferral closed (§Phase-3a deferrals updated accordingly; only the dual-split property-harness extension remains open).

### Self-review checklist (fill at execution end)

- [x] Spec §deferrals updated (bindings parity landed / 3b remains; §Phase-3a refresh also marks the interop KATs LANDED — a52a46b + 5cca2ac — and the §Phase-1 deferral closed)
- [x] d.ts files complete for every new export (wasm + node)
- [x] All suites green on fresh artifacts (native + wasm + node)
- [x] Final self-review over the phase diff: consolidation drift guard (single C pack/unpack; JS consumers thin; no private copies remain) — full de-wonk skill run left to the session owner if desired
- [x] Plan checkboxes + execution notes
