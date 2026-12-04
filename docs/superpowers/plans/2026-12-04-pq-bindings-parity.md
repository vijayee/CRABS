# PQ Bindings Parity (Phase 3) Plan — SKELETON

> **SKELETON — expand before execution.** This file pins the Phase-3 bindings-parity scope (goal, architecture, task families) so the commitments deferred from Phase 1a and Phase 2 (see the spec's `§Phase 1/2 execution — deferrals`, `docs/superpowers/specs/2026-12-03-post-quantum-crypto-design.md`) do not get lost. Each task needs step-level detail (failing tests first, file lists, exact export signatures, per-task artifact-rebuild notes) added before any subagent executes it.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reach crypto-capability parity between the native C core (post Phase 1a + Phase 2) and the wasm + node bindings: hosts can create machines with a live `crypto_config`, mint/use PQ (P-384, ML-DSA-65) and hybrid identities through every seam the core exposes, and the fixed-wire artifact families get scheme-tagged wire versions so a PQ-identity machine is not blocked from attesting, spawning, or restoring custody.

**Architecture:** The wasm surface (`src/wasm_init.c` + `src/Util/wasm_helpers.c`) grows scheme-parameterized helpers over the existing C APIs — no new C capability, only exports; the node binding (`bindings/node/src/crabs_node.cc`, `index.d.ts`, `index.js`) mirrors the same seams on the N-API side while retaining byte-compat for the legacy 65-byte KeyPair and existing op/persistence flows. Every binding change runs the CLAUDE.md artifact pipeline (fork `deps/openabe-c ./build_wasm.sh` → root `OPENABE_DIR=$PWD/deps/openabe-c ./build_wasm.sh` → recopy `examples/video_platform_p2p/public/` + `cookbook/site/dist/assets/wasm/` → rerun both binding suites).

**Ground rules:**
- Existing binding behavioral compat REQUIRED to stay green: `npm --prefix bindings/wasm test`, `npm --prefix bindings/node test`.
- Default wasm machines keep minting secp256k1 identities (documented byte-compat choice) until a task explicitly changes it; PQ paths are opt-in parameters.
- Scheme ID source of truth = `src/Crypto/sig_scheme.h` registry; error-code and fail-closed conventions follow `docs/STYLE_GUIDE.md`.

**Task list (expand each into full Steps before execution):**

- [ ] **Task 1: crypto_config exports + `Node.create` crypto option.** wasm/node surfaces for `state_get_crypto_config`/`state_set_crypto_config`; `Node.create(config)` accepts a `crypto: { envelopeWrite, envelopeAccept, contentWrite, contentAccept, sigWrite, sigAccept }` object mapping to `crypto_config_t` (write enums + accept-mask bit flags); reload/persistence pin: config stays process-local (never serialized), post-reload a host-set config must be re-applied by the host. Tests: create with narrowed `sigAccept` masks → op verify refusals surface to JS exactly as the native seam emits (UNAUTHORIZED family).

- [ ] **Task 2: PQ key-envelope exports.** wasm/node exports for `crypto_key_envelope_create_ex`/`crypto_key_envelope_verify_ex` and the hybrid `decrypt_sk` path (v4 0x04 envelopes, enc_alg ECIES-P384 / HYBRID-MLKEM): full (scheme, format_version, enc_alg, expiry) parameterization instead of the legacy fix-shaped exports. Wire the envelope accept mask to `crypto_config_envelope_accepts`. Tests: v3 byte-compat round trips stay green; P-384 + hybrid round trips; classic-only mask refusal surfaces distinctly (ALG_DISABLED is the documented DECRYPT seam code).

- [ ] **Task 3: Content-container exports.** wasm/node `seal`/`open` over the dual-split sealed content container (`CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED`) with ABE-only legacy compat; honor `crypto_config_content_accepts` on open. Tests: legacy ABE-only roundtrip byte-compat; dual-split roundtrip; ABE-only-mask open refusal.

- [ ] **Task 4: Dispatch keygen/sign/verify exports.** Scheme-parameterized `crypto_dispatch_keygen`/`sign`/`verify`/`validate_public_key`/size-query exports for both bindings (hosts mint P-384 / ML-DSA-65 operator keys without hand-rolling), replacing any remaining fixed 32/33/64-byte assumptions in the binding layer (wasm op signing already routes through `crypto_dispatch_sign` — keep that shape).

- [ ] **Task 5: Scheme-aware user surfaces.** wasm/node exports for `register_user_ex` (non-secp bootstrap-key users whose identity lives in the keyring) and the v1.3 keyring ops (register/suspend/activate/rotate) with scheme tags; user record accessors expose the scheme-tagged public key (v20 slot) and keyring entries.

- [ ] **Task 6: node_identity accessors.** wasm/node accessors over the v20 identity block: `nodeScheme`, `nodePublicKey`, key-version, and the no-secret-after-reload boundary (reload never restores the identity secret — hosts re-inject via the new ex-surfaces; document the custody handoff).

- [ ] **Task 7: Node KeyPair legacy retention + PQ additions.** Keep `KeyPair` byte-exact legacy 65-byte (33-byte compressed secp256k1 point + 32-byte scalar) for every existing caller; add PQ key material as NEW typed surfaces (scheme-tagged hex blobs with per-scheme lengths) rather than mutating KeyPair. Pin both decisions in `index.d.ts`.

- [ ] **Task 8: Artifact pipeline + suite runs.** For every preceding task: fork `build_wasm.sh` rebuild → root build with `OPENABE_DIR` pin → recopy `bindings/wasm/`, `examples/video_platform_p2p/public/`, `cookbook/site/dist/assets/wasm/` → rerun wasm + node suites; node binding native rebuild (`npm --prefix bindings/node run install`) when its C++ surface changes.

- [ ] **Task 9 (wire family): scheme-tagged fixed-wire artifacts.** The Phase-2 fail-closed gates get versioned wires: attestations (33/64 fixed slots), dissolution tombstones, spawn/genesis signatures, v4 key-envelope + refresh minting, and CLI `key import` scheme tags. This family is a SEPARATE wire-version task set (accepted wire breaks, backward-readable versioning per the plan ground rules) — it unblocks PQ-identity machines from spawning/attesting. Keep it in its own tasks so bindings tasks 1-8 can land before the wire break.

- [ ] **Task 10: interop KATs + property harness.** ML-KEM/ML-DSA interop KATs against the OpenSSL CLI and the dual-split property-harness extension (explicit spec §Phase-1 deferral to the bindings plan).

**Out of scope (recorded):** lattice CP-ABE (openabe-c fork, own plan), per-machine lineage PQ keys (spec optional Phase 3+ idea), SLH-DSA, PQ Raft transport (host-trust-model seam).
