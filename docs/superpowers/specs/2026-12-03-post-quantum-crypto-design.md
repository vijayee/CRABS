# Post-Quantum Cryptography Integration — Design

- **Date:** 2026-12-03
- **Status:** Approved (brainstorming phase 1 scope)
- **Motivation:** Government (CISA/NSA) and major-vendor PQ-transition guidance: "harvest now, decrypt later" worsens as AI-assisted cryptanalysis matures. CRABS's cryptographic core (pairing-based CP-ABE on BLS12-381, ECDSA secp256k1, ECIES envelopes) is entirely Shor-vulnerable. `docs/CRABS.md` already documents this gap ("no post-quantum security").
- **Goal:** opt-in, end-to-end post-quantum confidentiality and machine identity as *configurable options* in CRABS, with full backwards compatibility and zero behavior change until a protocol flips a config knob.

## Decisions made during brainstorming

1. **Phased path.** Phase 1 (this design): standard PQ primitives via OpenSSL 3.5 — hybrid key envelopes, dual-split content sealing, ML-DSA signatures. Phase 2 (follow-on): lattice CP-ABE implemented in the openabe-c fork (`/home/victor/Workspace/src/github.com/vijayee/openabe-to-c/openabe-c`, canonical fork; CRABS pulls it as the `deps/openabe-c` submodule pin), landing behind a scheme-level seam. Phase 3 (optional, later): per-machine lineage-derived PQ keys (machine-minting precedent) to tighten the seal blast radius.
2. **PQ-ABE is not a phase-1 option.** No PQ attribute-based encryption is standardized, implemented by any maintained library, or on a NIST/ETSI track. PQ confidentiality of content is therefore achieved compositionally (dual-split), not by replacing the ABE core. The ABE policy layer stays exactly as-is; a future vetted PQ-ABE slots into the same seam.
3. **Backend: OpenSSL 3.5.x LTS**, vendored, static, on both targets. Native CMake links the vendored `libcrypto.a` (system libcrypto is 3.0.x, no PQ, and distro timelines for 3.5 are unreliable). Wasm staging bumps `/tmp/openssl-3.4.0` → `/tmp/openssl-3.5.0` (same no-asm emcc workflow). ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204) — both natively enabled in 3.5; no new third-party PQ dependency.
4. **Trust model: unchanged in shape.** The protocol creator already holds the ABE master key. The protocol-seal ML-KEM secret key is held in the same creator trust domain and distributed to machines through the same envelope channel. Post-Shor blast radius: one leaked seal secret retroactively opens that protocol's dual-split artifacts — the *same* exposure the ABE master secret already carries. No new trusted role is introduced.
5. **Per-protocol seal, not per-recipient:** content PQ halves wrap to the protocol's seal pubkey (one wrap per ciphertext, no recipient enumeration in the encrypt API). Machines decapsulate directly (end-to-end preserved, no re-encryption intermediary). Per-machine lineage keys remain a later tightening option.
6. **Classical baseline upgraded to P-384** (spec review, 2026-12-03): the guidance in the motivating memo (RSA-3072-or-higher, P-384) exposes that CRABS's secp256k1 is off the NIST approved-curve list entirely, not merely at a lower strength. Phase 1 switches classical defaults (envelope ECDH + node identity ECDSA) to P-384; secp256k1 stays accepted via config masks for existing artifacts. RSA-3072 deliberately not implemented (lower tier; future config value if mandated).

## Configuration model

All cryptography is selection-driven; nothing is hardcoded at call sites.

```c
typedef enum {
    CRABS_ENVELOPE_ECIES_SECP256K1_V3 = 0,   /* legacy: today's exact format */
    CRABS_ENVELOPE_ECIES_P384_V4      = 1,   /* new classical default */
    CRABS_ENVELOPE_HYBRID_MLKEM_V4    = 2,   /* P-384 ECDH + ML-KEM-768 */
} envelope_alg_t;
typedef enum { CRABS_CONTENT_ABE_ONLY = 0, CRABS_CONTENT_DUAL_SPLIT_SEALED = 1 } content_alg_t;
typedef enum { CRABS_SIG_ECDSA_P384 = 0, CRABS_SIG_ECDSA_SECP256K1 = 1, CRABS_SIG_MLDSA65 = 2 } sig_alg_t;

typedef struct {
    envelope_alg_t envelope_write;       /* algorithm for NEW envelopes */
    uint32_t       envelope_accept_mask; /* bitmask of versions/algos accepted on read */
    content_alg_t  content_write;
    uint32_t       content_accept_mask;
    sig_alg_t      sig_write;
    uint32_t       sig_accept_mask;
} crypto_config_t;
```

- **Classical baseline upgrade (per the guidance review): secp256k1 is non-compliant for every tier** (not on the NIST/CNSA approved-curve list). Phase 1 therefore *also* upgrades the classical layer: ECDH inside envelopes (classic ECIES and the hybrid's ECDH half) and node identity ECDSA default to **P-384** (192-bit tier, the level where RSA-3072 also sits in SP 800-57 terms). secp256k1 remains an accepted, selectable algorithm — every format carries the algorithm explicitly (see per-seam layouts), so pre-existing artifacts stay verifiable. Identity-key serialization becomes versioned (P-384 private = 48 B / compressed pub = 49 B; old keys deserialize and stay in the accept mask). Pre-release wire breaks are accepted where they land.
- **Write/accept split is the backwards-compatibility mechanism.** New artifacts use `*_write`; reads accept anything in `*_accept_mask`. Defaults after this design: write = classical-P-384, accept = everything implemented. Flipping to PQ stays a per-protocol opt-in; a protocol may pin accept narrower to refuse classes of artifacts.
- RSA-3072 is **not** implemented in phase 1: at 128-bit it is a *lower* tier than P-384 and satisfies only "RSA-mandated" policies; it remains a future config value if a compliance requirement appears.
- Same shape as the existing `hlc.replay_policy` ordering config: **config is never serialized in-band**. Ciphertext/envelope headers carry algorithm/version tags; parses route on the tag, config only governs what is *permitted*.
- Sig config maps onto the existing `sig_scheme.h` registry (scheme ID 0x09 = ML-DSA-65, the standardized Dilithium3 slot). Registry gains per-scheme `signature_size`; all call sites assuming `CRABS_SIG_SIZE` (64 B) become len-prefixed variable-length.
- KDF and AEAD are configurable seams with one implemented value each for now: HKDF-SHA-256 and AES-256-GCM.
- Bindings reach C capability parity (JS↔C parity goal): N-API options gain the crypto-config fields (`Node.create(id, { crypto: ... })`); wasm gains config setters. Config is caller-owned, never serialized.

## Seam 1 — Key envelopes (v3 stays; v4 becomes the unified 0x04 format)

Legacy v3 (ECIES: secp256k1 ECDH + AES-256-GCM wrapping the serialized ABE user key, `format_version 0x03`) is byte-identical and stays in the default accept mask. All *new* envelopes — classic P-384 and hybrid alike — share one self-describing format:

```
format_version 0x04
| header identical to v3 (user_id, state_version, attributes_hash, issued_at, expires_at)
| enc_alg byte            (0x00 ECIES secp256k1, 0x01 ECIES P-384, 0x02 hybrid: P-384 ECDH + ML-KEM-768)
| recipient key id (32 B, assigned at registration; hybrid mode: binds the wrap to
                   that PQ key; ECIES modes: binds to the registered classical key)
| encap: ML-KEM-768 ciphertext blob (1,088 B fixed; hybrid mode only — absent byte-length 0)
| sk_abe: AES-256-GCM sealed under ks = HKDF(effort secrets ‖ kem_ss where applicable, len + bytes)
| envelope signature (len-prefixed, scheme-specific per sig scheme)
```

- `enc_alg`/`recipient key id` make every read route without trusting config; the accept mask only permits or refuses.
- `CRABS_KEY_ENVELOPE_MAX_SIZE` 8192 → 16384. The fixed ceiling must absorb the +1.1 KB hybrid wrap, a PQ-signed envelope (an ML-DSA-65 envelope signature adds ~3,245 B over the 64 B ECDSA field), and P-384 identity sizes (49 B pk), so the ceiling is raised generously rather than tuned to one scheme.
- Recipient registration gains an optional ML-KEM-768 pubkey (1,184 B). Envelope creation in *hybrid* mode with a recipient lacking a registered PQ key fails with `CRABS_ERR_RECIPIENT_UNREGISTERED` — never a silent downgrade to a classical-only mode.
- v2 (cleartext sk_abe) stays hard-rejected for every mode; modes route via `enc_alg` with no fallback between them.
- New classical default (`enc_alg 0x01`, P-384 ECIES) uses the identical ECIES construction with P-384 keys: shared secret = ECDH(P-384), HKDF-SHA-256, AES-256-GCM. Node identity keypairs mint under P-384 from phase 1 onward; pre-existing secp256k1 identities deserialize, verify, and stay in the accept mask.
- Hybrid decryption: recipient's P-384 private key + ML-KEM secret both required. ECDH and ML-KEM decapsulation both feed HKDF; either layer alone yields no secret material.

## Seam 2 — Dual-split content sealing (`crypto_content_seal` / `crypto_content_open`)

A new opt-in container format (v1); the classic path (`crypto_abe_encrypt` + caller-side AEAD) is untouched and retains its meaning.

**Seal:**

1. `CEK` = 32 random bytes.
2. `K_abe = HKDF(CEK, "abe-half")` — wrapped by CP-ABE under the policy (the *who* layer, unchanged mechanics).
3. `K_pq = HKDF(CEK, "pq-half")` — sealed under the protocol seal: `ct, ss = ML-KEM-768.encapsulate(seal_pk)`; part = `ct ∔ AES-GCM(ss, K_pq)`.
4. `K = HKDF(K_abe ‖ K_pq)` — the *actual* AEAD key is a joint function of both halves.
5. `payload = AES-256-GCM(K, plaintext)`.

Container layout:

```
magic(4) | ver(1) | policy (var, len-prefixed)
| abe_part  = crypto_abe_encrypt(policy, K_abe)
| seal_part = ML-KEM-768 ct (1,088 B) + AES-GCM(ss, K_pq) masked half
| payload   = AES-256-GCM(HKDF(K_abe‖K_pq), plaintext)
```

**Open** (machine): its ABE user key satisfying the policy recovers `K_abe`; its protocol seal secret decapsulates `ss` and unmasks `K_pq`; `K = HKDF(K_abe‖K_pq)` unseals the payload. Missing either half fails closed.

**Security story (era by era):**
- Today: both halves independent and unbroken.
- Shor era: pairing math falls → ABE half readable to anyone → payload *still* requires the ML-KEM half (no known quantum weakness; best attacks are classical lattice sieves at ~2^140+ for ML-KEM-768).
- Residual risk: theft of a live seal secret — the same exposure class as the ABE master secret today.

## Seam 3 — ML-DSA-65 signatures (registry slot 0x09)

- New `sig_scheme` vtable implementations backed by OpenSSL 3.5 EVP: **ECDSA-P384** (new classical default; DER signatures ~103 B, compressed pk 49 B) and **ML-DSA-65** (`is_post_quantum = true`).
- Sizes: ML-DSA-65 sig 3,309 B, pk 1,952 B, sk 4,032 B; P-384 pk 49 B, sig ~103 B. Every call site that assumes 64-byte signatures or a single fixed key length (envelope signature field, op signing, wasm exports) becomes len-prefixed with per-scheme `signature_size`.
- Opt-in via `sig_write`; acceptance via `sig_accept_mask`. Default remains ECDSA secp256k1.

## Build integration

- **Native:** vendored OpenSSL 3.5.x built as `no-shared no-docs` `libcrypto.a`; CMake links it in the slot system OpenSSL occupies today (after OpenABE/RELIC). Version pinned and documented in the vendored tree.
- **Wasm:** staging workflow bumps to `/tmp/openssl-3.5.0` (no-asm, emcc), headers re-staged at `/tmp/wasm-openssl-headers`; documented in `bindings/wasm/README.md` §"Rebuilding from source".
- **Artifact pipeline (per CLAUDE.md freshness rule):** fork `build_wasm.sh` (RELIC + OpenABE archives from the pinned submodule) → CRABS `build_wasm.sh` → recopy `bindings/wasm/`, `examples/video_platform_p2p/public/`, `cookbook/site/dist/assets/wasm/` → rerun both binding test suites.
- **openabe-c fork: no changes in phase 1** (no gitlink bump). Phase 2 develops in the canonical fork and arrives as a submodule bump.
- **Size estimate:** +~60–90 KB compiled on the ~1.9 MB wasm artifact.

## Error handling

- New typed errors: `CRABS_ERR_PQ_KEM_SETUP` (malformed seal/recipient pubkey), `CRABS_ERR_ALG_DISABLED` (accept-mask refuses the tagged algorithm), `CRABS_ERR_RECIPIENT_UNREGISTERED` (hybrid-mode envelope, no PQ key registered). Decapsulation failure ≡ AEAD tag failure → `CRABS_ERR_UNAUTHORIZED` family; callers can never distinguish which half failed.
- Fail closed on ambiguity: a v4-tagged envelope with a wrong-length KEM blob rejects at parse; no fallback to weaker formats.
- Zeroization: all secret intermediates (`ss`, `K_abe`, `K_pq`, `K`, ML-DSA secret keys) are `OPENSSL_cleanse`d; destroy functions NULL-tolerant per key patterns.

**Reconciliation (2026-12-03, plan execution):** constructor-style APIs (envelope/content creation) signal failures through NULL returns with no error channel, and this design mandates that decapsulation failure is indistinguishable from a tag failure. Therefore `CRABS_ERR_PQ_KEM_SETUP` and `CRABS_ERR_RECIPIENT_UNREGISTERED` collapse onto the existing `CRABS_ERR_INVALID_PARAM`/`CRABS_ERR_CRYPTOGRAPHIC_ERROR` (malformed keys) and `CRABS_ERR_UNAUTHORIZED` (missing PQ secret / decapsulate / tag) families, and the only new code is `CRABS_ERR_ALG_DISABLED` (0x5005) for config accept-mask and write refusals. OpenSSL 3.5's `EVP_PKEY_decapsulate` additionally never returns an error for a wrong key (FIPS 203 implicit rejection — it returns success with a pseudorandom secret); every failure signal is therefore the AEAD tag check.

## Testing

- **Unit (C):** round trips per seam (P-384 ECIES envelope, hybrid v4, dual-split, P-384 op signing, ML-DSA), accept-mask rejection in every direction (legacy secp256k1 accepted, narrower pins refuse newer modes), fail-closed corpus (truncated KEM blobs, wrong-length sigs, wrong-length keys, v2 cleartext still rejected), zeroization checks under ASan/valgrind.
- **Legacy compat:** existing serialized identities, v3 envelopes, and secp256k1-signed ops verify under the default config after the P-384 switch (identity deserialization is versioned); explicit test that old master/user key images load unchanged.
- **Interop KATs:** known-answer vectors for ML-KEM/ML-DSA generated once against OpenSSL's CLI to prove API usage matches the reference implementation.
- **Bindings:** wasm + node suites cover every new export (parity goal); run after artifact recopy.
- **Property:** extend the stress+property harness with dual-split round trips over random policies/seal lineages (encrypt→decrypt identity).

## Explicitly out of scope (phase 1)

- Lattice CP-ABE (phase 2, in the openabe-c fork).
- Per-machine lineage PQ keys (phase 3, optional).
- SLH-DSA wiring (ML-DSA suffices; SLH-DSA available from the same backend later).
- PQ for Raft transport (stays delegated to the host transport per the documented trust model; hybrid envelopes cover protocol-layer key delivery).

These four survive Phases 1-3b unchanged and are the standing deferral list — restated with the landed record in §"Phase 3b execution — deferrals".

## Phase 1 execution — deferrals

Landed in phase 1a: OpenSSL 3.5 backend (native + wasm), PQ primitives (HKDF-SHA-256, ML-KEM-768, ML-DSA-65, P-384 classical), `crypto_config` write/accept plumbing, the unified 0x04 envelope with its three enc_alg modes, the dual-split content container, and fail-closed parse hardening. Actual wasm artifact cost: +~256 KB (1.96 → 2.22 MB), superseding the §Build estimate above.

Deferred to the identity plan: identity-key serialization versioning (P-384 pk 49 B / sk 48 B breaks the fixed-size key images), len-prefixing of the op-signing call sites that still assume `CRABS_SIG_SIZE`, `user_t`/node-key carriers, and the CLI/state-machine wiring that would make `sig_write_scheme = ECDSA_P384` exercisable by the protocol layer.

Deferred to the bindings plan: wasm/node exports + config plumbing, ML-KEM/ML-DSA interop KATs against the OpenSSL CLI, and the dual-split property-harness extension. Phase 1a is exercised by the native C test suite only. (Closed in phase 3a: the exports/config plumbing landed in bindings parity and the interop KATs landed as the gtest probe — a52a46b + 5cca2ac; the dual-split property-harness extension remains deferred.)

## Phase 2 execution — deferrals (identity migration, plan 2026-12-03)

Landed so far: scheme-generic dispatch (keygen/sign/verify/validate over the sig_scheme registry), len-prefixed scheme-tagged op signatures (op wire v7, v6 readable), versioned scheme-tagged node identity (snapshot v20, v19 readable; trailer scheme-tagged), scheme-aware user identity/keyring, and config-driven identity signing (`state_t.crypto_config`, sig write side identity-derived; CLI `--node-key-scheme {secp256k1|p384|mldsa65}`; ML-DSA/P-384 ops sign+verify through the state machine and persist across snapshots).

**Deferred further (kept fail-closed gates):** the fixed-wire artifact families still require a secp256k1 node key — **attestations** (`attestation_create`, 33-byte pk / 64-byte signature slots), **dissolution tombstones** (fixed signature slot), **machine spawn/genesis signatures** (fixed ECDSA genesis signature), and **v4 key envelopes + refresh minting** (32-byte secp secret assumed by the envelope wire). A non-secp256k1 node identity rotates keys, snapshots, and signs operations, but these mints refuse with `CRABS_ERR_CRYPTOGRAPHIC_ERROR` rather than sign into a fixed slot under a foreign scheme. Scheme-tagged versions of these four wire formats are the follow-up wire task; until then, a PQ-identity machine cannot spawn children or attest across machines (documented in `--node-key-scheme --help`, the plan execution notes, and pinned by `AttestationRefusalForP384Documented`).

Also deferred: CLI custody restoration for a non-secp256k1 snapshot (`key import` parses the 64-hex secp256k1 form only — a reloaded PQ machine needs the key import surface to grow scheme tags; the in-process E2E path re-injects custody via `state_set_node_key_ex`).

**v19→v20 re-save dead-ends (a fail-closed migration wall for two shapes only):** a v19 keyring carrying a `SCHNORR_SECP256K1` entry (legal under the v19 secp-shaped load validation; the scheme is unregistered in the dispatch table) and a legacy admin/user slot installed through the permissive legacy create path (`attribute_machine_create`/`attribute_machine_add_user` — a 33-byte copy that was never validated, including "dummy" bytes that are not a curve point) both exist under v19 rules but abort the v20 re-save: the write-side gates (`_write_scheme_tagged_public_key` for the slot, per-entry `crypto_dispatch_validate_public_key` for keyring entries) refuse material the v19 reader accepted, so the save fails loudly instead of emitting a snapshot the v20 reader itself would refuse. Such states must replace the offending key with a registered-scheme key before upgrading.

## Phase 3a execution — deferrals (bindings parity, plan 2026-12-04)

**Landed (bindings parity complete):** every Phase-1a/2 crypto capability is host-reachable through BOTH the wasm and node bindings — the crypto config surface (create `crypto` option + packed 15-byte `getCryptoConfig`/`setCryptoConfig`, single C encode/decode in `src/Crypto/crypto_config.c` consumed by both wasm seams and N-API), the scheme-parameterized v4 key envelope (`KeyEnvelope.create/serialize/deserialize/verify/decrypt` + material seams, legacy flows byte-compatible), the dual-split content container (`Content.seal/open` beside the ABE-only path), scheme-generic dispatch (`Dispatch.keygen/sign/verify/validatePublicKey` + size queries), scheme-aware identity (`registerUserEx`, keyring scheme tags, `getUserIdentity`, `signEx`), v20 node identity accessors with custody handoff (`nodeScheme`/`nodePublicKey`/`setNodeKey`/`{dropNodeKey}`), and typed `PqKeyMaterial` (legacy 65-byte `KeyPair` frozen). Conventions: registry scheme names, u32 accept masks with pinned bit positions, C error codes surfaced verbatim.

**Deferred from this plan:** the dual-split property-harness extension (still open below) — every other §Phase 3a deferral was closed by Phase 3b.

## Phase 3b execution — deferrals (wire breaks, plan 2026-12-04-pq-wire-breaks-3b)

**LANDED — the §Phase 2 fail-closed gates are lifted.** All four fixed-wire artifact families now carry scheme-tagged signatures and a PQ-identity (P-384/ML-DSA-65) machine can attest, dissolve, spawn, mint/refresh and restore custody (d19f097..1860a14):

- **Attestations** — wire format 0x02→0x03: post-body `sig_scheme(1)+sig_len(4le)+sig`, 0x02 reads byte-exact (fixed 64 bytes → secp256k1); `attestation_verify_ex` accepts typed keys; `attestation_t.signature` became pointer+len+scheme.
- **Dissolution tombstones** — body version byte with a **0x10 discriminator** (0x10 as the version byte is outside the legacy tag space, giving a versioned body without colliding with the trailing scheme-tagged signature parse); v1 reads byte-exact; `signature_out` buffer replaced by pointer+len+scheme.
- **Spawn/genesis** — child-manifest genesis signature slot scheme-tagged; `CRABS_SERIAL_VERSION` 20→21 (v20/v19 readable, still mapped to secp). Notable decision: the genesis signature signs **the genesis hash VALUE as the message** — EC schemes have no digest-input ambiguity and PQ schemes can't re-derive the legacy over-bytes form, so both signer families dispatch the stored hash directly.
- **v4 envelope minting for PQ signers** — mint/refresh switched to `crypto_key_envelope_create_ex` (recipient capability pins enc_alg, precedence over the config write default with the write mask still gating); the `enc_alg 0x00` secp ECIES v4 write path is enabled via a new **v4-secp write enum (`CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4`, id 3)** — 0x00 was always a defined v4 alg with working accept bits; this completes the 0x04 unified-format design, so PQ signers can serve secp-only recipients.
- **CLI custody + wrapper seams** — `key import --scheme {secp256k1|p384|mldsa65} [--key-id]` restores PQ snapshot custody through `state_set_node_key_ex`; the node/wasm wrapper op seams (triggers, OT appliers, equivocation reports, define-op) sign with the machine's INSTALLED identity through the dispatch layer (secp outputs stay byte-identical). Also: re-key refuses REVOKED custody and the live default key write is preserved against concurrent replacement (1860a14).

**Still deferred:** the dual-split property-harness extension (stress+property harness, plan 2026-10-16 — land alongside its next execution); lattice CP-ABE (its own plan, in the openabe-c fork); per-machine lineage PQ keys (optional); SLH-DSA wiring (ML-DSA suffices; available from the same backend); PQ for Raft transport (per-machine PQ keys cover payload signing; Raft transport stays delegated to the host transport per the documented trust model). Three seams remain secp-pinned and are documented follow-ons in the d.ts files: `Operation.addAttestation` (attaches a 64-byte secp signature only — the v3 wire PARSES but does not attach through the seam), PQ-recipient envelope minting (recipient classical key required), and `state migrate` re-enrollment (still registers the fixed 33-byte `register_user` slot).
