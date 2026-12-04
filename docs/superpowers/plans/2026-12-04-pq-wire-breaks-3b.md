# PQ Wire Breaks (Phase 3b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Lift the Phase-2 fail-closed gates: PQ-identity (P-384/ML-DSA-65) machines can attest, dissolve, spawn, mint/refresh key envelopes, and restore custody, via scheme-tagged wires that remain backward-readable (every new format READS its predecessor and maps it to secp256k1, per the established v20/op-v7 conventions).

**Architecture:** Three real wire breaks (attestation format byte 0x02→0x03 with scheme-tagged sig; tombstone body version with scheme-tagged sig; snapshot v20→v21 for the genesis signature slot) plus three gate-lifts onto already-scheme-tagged formats (key-envelope mint/refresh switches to `crypto_key_envelope_create_ex` v4 unified format — including allowing v4 writes with `enc_alg 0x00` secp ECIES so PQ signers can serve secp-only recipients; CLI `key import --scheme`; node/wasm wrapper seams sign with the machine's installed identity instead of the mint-time secp pair). Conventions: `scheme(1)+len(4le)+bytes` tags, registry-exact size validation on write AND read, bounds-before-alloc.

**Ground rules:** every new format maps legacy reads to ECDSA_SECP256K1 fail-open-for-legacy/fail-closed-for-tamper; `CRABS_SERIAL_VERSION` 20→21 only where the genesis slot changes (Task 3); binding behavior tests green after the wrap seams change (Task 5's node/wasm changes alter PQ-rekey behavior deliberately — secp default stays byte-identical); house style; no Co-Authored-By.

**Surface references (from the 2026-12-04 exploration, file:line):** attestation: lineage.h:32/38-39/95-104, lineage.c:128-149/195-248/263-290/300-352, tests test_lineage.cpp:385-507; tombstone: lineage.h:591-608, lineage.c:2160-2274, tests :2525-2706; genesis: data_model.h:430, serialization.c:2360/3120-3124, lineage.c:1507-1512, tests :910-963; envelope mint: state_machine.c:3213-3254, crabs_node.cc:5967-5988, crypto.h v4 block, tests test_crypto.cpp:963-1032; CLI import: cli.c:700-870, cli.h:41-53; wrapper seams: crabs_node.cc:3022/3960/4409/5452/5596, wasm_helpers.c:620-627/514.

---

### Task 1: Attestation v0x03 — scheme-tagged signature

**Wire v0x03:** canonical body unchanged (it already hashes over version byte + fields); after-body sig becomes `sig_scheme(1) + sig_len(4le) + sig(...)` replacing the fixed-64 slot. `CRABS_ATTESTATION_FORMAT_VERSION` 0x02→0x03; writer refuses schemes unknown/unregistered (registry-exact size via `crypto_dispatch_signature_size`); reader: 0x03 parses tagged, 0x02 reads the fixed 64-byte slot mapping sig_scheme=ECDSA_SECP256K1 (byte-exact legacy reads).
**API:** `attestation_t.signature` → pointer+len+scheme (mirror op-v7 struct conventions + `operation_signature_set`-style single store); `attestation_verify(parent_public_key[33]...)` gains `attestation_verify_ex(parent_pk, pk_len, expected_scheme, attestation)` (legacy verify = secp-only gate unchanged); `attestation_create` gate lift (lineage.c:195) — scheme comes from the signing node identity via `crypto_dispatch_sign`; tip gate (lineage.c:263) becomes scheme-aware (`attestation_verify_by_lineage_key` accepts scheme-matching tips).

**Tests:** P-384-identity machine attests + verifies + serializes + reloads; ML-DSA-65 attestations; v0x02 legacy byte-exact reads (fixture surgery pattern from SnapshotV19FixtureStillLoads); truncation sweep on the tagged sig region; tamper/scheme-mismatch refuses; existing secp attestation tests unchanged-green; op-carried attestation wire (serialization.c:4055-4086) handles both versions. **Gates:** native suite + full. **Commit** `feat(lineage): scheme-tagged attestations (v3 wire, v2 readable)`.

### Task 2: Dissolution tombstone scheme tags

Tombstone body gains a format version byte (v1: secp fixed-64 legacy — keep byte-exact; v2: `sig_scheme(1)+sig_len(4le)+sig`) replacing the plain 64-byte append at lineage.c:2237-2267; `CRABS_DISSOLUTION_WIRE_MAX` recomputed to bound the tagged form (`CRABS_MAX_SIG_SIZE`); `signature_out[CRABS_SIG_SIZE]` (lineage.h:592) → pointer+len+scheme; gate lift (lineage.c:2175) signs via identity scheme; receiver parses both versions.
**Tests:** P-384/ML-DSA tombstone round trips through `lineage_op_receive_dissolution`; v1 byte-exact reads; truncate/tamper refusal; existing tombstone tests green. **Commit** `feat(lineage): scheme-tagged dissolution tombstones`.

### Task 3: Spawn/genesis — snapshot v21

`genesis_attestation_signature[CRABS_SIG_SIZE]` (data_model.h:430) → pointer+len+scheme struct; child-manifest wire: v21 writes `sig_scheme(1)+len(4le)+sig`, v20/v19 reads map fixed-64 → secp; `CRABS_SERIAL_VERSION` 20→21; `lineage_spawn_machine` gate lift (lineage.c:1507-1512) signs genesis with identity scheme. **Tests:** P-384 parent spawns + genesis verifies post-reload; v20 fixture surgery still loads (existing SnapshotV19-style pattern applied one version down); genesis hash+sig tests green. **Commit** `feat(lineage): scheme-tagged genesis signatures (snapshot v21, v20 readable)`.

### Task 4: Key-envelope mint/refresh via v4 unified format

Swap `state_machine_op_refresh_key` (state_machine.c:3251) + node `MintKeyEnvelope` (crabs_node.cc:5983) + any wasm envelope-mint callers to `crypto_key_envelope_create_ex`; recipient credentials drive enc_alg: P-384 classical (+ optional kem) → 0x01/0x02, secp-only recipient → **v4 with enc_alg 0x00** — REQUIRES lifting the Phase-1 `create_ex` refusal of the legacy alg (crypto.c ~2451): v4 format explicitly defines enc_alg 0x00 (the 0x04 unified format's own design); writer side validates recipient pk shape per alg (33-byte secp → 0x00; 49 → 0x01/0x02). Envelope MAX size + verify/decrypt paths already handle 0x00 in v4 (Phase 1 parser). Config: envelope_write used for NEW identities; the mint path pins alg to recipient capability (document the precedence: recipient capability > config write default — mint flows override envelope_write entirely; the WRITE mask does not gate; accept masks gate reads).
**Tests:** PQ-signed envelope to secp recipient (v4 enc_alg 0x00) round trips; PQ signer + P-384 recipient (0x01); hybrid; secp signer behavior byte-unchanged when recipient is P-384-capable; classic-only accept mask refuses PQ-signed envelopes; existing envelope tests green. **Commit** `feat(crypto): v4 envelope minting for PQ signers (enc_alg 0x00 writes enabled)`.

### Task 5: Custody + wrapper seams

**5a (CLI):** `key import --scheme {secp256k1|p384|mldsa65} [--key-id]` — variable hex decode, `state_set_node_key_ex`, the v20-trailer verify already scheme-aware (cli.c:799-802 lifts off the secp-only pin only when the imported scheme matches), secp default syntax unchanged byte-for-byte. **5b (node/wasm):** wrapper seams (`createTrigger/OtOpExecute/reportEquivocation/defineOperationType` + wasm `crabs_wasm_sign_with_node_key`) sign with the machine's INSTALLED identity via crypto_dispatch (sig_scheme stamped; scheme/identity mismatch refuses); when identity is secp the produced op bytes are byte-identical to today (pin it). Node `node_key_` member stays for mint-compat but is bypassed for signing when identity ≠ secp.
**Tests (5a):** import p384 custody → reload verify → ops sign; mldsa; legacy syntax unchanged. **Tests (5b):** PQ-rekey machine triggers/op-seams sign + verify (previously failed closed); secp byte-ID continuity test. **Commit** `feat(bindings/cli): scheme-aware custody + wrapper op signing`.

### Task 6: Pipeline + docs + closeout

Full artifact pipeline; both binding suites + native + KATs; spec §deferrals rewrite (3b landed; remaining: dual-split property-harness extension, lattice CP-ABE plan); plan checkboxes + notes; de-wonk loop + final branch review before declaring done. **Commit(s)** per pipeline.

---

### Risk register

| Risk | Mitigation |
|---|---|
| v4-enc_alg-0x00 writes confuse phase-1 "legacy constructor only" doctrine | Task 4 documents the completion of the 0x04 unified-format design (0x00 was always a defined v4 alg; accept bits already exist); test pins both alg paths |
| Snapshot v21 breaks v20 fixtures | v20/v19 reads retained + surgery tests for each retained version (phase-2 discipline) |
| Tombstone/attestation caps change transport ceilings | recompute with CRABS_MAX_SIG_SIZE; bound readers before alloc (bounds-before-alloc rule) |
| Node wrapper behavior change for PQ machines | Task 5b pins secp byte-identity + existing PQ-rekey fail-closed tests replaced by success tests |

---

### Execution notes (as landed)

- **Task 1 — Attestation v0x03 scheme-tagged signature: DONE** (d19f097). `CRABS_ATTESTATION_FORMAT_VERSION` 0x02→0x03; post-body `sig_scheme(1)+sig_len(4le)+sig` with registry-exact size validation on write AND read; 0x02 reads the fixed 64-byte slot byte-exact (mapped ECDSA_SECP256K1); `attestation_t.signature` became pointer+len+scheme (single-store setter, cleanse-on-release); `attestation_verify_ex` (legacy `attestation_verify` keeps its secp-only pin); op-carried attestation wire (serialization.c) handles both versions with truncation sweeps.
- **Task 2 — Dissolution tombstone scheme tags: DONE** (243133f; docs precision a365335; disambiguation wording + sign-failure zeroing 0cc34ff). Tagged body version byte **0x10** (see decisions below); v1 reads byte-exact; `signature_out[CRABS_SIG_SIZE]` → pointer+len+scheme; `CRABS_DISSOLUTION_WIRE_MAX` = larger of legacy/tagged encodings bounded by `CRABS_MAX_SIG_SIZE`; receiver parses both versions, tip-only verify unchanged.
- **Task 3 — Spawn/genesis snapshot v21: DONE** (81f0fc8). `genesis_attestation_signature[CRABS_SIG_SIZE]` → pointer+len+scheme on `child_manifest_entry_t`; v21 child-manifest writes `sig_scheme(1)+sig_len(4le)+sig`, v20/v19 reads map fixed-64 → secp; `CRABS_SERIAL_VERSION` 20→21; `lineage_spawn_machine` signs genesis with the identity scheme; v20 fixture surgery tests per the phase-2 discipline.
- **Task 4 — v4 envelope minting for PQ signers: DONE** (d467879; naming/composition refactor 2fcf5e0). Mint/refresh switched to `crypto_key_envelope_create_ex` via a shared mint composition helper; recipient capability pins enc_alg (write mask still gates); the Phase-1 `create_ex` refusal of the legacy alg lifted via the new write enum **`CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4` (id 3)** — enc_alg 0x00 writes now legal for secp recipients; both alg paths pinned in tests.
- **Task 5 — Custody + wrapper seams: DONE** (db784c0; re-key fix 1860a14). 5a: `key import --scheme {secp256k1|p384|mldsa65} [--key-id]` — variable hex decode through `state_set_node_key_ex`, v20-trailer verify lifts off the secp pin only when the imported scheme matches, legacy syntax byte-unchanged. 5b: node/wasm wrapper op seams (createTrigger/OtOpExecute/reportEquivocation/defineOperationType + wasm sign-with-node-key) sign with the INSTALLED identity through crypto_dispatch (scheme/identity mismatch refuses); secp output pinned byte-identical; `node_key_` kept for mint-compat but bypassed for non-secp signing. Follow-up hardening (1860a14): re-key refuses custody on a REVOKED identity and preserves the live default key against concurrent replacement, with new identity-e2e tests.
- **Task 6 — Pipeline + docs + closeout: DONE** (this commit). Full pipeline rerun off the pinned deps archives; all four wasm consumers verified sha256-identical (`build-wasm/`, `bindings/wasm/`, `examples/video_platform_p2p/public/`, `cookbook/site/dist/assets/wasm/`); tracked `bindings/wasm/{crabs.wasm,crabs.dev.wasm}` drift committed; node addon rebuilt; native full suite + both binding suites green; ASan spot pass on the lineage/attestation/serialization suites; spec §deferrals rewritten (3b landed; remaining deferrals listed there).

### Notable decisions

- **Tombstone 0x10 discriminator** — the tagged tombstone reuses the legacy body layout with a prepended `u8 body_version = 0x10`; the value is deliberately ABOVE every legal legacy leading byte, so the reader resolves v1 vs v2 from the version byte alone without lookahead. Covered by the `CRABS_DISSOLUTION_FORMAT_VERSION` disambiguation rule in `src/Lineage/lineage.h`.
- **Genesis hash-as-message for PQ** — the genesis attestation signature signs the genesis hash VALUE directly. EC schemes have no digest-input ambiguity and PQ schemes can't re-derive the legacy over-bytes form, so both signer families dispatch the stored hash as the message and the verifier mirrors it scheme-neutrally (no per-scheme serialization of pre-image bytes).
- **v4-secp write enum id 3** — enabling `enc_alg 0x00` writes is not a format change: 0x00 was always a defined v4 alg with working accept bits; the lift is a writer-side policy change expressed as the new `CRABS_ENVELOPE_ALG_ECIES_SECP256K1_V4` config value (id 3), completing the 0x04 unified-format design.
- **Re-key REVOKED refusal + default preservation** — a re-key against a revoked custody identity now refuses (fail-closed) instead of succeeding silently, and the live default key write is preserved against concurrent replacement (the fix commit 1860a14 with identity-e2e).

### Self-review checklist (fill at execution end)

- [x] Artifact freshness: full pipeline + consumers recopied, sha256-pinned, tracked drift committed
- [x] All suites green on fresh artifacts (native + wasm + node; ASan spot pass on lineage/attestation/serialization)
- [x] Spec §deferrals rewritten (3b LANDED with SHAs d19f097..1860a14; remaining = dual-split property-harness extension, lattice CP-ABE, per-machine lineage PQ keys, SLH-DSA, PQ raft transport)
- [x] Plan checkboxes + execution notes + notable decisions recorded
