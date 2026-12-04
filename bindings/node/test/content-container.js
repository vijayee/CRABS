'use strict';

// Dual-split content container seams (phase-3a Task 3, crabs-node): the C
// battery pins the wire layout (test_crypto.cpp TestContentContainer); this
// battery mirrors the wasm binding's (bindings/wasm/test/content-container.js)
// with string / Buffer-shaped arguments (seal accepts a string plaintext,
// UTF-8 encoded exactly as the wasm seam encodes it). Content.seal/open over crypto_content_seal/
// open — the at-rest/transit envelope whose CEK halves survive EITHER a
// classical pairing break OR an ML-KEM break.
//
// Config conventions (shared with the Task-2 envelope surfaces): seal takes
// a `config` OPTION (the packed 15-byte image) or defaults to the machine's
// live config — whose default content_write is ABE-only, so dual-split
// writes pass the packed image explicitly; open's packed config is REQUIRED
// and its content ACCEPT mask gates before the container is touched.
//
// Failure surfacing (the C seam contract, verbatim): 'alg_disabled' for a
// config/mask refusal (classic-only WRITE config refuses seal too),
// 'unauthorized' for the no-oracle refusals (missing seal sk refuses BEFORE
// the container is parsed — indistinguishable from a non-qualifying key or
// tampering), 'invalid_param' for malformed/truncated containers.

const assert = require('assert');
const { Node, KeyEnvelope, Content } = require('..');

const payload = Buffer.from('dual-split content payload', 'utf8');
const node = new Node('admin', { ordering: 'hlc' });

// The machine's LIVE packed config: default content_write is abe-only (the
// classic encrypt() path) and the content accept mask admits BOTH formats.
const defaultConfig = node.getCryptoConfig();
assert.strictEqual(defaultConfig.length, 15, 'packed config image is 15 bytes');

function configWithField(offset, value) {
  const copy = Buffer.from(defaultConfig);
  copy[offset] = value;
  return copy;
}

// ------------------------------------------------------------------
// 1. Dual-split round trip: seal under a role policy + the reader's
//    ML-KEM-768 seal key (explicit dual-split write config — the live
//    default is abe-only), then open with the reader key + the matching
//    seal sk → plaintext equality. The container magic is the one wire
//    pin an opaque format still carries ('CCS1', Content Container v1).
// ------------------------------------------------------------------
const kem = KeyEnvelope.generateMlkem768Keypair();
assert.strictEqual(kem.publicKeyHex.length, 2368,
  'the ML-KEM-768 public key is the 1184-byte C shape');
const readerKey = node.abeKeygen('role:member');
const dualWriteConfig = configWithField(5, 1);   // CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED
const container = Content.seal(node, 'role_member', kem.publicKeyHex,
                               payload, { config: dualWriteConfig });
assert(Buffer.isBuffer(container) && container.length > 0,
  'seal returns the container bytes');
assert.strictEqual(container.subarray(0, 4).toString('latin1'),
  'CCS1', 'the container carries the CCS1 v1 magic');
const opened = Content.open(defaultConfig, readerKey, container,
                            { sealSecretKeyHex: kem.secretKeyHex });
assert.ok(opened.equals(payload), 'open recovers the exact plaintext');

// A raw binary plaintext (not just UTF-8 strings) round trips byte-exact.
const binary = Buffer.alloc(512);
for (let byteIndex = 0; byteIndex < binary.length; byteIndex++) {
  binary[byteIndex] = byteIndex & 0xFF;
}
const binaryContainer = Content.seal(node, 'role_member', kem.publicKeyHex,
                                     binary, { config: dualWriteConfig });
const binaryOpened = Content.open(defaultConfig, readerKey, binaryContainer,
                                  { sealSecretKeyHex: kem.secretKeyHex });
assert.ok(binaryOpened.equals(binary), 'a binary plaintext round trips byte-exact');

// A string plaintext is UTF-8 encoded — the SAME encoding the wasm seam
// applies (bindings-core.js Content.seal's encodeText) — so sealing the
// string and its Buffer.from(..., 'utf8') bytes opens to the IDENTICAL
// plaintext (the containers themselves differ only in their random CEK
// framing, so byte-equality across the two seal calls is not pinned).
const stringPayload = 'string plaintext — utf8 ✓ multi-byte';
const stringContainer = Content.seal(node, 'role_member', kem.publicKeyHex,
                                     stringPayload, { config: dualWriteConfig });
const stringOpened = Content.open(defaultConfig, readerKey, stringContainer,
                                  { sealSecretKeyHex: kem.secretKeyHex });
assert.ok(stringOpened.equals(Buffer.from(stringPayload, 'utf8')),
  'a string plaintext round trips via its UTF-8 bytes');
const stringBytesContainer = Content.seal(node, 'role_member', kem.publicKeyHex,
    Buffer.from(stringPayload, 'utf8'), { config: dualWriteConfig });
const stringBytesOpened = Content.open(defaultConfig, readerKey,
    stringBytesContainer, { sealSecretKeyHex: kem.secretKeyHex });
assert.ok(stringOpened.equals(stringBytesOpened),
  'sealing a string opens to the same plaintext as sealing its UTF-8 bytes (wasm parity)');
readerKey.destroy();

// ------------------------------------------------------------------
// 2. Write-side config gate: the live default content_write is ABE-only,
//    so seal WITHOUT a dual-split config — no option at all, or an
//    explicit classic-only one — refuses with the documented ALG_DISABLED
//    code verbatim (the C seam's gate). Legacy ABE content writes via
//    node.encrypt are untouched (test/abe.js stays green).
// ------------------------------------------------------------------
assert.throws(
  () => Content.seal(node, 'role_member', kem.publicKeyHex, payload),
  (refusal) => refusal instanceof Error && /alg_disabled/.test(refusal.message),
  'the machine\'s abe-only live config refuses the dual-split seal with alg_disabled verbatim');
const classicOnlyConfig = Buffer.alloc(15);
classicOnlyConfig[1] = 0x01;   // envelopeAcceptMask: v3-secp256k1 read only
classicOnlyConfig[6] = 0x01;   // contentAcceptMask: abe-only reads only
classicOnlyConfig[11] = 0x07;
assert.throws(
  () => Content.seal(node, 'role_member', kem.publicKeyHex, payload,
                     { config: classicOnlyConfig }),
  (refusal) => refusal instanceof Error && /alg_disabled/.test(refusal.message),
  'an explicit classic-only config refuses the dual-split seal too');

// ------------------------------------------------------------------
// 3. Read-side accept mask: an ABE-only content mask refuses open with
//    alg_disabled verbatim BEFORE the container bytes are touched — the
//    same documented decrypt-seam gate code the envelope decrypt uses.
// ------------------------------------------------------------------
const abeOnlyAcceptConfig = configWithField(6, 0x01);   // abe-only reads only
const memberKey = node.abeKeygen('role:member');
assert.throws(
  () => Content.open(abeOnlyAcceptConfig, memberKey, container,
                     { sealSecretKeyHex: kem.secretKeyHex }),
  (refusal) => refusal instanceof Error && /alg_disabled/.test(refusal.message),
  'an abe-only content accept mask refuses open with alg_disabled verbatim');

// ------------------------------------------------------------------
// 4. Non-qualifying reader key → unauthorized (the ABE half fails with
//    the same signal tampering produces — no policy-enumeration oracle).
// ------------------------------------------------------------------
const stranger = node.abeKeygen('role:pleb');
assert.throws(
  () => Content.open(defaultConfig, stranger, container,
                     { sealSecretKeyHex: kem.secretKeyHex }),
  (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
  'a non-qualifying reader key refuses unauthorized');

// ------------------------------------------------------------------
// 5. Missing / wrong seal secret → unauthorized (no oracle: a missing PQ
//    half refuses BEFORE the container is parsed, a wrong sk's
//    decapsulation is silent until the GCM tag refuses).
// ------------------------------------------------------------------
assert.throws(
  () => Content.open(defaultConfig, memberKey, container),
  (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
  'a container open without the seal sk refuses unauthorized (no-oracle)');
const strangerKem = KeyEnvelope.generateMlkem768Keypair();
assert.throws(
  () => Content.open(defaultConfig, memberKey, container,
                     { sealSecretKeyHex: strangerKem.secretKeyHex }),
  (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
  'a wrong (stranger) seal sk refuses the SAME unauthorized — no oracle');

// ------------------------------------------------------------------
// 6. Tampered container → unauthorized; truncated container → typed
//    invalid_param (the strict parse gate, distinct from the crypto
//    refusal family).
// ------------------------------------------------------------------
const tampered = Buffer.from(container);
tampered[tampered.length - 1] ^= 0x01;
assert.throws(
  () => Content.open(defaultConfig, memberKey, tampered,
                     { sealSecretKeyHex: kem.secretKeyHex }),
  (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
  'a tampered container refuses unauthorized');
assert.throws(
  () => Content.open(defaultConfig, memberKey, container.subarray(0, 600),
                     { sealSecretKeyHex: kem.secretKeyHex }),
  (refusal) => refusal instanceof Error && /invalid_param/.test(refusal.message),
  'a truncated container refuses with the typed parse refusal');
assert.throws(
  () => Content.open(defaultConfig, memberKey, Buffer.alloc(0),
                     { sealSecretKeyHex: kem.secretKeyHex }),
  /empty container refuses/,
  'an empty container refuses at the binding boundary');

// ------------------------------------------------------------------
// 7. Shape refusals at the binding boundary (typed, before any staging):
//    empty / overlong policy, wrong seal-pk shape, a plaintext that is
//    neither string nor byte view, wrong config image shapes, a destroyed
//    reader key.
// ------------------------------------------------------------------
assert.throws(
  () => Content.seal(node, '', kem.publicKeyHex, payload,
                     { config: dualWriteConfig }),
  /policy must be a non-empty string/,
  'an empty policy refuses at the binding boundary');
assert.throws(
  () => Content.seal(node, 'role_member'.repeat(64), kem.publicKeyHex, payload,
                     { config: dualWriteConfig }),
  /policy must be a non-empty string of at most 255 bytes/,
  'an over-long policy refuses at the binding boundary');
assert.throws(
  () => Content.seal(node, 'role_member', 'aabb', payload,
                     { config: dualWriteConfig }),
  /sealPublicKeyHex must be 2368 hex characters/,
  'a wrong-shaped seal public key refuses with the shape refusal');
assert.throws(
  () => Content.seal(node, 'role_member', kem.publicKeyHex, { notBytes: true },
                     { config: dualWriteConfig }),
  /plaintext must be a string, Buffer, or Uint8Array/,
  'a plaintext that is neither string nor byte view refuses at the binding boundary');
assert.throws(
  () => Content.seal(node, 'role_member', kem.publicKeyHex, payload,
                     { config: Buffer.alloc(9) }),
  /config must be the packed 15-byte crypto config image/,
  'a wrong-shaped config image refuses');
assert.throws(
  () => Content.open(defaultConfig, {}, container),
  /readerKey must be a live AbeKey/,
  'open requires a live AbeKey reader key');
assert.throws(
  () => Content.open(Buffer.alloc(9), memberKey, container),
  /config must be the packed 15-byte crypto config image/,
  'open pins the packed config image shape');
const disposableKey = node.abeKeygen('role:member');
disposableKey.destroy();
assert.throws(
  () => Content.open(defaultConfig, disposableKey, container),
  /a destroyed reader key refuses/, 'a destroyed reader key refuses open');

// ------------------------------------------------------------------
// 8. Capacity-force re-seal: the seam's scratch sizing (named
//    CONTENT_SEAL_INITIAL_HEADROOM / CONTENT_SEAL_GROW_FACTOR /
//    CONTENT_SEAL_MAX_GROWS in the C seams) stages plaintext + policy +
//    8192 first, then re-seals at ×4 on the capacity refusal — growth 1×
//    → 4× → 16×. A policy carrying the maximum 43 leaves the 255-byte
//    wire cap admits expands the ABE part past that initial headroom
//    (measured ~9.5KB), so attempt one must fail capacity and the loop
//    must re-seal. The observable proof is the container EXCEEDING the
//    first-attempt cap computed here — a sub-cap container would be the
//    no-grow fast path. The plaintext is a plain Uint8Array on purpose:
//    this also pins the byte-view parity (seal and open both accept it).
// ------------------------------------------------------------------
const CONTENT_SEAL_INITIAL_HEADROOM = 8192;   // mirrors the C seam constant
const leafNames = [];
for (let firstChar = 0; firstChar < 26 && leafNames.length < 43; firstChar++) {
  for (let secondChar = 0; secondChar < 26; secondChar++) {
    leafNames.push(String.fromCharCode(97 + firstChar) +
                   String.fromCharCode(97 + secondChar));
    if (leafNames.length >= 43) break;
  }
}
const leafPolicy = leafNames.join(' or ');
const viewPayload = new Uint8Array([7, 7, 7]);
const bigLeafKey = node.abeKeygen(leafNames.join(','));
const bigLeafContainer = Content.seal(node, leafPolicy, kem.publicKeyHex,
                                      viewPayload, { config: dualWriteConfig });
const firstAttemptCap =
    viewPayload.length + Buffer.byteLength(leafPolicy) + CONTENT_SEAL_INITIAL_HEADROOM;
assert.ok(bigLeafContainer.length > firstAttemptCap,
  `a 43-leaf policy must expand past the first-attempt cap (${bigLeafContainer.length} ` +
  `vs ${firstAttemptCap}) — the grow loop re-sealed at x4`);
const bigLeafOpened = Content.open(defaultConfig, bigLeafKey, bigLeafContainer,
                                   { sealSecretKeyHex: kem.secretKeyHex });
assert.ok(Buffer.from(bigLeafOpened).equals(Buffer.from(viewPayload)),
  'the re-sealed container still opens to the exact plaintext');
// The same container opens from a plain Uint8Array view too (open parity).
const bigLeafViewOpened = Content.open(defaultConfig, bigLeafKey,
    new Uint8Array(bigLeafContainer),
    { sealSecretKeyHex: kem.secretKeyHex });
assert.ok(Buffer.from(bigLeafViewOpened).equals(Buffer.from(viewPayload)),
  'open accepts a typed-array container view like a Buffer');
bigLeafKey.destroy();

// One leaf past the wire cap = the over-cap refusal: a policy whose leaves
// would have kept pushing ABE expansion refuses at the binding boundary
// before any staging. (Even the max-leaf expansion stays far below 16× the
// initial cap, so the grow-loop-exhaustion invalid_param is unreachable
// through this seam by construction — that exhaustion is pinned C-side in
// test/test_content_container.cpp with caller-chosen capacities.)
const overCapPolicy = leafPolicy + ' or zz';
assert.throws(
  () => Content.seal(node, overCapPolicy, kem.publicKeyHex, viewPayload,
                     { config: dualWriteConfig }),
  /policy must be a non-empty string of at most/,
  'a policy over the 255-byte wire cap refuses at the binding boundary');

console.log('content-container: all assertions passed');
