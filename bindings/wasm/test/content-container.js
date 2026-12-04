'use strict';

// Dual-split content container seams (phase-3a Task 3, crabs-wasm): the
// Content class (static seal/open) over crypto_content_seal/open — the
// at-rest/transit envelope whose CEK halves survive EITHER a classical
// pairing break OR an ML-KEM break. Mirrors the node binding battery
// (bindings/node/test/content-container.js); the C battery pins the wire
// layout in test_crypto.cpp TestContentContainer.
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

const payload = 'dual-split content payload';

async function main() {
  const node = await Node.create('admin', { ordering: 'hlc' });
  const defaultConfig = node.getCryptoConfig();   // the packed 15-byte image
  assert(defaultConfig instanceof Uint8Array && defaultConfig.length === 15,
    'getCryptoConfig returns the packed 15-byte image');

  const configWithField = (offset, value) => {
    const copy = new Uint8Array(defaultConfig);
    copy[offset] = value;
    return copy;
  };

  // ------------------------------------------------------------------
  // 1. Dual-split round trip: seal under a role policy + the reader's
  //    ML-KEM-768 seal key (explicit dual-split write config — the live
  //    default is abe-only), then open with the reader key + the matching
  //    seal sk → plaintext equality. The container magic is the one wire
  //    pin an opaque format still carries ('CCS1', Content Container v1).
  // ------------------------------------------------------------------
  const kem = await KeyEnvelope.generateMlkem768Keypair();
  assert.strictEqual(kem.publicKeyHex.length, 2368,
    'the ML-KEM-768 public key is the 1184-byte C shape');
  const readerKey = node.abeKeygen('role:member');
  const dualWriteConfig = configWithField(5, 1);   // CRABS_CONTENT_ALG_DUAL_SPLIT_SEALED
  const container = await Content.seal(node, 'role_member', kem.publicKeyHex,
                                       payload, { config: dualWriteConfig });
  assert.ok(container instanceof Uint8Array && container.length > 0,
    'seal returns the container bytes');
  assert.strictEqual(
    String.fromCharCode(container[0], container[1], container[2], container[3]),
    'CCS1', 'the container carries the CCS1 v1 magic');
  const opened = await Content.open(defaultConfig, readerKey, container,
                                    { sealSecretKeyHex: kem.secretKeyHex });
  assert.ok(Buffer.from(opened).equals(Buffer.from(payload)),
    'open recovers the exact plaintext');

  // Plaintext shapes: raw byte views and the empty payload round trip too.
  const binary = new Uint8Array(512);
  for (let byteIndex = 0; byteIndex < binary.length; byteIndex++) {
    binary[byteIndex] = byteIndex & 0xFF;
  }
  const binaryContainer = await Content.seal(node, 'role_member',
      kem.publicKeyHex, binary, { config: dualWriteConfig });
  const binaryOpened = await Content.open(defaultConfig, readerKey,
      binaryContainer, { sealSecretKeyHex: kem.secretKeyHex });
  assert.ok(Buffer.from(binaryOpened).equals(Buffer.from(binary)),
    'a byte-view plaintext round trips byte-exact');
  const emptyContainer = await Content.seal(node, 'role_member',
      kem.publicKeyHex, '', { config: dualWriteConfig });
  const emptyOpened = await Content.open(defaultConfig, readerKey,
      emptyContainer, { sealSecretKeyHex: kem.secretKeyHex });
  assert.strictEqual(emptyOpened.length, 0, 'the empty payload round trips');

  // String-vs-bytes parity: a string seals as its UTF-8 bytes (node mirrors
  // this exact encoding post-parity), so sealing the string and its
  // Buffer.from(..., 'utf8') bytes opens to the IDENTICAL plaintext (the
  // containers differ only in their random CEK framing).
  const utf8Payload = 'utf8 parity — multi-byte ✓';
  const utf8StringOpened = await Content.open(defaultConfig, readerKey,
      await Content.seal(node, 'role_member', kem.publicKeyHex, utf8Payload,
                         { config: dualWriteConfig }),
      { sealSecretKeyHex: kem.secretKeyHex });
  const utf8BytesOpened = await Content.open(defaultConfig, readerKey,
      await Content.seal(node, 'role_member', kem.publicKeyHex,
                         Buffer.from(utf8Payload, 'utf8'),
                         { config: dualWriteConfig }),
      { sealSecretKeyHex: kem.secretKeyHex });
  assert.ok(Buffer.from(utf8StringOpened).equals(Buffer.from(utf8BytesOpened)),
    'a string plaintext seals as its UTF-8 bytes (cross-binding parity)');
  readerKey.destroy();

  // ------------------------------------------------------------------
  // 2. Write-side config gate: the live default content_write is ABE-only
  //    (the classic encrypt() path), so seal WITHOUT a dual-split config —
  //    no option at all, or an explicit classic-only one — refuses with the
  //    documented ALG_DISABLED code verbatim (the C seam's gate). Legacy
  //    ABE content writes via node.encrypt are untouched.
  // ------------------------------------------------------------------
  await assert.rejects(
    () => Content.seal(node, 'role_member', kem.publicKeyHex, payload),
    (refusal) => refusal instanceof Error && /alg_disabled/.test(refusal.message),
    'the machine\'s abe-only live config refuses the dual-split seal with alg_disabled verbatim');
  const classicOnlyConfig = new Uint8Array(15);
  classicOnlyConfig[1] = 0x01;   // envelopeAcceptMask: v3-secp256k1 read only
  classicOnlyConfig[6] = 0x01;   // contentAcceptMask: abe-only reads only
  classicOnlyConfig[11] = 0x07;
  await assert.rejects(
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
  await assert.rejects(
    () => Content.open(abeOnlyAcceptConfig, memberKey, container,
                       { sealSecretKeyHex: kem.secretKeyHex }),
    (refusal) => refusal instanceof Error && /alg_disabled/.test(refusal.message),
    'an abe-only content accept mask refuses open with alg_disabled verbatim');

  // ------------------------------------------------------------------
  // 4. Non-qualifying reader key → unauthorized (the ABE half fails with
  //    the same signal tampering produces — no policy-enumeration oracle).
  // ------------------------------------------------------------------
  const stranger = node.abeKeygen('role:pleb');
  await assert.rejects(
    () => Content.open(defaultConfig, stranger, container,
                       { sealSecretKeyHex: kem.secretKeyHex }),
    (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
    'a non-qualifying reader key refuses unauthorized');

  // ------------------------------------------------------------------
  // 5. Missing / wrong seal secret → unauthorized (no oracle: a missing
  //    PQ half refuses BEFORE the container is parsed, a wrong sk's
  //    decapsulation is silent until the GCM tag refuses).
  // ------------------------------------------------------------------
  await assert.rejects(
    () => Content.open(defaultConfig, memberKey, container),
    (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
    'a container open without the seal sk refuses unauthorized (no-oracle)');
  const strangerKem = await KeyEnvelope.generateMlkem768Keypair();
  await assert.rejects(
    () => Content.open(defaultConfig, memberKey, container,
                       { sealSecretKeyHex: strangerKem.secretKeyHex }),
    (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
    'a wrong (stranger) seal sk refuses the SAME unauthorized — no oracle');

  // ------------------------------------------------------------------
  // 6. Tampered container → unauthorized; truncated container → typed
  //    invalid_param (the strict parse gate, distinct from the crypto
  //    refusal family).
  // ------------------------------------------------------------------
  const tampered = new Uint8Array(container);
  tampered[tampered.length - 1] ^= 0x01;
  await assert.rejects(
    () => Content.open(defaultConfig, memberKey, tampered,
                       { sealSecretKeyHex: kem.secretKeyHex }),
    (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
    'a tampered container refuses unauthorized');
  await assert.rejects(
    () => Content.open(defaultConfig, memberKey, container.subarray(0, 600),
                       { sealSecretKeyHex: kem.secretKeyHex }),
    (refusal) => refusal instanceof Error && /invalid_param/.test(refusal.message),
    'a truncated container refuses with the typed parse refusal');
  await assert.rejects(
    () => Content.open(defaultConfig, memberKey, new Uint8Array(0),
                       { sealSecretKeyHex: kem.secretKeyHex }),
    /expected the container Content.seal returned/,
    'an empty container refuses at the binding boundary');

  // ------------------------------------------------------------------
  // 7. Shape refusals at the binding boundary (typed, before any staging):
  //    empty / overlong policy, wrong seal-pk shape, wrong config shape,
  //    absent config on open, a destroyed reader key.
  // ------------------------------------------------------------------
  await assert.rejects(
    () => Content.seal(node, '', kem.publicKeyHex, payload,
                       { config: dualWriteConfig }),
    /policy must be a non-empty string/,
    'an empty policy refuses at the binding boundary');
  await assert.rejects(
    () => Content.seal(node, 'role_member'.repeat(64), kem.publicKeyHex, payload,
                       { config: dualWriteConfig }),
    /policy must be at most 255/,
    'an over-long policy refuses at the binding boundary');
  await assert.rejects(
    () => Content.seal(node, 'role_member', 'aabb', payload,
                       { config: dualWriteConfig }),
    /sealPublicKeyHex must be 2368 hex characters/,
    'a wrong-shaped seal public key refuses with the shape refusal');
  await assert.rejects(
    () => Content.seal(node, 'role_member', kem.publicKeyHex, payload,
                       { config: new Uint8Array(9) }),
    /config must be the packed 15-byte crypto config image/,
    'a wrong-shaped config image refuses');
  await assert.rejects(
    () => Content.open(defaultConfig, {}, container),
    /expected a live AbeKey/,
    'open requires a live AbeKey reader key');
  await assert.rejects(
    () => Content.open(new Uint8Array(9), memberKey, container),
    /config must be the packed 15-byte crypto config image/,
    'open pins the packed config image shape');
  const disposableKey = node.abeKeygen('role:member');
  disposableKey.destroy();
  await assert.rejects(
    () => Content.open(defaultConfig, disposableKey, container),
    /a destroyed key refuses/, 'a destroyed reader key refuses open');

  // ------------------------------------------------------------------
  // 8. Capacity-force re-seal: the C seam's scratch sizing (named
  //    CONTENT_SEAL_INITIAL_HEADROOM / CONTENT_SEAL_GROW_FACTOR /
  //    CONTENT_SEAL_MAX_GROWS in wasm_helpers.c) stages plaintext +
  //    policy + 8192 first, then re-seals at ×4 on the capacity refusal
  //    — growth 1× → 4× → 16×. A policy carrying the maximum 43 leaves
  //    the 255-byte wire cap admits expands the ABE part past that
  //    initial headroom (measured ~9.5KB), so attempt one must fail
  //    capacity and the loop must re-seal. The observable proof is the
  //    container EXCEEDING the first-attempt cap computed here — a
  //    sub-cap container would be the no-grow fast path.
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
  const bigLeafContainer = await Content.seal(node, leafPolicy, kem.publicKeyHex,
                                              viewPayload,
                                              { config: dualWriteConfig });
  const firstAttemptCap = viewPayload.length + leafPolicy.length +
                          CONTENT_SEAL_INITIAL_HEADROOM;   // ASCII: chars == UTF-8 bytes
  assert.ok(bigLeafContainer.length > firstAttemptCap,
    `a 43-leaf policy must expand past the first-attempt cap ` +
    `(${bigLeafContainer.length} vs ${firstAttemptCap}) — the grow loop re-sealed at x4`);
  const bigLeafOpened = await Content.open(defaultConfig, bigLeafKey,
      bigLeafContainer, { sealSecretKeyHex: kem.secretKeyHex });
  assert.ok(Buffer.from(bigLeafOpened).equals(Buffer.from(viewPayload)),
    'the re-sealed container still opens to the exact plaintext');
  bigLeafKey.destroy();

  // One leaf past the wire cap = the over-cap refusal: a policy whose
  // leaves would have kept pushing ABE expansion refuses at the binding
  // boundary before any staging. (Even the max-leaf expansion stays far
  // below 16× the initial cap, so the grow-loop-exhaustion invalid_param
  // is unreachable through this seam by construction — that exhaustion is
  // pinned C-side in test/test_content_container.cpp with caller-chosen
  // capacities.)
  const overCapPolicy = leafPolicy + ' or zz';
  await assert.rejects(
    () => Content.seal(node, overCapPolicy, kem.publicKeyHex, viewPayload,
                       { config: dualWriteConfig }),
    /policy must be at most/,
    'a policy over the 255-byte wire cap refuses at the binding boundary');

  console.log('content-container: all assertions passed');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
