'use strict';

// PQ key envelope `_ex` seams (phase-3a Task 2, crabs-wasm): the
// scheme-parameterized v4 transport primitives (KeyEnvelope class —
// create/verify/decrypt/serialize/deserialize) over the
// crypto_key_envelope_*_ex family, mirroring the native battery
// (test/test_key_envelope_v4.cpp) and the node binding battery
// (bindings/node/test/key-envelope-v4.js).
//
// Config source convention (shared with Task 1's surfaces): create takes a
// `config` OPTION (the packed 15-byte getCryptoConfig image, optionally
// modified) or defaults to the machine's live config; verify/decrypt take
// the packed image explicitly (verify/decrypt carry no machine).
//
// Scheme names mirror the registry map: 'ecdsa-secp256k1' | 'ecdsa-p384' |
// 'mldsa65' — the same names the crypto.sigWrite option accepts
// (crypto_config.h accept bits: sig 0 secp256k1 / 1 p384 / 2 mldsa65;
// envelope bits 0 v3 / 1 v4-secp / 2 p384 / 3 hybrid).
//
// Failure surfacing (the C seam contract): create/deserialize signal refusal
// by NULL only → typed invalid_param; decrypt_sk_ex surfaces its code
// VERBATIM (alg_disabled for a refused format, unauthorized for a wrong key
// or tampered blob), and verify is a boolean (a refusal IS the answer).

const assert = require('assert');
const { Node, KeyPair, KeyEnvelope } = require('..');

const payload = 'envelope-sealed capability';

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
  // 1. P-384 ECIES envelope round trip (the DEFAULT config's write alg):
  //    create → serialize → deserialize → verify → decrypt → the recovered
  //    plaintext is a live CP-ABE reader key for THIS machine's authority.
  // ------------------------------------------------------------------
  const issuer = await KeyPair.generate();   // sigWrite = secp256k1
  const reader = await KeyEnvelope.generateSigningKeypair('ecdsa-p384');
  assert.strictEqual(reader.publicKeyHex.length, 98,
    'the ecdsa-p384 public key is the 49-byte C shape (98 hex)');
  const envelope = await KeyEnvelope.create(node, {
    signingSecretKeyHex: issuer.privateKeyHex(),
    recipientPublicKeyHex: reader.publicKeyHex,
    recipientKeyIdHex: '11'.repeat(32),
    userId: 'alice',
    attributes: 'role:admin',
    stateVersion: 7,
    issuedAt: 1000,
  });
  const wire = envelope.serialize();
  assert.ok(wire instanceof Uint8Array && wire.length > 0,
    'serialize returns the v4 wire bytes');
  const loaded = await KeyEnvelope.deserialize(wire);
  assert.ok(
    await KeyEnvelope.verify(defaultConfig, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', loaded, 2000),
    'the issuer key verifies under the signed scheme');
  assert.ok(
    await KeyEnvelope.verify(defaultConfig, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', wire, 2000),
    'verify accepts the raw wire bytes too');
  const plain = await KeyEnvelope.decrypt(defaultConfig, loaded,
                                          { classicalSecretKeyHex: reader.secretKeyHex });
  assert.ok(plain instanceof Uint8Array && plain.length > 0,
    'decrypt recovers the sealed ABE key');
  const recoveredKey = node.abeKeyFromWire(plain);
  const sealed = node.encrypt(payload, 'role_admin');
  assert.ok(Buffer.from(node.abeDecrypt(recoveredKey, sealed)).equals(Buffer.from(payload)),
    'the envelope-recovered key decrypts (sk_abe round-tripped)');
  recoveredKey.destroy();
  loaded.destroy();
  envelope.destroy();

  // ------------------------------------------------------------------
  // 2. Hybrid ML-KEM round trip: config's envelope_write byte → hybrid, the
  //    recipient carries P-384 + ML-KEM-768 material, decrypt needs the
  //    KEM secret — and hybrid WITHOUT one refuses with the SAME
  //    unauthorized a wrong key produces (no error oracle).
  // ------------------------------------------------------------------
  const hybridConfig = configWithField(0, 2);
  const kemReader = await KeyEnvelope.generateMlkem768Keypair();
  assert.strictEqual(kemReader.publicKeyHex.length, 2368,
    'the ML-KEM-768 public key is the 1184-byte C shape');
  assert.strictEqual(kemReader.secretKeyHex.length, 4800,
    'the ML-KEM-768 secret key is the 2400-byte C shape (4800 hex)');
  const hybridEnvelope = await KeyEnvelope.create(node, {
    signingSecretKeyHex: issuer.privateKeyHex(),
    recipientPublicKeyHex: reader.publicKeyHex,
    recipientKemPublicKeyHex: kemReader.publicKeyHex,
    userId: 'hybrid-reader',
    attributes: 'role:admin',
    config: hybridConfig,
  });
  const hybridWire = hybridEnvelope.serialize();
  // The frozen v4 wire adds exactly the ML-KEM-768 kem_ct capsule over the
  // classic form (kem_ct_len is fixed-width either way; every other field is
  // the same shape for the same recipient/attributes).
  assert.strictEqual(hybridWire.length - wire.length, 1088,
    'the hybrid wire carries exactly the 1088-byte ML-KEM-768 kem_ct delta');
  const hybridLoaded = await KeyEnvelope.deserialize(hybridWire);
  const hybridPlain = await KeyEnvelope.decrypt(
      defaultConfig, hybridLoaded,
      { classicalSecretKeyHex: reader.secretKeyHex,
        kemSecretKeyHex: kemReader.secretKeyHex });
  const hybridKey = node.abeKeyFromWire(hybridPlain);
  assert.ok(Buffer.from(node.abeDecrypt(hybridKey, sealed)).equals(Buffer.from(payload)),
    'the hybrid-recovered key decrypts (kem secret required and sufficient)');
  hybridKey.destroy();
  hybridLoaded.destroy();
  hybridEnvelope.destroy();
  await assert.rejects(
    () => KeyEnvelope.decrypt(defaultConfig, hybridWire,
                              { classicalSecretKeyHex: reader.secretKeyHex }),
    (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
    'hybrid decrypt without the kem secret refuses with the no-oracle unauthorized');

  // ------------------------------------------------------------------
  // 3. A fully-PQ envelope: an ML-DSA-65-signed envelope round trips
  //    through the same seams (scheme parameterization end to end). The
  //    signing sk shape is the 4032-byte C size, the expectedScheme name
  //    maps to the DILITHIUM_3 id, and the verify pk gate is the 1952-byte
  //    ML-DSA public key.
  // ------------------------------------------------------------------
  const mldsaConfig = configWithField(10, 0x09);
  const pqSigner = await KeyEnvelope.generateSigningKeypair('mldsa65');
  assert.strictEqual(pqSigner.publicKeyHex.length, 3904,
    'the ML-DSA-65 public key is the 1952-byte C shape');
  assert.strictEqual(pqSigner.secretKeyHex.length, 8064,
    'the ML-DSA-65 secret key is the 4032-byte C shape (8064 hex)');
  const pqEnvelope = await KeyEnvelope.create(node, {
    signingSecretKeyHex: pqSigner.secretKeyHex,
    recipientPublicKeyHex: reader.publicKeyHex,
    userId: 'pq-reader',
    attributes: 'role:admin',
    config: mldsaConfig,
  });
  const pqWire = pqEnvelope.serialize();
  assert.ok(
    await KeyEnvelope.verify(mldsaConfig, pqSigner.publicKeyHex, 'mldsa65',
                             await KeyEnvelope.deserialize(pqWire), 0),
    'the mldsa65-signed envelope verifies under its scheme');
  // The envelope's own scheme byte must EQUAL the expectation: a mismatched
  // expectation refuses FALSE (no downgrade via a flipped wire byte).
  assert.strictEqual(
    await KeyEnvelope.verify(defaultConfig, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', pqWire, 0),
    false,
    'a wrong expectedScheme refuses false (the envelope scheme byte must match)');
  const pqPlain = await KeyEnvelope.decrypt(
      defaultConfig, pqWire, { classicalSecretKeyHex: reader.secretKeyHex });
  assert.ok(pqPlain.length > 0, 'the mldsa65-signed envelope still opens');
  pqEnvelope.destroy();

  // ------------------------------------------------------------------
  // 4. Config-mask refusals, VERBATIM:
  //    - decrypt under a classic-accept-only config → alg_disabled (the C
  //      decrypt seam's documented gate code);
  //    - verify under a config whose sig mask clears the envelope scheme →
  //      false.
  // ------------------------------------------------------------------
  const classicOnlyConfig = new Uint8Array(15);
  classicOnlyConfig[1] = 0x01;   // envelopeAcceptMask: v3-secp256k1 read only
  classicOnlyConfig[6] = 0x03;
  classicOnlyConfig[11] = 0x07;
  await assert.rejects(
    () => KeyEnvelope.decrypt(classicOnlyConfig, wire,
                              { classicalSecretKeyHex: reader.secretKeyHex }),
    (refusal) => refusal instanceof Error && /alg_disabled/.test(refusal.message),
    'a classic-accept-only mask refuses the v4 envelope decrypt with alg_disabled verbatim');
  const noSecpMask = configWithField(11, 0x06);   // secp bit off
  assert.strictEqual(
    await KeyEnvelope.verify(noSecpMask, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', wire, 0),
    false,
    'a cleared sig accept bit refuses envelope verification (false, not an error)');

  // ------------------------------------------------------------------
  // 5. Expiry enforcement rides verify (boundary convention: valid AT the
  //    boundary, expired strictly past it; 0 = no expiry).
  // ------------------------------------------------------------------
  const expiring = await KeyEnvelope.create(node, {
    signingSecretKeyHex: issuer.privateKeyHex(),
    recipientPublicKeyHex: reader.publicKeyHex,
    userId: 'expiring-reader',
    attributes: 'role:admin',
    expiresAt: 1000,
  });
  const expiringWire = expiring.serialize();
  assert.ok(
    await KeyEnvelope.verify(defaultConfig, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', expiringWire, 1000),
    'the envelope is valid AT its expiry boundary');
  assert.strictEqual(
    await KeyEnvelope.verify(defaultConfig, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', expiringWire, 1001),
    false,
    'the envelope is expired strictly past its boundary');
  expiring.destroy();

  // ------------------------------------------------------------------
  // 5b. nowMs validation lands BEFORE the wire-byte envelope resolution —
  //     an out-of-range nowMs throws a typed RangeError with no temporary
  //     handle live (a wire arg parses a temporary that would otherwise
  //     leak), and verify stays usable right afterwards.
  // ------------------------------------------------------------------
  await assert.rejects(
    () => KeyEnvelope.verify(defaultConfig, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', wire, -1),
    (refusal) => refusal instanceof RangeError &&
        /nowMs must be a non-negative whole number/.test(refusal.message),
    'a negative nowMs refuses as a typed RangeError');
  assert.ok(
    await KeyEnvelope.verify(defaultConfig, issuer.publicKeyHex(),
                             'ecdsa-secp256k1', wire, 2000),
    'verify still works after the nowMs refusal');

  // ------------------------------------------------------------------
  // 6. Wrong recipient → unauthorized (AEAD tag failure, indistinguishable
  //    from tampering by design).
  // ------------------------------------------------------------------
  const stranger = await KeyEnvelope.generateSigningKeypair('ecdsa-p384');
  await assert.rejects(
    () => KeyEnvelope.decrypt(defaultConfig, wire,
                              { classicalSecretKeyHex: stranger.secretKeyHex }),
    (refusal) => refusal instanceof Error && /unauthorized/.test(refusal.message),
    'a non-recipient key refuses unauthorized verbatim');

  // ------------------------------------------------------------------
  // 7. Malformed inputs → typed refusals, never a crash: short/truncated
  //    wire deserialize, a legacy v3 wire through the strict v4 parser,
  //    wrong signing-key length, the legacy write alg, hybrid-without-kem,
  //    and a wrong recipient key shape.
  // ------------------------------------------------------------------
  await assert.rejects(() => KeyEnvelope.deserialize(wire.subarray(0, 40)),
    (refusal) => refusal instanceof Error && /invalid_param/.test(refusal.message),
    'a truncated wire refuses invalid_param');
  await assert.rejects(() => KeyEnvelope.deserialize(new Uint8Array(0)),
    /empty wire refuses/, 'an empty wire refuses');
  await assert.rejects(() => KeyEnvelope.deserialize(new Uint8Array(3900).fill(0x04)),
    (refusal) => refusal instanceof Error && /invalid_param/.test(refusal.message),
    'a garbage v4-length blob refuses invalid_param (length gates, not corruption)');

  // Phase 3b Task 4: the mint wire is ALWAYS the unified v4 form now — the
  // strict v4 parser ACCEPTS mintKeyEnvelope's output and the open flow
  // decrypts it (the legacy 0x03 wire's lone producer is the frozen C v3
  // constructor; the full legacy battery stays in test/key-transport.js).
  const carolKey = await KeyPair.generate();
  node.registerUser('carol', carolKey.publicKeyHex(), 'adult');
  const mintWire = node.mintKeyEnvelope('carol');
  assert.ok(mintWire instanceof Uint8Array && mintWire.length > 0,
    'the secp-identity mint produces its wire');
  assert.strictEqual(mintWire[0], 0x04,
    'the mint wire carries the 0x04 unified format byte');
  assert.strictEqual(mintWire[1], 0x00,
    'the secp recipient drives the v4 enc_alg 0x00 write');
  const mintParsed = await KeyEnvelope.deserialize(mintWire);
  mintParsed.destroy();
  const mintOpen = node.decryptKeyEnvelope(
      mintWire, { privateKeyHex: carolKey.privateKeyHex() });
  mintOpen.destroy();

  // PQ-rekey machine mints through the SAME seam now (phase 3b Task 4 —
  // previously a PQ identity refused outright): a FRESH machine re-keyed
  // to ML-DSA-65 (wasm's getNodeKey exposes NO identity material by
  // design, so the shared `node` cannot be re-keyed back — the PQ mint
  // runs on its own machine) mints a v4-secp envelope for a registered
  // secp recipient; open it on the recipient side and pin the
  // scheme-tagged cross-issuer refusal.
  const pqNode = await Node.create('pq-minter', { ordering: 'hlc' });
  pqNode.registerUser('carol2', carolKey.publicKeyHex(), 'adult');
  const pqIssuer = await KeyEnvelope.generateSigningKeypair('mldsa65');
  pqNode.setNodeKey('mldsa65', pqIssuer.secretKeyHex, pqIssuer.publicKeyHex);
  const pqMintWire = pqNode.mintKeyEnvelope('carol2');
  assert.ok(pqMintWire instanceof Uint8Array && pqMintWire.length > 0,
    'the PQ-identity mint produces its wire');
  assert.strictEqual(pqMintWire[0], 0x04,
    'the PQ mint wire carries the 0x04 unified format byte');
  assert.strictEqual(pqMintWire[1], 0x00,
    'the secp recipient drives the v4 enc_alg 0x00 write on the PQ mint too');
  const RECIPIENT_ID_OFFSET = 1 + 1 + 64 + 8 + 32 + 8 + 8;
  assert.ok(pqMintWire.slice(RECIPIENT_ID_OFFSET,
                             RECIPIENT_ID_OFFSET + 32).every((byte) => byte === 0),
    'the legacy-slot mint carries the all-zero recipient id');
  const pqMintOpen = pqNode.decryptKeyEnvelope(
      pqMintWire, { privateKeyHex: carolKey.privateKeyHex() });
  pqMintOpen.destroy();
  assert.throws(
    () => pqNode.decryptKeyEnvelope(pqMintWire,
      { privateKeyHex: carolKey.privateKeyHex(),
        nodePublicKeyHex: carolKey.publicKeyHex() }),
    (refusal) => /unauthorized/.test(refusal.message),
    'a secp-shaped issuer key refuses the PQ-signed mint (scheme-tagged verify)');
  pqNode.destroy();

  await assert.rejects(
    () => KeyEnvelope.create(node, {
      signingSecretKeyHex: issuer.privateKeyHex(),
      recipientPublicKeyHex: reader.publicKeyHex,
      userId: 'short-sig',
      attributes: 'role:admin',
      config: configWithField(10, 0x09),   // mldsa65 write…
    }),
    (refusal) => /signingSecretKeyHex must be 8064 hex characters/.test(refusal.message),
    'a 32-byte signing key against an mldsa65 write scheme refuses with the shape refusal');

  await assert.rejects(
    () => KeyEnvelope.create(node, {
      signingSecretKeyHex: issuer.privateKeyHex(),
      recipientPublicKeyHex: reader.publicKeyHex,
      userId: 'legacy-alg',
      attributes: 'role:admin',
      config: configWithField(0, 0),
    }),
    /legacy v3 alg/,
    'the legacy write alg refuses at create (no silent downgrade)');

  await assert.rejects(
    () => KeyEnvelope.create(node, {
      signingSecretKeyHex: issuer.privateKeyHex(),
      recipientPublicKeyHex: reader.publicKeyHex,
      userId: 'no-kem',
      attributes: 'role:admin',
      config: hybridConfig,
    }),
    /hybrid-mlkem alg requires recipientKemPublicKeyHex/,
    'hybrid without the kem public key refuses');

  await assert.rejects(
    () => KeyEnvelope.create(node, {
      signingSecretKeyHex: issuer.privateKeyHex(),
      recipientPublicKeyHex: reader.publicKeyHex,
      recipientKemPublicKeyHex: kemReader.publicKeyHex,
      userId: 'stray-kem',
      attributes: 'role:admin',
    }),
    /recipientKemPublicKeyHex only applies/,
    'a kem public key on a non-hybrid alg refuses');

  await assert.rejects(
    () => KeyEnvelope.create(node, {
      signingSecretKeyHex: issuer.privateKeyHex(),
      recipientPublicKeyHex: issuer.publicKeyHex(),   // 33-byte secp form
      userId: 'wrong-pk',
      attributes: 'role:admin',
    }),
    /recipientPublicKeyHex must be 98 hex characters/,
    'a 33-byte (secp256k1) recipient key refuses with the shape refusal');

  // Destroyed handles refuse; destroy is idempotent.
  const disposed = await KeyEnvelope.create(node, {
    signingSecretKeyHex: issuer.privateKeyHex(),
    recipientPublicKeyHex: reader.publicKeyHex,
    userId: 'disposable',
    attributes: '',
  });
  disposed.destroy();
  disposed.destroy();
  assert.throws(() => disposed.serialize(), /destroyed envelope refuses/,
    'a destroyed envelope refuses serialize');

  console.log('key-envelope-v4: all assertions passed');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
