'use strict';

// PQ key material surfaces + KeyPair freeze pin (phase-3a Task 7,
// docs/superpowers/plans/2026-12-04-pq-bindings-parity.md) — the wasm twin of
// bindings/node/test/pq-key-material.js:
//
//   1. FREEZE — the wasm KeyPair wrapper stays BYTE-EXACT legacy 65-byte
//      (33-byte compressed secp256k1 point + 32-byte scalar): publicKeyHex is
//      ALWAYS 66 hex chars, privateKeyHex ALWAYS 64, and the method surface
//      is exactly the legacy one (no scheme parameters ever grew onto it —
//      Tasks 2-6 added only NEW PqKeyMaterial surfaces).
//
//   2. PqKeyMaterial — the scheme-tagged { scheme, publicKeyHex, secretKeyHex }
//      shape from KeyEnvelope.generateSigningKeypair /
//      generateMlkem768Keypair (Task 2) and Dispatch.keygen (Task 4), with
//      REGISTRY-EXACT hex lengths per scheme (secp256k1 66/64, p384 98/96,
//      mldsa65 3904/8064, mlkem768 2368/4800) and tamper refusals: chopped
//      key material refuses with the exact shape, a flipped signature byte
//      verifies FALSE, a stranger key's pk verifies FALSE.

const assert = require('assert');
const { Node, KeyPair, KeyEnvelope, Dispatch } = require('..');

const SCHEMES = {
  'ecdsa-secp256k1': { pkHex: 66,   skHex: 64,   sigHex: 128 },
  'ecdsa-p384':      { pkHex: 98,   skHex: 96,   sigHex: 192 },
  'mldsa65':         { pkHex: 3904, skHex: 8064, sigHex: 6618 },
};

const isHex = (hex) => /^[0-9a-fA-F]+$/.test(hex);
// Flip the first hex digit of a hex blob (the attestations tamper helper).
const flippedHex = (hex) => (hex.startsWith('a') ? 'b' : 'a') + hex.slice(1);

async function main() {
  // ------------------------------------------------------------------
  // 1. FREEZE: KeyPair is byte-exact legacy 65-byte — exact lengths, exact
  //    method surface (instance + statics), derivePublicHex agreement, and
  //    the legacy material still signs + verifies through dispatch. Any
  //    change here breaks the frozen machine-identity contract.
  // ------------------------------------------------------------------
  const legacy = await KeyPair.generate();
  const publicBytes = (() => {
    const bytes = new Uint8Array(33);
    for (let byteIndex = 0; byteIndex < 33; byteIndex++) {
      bytes[byteIndex] = parseInt(legacy.publicKeyHex()
        .slice(byteIndex * 2, byteIndex * 2 + 2), 16);
    }
    return bytes;
  })();
  assert.strictEqual(legacy.publicKeyHex().length, 66,
    'FROZEN: KeyPair.publicKeyHex is the 33-byte compressed point (66 hex)');
  assert(publicBytes[0] === 0x02 || publicBytes[0] === 0x03,
    'FROZEN: the public key is a compressed secp256k1 point (02/03 prefix)');
  assert.strictEqual(legacy.privateKeyHex().length, 64,
    'FROZEN: KeyPair.privateKeyHex is the 32-byte scalar (64 hex)');
  assert.ok(isHex(legacy.publicKeyHex()) && isHex(legacy.privateKeyHex()),
    'FROZEN: both accessors return plain hex');
  assert.strictEqual(await KeyPair.derivePublicHex(legacy.privateKeyHex()),
                     legacy.publicKeyHex(),
    'FROZEN: derivePublicHex agrees with the generator (65-byte shape is stable)');

  // The method surface is EXACTLY the legacy one — no scheme params on the
  // identity path (the Task-2/4 material surfaces are separate classes).
  const instanceMethods = Object.getOwnPropertyNames(
      Object.getPrototypeOf(legacy))
    .filter((name) => name !== 'constructor' &&
                      typeof legacy[name] === 'function');
  assert.deepStrictEqual(instanceMethods.sort(),
    ['destroy', 'privateKeyHex', 'publicKeyHex'],
    'FROZEN: instance method surface is unchanged');
  const staticMethods = Object.getOwnPropertyNames(KeyPair)
    .filter((name) => name !== 'prototype' && typeof KeyPair[name] === 'function');
  assert.deepStrictEqual(staticMethods.sort(),
    ['derivePublicHex', 'fromPrivateHex', 'generate'],
    'FROZEN: static method surface is unchanged');
  legacy.destroy();

  // The legacy material still signs + verifies through the uniform dispatch.
  const legacyKey = await KeyPair.generate();
  const legacySig = await Dispatch.sign('ecdsa-secp256k1',
                                        legacyKey.privateKeyHex(), 'freeze pin');
  assert.strictEqual(legacySig.length, 128,
    'FROZEN: legacy material signs (the 64-byte CRABS_SIG_SIZE form)');
  assert.strictEqual(
    await Dispatch.verify('ecdsa-secp256k1', legacyKey.publicKeyHex(),
                          'freeze pin', legacySig),
    true, 'FROZEN: legacy material verifies through dispatch');
  legacyKey.destroy();

  // ------------------------------------------------------------------
  // 2. PqKeyMaterial shape validation per scheme: BOTH Task 2 producer
  //    (KeyEnvelope.generateSigningKeypair) and Task 4 producer
  //    (Dispatch.keygen) return the same documented shape —
  //    { scheme, publicKeyHex, secretKeyHex } with registry-exact hex
  //    lengths, so every consumer can shape-validate identically.
  // ------------------------------------------------------------------
  for (const [name, shape] of Object.entries(SCHEMES)) {
    const [fromEnvelope, fromDispatch] = await Promise.all([
      KeyEnvelope.generateSigningKeypair(name),
      Dispatch.keygen(name),
    ]);
    for (const [source, keypair] of [
      ['KeyEnvelope.generateSigningKeypair', fromEnvelope],
      ['Dispatch.keygen', fromDispatch],
    ]) {
      assert.deepStrictEqual(Object.keys(keypair).sort(),
        ['publicKeyHex', 'scheme', 'secretKeyHex'],
        `(${name}) (${source}): the PqKeyMaterial key set is exactly the doc shape`);
      assert.strictEqual(keypair.scheme, name, `${name} (${source}): scheme echo`);
      assert.ok(isHex(keypair.publicKeyHex) && isHex(keypair.secretKeyHex),
        `${name} (${source}): material is plain hex`);
      assert.strictEqual(keypair.publicKeyHex.length, shape.pkHex,
        `${name} (${source}): the ${shape.pkHex}-hex public-key C shape`);
      assert.strictEqual(keypair.secretKeyHex.length, shape.skHex,
        `${name} (${source}): the ${shape.skHex}-hex secret-key C shape`);
    }
    assert.notStrictEqual(fromEnvelope.publicKeyHex, fromDispatch.publicKeyHex,
      `${name}: keygen is randomized (fresh material each call, same shape)`);

    // Round trip + signature length through the material.
    const keypair = await Dispatch.keygen(name);
    const message = 'pq material: ' + name;
    const signature = await Dispatch.sign(name, keypair.secretKeyHex, message);
    assert.strictEqual(signature.length, shape.sigHex,
      `${name}: the ${shape.sigHex}-hex signature C shape`);
    assert.strictEqual(
      await Dispatch.verify(name, keypair.publicKeyHex, message, signature),
      true, `${name}: PqKeyMaterial round trip verifies`);

    // Tamper: chopped key material refuses with the exact shape; a flipped
    // signature byte verifies FALSE; a stranger pk verifies FALSE.
    await assert.rejects(
      Dispatch.sign(name, keypair.secretKeyHex.slice(0, shape.skHex - 2),
                    'chopped'),
      new RegExp(`secretKeyHex must be ${shape.skHex} hex characters`),
      `${name}: a chopped secret key refuses with the exact shape`);
    await assert.rejects(
      Dispatch.verify(name, keypair.publicKeyHex.slice(0, shape.pkHex - 2),
                      'chopped', signature),
      new RegExp(`publicKeyHex must be ${shape.pkHex} hex characters`),
      `${name}: a chopped public key refuses with the exact shape`);
    assert.strictEqual(
      await Dispatch.verify(name, keypair.publicKeyHex, message,
                            flippedHex(signature)),
      false, `${name}: a flipped signature byte verifies FALSE`);
    const stranger = await Dispatch.keygen(name);
    assert.strictEqual(
      await Dispatch.verify(name, stranger.publicKeyHex, message, signature),
      false, `${name}: a stranger key's public key verifies FALSE`);
  }

  // ------------------------------------------------------------------
  // 3. The KEM material (Task 2): 'mlkem768' — 1184-byte pk / 2400-byte sk,
  //    exercised against a REAL consumer (the hybrid envelope seal), with
  //    tamper refusals: a chopped kem secret refuses the hybrid decrypt.
  // ------------------------------------------------------------------
  const kem = await KeyEnvelope.generateMlkem768Keypair();
  assert.deepStrictEqual(Object.keys(kem).sort(),
    ['publicKeyHex', 'scheme', 'secretKeyHex'],
    'mlkem768: the PqKeyMaterial key set is exactly the doc shape');
  assert.strictEqual(kem.scheme, 'mlkem768', "the KEM scheme echoes 'mlkem768'");
  assert.ok(isHex(kem.publicKeyHex) && isHex(kem.secretKeyHex),
    'mlkem768: material is plain hex');
  assert.strictEqual(kem.publicKeyHex.length, 2368,
    'mlkem768: the 1184-byte public-key C shape (2368 hex)');
  assert.strictEqual(kem.secretKeyHex.length, 4800,
    'mlkem768: the 2400-byte secret-key C shape (4800 hex)');

  // Consumer round trip through the material (the hybrid envelope contract).
  const kemNode = await Node.create('kem-admin', { ordering: 'hlc' });
  const kemIssuer = await KeyPair.generate();
  const liveConfig = await kemNode.getCryptoConfig();
  const hybridConfig = (() => {
    const copy = new Uint8Array(liveConfig);
    copy[0] = 2;                    // envelope_write → hybrid-mlkem
    return copy;
  })();
  const kemReader = await KeyEnvelope.generateSigningKeypair('ecdsa-p384');
  const hybridEnvelope = await KeyEnvelope.create(kemNode, {
    signingSecretKeyHex: kemIssuer.privateKeyHex(),
    recipientPublicKeyHex: kemReader.publicKeyHex,
    recipientKemPublicKeyHex: kem.publicKeyHex,
    userId: 'kem-reader',
    attributes: '',
    config: hybridConfig,
  });
  const hybridWire = await hybridEnvelope.serialize();
  // The REAL material opens (correct classical + kem secrets); the TAMPERED
  // material refuses — a chopped kem secret is a shape refusal.
  const openedPlain = await KeyEnvelope.decrypt(hybridConfig, hybridWire,
    { classicalSecretKeyHex: kemReader.secretKeyHex, kemSecretKeyHex: kem.secretKeyHex });
  assert(openedPlain && openedPlain.length > 0,
    'the real mlkem768 material decrypts the hybrid envelope');
  await assert.rejects(
    KeyEnvelope.decrypt(hybridConfig, hybridWire,
        { classicalSecretKeyHex: kemReader.secretKeyHex,
          kemSecretKeyHex: kem.secretKeyHex.slice(0, 4798) }),
    /kemSecretKeyHex must be 4800 hex characters|unauthorized/,
    'mlkem768: a chopped kem secret refuses the hybrid decrypt');
  await hybridEnvelope.destroy();
  await kemIssuer.destroy();

  console.log('pq-key-material: all wasm checks passed');
}

main().catch((error) => {
  console.error('FAIL:', error && error.stack || error);
  process.exit(1);
});
