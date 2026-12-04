'use strict';

// Scheme-generic signature dispatch (phase-3a Task 4, crabs-node): the
// Dispatch class over the C crypto_dispatch_* family (the sig_scheme
// registry), mirroring the native battery (test/test_crypto_dispatch.cpp)
// and the wasm battery (bindings/wasm/test/dispatch.js).
//
// Size conventions: the hex lengths pin the registry properties EXACTLY
// (secp256k1 pk 66/sk 64/sig 128 hex, p384 pk 98/sk 96/sig 192 — raw r||s,
// mldsa65 pk 3904/sk 8064/sig 6618 — CRABS_MLDSA65_*). No size lives in
// this file as a JS pin that the C registry doesn't produce: every size
// QUERY is first read from C and then asserted against the constant.
//
// Failure surfacing (the C seam contract): verify maps the wrong-signature
// refusal codes to FALSE (a wrong signature is the answer — the code is
// per-scheme: cryptographic_error on the ECDSA vtables, unauthorized on the
// ML-DSA path); shape refusals (wrong-length hex, empty messages, unserved
// scheme ids) throw invalid_param verbatim; validatePublicKey answers false
// for wrong lengths / unserved ids.

const assert = require('assert');
const { KeyPair, Dispatch } = require('..');

// Registry properties (src/Crypto/sig_scheme.c + pqc.h), in HEX characters.
const SCHEMES = {
  'ecdsa-secp256k1': { id: 0x01, pkHex: 66,   skHex: 64,   sigHex: 128 },
  'ecdsa-p384':      { id: 0x0E, pkHex: 98,   skHex: 96,   sigHex: 192 },
  'mldsa65':         { id: 0x09, pkHex: 3904, skHex: 8064, sigHex: 6618 },
};

// Flip the first hex digit of a hex blob (the attestations tamper helper).
const flippedHex = (hex) => (hex.startsWith('a') ? 'b' : 'a') + hex.slice(1);

function main() {
  // ------------------------------------------------------------------
  // 1. Size queries (both name and raw-id forms) match the registry pins;
  //    sizes are read FROM C and asserted against SCHEMES — never trusted
  //    blindly.
  // ------------------------------------------------------------------
  for (const [name, shape] of Object.entries(SCHEMES)) {
    assert.strictEqual(Dispatch.signatureSize(name), shape.sigHex / 2,
      `${name} signature_size from C matches the registry`);
    assert.strictEqual(Dispatch.publicKeySize(name), shape.pkHex / 2,
      `${name} public_key_size from C matches the registry`);
    assert.strictEqual(Dispatch.secretKeySize(name), shape.skHex / 2,
      `${name} secret_key_size from C matches the registry`);
    assert.strictEqual(Dispatch.signatureSize(shape.id),
      Dispatch.signatureSize(name), `${name} raw-id size parity`);
  }

  // ------------------------------------------------------------------
  // 2. Round trip per scheme: keygen → sign → verify, hex lengths pinned;
  //    then tamper refusals (wrong message, flipped signature, wrong key).
  // ------------------------------------------------------------------
  for (const [name, shape] of Object.entries(SCHEMES)) {
    const keypair = Dispatch.keygen(name);
    assert.strictEqual(keypair.scheme, name, `${name} keygen echoes the name`);
    assert(/^[0-9a-fA-F]+$/.test(keypair.publicKeyHex), `${name} pk is hex`);
    assert.strictEqual(keypair.publicKeyHex.length, shape.pkHex,
      `${name} pk carries the ${shape.pkHex}-hex C shape`);
    assert.strictEqual(keypair.secretKeyHex.length, shape.skHex,
      `${name} sk carries the ${shape.skHex}-hex C shape`);

    const message = 'dispatch round trip: ' + name;
    const signature = Dispatch.sign(name, keypair.secretKeyHex, message);
    assert(/^[0-9a-fA-F]+$/.test(signature), `${name} signature is hex`);
    assert.strictEqual(signature.length, shape.sigHex,
      `${name} signature carries the ${shape.sigHex}-hex C shape`);

    assert.strictEqual(
      Dispatch.verify(name, keypair.publicKeyHex, message, signature),
      true, `${name} round-trip verify accepts`);
    assert.strictEqual(
      Dispatch.verify(name, keypair.publicKeyHex, message + '!', signature),
      false, `${name} verify refuses a changed message`);
    assert.strictEqual(
      Dispatch.verify(name, keypair.publicKeyHex, message,
                      flippedHex(signature)),
      false, `${name} verify refuses a flipped signature byte`);
    const otherKeys = Dispatch.keygen(name);
    assert.strictEqual(
      Dispatch.verify(name, otherKeys.publicKeyHex, message, signature),
      false, `${name} verify refuses a different key's signature`);

    // The raw-id form behaves identically (echo canonicalizes to the name).
    const byId = Dispatch.keygen(shape.id);
    assert.strictEqual(byId.scheme, name,
      `${name} raw-id keygen canonicalizes to the map name`);
  }

  // ------------------------------------------------------------------
  // 3. Validation seam: a real P-384 key is accepted; tampered keys
  //    refuse; a wrong CLAIMED length refuses; an unserved scheme id
  //    (2 = ECDSA_P256, no built-in vtable) refuses.
  // ------------------------------------------------------------------
  const p384 = Dispatch.keygen('ecdsa-p384');
  assert.strictEqual(
    Dispatch.validatePublicKey('ecdsa-p384', p384.publicKeyHex), true,
    'validate accepts a real P-384 compressed point');
  // Tamper determinism note (wasm battery parity): the compressed pk prefix
  // (02/03 parity) flips to its mirror point — ALWAYS still on-curve — and
  // a random x byte flips onto the curve ~50% of the time, so the honest
  // single-byte-flip test SCANS byte positions for the first refusal. That
  // some single-byte flip refuses is a certain event (all-off-curve is
  // ~2^-47); the flipped key stays byte-for-byte single-different.
  let flipFound = false;
  for (let byteIndex = 1; byteIndex < 49 && !flipFound; byteIndex++) {
    flipFound = Dispatch.validatePublicKey('ecdsa-p384',
      p384.publicKeyHex.slice(0, byteIndex * 2) +
      flippedHex(p384.publicKeyHex.slice(byteIndex * 2,
                                        byteIndex * 2 + 1)) +
      p384.publicKeyHex.slice(byteIndex * 2 + 1)) === false;
  }
  assert(flipFound,
    'validate refuses some single-byte-flipped (off-curve) P-384 key');
  // A deterministic shape refusal: x out of the field (all-FF bytes ≥ p)
  // never decodes.
  assert.strictEqual(
    Dispatch.validatePublicKey('ecdsa-p384', '02' + 'ff'.repeat(48)),
    false, 'validate refuses an out-of-field P-384 x coordinate');
  assert.strictEqual(
    Dispatch.validatePublicKey('ecdsa-p384', p384.publicKeyHex.slice(0, 96)),
    false, 'validate refuses a wrong claimed length (96 hex of a 98-hex key)');
  assert.strictEqual(
    Dispatch.validatePublicKey(2, p384.publicKeyHex), false,
    'validate refuses an unserved scheme id');
  // ML-DSA keys answer by exact-size shape alone (no point structure) —
  // the size gate is the whole validation.
  const mldsa = Dispatch.keygen('mldsa65');
  assert.strictEqual(
    Dispatch.validatePublicKey('mldsa65', mldsa.publicKeyHex), true,
    'validate accepts a shape-correct ML-DSA-65 key');

  // ------------------------------------------------------------------
  // 4. Shape refusals name the exact hex length and empty messages refuse
  //    invalid_param verbatim.
  // ------------------------------------------------------------------
  assert.throws(
    () => Dispatch.sign('ecdsa-p384', 'aa'.repeat(32), 'short-sk'),
    /secretKeyHex must be 96 hex characters/,
    'sign refuses a wrong-length secret key with the exact shape');
  assert.throws(
    () => Dispatch.sign('mldsa65', mldsa.secretKeyHex, ''),
    /non-empty/,
    'sign refuses an empty message');
  assert.throws(
    () => Dispatch.verify('mldsa65', mldsa.publicKeyHex, 'm', 'ff'),
    /signatureHex must be 6618 hex characters/,
    'verify refuses a wrong-length signature with the exact shape');
  assert.throws(
    () => Dispatch.keygen('ed25519'),
    /scheme must be one of/,
    'keygen refuses a mistyped scheme name');
  // The keygen REFUSAL for shapeless raw ids: the typed PqKeyMaterial
  // contract returns only registry-map names, so a raw id with no registered
  // key shape never comes back as a numeric-scheme result.
  for (const shapelessId of [2, 255]) {
    assert.throws(
      () => Dispatch.keygen(shapelessId),
      (error) => error instanceof TypeError &&
                 /no registered key shape/.test(error.message),
      `keygen refuses shapeless raw id ${shapelessId} (typed refusal, ` +
      'not a numeric-scheme result)');
  }
  assert.throws(
    () => Dispatch.signatureSize(2),
    /invalid_param/,
    'size queries refuse an unserved raw scheme id');
  assert.throws(
    () => Dispatch.validatePublicKey('ecdsa-p384', 'zz'),
    /hex/,
    'validate refuses malformed hex (a QUESTION only for shaped bytes)');

  // ------------------------------------------------------------------
  // 5. Cross-path check against the legacy machine-identity seam: a
  //    dispatch secp256k1 keygen must produce the SAME compressed public
  //    key the KeyPair derivation path computes from the same secret, and
  //    legacy KeyPair material signs + verifies through dispatch (the
  //    machine op path signs with this exact key family).
  // ------------------------------------------------------------------
  const secp = Dispatch.keygen('ecdsa-secp256k1');
  assert.strictEqual(KeyPair.derivePublicHex(secp.secretKeyHex),
                     secp.publicKeyHex,
    'dispatch keygen pk equals the legacy derivation from the same sk');
  const legacy = KeyPair.generate();
  const legacySig = Dispatch.sign('ecdsa-secp256k1',
                                  legacy.privateKeyHex(), 'legacy path');
  assert.strictEqual(
    Dispatch.verify('ecdsa-secp256k1', legacy.publicKeyHex(),
                    'legacy path', legacySig),
    true, 'legacy KeyPair material verifies through dispatch');

  console.log('dispatch: all node checks passed');
}

try {
  main();
} catch (error) {
  console.error('FAIL:', error && error.stack || error);
  process.exit(1);
}
