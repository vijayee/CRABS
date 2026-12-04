'use strict';

// Scheme-aware user identity seams (snapshot v20, phase-3a Task 5):
//
// registerUserEx drives attribute_machine_register_user_ex — a non-secp
// bootstrap-key user whose identity lives in the KEYRING (the legacy [33]
// slot stays zero-filled); registerKey adds keys through user_key_register
// with scheme tags; getUserIdentity reads the v20 identity story (the
// secp256k1 slot for slot-carried users, the keyring DEFAULT key for
// ex-registered users); signEx signs an op with scheme + key_id so
// execute()'s Mode-A verify resolves the signer through the keyring
// (crypto_verify_operation_auth_v2 — the native P384UserRegistersAndSignsModeA
// flow mirrored at the binding seam).
//
// Pinned (mirroring the wasm scheme-user battery, per-host shapes):
//   - P-384 user registers via JS → signs a wire op through the binding's
//     op path (signEx + execute) → Mode A verify succeeds; the
//     non-qualifying attribute refuses (unauthorized) before any mutation;
//   - ML-DSA keyring registration (1952-byte pk) with scheme tags;
//   - the legacy secp registration surface unchanged: registerUser keeps
//     the fixed-33 semantics;
//   - the v20 user-slot accessor returns scheme + pk for BOTH key shapes.

const assert = require('assert');
const { Node, KeyPair, Operation, Dispatch } = require('..');

const P384_PK_HEX_BYTES = 98;    // 49-byte compressed P-384 public key
const MLDSA_PK_HEX_BYTES = 3904; // 1952-byte ML-DSA-65 public key
const P384_SK_HEX_BYTES = 96;    // 48-byte P-384 secret
const MLDSA_SK_HEX_BYTES = 8064; // 4032-byte ML-DSA-65 secret

const node = new Node('admin', { ordering: 'hlc' });

// ------------------------------------------------------------------
// Legacy secp registration is UNCHANGED: registerUser keeps the fixed-33
// semantics and the identity accessor reads the same slot form back.
// ------------------------------------------------------------------
const carolKey = KeyPair.generate();
node.registerUser('carol', carolKey.publicKeyHex(), '');
assert.deepStrictEqual(node.getUserIdentity('carol'), {
  scheme: 'ecdsa-secp256k1',
  schemeId: 1,
  publicKeyHex: carolKey.publicKeyHex(),
}, 'a legacy-registered user reads back the slot identity');
assert.strictEqual(node.getUserIdentity('ghost'), undefined,
  'unknown users read back undefined identity');

// ------------------------------------------------------------------
// P-384 user: registerUserEx installs the identity in the keyring.
// ------------------------------------------------------------------
const p384 = Dispatch.keygen('ecdsa-p384');
assert.strictEqual(p384.publicKeyHex.length, P384_PK_HEX_BYTES,
  'Dispatch.keygen pins the registry-exact P-384 public shape');
node.registerUserEx('p384user', p384.publicKeyHex, 'ecdsa-p384', 'dept:eng');

const p384Keys = node.listKeys('p384user');
assert.strictEqual(p384Keys.length, 1,
  'ex-registration installs one keyring key');
assert.strictEqual(p384Keys[0].keyId, 'bootstrap',
  'the ex-registered identity is named "bootstrap"');
assert.strictEqual(p384Keys[0].schemeId, 0x0E,
  'the P-384 scheme tag rides the key');
assert.strictEqual(p384Keys[0].status, 'active',
  'the bootstrap key installs ACTIVE');
assert.strictEqual(p384Keys[0].publicKeyHex, p384.publicKeyHex,
  'the keyring key carries the exact registered bytes');
assert.strictEqual(node.getDefaultKey('p384user'), 'bootstrap',
  'the bootstrap key becomes the default');

assert.deepStrictEqual(node.getUserIdentity('p384user'), {
  scheme: 'ecdsa-p384',
  schemeId: 0x0E,
  publicKeyHex: p384.publicKeyHex,
}, 'an ex-registered user reads the keyring identity');

// JS pre-gates the exact registry length BEFORE anything decodes; the
// unknown scheme word refuses with the served list.
const mldsaPre = Dispatch.keygen('mldsa65');
const secpBodyOnP384 = KeyPair.generate();
assert.throws(() => node.registerUserEx('wronglen', secpBodyOnP384.publicKeyHex(),
    'ecdsa-p384'), /98 hex characters \(49-byte/,
  'a secp-sized body declared P-384 refuses on exact length');
assert.throws(() => node.registerUserEx('crossscheme', mldsaPre.publicKeyHex,
    'ecdsa-p384'), /98 hex characters \(49-byte/,
  'a cross-scheme payload refuses on exact length');
assert.throws(() => node.registerUserEx('unknown', p384.publicKeyHex,
    'not-a-scheme'), /scheme must be/, 'an unknown scheme word refuses');
assert.strictEqual(node.getUser('wronglen'), undefined,
  'a refused ex-registration registers nothing');
assert.strictEqual(node.getUser('crossscheme'), undefined,
  'a refused cross-scheme registration registers nothing');

// ------------------------------------------------------------------
// registerKey: scheme-tagged keyring registration (user_key_register).
// ------------------------------------------------------------------
const p384Second = Dispatch.keygen('ecdsa-p384');
node.registerKey('p384user', 'w1', {
  scheme: 'ecdsa-p384',
  publicKeyHex: p384Second.publicKeyHex,
  label: 'wired key',
});
const afterRegisterKey = node.listKeys('p384user');
assert.strictEqual(afterRegisterKey.length, 2,
  'registerKey appends a second keyring entry');
assert.strictEqual(afterRegisterKey[0].keyId, 'w1',
  'the new key reads back (list-prepend order: newest first)');
assert.strictEqual(afterRegisterKey[0].schemeId, 0x0E,
  'registerKey carries the scheme tag');
assert.strictEqual(node.getDefaultKey('p384user'), 'bootstrap',
  'registerKey does NOT vacate the default (first-key rule only)');

assert.throws(() => node.registerKey('p384user', 'short', {
  scheme: 'mldsa65', publicKeyHex: p384.publicKeyHex,
}), /3904 hex characters \(1952-byte/,
  'registerKey refuses a key body of the wrong registry length');

// ------------------------------------------------------------------
// The op path: signEx + execute → Mode A verify through the keyring.
// Payload layout is test/test_key_ops.cpp's, seeded like test/test.js's
// keyring battery but with scheme-tagged material.
// ------------------------------------------------------------------
node.setPolicy('__register_key__', 'role:admin');

function registerKeyWire(userId, schemeName, keyId, registerMaterial,
                         signMaterial) {
  const schemeId = schemeName === 'mldsa65' ? 0x09 : 0x0E;
  const pkHex = registerMaterial.publicKeyHex;
  const config = `key_id=${keyId};scheme=${schemeId};public_key_len=${pkHex.length / 2}` + '\0';
  const payload = Buffer.alloc(config.length + pkHex.length / 2);
  Buffer.from(config, 'binary').copy(payload, 0);
  Buffer.from(pkHex, 'hex').copy(payload, config.length);
  const op = new Operation('__register_key__');
  op.signerId = userId;
  op.payload = payload;
  node.signEx(op, schemeName, signMaterial.secretKeyHex);
  // keyId omitted → the C seam stamps the signer's keyring default.
  node.execute(op);
}

try {
  registerKeyWire('p384user', 'ecdsa-p384', 'm1', p384, p384);
  assert.fail('the non-qualifying attribute must refuse at Mode A');
} catch (refusal) {
  assert(refusal.message.includes('unauthorized'),
    `the non-qualifying attribute must refuse at Mode A, got ${refusal.message}`);
}
assert.strictEqual(node.listKeys('p384user').length, 2,
  'the refused op registers nothing');

// The qualifying attribute passes: flip the policy to dept:eng and a FRESH
// P-384 key registers through the wire op. The signer signs with THEIR OWN
// keyring key ('bootstrap' — signEx defaults keyId to it) so Mode A resolves
// the signing key through the keyring; the payload's registered bytes are
// the new key's.
node.setPolicy('__register_key__', 'dept:eng');
const p384Third = Dispatch.keygen('ecdsa-p384');
const m1Before = node.getUser('p384user').keyVersion;
registerKeyWire('p384user', 'ecdsa-p384', 'm1', p384Third, p384);
const m1Keys = node.listKeys('p384user');
assert.strictEqual(m1Keys.length, 3,
  'the Mode-A-verified wire op registers the key');
assert.strictEqual(m1Keys[0].keyId, 'm1',
  'the wire-op key registers under its declared id');
assert.strictEqual(m1Keys[0].schemeId, 0x0E,
  'the wire-op key carries the P-384 scheme tag');
assert.strictEqual(node.getUser('p384user').keyVersion, m1Before,
  'user_key_register touches no version counter (the keyring fact)');

// A second signEx op (fresh op, fresh HLC stamp) executes too.
const p384Fourth = Dispatch.keygen('ecdsa-p384');
registerKeyWire('p384user', 'ecdsa-p384', 'w2', p384Fourth, p384);
assert.strictEqual(node.listKeys('p384user').length, 4,
  'the default key still signs and executes after the first registration');

// Typed refusals: a foreign op is named at the JS boundary and a secret of
// the wrong registry length refuses the registry pin.
assert.throws(() => node.signEx({}, 'ecdsa-p384', 'a'.repeat(P384_SK_HEX_BYTES)),
  /expected an Operation/, 'signEx refuses foreign ops');
assert.throws(() => {
  const op = new Operation('__register_key__');
  node.signEx(op, 'ecdsa-p384', 'a'.repeat(64));
}, /secretKeyHex must be 96 hex characters/,
  'signEx refuses a secret of the wrong registry length');

// ------------------------------------------------------------------
// ML-DSA keyring registration (1952-byte pk) with scheme tags.
// ------------------------------------------------------------------
node.registerUserEx('mldsabob', mldsaPre.publicKeyHex, 'mldsa65', 'dept:eng');
const mldsaKeys = node.listKeys('mldsabob');
assert.strictEqual(mldsaKeys.length, 1, 'the ML-DSA identity installs one key');
assert.strictEqual(mldsaKeys[0].schemeId, 0x09, 'ML-DSA-65 carries scheme id 9');
assert.strictEqual(mldsaKeys[0].publicKeyHex, mldsaPre.publicKeyHex,
  'the full 1952-byte pk reads back (CRABS_MAX_PUBLIC_KEY staging)');
assert.deepStrictEqual(node.getUserIdentity('mldsabob'), {
  scheme: 'mldsa65',
  schemeId: 0x09,
  publicKeyHex: mldsaPre.publicKeyHex,
}, 'the v20 accessor resolves the ML-DSA keyring identity');

const mldsaSecond = Dispatch.keygen('mldsa65');
registerKeyWire('mldsabob', 'mldsa65', 'm2', mldsaSecond, mldsaPre);
assert.strictEqual(node.listKeys('mldsabob')[0].keyId, 'm2',
  'the ML-DSA identity signs and executes a wire op through the keyring');

console.log('scheme-user: all node assertions passed');
