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
// Pinned:
//   - P-384 user registers via JS → signs a wire op through the binding's
//     op path (signEx + execute) → Mode A verify succeeds; the
//     non-qualifying attribute refuses (unauthorized) before any mutation;
//   - ML-DSA keyring registration (1952-byte pk) with scheme tags, and the
//     listKeys readback staged at the CRABS_MAX_PUBLIC_KEY ceiling (a
//     512-byte window once emptied every ML-DSA readback);
//   - the legacy secp registration surface unchanged: registerUser keeps
//     the fixed-33 semantics and a slot-carried user reads back the same
//     identity register_user installed;
//   - the v20 user-slot accessor returns scheme + pk for BOTH key shapes.
//
// NOT pinned here: the keyring lifecycle (suspend/activate/rotate already
// run in test/keyring.js), the R8-C-2 legacy fail-closed gate (pinned
// there), and the deeper per-scheme C refusals (native test suite).

const assert = require('assert');
const { Node, KeyPair, Operation, Dispatch } = require('..');

const P384_PK_HEX_BYTES = 98;    // 49-byte compressed P-384 public key
const MLDSA_PK_HEX_BYTES = 3904; // 1952-byte ML-DSA-65 public key
const P384_SK_HEX_BYTES = 96;    // 48-byte P-384 secret
const MLDSA_SK_HEX_BYTES = 8064; // 4032-byte ML-DSA-65 secret

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

(async () => {
  const node = await Node.create('admin', { ordering: 'hlc' });

  // ------------------------------------------------------------------
  // Legacy secp registration is UNCHANGED: registerUser keeps the fixed-33
  // semantics and the identity accessor reads the same slot form back.
  // ------------------------------------------------------------------
  const carolKey = await KeyPair.generate();
  node.registerUser('carol', carolKey.publicKeyHex(), '');
  const carolIdentity = node.getUserIdentity('carol');
  assert.deepStrictEqual(carolIdentity, {
    scheme: 'ecdsa-secp256k1',
    schemeId: 1,
    publicKeyHex: carolKey.publicKeyHex(),
  }, 'a legacy-registered user reads back the slot identity');
  assert.strictEqual(node.getUserIdentity('ghost'), undefined,
    'unknown users read back undefined identity');

  // ------------------------------------------------------------------
  // P-384 user: registerUserEx installs the identity in the keyring.
  // ------------------------------------------------------------------
  const p384 = await Dispatch.keygen('ecdsa-p384');
  assert.strictEqual(p384.publicKeyHex.length, P384_PK_HEX_BYTES,
    'Dispatch.keygen pins the registry-exact P-384 public shape');
  node.registerUserEx('p384user', p384.publicKeyHex, 'ecdsa-p384', 'dept:eng');

  // The bootstrap keyring key: named, active, P-384, default.
  const p384Keys = node.listKeys('p384user');
  assert.strictEqual(p384Keys.length, 1, 'ex-registration installs one keyring key');
  assert.strictEqual(p384Keys[0].keyId, 'bootstrap',
    'the ex-registered identity is named \'bootstrap\'');
  assert.strictEqual(p384Keys[0].schemeId, 0x0E, 'the P-384 scheme tag rides the key');
  assert.strictEqual(p384Keys[0].status, 'active', 'the bootstrap key installs ACTIVE');
  assert.strictEqual(p384Keys[0].publicKeyHex, p384.publicKeyHex,
    'the keyring key carries the exact registered bytes');
  assert.strictEqual(node.getDefaultKey('p384user'), 'bootstrap',
    'the bootstrap key becomes the default');

  // The v20 slot stays zero-filled for a non-secp identity (getUser's fixed
  // 33-byte legacy readback is all-zero hex) while the accessor resolves
  // the keyring identity.
  const p384Identity = node.getUserIdentity('p384user');
  assert.deepStrictEqual(p384Identity, {
    scheme: 'ecdsa-p384',
    schemeId: 0x0E,
    publicKeyHex: p384.publicKeyHex,
  }, 'an ex-registered user reads the keyring identity');

  // JS pre-gates the exact registry length BEFORE staging: a secp-sized body
  // declared P-384 and a P-384 body declared ML-DSA both refuse typed.
  const mldsaPre = await Dispatch.keygen('mldsa65');
  const secpBodyOnP384 = await KeyPair.generate();
  assert.throws(() => node.registerUserEx('wronglen', secpBodyOnP384.publicKeyHex(),
      'ecdsa-p384'), /98 hex characters \(49-byte/,
    'a secp-sized body declared P-384 refuses on exact length');
  assert.throws(() => node.registerUserEx('crossscheme', mldsaPre.publicKeyHex,
      'ecdsa-p384'), /98 hex characters \(49-byte/,
    'a cross-scheme payload refuses on exact length');
  assert.throws(() => node.registerUserEx('unknown', p384.publicKeyHex,
      'not-a-scheme'), /scheme must be/,
    'an unknown scheme word refuses');
  assert.strictEqual(node.getUser('wronglen'), undefined,
    'a refused ex-registration registers nothing');
  assert.strictEqual(node.getUser('crossscheme'), undefined,
    'a refused cross-scheme registration registers nothing');

  // ------------------------------------------------------------------
  // registerKey: scheme-tagged keyring registration (user_key_register).
  // ------------------------------------------------------------------
  const p384Second = await Dispatch.keygen('ecdsa-p384');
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

  // The registry length gate applies here too.
  assert.throws(() => node.registerKey('p384user', 'short', {
    scheme: 'mldsa65', publicKeyHex: p384.publicKeyHex,
  }), /3904 hex characters \(1952-byte/,
    'registerKey refuses a key body of the wrong registry length');

  // ------------------------------------------------------------------
  // The op path: signEx + execute → Mode A verify through the keyring.
  // The wire op __register_key__ needs its policy line seeded, and the
  // payload layout is test/test_key_ops.cpp's — same seeding test/keyring.js
  // uses, but with the scheme tags this surface carries.
  // ------------------------------------------------------------------
  node.setPolicy('__register_key__', 'role:admin');

  // Non-qualifying attribute refuses: p384user holds dept:eng and MUST fail
  // the role:admin policy at Mode A.
  const registerKeyWire = async (userId, schemeName, keyId, registerMaterial,
                                 signMaterial) => {
    const schemeId = schemeName === 'mldsa65' ? 0x09 : 0x0E;
    const pkBytesHex = registerMaterial.publicKeyHex;
    const config = `key_id=${keyId};scheme=${schemeId};public_key_len=${pkBytesHex.length / 2}`;
    const configBytes = Buffer.from(config, 'utf8');
    const pkBytes = hexToBytes(pkBytesHex);
    const payload = new Uint8Array(configBytes.length + 1 + pkBytes.length);
    payload.set(configBytes, 0);
    payload[configBytes.length] = 0;
    payload.set(pkBytes, configBytes.length + 1);
    const op = await Operation.create('__register_key__');
    op.signerId = userId;
    op.payload = payload;
    node.signEx(op, {
      scheme: schemeName,
      secretKeyHex: signMaterial.secretKeyHex,
      // keyId omitted → the C seam stamps the signer's keyring default.
    });
    node.execute(op);
  };

  await assert.rejects(async () => {
    try {
      await registerKeyWire('p384user', 'ecdsa-p384', 'm1', p384, p384);
    } catch (refusal) {
      assert.match(refusal.message, /unauthorized/,
        `the non-qualifying attribute must refuse at Mode A, got ${refusal.message}`);
      throw refusal;
    }
  });
  assert.strictEqual(node.listKeys('p384user').length, 2,
    'the refused op registers nothing');

  // The qualifying attribute passes: flip the policy to dept:eng and a
  // FRESH P-384 key registers through the wire op. The signer signs with
  // THEIR OWN keyring key ('bootstrap' — signEx defaults keyId to it) so
  // Mode A resolves the signing key through the keyring; the payload's
  // registered bytes are the new key's.
  node.setPolicy('__register_key__', 'dept:eng');
  const p384Third = await Dispatch.keygen('ecdsa-p384');
  const m1Before = node.getUser('p384user').keyVersion;
  await registerKeyWire('p384user', 'ecdsa-p384', 'm1', p384Third, p384);
  const m1Keys = node.listKeys('p384user');
  assert.strictEqual(m1Keys.length, 3,
    'the Mode-A-verified wire op registers the key');
  assert.strictEqual(m1Keys[0].keyId, 'm1',
    'the wire-op key registers under its declared id');
  assert.strictEqual(m1Keys[0].schemeId, 0x0E,
    'the wire-op key carries the P-384 scheme tag');
  assert.strictEqual(node.getUser('p384user').keyVersion, m1Before,
    'user_key_register touches no version counter (the keyring.js fact)');

  // A second signEx op (fresh op, fresh HLC stamp) executes too.
  const p384Fourth = await Dispatch.keygen('ecdsa-p384');
  await registerKeyWire('p384user', 'ecdsa-p384', 'w2', p384Fourth, p384);
  assert.strictEqual(node.listKeys('p384user').length, 4,
    'the default key still signs and executes after the first registration');

  // ------------------------------------------------------------------
  // signEx explicit keyId staging (regression): the keyId must cross the
  // wasm ABI as a NUL-terminated char* — passing the JS string coerces to
  // NULL and the C seam silently falls back to the keyring DEFAULT key.
  // Mode A resolves the op's key_id against the keyring at execute, so a
  // signature made with the named key's own secret executes while the SAME
  // key_id paired with the DEFAULT key's secret refuses (unauthorized —
  // the canonical form covers key_id + sig_scheme, so the mismatched
  // signature fails the named key's trial). Pre-fix, the explicit-keyId op
  // below refused too: the string→NULL coercion re-named the op 'bootstrap'
  // and verified against the wrong key.
  // ------------------------------------------------------------------
  const buildRegisterKeyOp = async (userId, schemeId, payloadKeyId,
                                    registerMaterial) => {
    const config = `key_id=${payloadKeyId};scheme=${schemeId}` +
      `;public_key_len=${registerMaterial.publicKeyHex.length / 2}`;
    const configBytes = Buffer.from(config, 'utf8');
    const pkBytes = hexToBytes(registerMaterial.publicKeyHex);
    const payload = new Uint8Array(configBytes.length + 1 + pkBytes.length);
    payload.set(configBytes, 0);
    payload[configBytes.length] = 0;
    payload.set(pkBytes, configBytes.length + 1);
    const op = await Operation.create('__register_key__');
    op.signerId = userId;
    op.payload = payload;
    return op;
  };

  // Explicit keyId 'w1' + 'w1's OWN secret: Mode A resolves 'w1' → verifies.
  const p384Fifth = await Dispatch.keygen('ecdsa-p384');
  const explicitKeyOp = await buildRegisterKeyOp(
      'p384user', 0x0E, 'x1', p384Fifth);
  node.signEx(explicitKeyOp, {
    scheme: 'ecdsa-p384',
    keyId: 'w1',
    secretKeyHex: p384Second.secretKeyHex,
  });
  node.execute(explicitKeyOp);
  assert.strictEqual(node.listKeys('p384user')[0].keyId, 'x1',
    'an op signed with an EXPLICIT keyId executes under the named key');

  // The SAME keyId paired with the DEFAULT key's secret: the named-key
  // trial fails (wrong signer material) → unauthorized.
  const mismatchedKeyOp = await buildRegisterKeyOp(
      'p384user', 0x0E, 'x2', p384Fifth);
  node.signEx(mismatchedKeyOp, {
    scheme: 'ecdsa-p384',
    keyId: 'w1',
    secretKeyHex: p384.secretKeyHex,   // the 'bootstrap' key's secret
  });
  assert.throws(() => node.execute(mismatchedKeyOp), /unauthorized/,
    'a keyId-named signature with the wrong key material refuses');
  assert.strictEqual(node.listKeys('p384user')[0].keyId, 'x1',
    'the refused op registers nothing');

  // Omitted keyId STILL falls back to the keyring default ('bootstrap') —
  // the fix must not break the NULL path.
  const p384Sixth = await Dispatch.keygen('ecdsa-p384');
  const defaultKeyOp = await buildRegisterKeyOp(
      'p384user', 0x0E, 'x3', p384Sixth);
  node.signEx(defaultKeyOp, {
    scheme: 'ecdsa-p384',
    secretKeyHex: p384.secretKeyHex,
  });
  node.execute(defaultKeyOp);
  assert.strictEqual(node.listKeys('p384user')[0].keyId, 'x3',
    'an op signed WITHOUT keyId executes under the default key');

  assert.throws(() => node.signEx({}, { scheme: 'ecdsa-p384',
    secretKeyHex: 'a'.repeat(P384_SK_HEX_BYTES) }),
    /expected an Operation from this module/, 'signEx refuses foreign ops');
  const wrongSecretOp = await Operation.create('__register_key__');
  wrongSecretOp.signerId = 'p384user';
  assert.throws(() => node.signEx(wrongSecretOp,
    { scheme: 'ecdsa-p384', secretKeyHex: 'a'.repeat(64) }),
    /opts\.secretKeyHex must be 96 hex characters/,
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

  const mldsaSecond = await Dispatch.keygen('mldsa65');
  await registerKeyWire('mldsabob', 'mldsa65', 'm2', mldsaSecond, mldsaPre);
  assert.strictEqual(node.listKeys('mldsabob')[0].keyId, 'm2',
    'the ML-DSA identity signs and executes a wire op through the keyring');

  console.log('scheme-user: all wasm assertions passed');
})().catch(err => {
  console.error('scheme-user FAILED:', err);
  process.exit(1);
});
