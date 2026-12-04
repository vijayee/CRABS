'use strict';

// v20 node identity surfaces (phase-3a Task 6) — the node battery of the
// wasm test/node-identity.js custody handoff, per-host shapes:
//
// nodeKeyValid/nodeScheme/nodePublicKey read the machine's OWN identity
// block through the state_node_* accessors; setNodeKey installs/replaces it
// through state_set_node_key_ex (scheme-generic, both hex blobs required —
// the C validator checks the pair). The custody handoff:
//
//   the snapshot wire NEVER carries identity material (v20 rule). A reload
//   re-applies only the wrapper's own in-process identity (a fresh host
//   keeps its own minted key; a node-binding identity re-keyed via
//   setNodeKey now SURVIVES the self-restore — the continuity read moved to
//   the state accessors so a PQ identity no longer flips back to the secp
//   mint); with { dropNodeKey: true } the restored machine comes up KEYLESS
//   — nodeKeyValid() false, nodeScheme()/nodePublicKey() null — and the
//   identity-gated signing surface fails closed (serialize({signed: true})
//   refuses; even verifying a signed snapshot needs the destination's own
//   node key) until setNodeKey re-injects. After re-inject the machine
//   signs again: signed snapshots verify under the re-injected identity,
//   and the identity key signs+executes wire ops (signEx Mode A — the
//   machine-scoped PQ node-SIGN wire surface itself is Phase 3b).
//
// The node binding's admin-op signing (createTrigger etc.) rides the
// WRAPPER's own minted keypair (getNodeKey's export-at-creation path), not
// the state identity — the fail-closed custody surface here is the sealed/
// signed snapshot family, which IS identity-gated in C.

const assert = require('assert');
const { Node, KeyPair, Operation, Dispatch } = require('..');

const SECP_PK_HEX_BYTES = 66;    // 33-byte compressed secp256k1
const MLDSA_PK_HEX_BYTES = 3904; // 1952-byte ML-DSA-65 public key
const MLDSA_SK_HEX_BYTES = 8064; // 4032-byte ML-DSA-65 secret
// crypto_config packed layout byte 10 = sig_write_scheme (getCryptoConfig shape).
const SIG_WRITE_BYTE_INDEX = 10;

// The __register_key__ wire-op flow (scheme-user.js's helper): the holder
// registers a NEW keyring key, signing with THEIR OWN keyring default.
function registerWire(nodeMachine, userId, keyId, registeredMaterial,
                      schemeName, signingMaterial) {
  const schemeId = schemeName === 'mldsa65' ? 0x09 : 0x0E;
  const config = `key_id=${keyId};scheme=${schemeId};` +
      `public_key_len=${registeredMaterial.publicKeyHex.length / 2}` + '\0';
  const payload = Buffer.alloc(
      config.length + registeredMaterial.publicKeyHex.length / 2);
  Buffer.from(config, 'binary').copy(payload, 0);
  Buffer.from(registeredMaterial.publicKeyHex, 'hex')
    .copy(payload, config.length);
  const op = new Operation('__register_key__');
  op.signerId = userId;
  op.payload = payload;
  nodeMachine.signEx(op, schemeName, signingMaterial.secretKeyHex);
  nodeMachine.execute(op);
}

const node = new Node('admin', { ordering: 'hlc' });

// ------------------------------------------------------------------
// 1. Default machine: the minted secp256k1 identity reads back.
// ------------------------------------------------------------------
assert.strictEqual(node.nodeKeyValid(), true,
  'a created machine carries its minted identity');
assert.strictEqual(node.nodeScheme(), 'ecdsa-secp256k1',
  'the default identity is secp256k1');
assert.strictEqual(node.nodePublicKey().length, SECP_PK_HEX_BYTES,
  'the identity public key reads back registry-exact hex');
assert.strictEqual(node.nodePublicKey(), node.getNodeKey().publicKeyHex,
  'the default identity matches the legacy getNodeKey export path');

// Continuity pin (default secp behavior, existing suites): a self-restore
// keeps the SAME identity — the wire carried nothing, the wrapper's own
// identity rode over.
node.addCounter('hits');
node.incrementCounter('hits', 1, 'admin');
node.deserialize(node.serialize());
assert.strictEqual(node.nodeKeyValid(), true,
  'a self-restore keeps the identity usable');
assert.strictEqual(node.nodeScheme(), 'ecdsa-secp256k1',
  'the self-restore kept the secp256k1 scheme');

// ------------------------------------------------------------------
// 2. setNodeKey typed refusals BEFORE anything stages.
// ------------------------------------------------------------------
assert.throws(() => node.setNodeKey('not-a-scheme', 'aa', 'bb'),
  /scheme must be/, 'an unknown scheme word refuses');
assert.throws(() => node.setNodeKey(0x02, 'aa'.repeat(32), 'bb'.repeat(33)),
  /setNodeKey: invalid_param/,
  'an unserved scheme id (ECDSA_P256) refuses');
assert.throws(() =>
    node.setNodeKey('ecdsa-p384', 'aa'.repeat(40), 'bb'.repeat(49)),
  /secretKeyHex must be 96 hex characters \(48-byte/,
  'a wrong-length secret refuses the registry pin pre-staging');
// The wrong-length PUBLIC case carries a registry-exact secret ('aa' × 48
// hex pairs = the 48-byte secret) so it reaches the public gate.
assert.throws(() =>
    node.setNodeKey('ecdsa-p384', 'aa'.repeat(48), 'bb'.repeat(33)),
  /publicKeyHex must be 98 hex characters \(49-byte/,
  'a wrong-length public refuses the registry pin pre-staging');

// Registry-exact length but not a valid point: the C dispatch validator
// refuses (state_set_node_key_ex runs crypto_dispatch_validate_public_key).
const p384ForRefusal = Dispatch.keygen('ecdsa-p384');
const corruptedPkBytes = Buffer.from(p384ForRefusal.publicKeyHex, 'hex');
// The compressed-point PARITY prefix byte: any value but 0x02/0x03 fails the
// point-decode validator deterministically (an x-byte flip lands off-curve
// only half the time).
corruptedPkBytes[0] = 0x05;
assert.throws(() =>
    node.setNodeKey('ecdsa-p384', p384ForRefusal.secretKeyHex,
                    corruptedPkBytes.toString('hex')),
  /setNodeKey: invalid_param/,
  'an off-curve public key refuses through the native validator');
assert.strictEqual(node.nodeScheme(), 'ecdsa-secp256k1',
  'a refused install leaves the prior identity intact');

// ------------------------------------------------------------------
// 3. secp re-key: a Dispatch-minted pair installs and reads back.
// ------------------------------------------------------------------
const secpPair = Dispatch.keygen('ecdsa-secp256k1');
node.setNodeKey('ecdsa-secp256k1', secpPair.secretKeyHex,
                secpPair.publicKeyHex);
assert.strictEqual(node.nodeScheme(), 'ecdsa-secp256k1',
  'a secp re-key reads back secp256k1');
assert.strictEqual(node.nodePublicKey(), secpPair.publicKeyHex,
  'the re-keyed identity carries the installed bytes');

// ------------------------------------------------------------------
// 4. PQ identities: install, readback, config re-pin, and the PQ identity
//    SURVIVES a self-restore (the continuity bugfix).
// ------------------------------------------------------------------
const p384 = Dispatch.keygen('ecdsa-p384');
node.setNodeKey('ecdsa-p384', p384.secretKeyHex, p384.publicKeyHex);
assert.strictEqual(node.nodeKeyValid(), true, 'a P-384 identity installs');
assert.strictEqual(node.nodeScheme(), 'ecdsa-p384',
  'the P-384 scheme name reads back');
assert.strictEqual(node.nodePublicKey(), p384.publicKeyHex,
  'the P-384 public half reads back byte-exact');
assert.strictEqual(node.getCryptoConfig()[SIG_WRITE_BYTE_INDEX], 0x0E,
  'the crypto config sig write re-pinned to the installed identity');

// The re-keyed PQ identity rides its own self-restore (v20 continuity reads
// the state identity, not the wrapper's mint-time keypair).
node.deserialize(node.serialize());
assert.strictEqual(node.nodeKeyValid(), true,
  'a PQ re-keyed machine restores usable');
assert.strictEqual(node.nodeScheme(), 'ecdsa-p384',
  'a PQ re-keyed self-restore does NOT flip back to the secp mint');
assert.strictEqual(node.nodePublicKey(), p384.publicKeyHex,
  'the PQ identity bytes survive the self-restore');

// A PQ identity key can never double as an ordinary USER keyring key (C's
// Audit H-1 exclusivity) — the holder carries a DISTINCT P-384 pair and
// signs wire ops with it, Mode A through the keyring.
const holderPair = Dispatch.keygen('ecdsa-p384');
node.setPolicy('__register_key__', 'dept:eng');
node.registerUserEx('holder', holderPair.publicKeyHex, 'ecdsa-p384', 'dept:eng');
const p384Rotate = Dispatch.keygen('ecdsa-p384');
registerWire(node, 'holder', 'id-rotate', p384Rotate, 'ecdsa-p384',
             holderPair);
const holderKeys = node.listKeys('holder');
assert.strictEqual(holderKeys.length, 2,
  'the holder signed a wire op that registered a new keyring key');
assert.strictEqual(holderKeys[0].keyId, 'id-rotate',
  'the wire-op key registered under its declared id');

// ------------------------------------------------------------------
// 5. CUSTODY HANDOFF (P-384): reload NEVER restores the identity secret.
// ------------------------------------------------------------------
const wire = node.serialize();
const custody = new Node('custody-host', { ordering: 'hlc' });

// Custody-restart mode ({dropNodeKey: true}): the restored machine comes
// up keyless — the wire carried no identity material.
custody.deserialize(wire, { dropNodeKey: true });
assert.strictEqual(custody.nodeKeyValid(), false,
  'a custody restart loads NO node key');
assert.strictEqual(custody.nodeScheme(), null,
  'a keyless machine reads back no scheme');
assert.strictEqual(custody.nodePublicKey(), null,
  'a keyless machine reads back no public half');

// Fail closed: the identity-gated signing surface refuses.
assert.throws(() => custody.serialize({ signed: true }),
  /serialize state failed/,
  'a keyless machine refuses signed snapshots (identity-gated)');
assert.strictEqual(custody.getCounter('hits'), 1,
  'the refused sign left the restored substrate intact');

// Plain reload (no option): the fresh host CONTINUES on its own minted
// identity — the wire delivered none. Continuity, not custody.
const plainHost = new Node('plain-host', { ordering: 'hlc' });
plainHost.deserialize(wire);
assert.strictEqual(plainHost.nodeKeyValid(), true,
  'a plain reload re-applies the host-minted identity');
assert.strictEqual(plainHost.nodeScheme(), 'ecdsa-secp256k1',
  'the fresh host continues on its own secp256k1 mint');
assert.notStrictEqual(plainHost.nodePublicKey(), p384.publicKeyHex,
  'the source identity does NOT ride the wire into a plain reload');

// Re-inject: the host-held sk comes back via setNodeKey.
custody.setNodeKey('ecdsa-p384', p384.secretKeyHex, p384.publicKeyHex);
assert.strictEqual(custody.nodeKeyValid(), true,
  'the re-injected identity is usable');
assert.strictEqual(custody.nodeScheme(), 'ecdsa-p384',
  'the re-injected identity restores the P-384 scheme');
assert.strictEqual(custody.nodePublicKey(), p384.publicKeyHex,
  'the re-injected identity restores the exact public bytes');

// Sign again: the identity trailer (serialize signed + verify self-restore)
// and the identity key's op signing both come back.
const signedWire = custody.serialize({ signed: true });
custody.deserialize(signedWire, { verify: 'node-key' });
assert.strictEqual(custody.nodeKeyValid(), true,
  'a verified self-restore keeps the re-injected identity');
assert.strictEqual(custody.nodeScheme(), 'ecdsa-p384',
  'the identity scheme survives the verified self-restore');
assert.strictEqual(custody.nodePublicKey(), p384.publicKeyHex,
  'the identity bytes survive the verified self-restore');
const p384PostCustody = Dispatch.keygen('ecdsa-p384');
registerWire(custody, 'holder', 'post-custody', p384PostCustody,
             'ecdsa-p384', holderPair);
assert.strictEqual(custody.listKeys('holder').length, 3,
  'the holder signs a wire op again on the re-injected machine');

// ------------------------------------------------------------------
// 6. ML-DSA-65 battery: same shape, PQ-largest shapes end to end.
// ------------------------------------------------------------------
const mldsa = Dispatch.keygen('mldsa65');
assert.strictEqual(mldsa.secretKeyHex.length, MLDSA_SK_HEX_BYTES,
  'Dispatch.keygen pins the ML-DSA-65 secret shape');
assert.strictEqual(mldsa.publicKeyHex.length, MLDSA_PK_HEX_BYTES,
  'Dispatch.keygen pins the ML-DSA-65 public shape');
node.setNodeKey('mldsa65', mldsa.secretKeyHex, mldsa.publicKeyHex);
assert.strictEqual(node.nodeKeyValid(), true, 'an ML-DSA identity installs');
assert.strictEqual(node.nodeScheme(), 'mldsa65', 'the ML-DSA scheme reads back');
assert.strictEqual(node.nodePublicKey(), mldsa.publicKeyHex,
  'the full 1952-byte public half reads back');
assert.strictEqual(node.getCryptoConfig()[SIG_WRITE_BYTE_INDEX], 0x09,
  'the config sig write re-pinned to ML-DSA-65');

const mldsaHolderPair = Dispatch.keygen('mldsa65');
node.registerUserEx('mldsaholder', mldsaHolderPair.publicKeyHex, 'mldsa65',
                    'dept:eng');
const mldsaCustodyWire = node.serialize();
const mldsaCustody = new Node('mldsa-custody', { ordering: 'hlc' });
mldsaCustody.deserialize(mldsaCustodyWire, { dropNodeKey: true });
assert.strictEqual(mldsaCustody.nodeKeyValid(), false,
  'the ML-DSA custody restart loads no node key');
assert.strictEqual(mldsaCustody.nodeScheme(), null,
  'the ML-DSA custody restart reads back no scheme');
assert.throws(() => mldsaCustody.serialize({ signed: true }),
  /serialize state failed/,
  'the ML-DSA keyless machine refuses signed snapshots');
// A SIGNED wire (made on the source, which still holds the ML-DSA identity)
// cannot even parse on the keyless custody host: the verifier itself is
// identity-gated.
const mldsaSourceSignedWire = node.serialize({ signed: true });
assert.throws(() => mldsaCustody.deserialize(
      mldsaSourceSignedWire, { verify: 'node-key' }),
  /deserialize: signature verification needs this machine's node key/,
  'verifying a signed snapshot needs the destination machine\'s node key');
mldsaCustody.setNodeKey('mldsa65', mldsa.secretKeyHex, mldsa.publicKeyHex);
assert.strictEqual(mldsaCustody.nodePublicKey(), mldsa.publicKeyHex,
  'the ML-DSA re-inject restores the identity');
const mldsaSignedWire = mldsaCustody.serialize({ signed: true });
mldsaCustody.deserialize(mldsaSignedWire, { verify: 'node-key' });
assert.strictEqual(mldsaCustody.nodeScheme(), 'mldsa65',
  'the ML-DSA identity survives a verified self-restore');

console.log('node-identity: all node assertions passed');
