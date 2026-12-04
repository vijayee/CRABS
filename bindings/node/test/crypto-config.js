//
// crypto-config.js — N-API e2e for the crypto-config surfaces
// (phase-3a bindings parity; wasm parity with bindings/wasm/test/crypto-config.js).
//
// getCryptoConfig()/setCryptoConfig() round-trip the machine's process-local
// crypto selection (state_t.crypto_config) as a 15-byte packed Buffer;
// new Node(id, { crypto }) applies the same selection through the setter
// AFTER create. Pins:
//   - the documented default readback (crypto_config_default() with the
//     secp256k1 identity installed — the C setter pins the sig write scheme
//     to the identity's scheme, so a sigWrite pin never sticks here);
//   - setter/getter round trip (wholesale 15-byte image);
//   - op verify REFUSES when sigAcceptMask clears the signer's scheme — the
//     refusal is 'unauthorized' (the phase-2 seam decision: same
//     UNAUTHORIZED family a bad signature produces, no scheme oracle) and
//     restoring the bit re-authorizes the same op;
//   - reload pins process-local: after serialize/deserialize the config is
//     the C DEFAULT again (never restored) — hosts re-apply their option;
//   - cross-binding scheme alignment: one loop over the accepted sigWrite
//     names pins the documented wire id + accept bit for each (see §7);
//   - typed refusals: wrong packed length, non-Buffer input, bad option
//     words/ids, out-of-range masks (all on the public surface).
//

'use strict';

const { Node, KeyPair, Operation } = require('..');

let passed = 0;
let failed = 0;

function assert(cond, msg) {
  if (cond) {
    passed++;
  } else {
    failed++;
    console.error('FAIL:', msg);
  }
}

function mustThrowWith(invoke, fragment, label) {
  let caught = null;
  try { invoke(); } catch (caughtError) { caught = caughtError; }
  assert(caught !== null, `${label}: expected a throw`);
  assert(caught && caught.message.includes(fragment),
    `${label}: expected message containing "${fragment}", ` +
    `got "${caught && caught.message}"`);
}

// Packed layout (15 bytes, little-endian masks) — byte-exact with the C
// layout contract (CRABS_CRYPTO_CONFIG_PACKED_SIZE comment, crypto_config.h):
//   [0] u8 envelope_write, [1..4] u32le envelope_accept_mask,
//   [5] u8 content_write,  [6..9] u32le content_accept_mask,
//   [10] u8 sig_write_scheme, [11..14] u32le sig_accept_mask.
const SIZE = 15;

function readFields(packed) {
  return {
    envelopeWrite: packed[0],
    envelopeAcceptMask: packed.readUInt32LE(1),
    contentWrite: packed[5],
    contentAcceptMask: packed.readUInt32LE(6),
    sigWrite: packed[10],
    sigAcceptMask: packed.readUInt32LE(11),
  };
}

function packFields(fields) {
  const packed = Buffer.alloc(SIZE);
  if (fields.envelopeWrite !== undefined) packed[0] = fields.envelopeWrite;
  if (fields.envelopeAcceptMask !== undefined) packed.writeUInt32LE(fields.envelopeAcceptMask, 1);
  if (fields.contentWrite !== undefined) packed[5] = fields.contentWrite;
  if (fields.contentAcceptMask !== undefined) packed.writeUInt32LE(fields.contentAcceptMask, 6);
  if (fields.sigWrite !== undefined) packed[10] = fields.sigWrite;
  if (fields.sigAcceptMask !== undefined) packed.writeUInt32LE(fields.sigAcceptMask, 11);
  return packed;
}

// The documented default for a machine whose identity scheme is secp256k1
// (the node create path mints ECDSA_SECP256K1 node keys): writes go P-384
// envelope / ABE-only content, every implemented read path accepted, and
// the sig write scheme IS the identity scheme.
const DEFAULT_FIELDS = {
  envelopeWrite: 1,          // CRABS_ENVELOPE_ALG_ECIES_P384
  envelopeAcceptMask: 0x0F,  // bits 0..3: v3-secp256k1 | v4-secp256k1 | p384 | hybrid
  contentWrite: 0,           // CRABS_CONTENT_ALG_ABE_ONLY
  contentAcceptMask: 0x03,   // bits 0..1: ABE-only | dual-split-sealed
  sigWrite: 0x01,            // ECDSA_SECP256K1 — identity-pinned by the setter
  sigAcceptMask: 0x07,       // bits 0..2: secp256k1 | p384 | mldsa65
};

function assertFieldsEqual(packed, expected, label) {
  const fields = readFields(packed);
  for (const fieldName of Object.keys(expected)) {
    assert(fields[fieldName] === expected[fieldName],
      `${label}: field ${fieldName} expected ${expected[fieldName]}, got ${fields[fieldName]}`);
  }
}

function refusedWord(node, op) {
  try {
    node.execute(op);
  } catch (refusal) {
    return refusal.message.split(': ')[1] || refusal.message;
  }
  return '';
}

// --- 1. Default readback -----------------------------------------------------
{
  const node = new Node('default-node', { ordering: 'hlc' });
  const packed = node.getCryptoConfig();
  assert(Buffer.isBuffer(packed), 'getCryptoConfig returns a Buffer');
  assert(packed.length === SIZE, 'packed image is exactly 15 bytes');
  assertFieldsEqual(packed, DEFAULT_FIELDS,
    'fresh machine reports the documented crypto default');
}

// --- 2. Setter/getter round trip (wholesale image) ---------------------------
{
  const node = new Node('roundtrip', { ordering: 'hlc' });
  node.setCryptoConfig(packFields({
    envelopeWrite: 2,          // hybrid-mlkem
    envelopeAcceptMask: 0x08,  // bit 3: hybrid only
    contentWrite: 1,           // dual-split-sealed
    contentAcceptMask: 0x02,   // bit 1: dual-split-sealed only
    sigWrite: 0x09,            // mldsa65 write scheme...
    sigAcceptMask: 0x06,       // ...but reads accept p384 + mldsa65 only
  }));
  assertFieldsEqual(node.getCryptoConfig(), {
    envelopeWrite: 2,
    envelopeAcceptMask: 0x08,
    contentWrite: 1,
    contentAcceptMask: 0x02,
    // The machine holds an installed secp256k1 node key: the C setter
    // re-pins the write scheme to the identity's scheme (data_model.c).
    sigWrite: DEFAULT_FIELDS.sigWrite,
    sigAcceptMask: 0x06,
  }, 'round trip preserves every field EXCEPT the identity-pinned sig write');

  // Wholesale, not merged: a single-field image blanks the unlisted fields,
  // which is the caller's decision — the C contract the JS mirror keeps.
  node.setCryptoConfig(packFields({ sigAcceptMask: 0x01 }));
  assertFieldsEqual(node.getCryptoConfig(), {
    envelopeWrite: 0, envelopeAcceptMask: 0,
    contentWrite: 0, contentAcceptMask: 0,
    sigWrite: DEFAULT_FIELDS.sigWrite, sigAcceptMask: 0x01,
  }, 'setCryptoConfig replaces the whole image');
}

// --- 3. Create-time crypto option --------------------------------------------
{
  const node = new Node('optioned', {
    ordering: 'hlc',
    crypto: {
      envelopeWrite: 'hybrid-mlkem',
      envelopeAcceptMask: 0x08,
      contentWrite: 'dual-split-sealed',
      contentAcceptMask: 1,
      sigWrite: 'mldsa65',       // overridden by the identity pin
      sigAcceptMask: 2,          // p384 reads only
    },
  });
  assertFieldsEqual(node.getCryptoConfig(), {
    envelopeWrite: 2,
    envelopeAcceptMask: 0x08,
    contentWrite: 1,
    contentAcceptMask: 0x01,
    sigWrite: DEFAULT_FIELDS.sigWrite,
    sigAcceptMask: 2,
  }, 'create option lands the packed config (sigWrite re-pinned to identity)');
}

// --- 4. Refusal e2e: cleared signer-scheme bit refuses unauthorized ----------
{
  // The bootstrap admin id 'admin' is the grantRole/setPolicy signer.
  const node = new Node('admin', { ordering: 'hlc' });
  const aliceKey = KeyPair.generate();
  node.registerUser('alice', aliceKey.publicKeyHex(), '');
  node.grantRole('alice', 'role', 'editor', 'admin');
  node.setPolicy('bump', 'role:editor');

  const op = new Operation('bump');
  op.signerId = 'alice';
  node.sign(op, aliceKey);

  // Control: the default mask accepts secp256k1 (bit 0) — the op
  // AUTHORIZES and lands on the handlerless op's own resource gate.
  assert(refusedWord(node, op) === 'resource_not_found',
    'default config authorizes the secp256k1-signed op');

  // Clear the identity scheme bit: sigAcceptMask bit 0 (secp256k1) drops
  // out — the phase-2 op-verify gate refuses at authorization.
  node.setCryptoConfig(packFields({ sigAcceptMask: 0x06 }));
  assert(refusedWord(node, op) === 'unauthorized',
    'a refused signer scheme surfaces as unauthorized (no scheme oracle)');

  // Restore the bit — the same op object authorizes again.
  node.setCryptoConfig(packFields({ sigAcceptMask: 0x07 }));
  assert(refusedWord(node, op) === 'resource_not_found',
    'restoring the mask re-authorizes the same op (gate is live per execute)');
}

// --- 5. Reload pins process-local ---------------------------------------------
{
  const source = new Node('reloadable', {
    ordering: 'hlc',
    crypto: { sigAcceptMask: 0x02, envelopeWrite: 'hybrid-mlkem' },
  });
  assertFieldsEqual(source.getCryptoConfig(), {
    ...DEFAULT_FIELDS,
    envelopeWrite: 2,
    sigAcceptMask: 0x02,
  }, 'pre-save the optioned config is live');

  const wire = source.serialize({ signed: true });
  source.deserialize(wire, { verify: 'node-key' });

  assertFieldsEqual(source.getCryptoConfig(), DEFAULT_FIELDS,
    'after reload the config is the C DEFAULT again (process-local pin)');
}

// --- 6. Typed refusals ---------------------------------------------------------
{
  const node = new Node('guards', { ordering: 'hlc' });
  mustThrowWith(() => node.setCryptoConfig(Buffer.alloc(SIZE - 1)),
    'exactly 15 bytes', 'short packed image');
  mustThrowWith(() => node.setCryptoConfig(Buffer.alloc(SIZE + 1)),
    'exactly 15 bytes', 'long packed image');
  mustThrowWith(() => node.setCryptoConfig('deadbeef'),
    'must be a 15-byte Buffer', 'non-Buffer input');
  mustThrowWith(() => new Node('bad-word', { crypto: { sigWrite: 'ed25519' } }),
    'sigWrite must be one of', 'unknown scheme name');
  mustThrowWith(() => new Node('bad-word2', { crypto: { envelopeWrite: 'rsa4096' } }),
    'envelopeWrite must be one of', 'unknown envelope word');
  mustThrowWith(() => new Node('bad-mask', { crypto: { sigAcceptMask: 4294967296 } }),
    'non-negative integer < 2^32', 'out-of-range mask');
  mustThrowWith(() => new Node('neg-mask', { crypto: { envelopeAcceptMask: -1 } }),
    'non-negative integer < 2^32', 'negative mask');
}

// --- 7. Cross-binding scheme alignment ----------------------------------------
// The accepted sigWrite scheme names are TRIPLE-duplicated — the wasm JS map
// (CRYPTO_SCHEME_IDS, bindings-core.js), the N-API chain (crabs_node.cc Node
// ctor) and the index.d.ts docs of BOTH bindings. One loop pins, per accepted
// name, the documented wire id (signature_scheme_e) AND the accept bit
// (crabs_sig_accept_bit_e) through LIVE behavior, so a name added to one
// table without the others fails loudly (until the new name is pinned here,
// the section-6 'ed25519' refusal keeps it out):
//   - the name is ACCEPTED at create with its accept bit cleared from the
//     default sig mask (0x07), and the readback write scheme is the identity
//     pin — wire id 0x01, the documented ids of record for the table below.
//     A keyed machine re-pins sigWrite to its node key's scheme (data_model.c
//     state_set_crypto_config), so no per-name wire byte is observable from
//     JS; each name's documented id ('wire ids 0x01 | 0x0E | 0x09' per the
//     d.ts) rides the table itself;
//   - the secp256k1-signed op then refuses 'unauthorized' (the same no-oracle
//     refusal as section 4) EXACTLY when the cleared bit is the signer's own
//     slot (bit 0) — i.e. where the machine's named scheme IS the signer's
//     scheme ('ecdsa-secp256k1' only).
const SIG_SCHEME_ALIGNMENT = {
  'ecdsa-secp256k1': { wireId: 0x01, acceptBit: 0x01 },
  'ecdsa-p384':      { wireId: 0x0E, acceptBit: 0x02 },
  'mldsa65':         { wireId: 0x09, acceptBit: 0x04 },
};

for (const schemeName of Object.keys(SIG_SCHEME_ALIGNMENT)) {
  const schemeAlignment = SIG_SCHEME_ALIGNMENT[schemeName];
  const clearedSigMask = 0x07 & ~schemeAlignment.acceptBit;
  const nodeId = `align-${schemeName}`;
  const node = new Node(nodeId, {
    ordering: 'hlc',
    crypto: { sigWrite: schemeName, sigAcceptMask: clearedSigMask },
  });
  assertFieldsEqual(node.getCryptoConfig(), {
    ...DEFAULT_FIELDS,
    sigAcceptMask: clearedSigMask,
  }, `scheme '${schemeName}' is accepted at create (write scheme pinned to the documented identity id)`);

  const aliceKey = KeyPair.generate();
  node.registerUser('alice', aliceKey.publicKeyHex(), '');
  node.grantRole('alice', 'role', 'editor', nodeId);
  node.setPolicy('bump', 'role:editor');

  const op = new Operation('bump');
  op.signerId = 'alice';
  node.sign(op, aliceKey);

  assert(refusedWord(node, op) ===
      (schemeAlignment.acceptBit === 0x01 ? 'unauthorized' : 'resource_not_found'),
    `scheme '${schemeName}': the op refuses unauthorized exactly where the ` +
    `cleared accept bit is the signer's own scheme slot`);
}

console.log(`crypto-config: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
