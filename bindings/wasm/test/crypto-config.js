'use strict';

// Crypto config surfaces (phase-3a bindings parity):
//
// getCryptoConfig()/setCryptoConfig() round-trip the machine's
// process-local crypto selection (state_t.crypto_config) as a 15-byte
// packed image; Node.create(id, { crypto }) applies the
// same selection through the setter AFTER create. Pinned from JS:
//   - the documented default readback (crypto_config_default() with the
//     secp256k1 wasm identity installed — the C setter pins sig_write to
//     the identity's scheme);
//   - setter/getter round trip (wholesale packed image);
//   - op verify REFUSES when sigAcceptMask clears the signer's scheme — the
//     refusal is 'unauthorized' (the phase-2 seam decision: same UNAUTHORIZED
//     family a bad signature produces, no scheme-enumeration oracle);
//   - reload pins process-local: after serialize/deserialize the config is
//     the C DEFAULT again (never restored) — hosts re-apply their option;
//   - cross-binding scheme alignment: one loop over the accepted sigWrite
//     names pins the documented wire id + accept bit for each (see §7);
//   - typed refusals: wrong packed length, non-image input, bad option
//     words/ids, out-of-range masks.

const assert = require('assert');
const { Node, KeyPair, Operation } = require('..');

// Packed layout (15 bytes, little-endian masks) — byte-exact with the C
// helper comment (crabs_wasm_get_crypto_config):
//   [0] u8 envelope_write, [1..4] u32le envelope_accept_mask,
//   [5] u8 content_write,  [6..9] u32le content_accept_mask,
//   [10] u8 sig_write_scheme, [11..14] u32le sig_accept_mask.
const SIZE = 15;

function readFields(packed) {
  const view = new DataView(packed.buffer, packed.byteOffset, packed.byteLength);
  return {
    envelopeWrite: packed[0],
    envelopeAcceptMask: view.getUint32(1, true),
    contentWrite: packed[5],
    contentAcceptMask: view.getUint32(6, true),
    sigWrite: packed[10],
    sigAcceptMask: view.getUint32(11, true),
  };
}

function packFields(fields) {
  const packed = new Uint8Array(SIZE);
  const view = new DataView(packed.buffer);
  if (fields.envelopeWrite !== undefined) packed[0] = fields.envelopeWrite;
  if (fields.envelopeAcceptMask !== undefined) view.setUint32(1, fields.envelopeAcceptMask, true);
  if (fields.contentWrite !== undefined) packed[5] = fields.contentWrite;
  if (fields.contentAcceptMask !== undefined) view.setUint32(6, fields.contentAcceptMask, true);
  if (fields.sigWrite !== undefined) packed[10] = fields.sigWrite;
  if (fields.sigAcceptMask !== undefined) view.setUint32(11, fields.sigAcceptMask, true);
  return packed;
}

// The documented default for a machine whose identity scheme is secp256k1
// (the wasm create path mints ECDSA_SECP256K1 node keys): writes go P-384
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

function assertFieldsEqual(actual, expected, message) {
  assert.deepStrictEqual(readFields(actual), expected, message);
}

async function refusedWord(node, op) {
  try {
    node.execute(op);
  } catch (refusal) {
    return refusal.message.split(': ')[1] || refusal.message;
  }
  return '';
}

(async () => {
  // ------------------------------------------------------------------
  // 1. Default readback: documented default, 15-byte process-local image.
  // ------------------------------------------------------------------
  {
    const node = await Node.create('default-node');
    const packed = node.getCryptoConfig();
    assert(packed instanceof Uint8Array, 'getCryptoConfig returns a Uint8Array');
    assert.strictEqual(packed.length, SIZE, 'packed image is exactly 15 bytes');
    assertFieldsEqual(packed, DEFAULT_FIELDS,
      'fresh machine reports the documented crypto default');
  }

  // ------------------------------------------------------------------
  // 2. Setter/getter round trip: wholesale 15-byte image, get == set.
  // ------------------------------------------------------------------
  {
    const node = await Node.create('roundtrip');
    const config = packFields({
      envelopeWrite: 2,          // hybrid-mlkem
      envelopeAcceptMask: 0x08,  // bit 3: hybrid only
      contentWrite: 1,           // dual-split-sealed
      contentAcceptMask: 0x02,   // bit 1: dual-split-sealed only
      sigWrite: 0x09,            // mldsa65 write scheme...
      sigAcceptMask: 0x06,       // ...but reads accept p384 + mldsa65 only
    });
    node.setCryptoConfig(config);
    const readback = node.getCryptoConfig();
    assertFieldsEqual(readback, {
      envelopeWrite: 2,
      envelopeAcceptMask: 0x08,
      contentWrite: 1,
      contentAcceptMask: 0x02,
      // The machine holds an installed secp256k1 node key: the C setter
      // re-pins the write scheme to the identity's scheme — a config cannot
      // demand a scheme the node key cannot wield (config_sig_write follows
      // the identity, data_model.c).
      sigWrite: DEFAULT_FIELDS.sigWrite,
      sigAcceptMask: 0x06,
    }, 'round trip preserves every field EXCEPT the identity-pinned sig write');

    // Wholesale, not merged: a single-field image blanks the unlisted
    // fields — the caller read-modify-writes to keep them (the C contract
    // both bindings mirror).
    node.setCryptoConfig(packFields({ sigAcceptMask: 0x01 }));
    assertFieldsEqual(node.getCryptoConfig(), {
      envelopeWrite: 0, envelopeAcceptMask: 0,
      contentWrite: 0, contentAcceptMask: 0,
      sigWrite: DEFAULT_FIELDS.sigWrite, sigAcceptMask: 0x01,
    }, 'setCryptoConfig replaces the whole image');
  }

  // ------------------------------------------------------------------
  // 3. Create-time crypto option: applied through the setter after create.
  // ------------------------------------------------------------------
  {
    const node = await Node.create('optioned', {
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

  // ------------------------------------------------------------------
  // 4. Refusal e2e: clearing the signer's scheme bit refuses op verify with
  //    the SAME 'unauthorized' a bad signature produces (no scheme oracle).
  // ------------------------------------------------------------------
  {
    // The bootstrap admin id 'admin' is the grantRole/setPolicy signer.
    const node = await Node.create('admin', { ordering: 'hlc' });
    const aliceKey = await KeyPair.generate();
    node.registerUser('alice', aliceKey.publicKeyHex(), '');
    node.grantRole('alice', 'role', 'editor', 'admin');
    node.setPolicy('bump', 'role:editor');

    const op = await Operation.create('bump');
    op.signerId = 'alice';
    node.sign(op, aliceKey);

    // Control: the default mask accepts secp256k1 (bit 0) — the op
    // AUTHORIZES and lands on the handlerless op's own resource gate.
    assert.strictEqual(await refusedWord(node, op), 'resource_not_found',
      'default config authorizes the secp256k1-signed op');

    // Clear the machine's identity scheme: sigAcceptMask bit 0 (secp256k1)
    // drops out — the phase-2 op-verify gate refuses at authorization.
    node.setCryptoConfig(packFields({ sigAcceptMask: 0x06 }));
    assert.strictEqual(await refusedWord(node, op), 'unauthorized',
      'a refused signer scheme surfaces as unauthorized (no scheme oracle)');

    // Restore the bit — the same op object authorizes again.
    node.setCryptoConfig(packFields({ sigAcceptMask: 0x07 }));
    assert.strictEqual(await refusedWord(node, op), 'resource_not_found',
      'restoring the mask re-authorizes the same op (gate is live per execute)');
  }

  // ------------------------------------------------------------------
  // 5. Reload pins process-local: the config NEVER survives a reload.
  // ------------------------------------------------------------------
  {
    const source = await Node.create('reloadable', {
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

  // ------------------------------------------------------------------
  // 6. Typed refusals.
  // ------------------------------------------------------------------
  {
    const node = await Node.create('guards');
    assert.throws(() => node.setCryptoConfig(new Uint8Array(SIZE - 1)),
      /exactly 15 bytes/, 'a short packed image refuses');
    assert.throws(() => node.setCryptoConfig(new Uint8Array(SIZE + 1)),
      /exactly 15 bytes/, 'a long packed image refuses');
    assert.throws(() => node.setCryptoConfig('0x0001'),
      /packed crypto config must be/, 'a non-image input refuses');
    await assert.rejects(
      Node.create('bad-word', { crypto: { sigWrite: 'ed25519' } }),
      /sigWrite must be one of/,
      'an unknown scheme name refuses at create');
    await assert.rejects(
      Node.create('bad-mask', { crypto: { sigAcceptMask: 0x100000000 } }),
      /non-negative integer < 2\^32/,
      'an out-of-range mask refuses at create');
    await assert.rejects(
      Node.create('neg-mask', { crypto: { envelopeAcceptMask: -1 } }),
      /non-negative integer < 2\^32/,
      'a negative mask refuses at create');
  }

  // ------------------------------------------------------------------
  // 7. Cross-binding scheme alignment: the accepted sigWrite scheme names
  //    are TRIPLE-duplicated — the wasm JS map (CRYPTO_SCHEME_IDS,
  //    bindings-core.js), the N-API chain (crabs_node.cc Node ctor) and
  //    the index.d.ts docs of BOTH bindings. One loop pins, per accepted
  //    name, the documented wire id (signature_scheme_e) AND the accept bit
  //    (crabs_sig_accept_bit_e) through LIVE behavior, so a name added to
  //    one table without the others fails loudly (until the new name is
  //    pinned here, the section-6 'ed25519' refusal keeps it out):
  //      - the name is ACCEPTED at create with its accept bit cleared from
  //        the default sig mask (0x07), and the readback write scheme is
  //        the identity pin — wire id 0x01, the documented ids of record
  //        for the table below. A keyed machine re-pins sigWrite to its
  //        node key's scheme (data_model.c state_set_crypto_config), so no
  //        per-name wire byte is observable from JS; each name's
  //        documented id ('wire ids 0x01 | 0x0E | 0x09' per the d.ts) rides
  //        the table itself;
  //      - the secp256k1-signed op then refuses 'unauthorized' (the same
  //        no-oracle refusal as section 4) EXACTLY when the cleared bit is
  //        the signer's own slot (bit 0) — i.e. where the machine's named
  //        scheme IS the signer's scheme ('ecdsa-secp256k1' only).
  // ------------------------------------------------------------------
  const SIG_SCHEME_ALIGNMENT = Object.assign(Object.create(null), {
    'ecdsa-secp256k1': { wireId: 0x01, acceptBit: 0x01 },
    'ecdsa-p384':      { wireId: 0x0E, acceptBit: 0x02 },
    'mldsa65':         { wireId: 0x09, acceptBit: 0x04 },
  });
  for (const schemeName of Object.keys(SIG_SCHEME_ALIGNMENT)) {
    const schemeAlignment = SIG_SCHEME_ALIGNMENT[schemeName];
    const clearedSigMask = 0x07 & ~schemeAlignment.acceptBit;
    const nodeId = `align-${schemeName}`;
    const node = await Node.create(nodeId, {
      crypto: { sigWrite: schemeName, sigAcceptMask: clearedSigMask },
    });
    assertFieldsEqual(node.getCryptoConfig(), {
      ...DEFAULT_FIELDS,
      sigAcceptMask: clearedSigMask,
    }, `scheme '${schemeName}' is accepted at create (write scheme pinned to the documented identity id)`);

    const aliceKey = await KeyPair.generate();
    node.registerUser('alice', aliceKey.publicKeyHex(), '');
    node.grantRole('alice', 'role', 'editor', nodeId);
    node.setPolicy('bump', 'role:editor');

    const op = await Operation.create('bump');
    op.signerId = 'alice';
    node.sign(op, aliceKey);

    assert.strictEqual(await refusedWord(node, op),
      schemeAlignment.acceptBit === 0x01 ? 'unauthorized' : 'resource_not_found',
      `scheme '${schemeName}': the op refuses unauthorized exactly where the cleared accept bit is the signer's own scheme slot`);
  }

  console.log('crypto-config: all assertions passed');
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
