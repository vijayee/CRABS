//
// identity-op-seams.js — Phase 3b Task 5b (crabs-wasm): the wrapper op
// seams sign with the machine's INSTALLED node identity.
//
// What changed (the old LEGACY-SEAM caveat is closed):
//   * crabs_wasm_sign_with_node_key used to GATE on 'ecdsa-secp256k1' and
//     refuse every PQ identity (CRABS_ERR_CRYPTOGRAPHIC_ERROR) — the
//     createTrigger-idiom admin ops and the OT appliers failed closed at
//     sign time after a setNodeKey PQ re-key. It now signs with the
//     INSTALLED identity (state_node_* accessors → the dispatch layer), so
//     a PQ-rekeyed machine's admin ops sign AND execute end to end.
//   * setNodeKeyEx (Phase 3b) completes the re-key: the bootstrap admin's
//     registered capability IS the node identity by design (the
//     register_user H-1 exception), so the install re-keys that
//     registration too — a keyring-less secp admin keeps its fixed slot;
//     every other install puts the identity in the admin's 'bootstrap'
//     keyring key.
//   * secp continuity: the legacy crabs_wasm_sign_operation route is
//     UNCHANGED for the keyring-less secp mint — the pre-v7 unstamped op
//     shape (op->sig_scheme UNSPECIFIED, 64-byte r||s block) is preserved,
//     so the seams' signing serialization is byte-identical to
//     pre-Phase-3b wasm. (ECDSA nonces are randomized — cross-verification
//     is the established shape proof; the legacy path only accepts the
//     unstamped 64-byte shape, so every execute-success below IS the pin.)
//

const assert = require('assert');
const { Node, KeyPair, Operation, Dispatch } = require('..');

async function main() {
  // ==========================================================
  // 1. secp continuity: the default mint keeps the legacy shape.
  // ==========================================================
  const secpNode = await Node.create('secp-admin');
  assert.strictEqual(secpNode.nodeScheme(), 'ecdsa-secp256k1',
    'the default wasm mint carries a secp256k1 identity');
  installSeamPolicies(secpNode);
  await runSeams(secpNode, 'secp-admin');
  const secpIdentity = secpNode.getUserIdentity('secp-admin');
  assert.ok(secpIdentity && secpIdentity.schemeId === 1,
    'the keyring-less admin keeps its legacy fixed-slot registration');

  // ==========================================================
  // 2. PQ re-key (ML-DSA-65): the secp-only gate is gone — the seams sign
  //    AND execute (the previously fail-closed cases).
  // ==========================================================
  const mldsaNode = await Node.create('mldsa-admin');
  installSeamPolicies(mldsaNode);
  const mldsaIdentity = await Dispatch.keygen('mldsa65');
  mldsaNode.setNodeKey('mldsa65', mldsaIdentity.secretKeyHex,
                       mldsaIdentity.publicKeyHex);
  assert.strictEqual(mldsaNode.nodeScheme(), 'mldsa65');
  const mldsaRegistered = mldsaNode.getUserIdentity('mldsa-admin');
  assert.ok(mldsaRegistered && mldsaRegistered.publicKeyHex ===
              mldsaIdentity.publicKeyHex,
    'the admin registration follows the installed identity (H-1 exception)');
  assert.strictEqual(mldsaNode.getDefaultKey('mldsa-admin'), 'bootstrap',
    'the identity capability is the admin keyring default');
  await runSeams(mldsaNode, 'mldsa-admin');

  // ==========================================================
  // 3. P-384 re-key: same end-to-end shape on the EC-PQ curve.
  // ==========================================================
  const p384Node = await Node.create('p384-admin');
  installSeamPolicies(p384Node);
  const p384Identity = await Dispatch.keygen('ecdsa-p384');
  p384Node.setNodeKey('ecdsa-p384', p384Identity.secretKeyHex,
                      p384Identity.publicKeyHex);
  assert.strictEqual(p384Node.nodeScheme(), 'ecdsa-p384');
  await runSeams(p384Node, 'p384-admin');

  // ==========================================================
  // 4. Re-key back to secp on the mldsa machine: stamped-secp ops via the
  //    admin keyring (R7-04 refuses unstamped ops from a keyring holder —
  //    the sign path accounts for that).
  // ==========================================================
  const secpBack = await Dispatch.keygen('ecdsa-secp256k1');
  mldsaNode.setNodeKey('ecdsa-secp256k1', secpBack.secretKeyHex,
                       secpBack.publicKeyHex);
  assert.strictEqual(mldsaNode.nodeScheme(), 'ecdsa-secp256k1');
  mldsaNode.createTrigger({
    triggerId: 'back_gateway',
    condition: 'mldsa_votes >= 1',
    effectType: 'issue_attribute',
    issueAttribute: 'back_clearance',
    targetRole: 'role',
    attributeValue: 'member',
  });

  // ==========================================================
  // 5. Custody-restart: a keyless machine fails closed at sign time.
  // ==========================================================
  const custodyWire = p384Node.serialize();
  const custody = await Node.create('custody-host');
  custody.deserialize(custodyWire, { dropNodeKey: true });
  assert.strictEqual(custody.nodeKeyValid(), false);
  assert.throws(() => custody.createTrigger({
    triggerId: 'custody_gateway',
    condition: 'true',
    effectType: 'issue_attribute',
    issueAttribute: 'custody_temp',
    targetRole: 'role',
    attributeValue: 'member',
  }), /sign state failed|cryptographic|no own node key/,
    'the keyless machine fails closed at the seam');

  console.log('identity-op-seams: all wasm checks passed');
}

// The policies the identity-gated seams' op types require.
function installSeamPolicies(machine) {
  machine.setPolicy('__create_trigger__', 'role:admin');
  machine.setPolicy('__define_operation_type__', 'role:admin');
  machine.setPolicy('__report_equivocation__', 'role:admin');
  machine.setPolicy('__execute_ot__', 'role:admin');
}

// One op of every identity-gated seam; every execute-success is both the
// "the seam signed" and the "the executor verified" gate.
async function runSeams(machine, adminId) {
  const tag = machine.nodeScheme() === 'mldsa65' ? 'mldsa'
    : (machine.nodeScheme() === 'ecdsa-p384' ? 'p384' : 'secp');

  // createTrigger
  machine.addCounter(`${tag}_votes`);
  machine.createTrigger({
    triggerId: `${tag}_gateway`,
    condition: `${tag}_votes >= 1`,
    description: `issue ${tag} clearance when a ${tag} vote lands`,
    effectType: 'issue_attribute',
    issueAttribute: `${tag}_clearance`,
    targetRole: 'role',
    attributeValue: 'member',
  });

  // defineOperationType ('none' — no tracker prerequisites).
  machine.defineOperationType(`${tag}_heartbeat`, { dedup: 'none' });

  // reportEquivocation (the write-domains ceremony): the evidence halves
  // are the writer's sovereign ops claiming the SAME chain slot — opA
  // executed live, the fork never executed. The REPORT is the identity-
  // signed seam op this battery exercises.
  const item = `${tag}_ledger`;
  machine.defineItem(item, 'counter', 'g_counter',
    { domain: 'sovereign', writer: `${tag}_witness` });
  machine.setPolicy('bump', 'role:member');
  const witnessKey = await KeyPair.generate();
  machine.registerUser(`${tag}_witness`, witnessKey.publicKeyHex(), 'dept');
  machine.grantRole(`${tag}_witness`, 'role', 'member', adminId);
  const ZERO_DIGEST = '0'.repeat(64);
  const liveWrite = await Operation.create('bump');
  liveWrite.signerId = `${tag}_witness`;
  liveWrite.addResource(item);
  liveWrite.setSovereignPrefix(0, 0, ZERO_DIGEST);
  machine.sign(liveWrite, witnessKey);
  machine.execute(liveWrite);
  const forkWrite = await Operation.create('bump');
  forkWrite.signerId = `${tag}_witness`;
  forkWrite.addResource(item);
  forkWrite.setSovereignPrefix(0, 0, ZERO_DIGEST);
  machine.sign(forkWrite, witnessKey);
  machine.reportEquivocation(item, liveWrite.serialize(),
                             forkWrite.serialize());

  // OT appliers: the ordered-set sugar and the document path.
  machine.addOrderedSet(`${tag}_list`);
  machine.orderedInsert(`${tag}_list`, `${tag}-one`, 0,
    { id: { node: adminId, seq: 1, ts: 1000 } });
  machine.orderedInsert(`${tag}_list`, `${tag}-two`, 1,
    { id: { node: adminId, seq: 2, ts: 1000 } });
  machine.orderedMove(`${tag}_list`, 1, 0,
    { id: { node: adminId, seq: 3, ts: 1001 } });
  assert.deepStrictEqual(machine.getOrderedSet(`${tag}_list`).elements,
    [`${tag}-two`, `${tag}-one`],
    'ordered-set sugar executed through the identity-signed ops');

  machine.addOTDocument(`${tag}_doc`);
  machine.otInsertText(`${tag}_doc`, 0, `hello-${tag}`,
    { id: { node: adminId, seq: 1, ts: 1000 } });
  assert.strictEqual(machine.getOTDocument(`${tag}_doc`).text,
    `hello-${tag}`,
    'otInsertText executed through the identity-signed op');
}

main().catch((e) => { console.error(e); process.exit(1); });
