'use strict';

// identity-op-seams.js — Phase 3b Task 5b (crabs-node): the wrapper op
// seams sign with the machine's INSTALLED node identity.
//
// What changed (the old LEGACY-SEAM caveat is closed):
//   * createTrigger, defineOperationType, reportEquivocation and the OT
//     appliers (ordered-set sugar + otInsertText) used to sign with the
//     wrapper's own minted secp256k1 pair (node_key_); after a setNodeKey
//     PQ re-key the seams minted ops the machine's scheme-gated verify
//     REFUSED — fail-closed by construction. They now sign with the
//     INSTALLED identity (state_node_* accessors → crypto_dispatch_sign),
//     so a PQ-rekeyed machine's admin ops sign AND execute end to end.
//   * setNodeKey completes the re-key: the bootstrap admin's registered
//     capability IS the node identity by design (the register_user H-1
//     exception), so the install re-keys that registration too — the
//     keyring-less secp admin keeps its fixed 33-byte slot (no keyring);
//     every other install puts the identity in the admin's 'bootstrap'
//     keyring key.
//   * secp continuity: on the default (keyring-less secp) mint the seams
//     keep the pre-v7 legacy shape — op->sig_scheme left UNSPECIFIED and a
//     64-byte r||s block on the fixed-slot verify path. The signing
//     serialization is byte-identical to the pre-Phase-3b seams. Note the
//     established convention (the wasm sign body, the dispatch battery):
//     ECDSA nonces are randomized, so literal signature byte-equality is
//     never expected — cross-verification is the shape proof. A 64-byte
//     unstamped op is the ONLY thing the legacy verify path accepts, so
//     every execute-success below IS the wire-shape pin.

const { Node, Dispatch, Operation, KeyPair } = require('..');
const assert = require('assert');

// The policies the identity-gated seams' op types require (the executor
// refuses any op type without a registered policy — audit M-10/M-11).
function installSeamPolicies(machine) {
  machine.setPolicy('__create_trigger__', 'role:admin');
  machine.setPolicy('__define_operation_type__', 'role:admin');
  machine.setPolicy('__report_equivocation__', 'role:admin');
  machine.setPolicy('__execute_ot__', 'role:admin');
}

// One op of every identity-gated seam: createTrigger, defineOperationType,
// reportEquivocation (through the write-domains ceremony — the REPORT op is
// the identity-signed seam op), the ordered-set sugar and the OT document
// path. Every execute-success is both the "the seam signed" and the "the
// executor's verify accepted" gate.
function runSeams(machine, adminId) {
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

  // defineOperationType (a 'none' spec — no tracker prerequisites).
  machine.defineOperationType(`${tag}_heartbeat`, { dedup: 'none' });

  // reportEquivocation (the write-domains ceremony, wasm test idiom): the
  // evidence halves are the writer's Sovereign ops claiming the SAME chain
  // slot — opA executed live, the fork never executed. The REPORT itself is
  // a machine-seam op (the admin id, identity-signed) — that is the op this
  // battery actually exercises.
  const item = `${tag}_ledger`;
  machine.defineItem(item, 'counter', 'g_counter',
    { domain: 'sovereign', writer: `${tag}_witness` });
  machine.setPolicy('bump', 'role:member');
  const witnessKey = KeyPair.generate();
  machine.registerUser(`${tag}_witness`, witnessKey.publicKeyHex(), 'dept');
  machine.grantRole(`${tag}_witness`, 'role', 'member', adminId);
  const ZERO_DIGEST = '0'.repeat(64);
  const liveWrite = new Operation('bump');
  liveWrite.signerId = `${tag}_witness`;
  liveWrite.addResource(item);
  liveWrite.setSovereignPrefix(0, 0, ZERO_DIGEST);
  machine.sign(liveWrite, witnessKey);
  machine.execute(liveWrite);
  const forkWrite = new Operation('bump');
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
  const doc = machine.getOTDocument(`${tag}_doc`);
  assert.strictEqual(doc.text, `hello-${tag}`,
    'otInsertText executed through the identity-signed op');
}

(async () => {
  // ==========================================================
  // 1. secp continuity: the default mint keeps the legacy shape.
  // ==========================================================
  const secpNode = new Node('secp-admin', { ordering: 'hlc' });
  assert.strictEqual(secpNode.nodeScheme(), 'ecdsa-secp256k1',
    'the default mint installs a secp256k1 identity');
  assert.strictEqual(secpNode.nodeKeyValid(), true,
    'the mint-time identity is installed (state_set_node_key at create)');
  installSeamPolicies(secpNode);
  runSeams(secpNode, 'secp-admin');
  const secpIdentity = secpNode.getUserIdentity('secp-admin');
  assert.ok(secpIdentity && secpIdentity.schemeId === 1,
    'the keyring-less admin keeps its legacy fixed-slot registration');

  // ==========================================================
  // 2. PQ re-key (ML-DSA-65): the previously fail-closed seams now sign
  //    AND execute. This is the Phase 3a documented battery case.
  // ==========================================================
  const mldsaNode = new Node('mldsa-admin', { ordering: 'hlc' });
  installSeamPolicies(mldsaNode);
  const mldsaIdentity = Dispatch.keygen('mldsa65');
  mldsaNode.setNodeKey('mldsa65', mldsaIdentity.secretKeyHex,
                       mldsaIdentity.publicKeyHex);
  assert.strictEqual(mldsaNode.nodeScheme(), 'mldsa65',
    'the ML-DSA identity installs');
  // setNodeKey completed the re-key: the bootstrap admin's registered
  // capability follows the identity (keyring 'bootstrap' key).
  const mldsaRegistered = mldsaNode.getUserIdentity('mldsa-admin');
  assert.ok(mldsaRegistered && mldsaRegistered.publicKeyHex ===
              mldsaIdentity.publicKeyHex,
    'the admin registration follows the installed identity (H-1 exception)');
  assert.strictEqual(mldsaNode.getDefaultKey('mldsa-admin'), 'bootstrap',
    'the identity capability is the admin keyring default');

  // The seams sign under the admin id with the ML-DSA identity and the
  // executor's scheme-gated verify accepts — both the OLD refuse cases.
  runSeams(mldsaNode, 'mldsa-admin');

  // ==========================================================
  // 3. P-384 re-key: same end-to-end shape on the EC-PQ curve.
  // ==========================================================
  const p384Node = new Node('p384-admin', { ordering: 'hlc' });
  installSeamPolicies(p384Node);
  const p384Identity = Dispatch.keygen('ecdsa-p384');
  p384Node.setNodeKey('ecdsa-p384', p384Identity.secretKeyHex,
                      p384Identity.publicKeyHex);
  assert.strictEqual(p384Node.nodeScheme(), 'ecdsa-p384');
  const p384Registered = p384Node.getUserIdentity('p384-admin');
  assert.ok(p384Registered && p384Registered.publicKeyHex ===
              p384Identity.publicKeyHex,
    'the P-384 admin registration follows the installed identity');
  runSeams(p384Node, 'p384-admin');

  // ==========================================================
  // 4. Re-key back to secp: the seams keep working (stamped-secp ops via
  //    the admin keyring — R7-04 refuses unstamped ops from a keyring
  //    holder, and the stamp rule accounts for that).
  // ==========================================================
  const secpBack = Dispatch.keygen('ecdsa-secp256k1');
  mldsaNode.setNodeKey('ecdsa-secp256k1', secpBack.secretKeyHex,
                       secpBack.publicKeyHex);
  assert.strictEqual(mldsaNode.nodeScheme(), 'ecdsa-secp256k1',
    'the re-key back to secp installs');
  mldsaNode.createTrigger({
    triggerId: 'back_gateway',
    condition: 'mldsa_votes >= 1',
    effectType: 'issue_attribute',
    issueAttribute: 'back_clearance',
    targetRole: 'role',
    attributeValue: 'member',
  });
  assert.ok(mldsaNode.getUserIdentity('mldsa-admin').publicKeyHex ===
              secpBack.publicKeyHex,
    'a re-key onto a keyring-holding admin re-keys the keyring entry');

  // ==========================================================
  // 5. Identity install state survives a self-restore (the v20 continuity
  //    read — a DIFFERENT host would continue on its own minted identity,
  //    the wire never carries identity material): the seams sign again on
  //    the restored machine.
  // ==========================================================
  p384Node.deserialize(p384Node.serialize());
  assert.strictEqual(p384Node.nodeScheme(), 'ecdsa-p384',
    'the PQ identity survives the self-restore');
  p384Node.createTrigger({
    triggerId: 'restore_gateway',
    condition: 'p384_votes >= 1000000',
    effectType: 'issue_attribute',
    issueAttribute: 'restore_clearance',
    targetRole: 'role',
    attributeValue: 'member',
  });
  assert.ok(true, 'the restored machine signs createTrigger with the '
    + 'restored identity');

  // ==========================================================
  // 6. Fail-closed custody: a keyless machine refuses the seams.
  // ==========================================================
  const custody = new Node('custody-host', { ordering: 'hlc' });
  custody.deserialize(p384Node.serialize(), { dropNodeKey: true });
  assert.strictEqual(custody.nodeKeyValid(), false,
    'the custody restart loads NO identity');
  assert.throws(() => custody.createTrigger({
    triggerId: 'custody_gateway',
    condition: 'true',
    effectType: 'issue_attribute',
    issueAttribute: 'custody_temp',
    targetRole: 'role',
    attributeValue: 'member',
  }), /no own node key/, 'the keyless machine refuses the seam');

  console.log('identity-op-seams: all assertions passed');
})().catch((e) => { console.error(e); process.exit(1); });
