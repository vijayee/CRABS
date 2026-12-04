# crabs-node

Node.js N-API bindings for the [CRABS](https://github.com/vijayee/CRABS) cryptographic attribute-based state machine library.

## Installation

```bash
# From the CRABS repository root:
cd bindings/node
npm install
```

This runs `cmake-js compile` as a postinstall step, which builds the native addon against the CRABS C library. You need:

- **CMake 3.22+**
- **C++17 compiler** (GCC, Clang, or MSVC)
- **OpenSSL development libraries**
- **GMP** (GNU Multiple Precision Arithmetic Library)
- **OpenABE** (built as a submodule in `deps/openabe-c/`)

### Prerequisites on Ubuntu/Debian

```bash
sudo apt install cmake build-essential libssl-dev libgmp-dev
git submodule update --init --recursive
cd deps/openabe-c && mkdir build && cd build && cmake .. && make
```

### Prerequisites on macOS

```bash
brew install cmake openssl gmp
git submodule update --init --recursive
cd deps/openabe-c && mkdir build && cd build && cmake .. && make
```

## Quick Start

```javascript
const { Node, KeyPair, Operation } = require('crabs-node');

// Create a CRABS node with HLC (Hybrid Logical Clock) ordering
const node = new Node('admin', { ordering: 'hlc' });

// Generate a keypair for a new user
const aliceKey = KeyPair.generate();
console.log('Alice public key:', aliceKey.publicKeyHex());

// Register the user
node.registerUser('alice', aliceKey.publicKeyHex(), 'role:member');

// Add data items
node.addCounter('views');
node.addPNCounter('likes');    // pos = likes, neg = dislikes
node.addORSet('subscribers');

// Set policies
node.setPolicy('view', 'role:member');
node.setPolicy('like', 'role:member');
node.setPolicy('subscribe', 'role:member');

// Create and execute a signed operation
// Use node.sign() (not op.sign()) to stamp the HLC timestamp before signing
const op = new Operation('view');
op.signerId = 'alice';
node.sign(op, aliceKey);
node.execute(op);

// Query state
console.log('Views:', node.getCounter('views'));  // 1

// Get HLC timestamp
const hlc = node.getHLC();
console.log('Current HLC:', hlc.formatted);
```

## Architecture

The CRABS library uses **Hybrid Logical Clocks (HLC)** by default in these bindings, which provides:

- **Human-readable timestamps** — each operation carries the physical time it was created
- **Causal ordering** — the `max` rule preserves happens-before relationships
- **Attack mitigation** — bounded skew rejection prevents time-travel attacks

Use `new Node('admin', { ordering: 'lamport' })` for the original Lamport clock ordering.

## API Reference

### `KeyPair`

- `KeyPair.generate()` → `KeyPair` — generate a new ECDSA secp256k1 keypair
- `KeyPair.fromPrivateHex(hex)` → `KeyPair` — create from a 32-byte private key (64 hex chars)
- `KeyPair.derivePublicHex(privateHex)` → `string` — derive the 33-byte public key (66 hex chars) from a private key
- `keyPair.publicKeyHex()` → `string` — 33-byte compressed public key (66 hex chars)
- `keyPair.privateKeyHex()` → `string` — 32-byte private key (64 hex chars)

### `Operation`

- `new Operation(type)` — create an operation with the given type string
- `op.type` — get/set the operation type
- `op.signerId` — get/set the signer's user ID
- `op.nodeId` — get/set the node ID
- `op.payload` — get/set the payload (Buffer or string)
- `op.lamportTime` — get/set the Lamport timestamp
- `op.sign(keyPair)` — sign the operation with a KeyPair
- `op.signWithPrivateKey(privateKeyHex)` — sign with a raw private key hex string

### `Blueprint`

A serializable machine definition a parent instantiates via `node.lineageSpawn(blueprint)` (or ships between processes as a `__spawn_machine__` op payload). JS owns the blueprint — release it with `destroy()`.

- `Blueprint.create(childId, trustMode, bootstrapAdmin, ttlMs)` → `Blueprint` — build a fresh blueprint. `trustMode` is `'shared_root'` / `'delegated_copy'` / `'sovereign'` (short words `'shared'` / `'delegated'` accepted) or a `TRUST_MODE` number; `ttlMs` bounds every attestation the parent later issues for this child
- `Blueprint.deserialize(wire)` → `Blueprint` — parse a wire image; the embedded hash is verified and the blueprint structurally validated
- `blueprint.addItem(name, dataType, crdtType)` — append a replicated data item (`DATA_TYPE` / `CRDT_TYPE` words or numbers)
- `blueprint.addPolicy(operation, expression)` — append an authorization policy
- `blueprint.stampHash()` — recompute the blueprint's SHA-256 over its canonical body
- `blueprint.serialize()` → `Buffer` — wire image (u32le length + canonical body + 32-byte hash); stamps the hash first
- `blueprint.destroy()` — release the underlying C blueprint

The enum tables `TRUST_MODE`, `DATA_TYPE`, `CRDT_TYPE` are exported alongside the classes.

### `Node`

- `new Node(adminId, options?)` — create a CRABS node with the given admin user
  - `options.ordering` — `'hlc'` (default) or `'lamport'`
  - `options.skew.strategy` — HLC receive strategy (`'bounded'` default)
  - `options.skew.maxSkewMs` — the BOUNDED live window in ms (default 5000;
    `0` is a sentinel for the default, not "unbounded")
  - `options.skew.replayPolicy` — replay-ingest path policy (`'reject'`
    default; `'clamp'` accepts stamps older than the live window)
  - `options.skew.maxReplayAgeMs` — replay-clamp age horizon for a node whose
    `replayPolicy` is `'clamp'`: stamps older than the horizon are refused
    (`protocol_violation`) instead of clamped; stamps still inside the live
    window are unaffected (accepted normally); 0 = unbounded (the shipped
    default)

#### User Management

- `node.registerUser(userId, publicKeyHex, initialAttrs?)` — register a new user
- `node.grantRole(targetUser, role, value, signerId)` — grant a role attribute
- `node.selfAssert(attribute, value, signerId)` — self-assert a non-privileged attribute
- `node.verifyIdentity(targetUser, attribute, value, signerId)` — verify a user's attribute
- `node.revokeUser(userId)` — revoke a user (terminal)
- `node.getUser(userId)` → `UserInfo | undefined` — get user info
- `node.getNodeKey()` → `NodeKey` — get the node's signing keypair

#### Data Items

- `node.addCounter(name)` — add a G-Counter (grow-only)
- `node.addPNCounter(name)` — add a PN-Counter (positive/negative)
- `node.addORSet(name)` — add an OR-Set (observed-remove)
- `node.addOneShotSet(name)` — add a one-shot set (add-only, max 256 elements)
- `node.addOneShotFlag(name)` — add a one-shot flag (monotonic boolean)
- `node.addRegister(name, initialValue?)` — add an LWW-Register
- `node.addResource(name)` — add a resource (PN-Counter + lock protocol)

#### Queries

- `node.getCounter(name)` → `number | undefined`
- `node.getPNCounter(name)` → `number | undefined`
- `node.getRegister(name)` → `number | undefined`
- `node.setContains(name, element)` → `boolean`

#### Direct Counter Operations (for setup/testing)

- `node.incrementCounter(name, delta?, nodeId?)` — increment a G-Counter
- `node.incrementPNCounter(name, delta?, nodeId?)` — increment the positive side of a PN-Counter
- `node.decrementPNCounter(name, delta?, nodeId?)` — increment the negative side of a PN-Counter

#### Direct Set Operations (for setup/testing)

- `node.setAdd(name, element, tag?)` — add to a set
- `node.setRemove(name, element)` — remove from an OR-Set
- `node.flagSet(name, setBy, setAt?)` — set a one-shot flag
- `node.flagValue(name)` → `boolean`

#### Policies & Operations

- `node.setPolicy(opType, expression)` — register a policy for an operation type
- `node.sign(op, key)` — stamp HLC timestamp and sign an operation. **Use this instead of `op.sign()` when using HLC ordering** — it stamps the HLC timestamp before signing so the signature covers the timestamp. `key` can be a `KeyPair` object or a private key hex string.
- `node.execute(op)` — execute a signed operation

#### Triggers

- `node.createTrigger(config)` — create a threshold trigger
  - `config.triggerId` — unique trigger ID
  - `config.condition` — condition expression (e.g., `"flag_count >= 5"`)
  - `config.effectType` — `'issue_attribute'` or `'change_policy'`
  - `config.oneShot` — fire only once
  - `config.cooldownMs` — minimum interval between fires
  - For `issue_attribute`: `issueAttribute`, `targetRole`, `attributeValue`, `durationMs`

#### ABE

- `node.encrypt(payload, policy)` → `Buffer` — ABE-encrypt data under a policy
- `node.abeKeygen(attrs)` → `AbeKey` — derive a CP-ABE reader key from the
  machine's OWN master authority (the MSK never leaves the machine;
  `AbeKey.destroy()` releases the JS-owned key)
- `node.abeDecrypt(key, sealed)` → `Buffer` — open the container `encrypt`
  returned; refuses `unauthorized` when the key's attributes do not satisfy
  the policy (or the bytes were tampered with)

#### Serialization

- `node.serialize()` → `Buffer` — serialize the entire state

#### HLC

- `node.getHLC()` → `HLC | undefined` — get the current HLC timestamp
- `node.setTime(nowMs)` — inject the wall clock (for testing temp attribute expiry)
- `node.pruneExpiredTempAttrs()` — prune expired temporary attributes
- `node.setTimeSource({ mode, url?, resyncMs?, timeoutMs?, maxSkewMs? })` — attach an authenticated time source (`mode: 'https'`) or revert to the platform clock (`mode: 'system'`). Machine-local: the source is attached to the underlying machine's state, not to the wrapper
- `node.getTimeSource()` → `{ mode, url }` — inspect the current selection

**Cross-wrapper caveat (A11-L6):** two Node wrappers can wrap the SAME machine (e.g. `lineageSpawn`/`lineageResidentChild` give a child wrapper while the machine is owned elsewhere). If both wrappers configure a time source, destroying EITHER wrapper detaches the machine's clock from its state — a wrapper teardown always clears the ops pointer it installed before freeing it, so the surviving wrapper's live configuration is silently stripped (the machine thereafter fails closed per R7-02, never silently reverting mid-operation). Consequence: treat the time source as machine-scoped; re-apply `setTimeSource` on the surviving wrapper if you destroy a sibling wrapper that had configured one.

#### Lineage (v1.7: machines mint machines)

- `node.lineageInstall()` — register the five `__lineage__` op types, their default `role:admin` policies and handlers. Idempotent; call once after machine creation
- `node.lineageSpawn(blueprint)` → `Node` — instantiate a child machine. The returned Node **borrows** the spawned machine: this node owns it (destroyed when the parent node is collected) and the child wrapper keeps the parent alive
- `node.lineageChildren()` → `[{ childId, mode, status, spawnedAtMs, attestationTtlMs }]` — borrowed view over the child manifest
- `node.lineageResidentChild(childId)` → `Node | null` — the still-resident in-process spawned child (fresh wrapper over the same machine), or `null` when unknown/dissolved. Machines spawned through the ops pipeline are owned by C's resident-children registry
- `node.lineageAttest(childId, userId, attributes?)` → `Buffer` — parent-signed, TTL-bounded attribute grant (attestation wire image). Requires an authenticated time source (`setTime`) and an `active` manifest entry
- `node.lineageTombstone(childId)` → `Buffer` — off-chain dissolution proof (`u8 body version 0x10 + u8 LINEAGE_DISSOLVED tag + string16 childId + u64le parent_key_version key-stamp` + scheme-tagged parent signature — `sig_scheme` + `sig_len` + bytes, 64-byte secp256k1 for the default identity — the exact bytes a `__receive_dissolution__` op transports; delivery verifies tip-only, so a tombstone minted before a parent key rotation must be re-minted under the current key). Honesty-gate refusals surface as typed errors (`resource_not_found` / `unauthorized` / `cryptographic_error`)

Dissolution/dissolve/withdraw/revoke-attestation travel through the normal `Operation` + `node.execute()` pipeline after `lineageInstall()`; `__receive_dissolution__` runs the same way on the child machine.

#### Raft ordering module (GROUP-ORDERED writes)

A machine can host a **Raft ordering module** for its `group`-domain items:
`node.attachRaft(cfg)` attaches one and `createRaftHost(node)` (from
`index.js`) returns a **reference host** — a `setTimeout` tick loop around
the user-replaceable seams: `setRaftTransport(fn(peerId, blob))` (ship drained
control blobs anywhere), `setRaftStorage(async fn(handle, blob))` (persist
windows stored anywhere durable; a resolved promise acks the window) —
without a seam, drained blobs queue and persist polls throw. Incoming blobs
return through `node.raftDeliver(peerId, blob)`; committed ops materialize
through the machine's pipeline (`raftPump`), or drain raw at the wire with
the `pumpNotifications: false` host mode.

**CRABS does not ship a transport — the authentication duty transfers to
whoever provides one.** The `peerId` you pass to `raftDeliver` is the module's
SOLE credential for follower-side materialization: cross-machine replicas
cannot re-verify a leader's signers (each machine registers its own users
under its own keys), so a committed op is materialized on the delivery marker
alone. Your transport must therefore authenticate that identity per
connection (mTLS with client certificates, SSH transport, a Noise/PSK MAC
channel, ...) and you must pass the HANDSHAKE-VERIFIED id — never an id the
wire claimed. Over an unauthenticated socket the module's sender bindings
and equivocation checks are moot: any network peer speaks as any other and
dictates followers' logs. See README "Trust model" and the same requirement
documented at `setRaftTransport` / `pumpInbound` in `index.js` and at
`crabs_raft_module_inbound` in `src/Raft/raft_module.h`.

Raw surfaces
(`node.raftPollOutbound`, `node.raftPollPersistRequest` + `raftPersistComplete`,
`node.raftPollNotifications`, `node.raftTick`, `node.raftRecoverFromPersist`)
and point diagnostics (`node.raftStatus()`) mirror the wasm binding's
`RaftHost` — see the crabs-wasm README's raft section for the full seam
tutorial and the crash-recovery walkthrough; a three-node in-memory cluster
(election → two-phase group write → byte-identical committed-op wires on all
replicas → partition halts one node → heal converges → recovery from stored
batches) runs in `test/raft.js`. Membership change rides the C reactor
(`crabs_raft_module_change_membership`) — binding exposure follows once
host-level cluster management needs it.

### Post-quantum surfaces (Phase 3a)

The N-API binding mirrors the wasm binding's PQ surfaces 1:1 (see the
crabs-wasm README's "Post-quantum surfaces" section for the narrative and
`index.d.ts` for full signatures). Established conventions: scheme names are
registry names (`'ecdsa-secp256k1' | 'ecdsa-p384' | 'mldsa65'`; the
name-or-id convention applies), accept masks are `u32` numbers (bit
positions pinned in `index.d.ts`), and C seam error codes surface verbatim
(`alg_disabled`, `unauthorized`, `invalid_param` — no scheme-enumeration
oracles). Bearer-secret caveat: every dispatch/KeyEnvelope-generated
`secretKeyHex` IS THE KEY — a bearer instrument, mirroring the `index.d.ts`
warning — so keep it out of logs and generic at-rest storage.

- **Crypto config** — `new Node(id, { crypto: {...} })` / `Node.create`
  option (`CryptoConfigOption`), plus `node.getCryptoConfig()` → the packed
  15-byte image and `node.setCryptoConfig(packed)` (wholesale replace).
  Process-local: never serialized — re-apply after `deserialize`. An
  installed identity re-pins the signature write scheme.
- **KeyEnvelope** — `KeyEnvelope.create(node, options)` /
  `serialize()` / `deserialize(wire)` / `verify(config, nodePublicKeyHex,
  expectedScheme, envelope, nowMs?)` / `decrypt(config, envelope, options)`;
  material seams `generateSigningKeypair(scheme)` and
  `generateMlkem768Keypair()`. Legacy `decryptKeyEnvelope` stays
  byte-compatible; as of Phase 3b the `mintKeyEnvelope` wire is ALWAYS the
  unified v4 form (signed with the installed identity scheme, sealed per
  recipient capability — a secp recipient gets v4 `enc_alg 0x00`).
- **Content** — `Content.seal(...)`/`Content.open(...)`: the dual-split
  (HKDF-split CEK → ABE policy + ML-KEM backstop) container alongside the
  ABE-only path; config conventions mirror KeyEnvelope (open's packed
  config is REQUIRED — it has no machine).
- **Dispatch** — `Dispatch.keygen`/`sign`/`verify`/`validatePublicKey` +
  `signatureSize`/`publicKeySize`/`secretKeySize` over the scheme registry.
- **Scheme-aware identity** — `registerUserEx(userId, publicKeyHex, scheme,
  initialAttrs?)`, scheme-tagged keyring (`registerKey`/`rotateKey`/...),
  `getUserIdentity(userId)` readback, and `signEx(op, scheme, secretKeyHex,
  keyId?)` (positional, mirroring the legacy `sign(op, key)` seam) for
  non-secp signers; the legacy `sign` path fails closed once a keyring
  exists.
- **Node identity (v20)** — `nodeKeyValid()`/`nodeScheme()`/`nodePublicKey()`
  (fail-open reads), `setNodeKey(scheme, secretKeyHex, publicKeyHex)`.
  The secret never leaves the C state and never travels the snapshot wire —
  reload keeps in-process continuity (`deserialize { dropNodeKey: true }`
  drops even that). The wrapper op seams (triggers, OT appliers,
  equivocation reports, define-op) sign with the INSTALLED identity through
  the dispatch layer — after a PQ re-key they mint scheme-tagged ops the
  machine's verify accepts (landed in Phase 3b); `setNodeKey` also re-keys the
  bootstrap admin's registered capability so those ops resolve. On the
  keyring-less secp256k1 mint the seams keep the legacy unstamped 64-byte
  shape (byte-identical signing serialization).
- **PqKeyMaterial** — typed `{ scheme, pkHex, skHex }` key material.
  **`KeyPair` stays BYTE-EXACT legacy 65-byte** secp256k1 for every
  existing caller (frozen).

## Testing

```bash
npm run build   # cmake-js build (also runs on install); the .node lands in build/Release/
npm test        # node test/test.js — basic surface smoke
node lineage_smoke.mjs   # v1.7 lineage flow: blueprint → spawn → children → attest → dissolve → tombstone
```

## License

MIT