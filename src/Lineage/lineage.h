//
// Lineage (v1.7: machines mint machines) — blueprint data types + validation,
// wire serialization with hash verification, spawn (three trust modes),
// attestations, and the lineage ops (__spawn_machine__ /
// __revoke_attestation__ / __dissolve_machine__ / __withdraw_genesis__ /
// __receive_dissolution__ / __parent_key_update__) registered on a machine
// by lineage_install.
//

#ifndef CRABS_LINEAGE_H
#define CRABS_LINEAGE_H

#include <stdint.h>
#include "../CRABS/data_model.h"

// Blueprint payload caps. Items and policies use a generic 64-entry ceiling;
// op type definitions are capped at the tighter of that ceiling and the state
// registry's CRABS_MAX_OP_TYPE_DEFS (32) — a blueprint defining more than 32
// could never be applied to a machine.
#define CRABS_MAX_BLUEPRINT_ITEMS        64
#define CRABS_MAX_BLUEPRINT_POLICIES     64
#define CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS 32

// Cross-domain endorsement wire version (spec §attestation bridge).
// Independent of key_envelope_t's 0x03. v2 appends u64le parent_key_version
// after expires_at (A11-4): the stamp binds the body to the parent chain
// version under which it was minted, and endorsement verification is
// TIP-ONLY (stamp == chain tip's key_version AND signature under the tip's
// key). v1 bodies fail closed — an un-stamped body would be forgeable by
// any retired chain key, voiding the restriction; children re-attest after
// every rotation.
// v3 (PQ wire breaks phase 3b): the after-body signature slot grows its own
// scheme tag — sig_scheme(1) + sig_len(4le) + sig bytes — so P-384 / PQ
// parents sign attestations with their own node identity instead of the
// fixed secp256k1 slot. The reader keeps v2 byte-exact: a v2 image's fixed
// 64-byte slot maps to sig_scheme = ECDSA_SECP256K1.
#define CRABS_ATTESTATION_FORMAT_VERSION 0x03
#define CRABS_ATTESTATION_FORMAT_VERSION_LEGACY 0x02

// Canonical attestation body cap. The worst-case body (lineage.c's
// canonical writer) is 1 + 3*(2+63) + (2+255) + 16 + 8 = 477 bytes; the cap
// gives headroom. The wire image adds a u32le length prefix and, over the
// body, the signature region: v3 carries scheme(1) + sig_len(4le) + sig
// bytes (registry-exact sizes, up to CRABS_MAX_SIG_SIZE), v2 kept the fixed
// 64-byte secp256k1 slot. The wire cap is the LARGER of the two encodings.
#define CRABS_ATTESTATION_BODY_MAX  512
#define CRABS_ATTESTATION_TAG_BYTES (1 + sizeof(uint32_t))
#define CRABS_ATTESTATION_WIRE_V3_MAX \
  (4 + CRABS_ATTESTATION_BODY_MAX + CRABS_ATTESTATION_TAG_BYTES + CRABS_MAX_SIG_SIZE)
#define CRABS_ATTESTATION_WIRE_V2_MAX (4 + CRABS_ATTESTATION_BODY_MAX + CRABS_SIG_SIZE)
#define CRABS_ATTESTATION_WIRE_MAX \
  (CRABS_ATTESTATION_WIRE_V3_MAX > CRABS_ATTESTATION_WIRE_V2_MAX \
      ? CRABS_ATTESTATION_WIRE_V3_MAX \
      : CRABS_ATTESTATION_WIRE_V2_MAX)

// Canonical blueprint body cap. The worst-case body (lineage.c's
// _blueprint_write_body, format v2) is 1 + 1 + 2*(2+63) + 8 + 4 +
// 64*(2+63+2+1+65) + 4 + 64*(2+63+2+255) + 4 + 32*(2+63+1567) = 81560 bytes,
// where 65 is the worst-case SOVEREIGN writer string16 and 1567 is the
// worst-case dedup_spec image (1 + 2*(2+127) + (2+255) + 1 + 2*(2+127) +
// (2+63) + 2*(2+127) + 8 + (2+255) — mirroring serialization.c's
// _serialize_dedup_spec). The wire image adds a u32le length prefix and the
// 32-byte blueprint hash on top.
#define CRABS_BLUEPRINT_BODY_MAX  81920
#define CRABS_BLUEPRINT_WIRE_MAX  (4 + CRABS_BLUEPRINT_BODY_MAX + CRABS_HASH_SIZE)

// Blueprint wire body format version. v1 (pre-write-domains) bodies were
// unversioned and began directly with the trust_mode byte; v2 (write-domains
// v1) prepends this version byte to the canonical body and appends per-item
// domain fields (u8 write_domain; SOVEREIGN → string16 writer; GROUP_ORDERED
// → u8 ordering_module). The deserializer requires this EXACT version —
// pre-v2 images fail closed (established posture). The hash stamp covers the
// version byte and the new fields because it covers the whole body.
#define CRABS_BLUEPRINT_FORMAT_VERSION 0x02

// One blueprint data item: name + data type + CRDT strategy, plus its
// write-domain declaration (write-domains v1 — domains are declared at mint).
// write_domain defaults FREE_MERGE (0) for blueprint_add_item; SOVEREIGN (1)
// requires `writer` (the item's single-writer user id); GROUP_ORDERED (2)
// carries `ordering_module` — v1 ships no ordering modules, so only module 0
// (unset) is legal and the spawned item is read-only until a module registers
// (DOMAIN_CHECK fails closed with CRABS_ERR_ORDERING_PATH).
typedef struct {
  char        name[CRABS_MAX_USER_ID];
  data_type_e type;
  crdt_type_e crdt_type;
  crabs_write_domain_e write_domain;
  char        writer[CRABS_MAX_USER_ID];  // SOVEREIGN only ("" otherwise)
  uint8_t     ordering_module;            // GROUP_ORDERED only (0 = unset)
} blueprint_item_t;

// One blueprint policy: the op it guards + its authorization expression.
typedef struct {
  char operation[CRABS_MAX_OP_NAME];
  char expression[CRABS_MAX_POLICY_EXPR];
} blueprint_policy_t;

// One blueprint operation type definition: op type name + dedup spec.
typedef struct {
  char         op_type[CRABS_MAX_OP_NAME];
  dedup_spec_t dedup;
} blueprint_op_type_def_t;

// Cross-domain endorsement (spec §attestation bridge): a parent-signed,
// TTL-bounded attribute grant a spawned child resolves against.
// parent_key_version (v2): the parent chain key version under which the
// body was minted — bound into the canonical body (and thus the signature);
// endorsement verification requires it to equal the chain TIP's key_version.
typedef struct {
  uint8_t  format_version;
  char     parent_id[CRABS_MAX_USER_ID];
  char     child_id[CRABS_MAX_USER_ID];
  char     user_id[CRABS_MAX_USER_ID];
  char     attributes[CRABS_MAX_POLICY_EXPR];   // comma-separated name:value pairs
  uint64_t not_before;
  uint64_t expires_at;                            // not_before + ttl <= expires_at
  uint64_t parent_key_version;                    // minting parent's chain version
  // Scheme-raw signature bytes over the canonical body, heap-owned (freed by
  // attestation_destroy / attestation_clear; store via
  // attestation_signature_set). Variable length because the signing scheme is
  // no longer fixed at ECDSA secp256k1 (wire v3 carries sig_scheme(1) +
  // sig_len(4le) + sig bytes; v2 images keep the fixed 64-byte slot and read
  // as ECDSA_SECP256K1). sig_scheme names the scheme; an unsigned struct
  // keeps signature == NULL / signature_len == 0 and fails closed on verify.
  uint8_t  sig_scheme;
  uint8_t* signature;
  uint32_t signature_len;
} attestation_t;

// Blueprint: a fully serializable machine definition a parent machine
// instantiates via the __spawn_machine__ op.
typedef struct {
  char                 child_id[CRABS_MAX_USER_ID];
  lineage_trust_mode_e trust_mode;
  char                 bootstrap_admin[CRABS_MAX_USER_ID];
  uint64_t             attestation_ttl_ms;
  blueprint_item_t*    items;
  uint32_t             item_count;
  blueprint_policy_t*  policies;
  uint32_t             policy_count;
  blueprint_op_type_def_t* op_type_defs;
  uint32_t             op_type_def_count;
  // SHA-256 of the canonical serialized blueprint body, stamped at build
  // time by the blueprint wire-format task.
  uint8_t              blueprint_hash[CRABS_HASH_SIZE];
} machine_blueprint_t;

// Heap-allocate an empty blueprint (children arrays start NULL; grown by the
// blueprint_add_* helpers).
machine_blueprint_t* machine_blueprint_create(void);
void                 machine_blueprint_destroy(machine_blueprint_t* blueprint);

// Append helpers. Each enforces the corresponding blueprint cap and the id
// safety rules, returning CRABS_ERR_INVALID_PARAM on structural garbage,
// CRABS_ERR_DUPLICATE_OPERATION on a duplicate item name, and
// CRABS_ERR_UNAUTHORIZED for an unparseable policy expression.
// `dedup` is copied by value into the blueprint.
crabs_error_e blueprint_add_item(machine_blueprint_t* blueprint,
                                 const char* name, data_type_e type,
                                 crdt_type_e crdt_type);
// blueprint_add_item with an explicit write-domain declaration (write-domains
// v1). Same structural checks as blueprint_add_item, plus the
// data_item_create_with_options domain rules (authoring fails early with the
// same errors hand-built structs would hit at lineage_blueprint_validate):
//   CRABS_ERR_INVALID_PARAM — unknown domain; SOVEREIGN without a safe,
//     non-empty writer; writer set on a non-SOVEREIGN domain; ordering_module
//     set on a non-GROUP_ORDERED domain; non-zero module in v1 (no ordering
//     modules exist yet, so none can resolve — fail closed at authoring).
//   CRABS_ERR_TYPE_MISMATCH — SOVEREIGN on a type other than
//     DATA_TYPE_COUNTER / DATA_TYPE_REGISTER (mirrors data_model.c).
crabs_error_e blueprint_add_item_with_domain(machine_blueprint_t* blueprint,
                                             const char* name,
                                             data_type_e type,
                                             crdt_type_e crdt_type,
                                             crabs_write_domain_e write_domain,
                                             const char* writer,
                                             uint8_t ordering_module);
crabs_error_e blueprint_add_policy(machine_blueprint_t* blueprint,
                                   const char* operation,
                                   const char* expression);
crabs_error_e blueprint_add_op_type_def(machine_blueprint_t* blueprint,
                                        const char* op_type,
                                        const dedup_spec_t* dedup);

// Full structural validation of a blueprint ahead of a spawn:
//   - child_id non-empty, safe charset (attribute_machine_is_safe_user_id),
//     within CRABS_MAX_USER_ID
//   - trust_mode within the lineage_trust_mode_e enum
//   - bootstrap_admin safe; non-empty required for DELEGATED_COPY/SOVEREIGN
//     (a fresh authority must have someone to mint its first roles;
//     SHARED_ROOT children borrow the parent's authority, so an empty
//     bootstrap admin is acceptable there)
//   - per-policy expression parseability (condition grammar or bare
//     name:value attribute token family)
//   - item names safe + unique; counts within the blueprint caps above
//   - item data/CRDT types and dedup spec dedup/mutation types within their
//     enum ranges (A10-L2 — hand-built structs bypass the deserializer, so
//     the wire whitelists run here too)
//   - item write_domain within crabs_write_domain_e; SOVEREIGN requires a
//     safe non-empty writer (v1 rule: any registered-id-SHAPED string —
//     active-user enforcement happens at DOMAIN_CHECK, which can see the
//     child state's live registry; validate only requires the field be a
//     legal id) and a COUNTER/REGISTER type; writer empty and
//     ordering_module zero on the domains that don't carry them
//   - operation/op_type names non-empty and within their capacity
crabs_error_e lineage_blueprint_validate(const machine_blueprint_t* blueprint);

// ============================================================
// Blueprint wire format: stamp / serialize / deserialize
// ============================================================

// Compute blueprint->blueprint_hash = SHA-256 of the canonical blueprint body
// (every section EXCEPT the hash itself, written by the single shared body
// writer — the same layout attestation signing uses). Returns
// CRABS_ERR_INVALID_PARAM when a fixed-capacity string field is unterminated
// (no reproducible canonical body) or the writer overflows its cap.
// blueprint_serialize computes the same hash over the exact bytes it writes,
// so a serialized image always carries a matching hash; direct callers use
// this to keep hand-built blueprints honest before persisting or signing.
crabs_error_e machine_blueprint_stamp_hash(machine_blueprint_t* blueprint);

// Wire image: u32le total length (body + hash, EXCLUDING the prefix itself)
// + canonical body + 32-byte blueprint hash. Stamps the hash first, so the
// caller never has to. Returns bytes written, or 0 on overflow/capacity-full
// string fields.
size_t blueprint_serialize(machine_blueprint_t* blueprint,
                           uint8_t* out_buf, size_t buf_len);

// Parse a wire image back into a heap blueprint (free with
// machine_blueprint_destroy). Verifies the embedded hash over the body and
// rejects ANY mismatch, plus structural bounds: counts within the blueprint
// caps, trust_mode / item / CRDT / dedup / mutation bytes whitelisted against
// their enums (A10-L2), the body's leading format version byte exactly equal
// to CRABS_BLUEPRINT_FORMAT_VERSION, and per-item write_domain whitelisted
// with SOVEREIGN requiring a safe non-empty writer (write-domains v1).
// NOTE: the hash is an integrity check recomputed at serialize time; a
// deliberate tamperer can re-stamp it. Provenance/authenticity comes from
// the signed __spawn_machine__ op, not from this hash.
// Returns NULL on malformed input.
machine_blueprint_t* blueprint_deserialize(const uint8_t* buf, size_t len);

// ============================================================
// Parent key chain (A10-M6): a child accepts a BOUNDED chain of parent node
// keys for attestations/tombstones; a signed transition record advances it
// forward-only when the parent rotates its node key.
// ============================================================

// Key transition record. Canonical body (the signed material):
//   tag(3) = 'P','K','T'  +  u64le new_key_version  +  new_pk(33)
//   +  old_pk(33)  +  parent_id (string16 — the PARENT machine this record
//   names; one record serves every child of that parent. The accepting
//   machine requires it to equal its lineage_parent_id)
//   +  u64le created_at (informational issue timestamp — never validated;
//   the chain's forward-only version is the ordering authority, so 0 is a
//   legitimate value)
// Full record = body + signature(64) over the body, made with the old_pk
// private key (continuity proof: only the superseded key may retire itself).
// string16 = u16le byte length + bytes WITHOUT the trailing NUL.
// Snapshot v20: a secp256k1-only rotation keeps minting EXACTLY this 'PKT'
// record (the v19 wire, byte-identical — legacy stashes and in-flight
// records stay verifiable). Any other scheme pairing mints the scheme-tagged
// 'P','K','S' record: same field order, but each pk and the signature carry
// their own scheme(1) + len(4le) tag (see lineage_key_rotate_ex below). The
// accept gate parses both tags.
//
// Why parent_id and not child_id: replay of the same record across many
// children is the FEATURE — the parent mints ONE record and broadcasts it;
// per-child binding would force the parent to mint and stash a separate
// record per spawned child. Per-child idempotency comes from the accept
// gates: once a child has accepted a record, the version-forward-only and
// pk-already-known checks refuse re-acceptance of the same record.
// Minimum body size: an empty parent_id (string16 contributes ONLY the
// 2-byte u16le length prefix; an empty string writes 0 content bytes) and a
// zero created_at. Used by the canonical-body writer's capacity check and by
// the accept gate's smallest-honest-record floor.
#define LINEAGE_KEY_TRANSITION_BODY_MIN (3 + 8 + 33 + 33 + 2 + 8)
#define LINEAGE_KEY_TRANSITION_BODY_MAX \
  (3 + 8 + 33 + 33 + 2 + CRABS_MAX_USER_ID + 8)
#define LINEAGE_KEY_TRANSITION_WIRE_MAX \
  (LINEAGE_KEY_TRANSITION_BODY_MAX + CRABS_SIG_SIZE)
// Snapshot v20: the scheme-tagged record form ('P','K','S' tag — see the
// layout note below). Every parent/new key and the signature carry their own
// scheme(1) + len(4le) tag; the tag length prefix is shared, so one constant
// covers pk tags and the sig tag.
#define LINEAGE_KEY_TRANSITION_TAG_BYTES (1 + sizeof(uint32_t))
#define LINEAGE_KEY_TRANSITION_BODY_MAX_V20 \
  (3 + 8 + 2 * (LINEAGE_KEY_TRANSITION_TAG_BYTES + CRABS_MAX_PUBLIC_KEY) + \
   2 + CRABS_MAX_USER_ID + 8)
#define LINEAGE_KEY_TRANSITION_WIRE_MAX_V20 \
  (LINEAGE_KEY_TRANSITION_BODY_MAX_V20 + \
   LINEAGE_KEY_TRANSITION_TAG_BYTES + CRABS_MAX_SIG_SIZE)
// The largest record the accept gate accepts: either form.
#define LINEAGE_KEY_TRANSITION_WIRE_MAX_ANY \
  (LINEAGE_KEY_TRANSITION_WIRE_MAX_V20 > LINEAGE_KEY_TRANSITION_WIRE_MAX \
      ? LINEAGE_KEY_TRANSITION_WIRE_MAX_V20 \
      : LINEAGE_KEY_TRANSITION_WIRE_MAX)

// Chain bounds. A bounded history caps verification cost and (v13) blob size;
// overflow is REFUSED rather than silently truncating the spawn pin.
#define CRABS_MAX_LINEAGE_KEY_CHAIN 8
// Key version of the spawn pin (chain entry [0]) for a NEVER-ROTATED
// parent — every state starts its (implicit) current node key at this
// generation; rotations advance it. A parent that rotated BEFORE the spawn
// pins the child at its CURRENT version instead (the spawn pin carries the
// parent's version at spawn), so the first attestations' stamps equal
// chain[0].key_version from genesis.
#define CRABS_LINEAGE_KEY_VERSION_START 1

// Parent side: build + sign a key transition with the CURRENT node key and
// stash it as lineage_last_key_transition for re-emission. Bumps the state's
// lineage_key_version (0, the spawn generation, counts as
// CRABS_LINEAGE_KEY_VERSION_START) and binds the record to the new value.
// The record's parent_id names THIS machine in the lineage namespace: its
// lineage_self_id when set (a spawned parent), else its v1 root identity
// (config.bootstrap_admin — the same parent_id string attestations carry).
// One record serves every child of this parent; the broadcast/re-emission
// channel is the __parent_key_update__ op's concern (child accept is the
// authority on admission — see below).
// Operational precondition (A11-L1): deliver each rotation's record to EVERY
// child BEFORE minting the next rotation. The stash is a single slot carrying
// only the LAST record — a child that missed two rotations gap-rejects the
// newest record unrecoverably: the intermediate record is gone and the
// retired private key that signed it no longer exists (or the operator must
// retain every transition record out-of-band and replay them in order).
// now_ms is written into the record's created_at field (informational only;
// never validated).
// Does NOT install the new key — the caller pairs this with
// state_set_node_key AFTER this call.
// transition_out is caller-owned (get_clear_memory); NULL on any failure
// with no state mutation (validate first, mutate last).
crabs_error_e lineage_key_rotate(state_t* parent_state,
                                 const uint8_t new_private_key[32],
                                 const uint8_t new_public_key[33],
                                 uint64_t now_ms,
                                 uint8_t** transition_out,
                                 size_t* transition_len);

// Snapshot v20: scheme-generic rotation. The record the parent signs depends
// on the scheme pair: a secp256k1-to-secp256k1 rotation on a secp256k1
// parent (the only case the legacy API above can express) keeps emitting the
// legacy 'PKT' record (fixed 33-byte pks + 64-byte sig — the exact v19 wire);
// any other scheme pairing emits the scheme-tagged 'PKS' record — the same
// field order with scheme(1) + len(4le) tags on both public keys and the
// signature, sizes registry-exact and keys validator-checked. The signature
// is made with the parent's CURRENT node identity (its own scheme), whatever
// that is. Accept (lineage_child_accept_key_transition) parses both tags.
// sk/pk consistency is proven scheme-generically: a probe message signed
// with the new secret must verify under the new public key (the secp-only
// derive_public_key check cannot reach other schemes).
crabs_error_e lineage_key_rotate_ex(state_t* parent_state,
                                    signature_scheme_e new_sig_scheme,
                                    const uint8_t* new_private_key,
                                    uint32_t new_private_key_len,
                                    const uint8_t* new_public_key,
                                    uint32_t new_public_key_len,
                                    uint64_t now_ms,
                                    uint8_t** transition_out,
                                    size_t* transition_len);

// Child side: ingest a transition record (wire bytes; see the layout above).
// Refusals (fail-closed, no partial mutation):
//   - NULL inputs, malformed/truncated record, trailing garbage, wrong tag,
//     non-canonical parent_id, or a parent_id != lineage_parent_id
//       → CRABS_ERR_INVALID_PARAM
//   - machine not bound to a parent, or lineage dissolved
//       → CRABS_ERR_UNAUTHORIZED
//   - old_pk is not the chain TIP (transitions are accepted only from the
//     currently-pinned tip key — a compromised RETIRED key can no longer
//     advance the chain), or the signature fails under the tip
//       → CRABS_ERR_CRYPTOGRAPHIC_ERROR
//   - new_key_version != (max chain version) + 1 (rollback, replay, or gap),
//     or new_pk equals an existing chain key → CRABS_ERR_INVALID_PARAM
//     EXCEPT an exact re-delivery of an already-accepted record (its version
//     AND new_pk both match an accepted entry) → CRABS_ERR_ALREADY_PERFORMED
//     (mirrors the dissolve/withdraw/tombstone re-delivery siblings)
//   - chain already holds CRABS_MAX_LINEAGE_KEY_CHAIN entries, or OOM growing
//       → CRABS_ERR_OOM
// On success appends {new_key_version, new_pk} to lineage_key_chain.
//
// Verification surface (A11-4): attestations and tombstones verify against
// the chain TIP ONLY — retired entries advance/history-prove the chain but
// verify NOTHING (see attestation_verify_by_lineage_key and
// lineage_op_receive_dissolution). The chain's retired entries therefore
// carry no signing trust: the version stamp inside every minted body makes
// retired-key forgeries fail the tip-version gate.
crabs_error_e lineage_child_accept_key_transition(state_t* child_state,
                                                  const uint8_t* record,
                                                  size_t record_len);

// ============================================================
// Spawn: instantiate a child machine from a validated blueprint
// ============================================================


// Instantiate a child machine per the blueprint's trust mode:
//   SHARED_ROOT    — the child runs on the PARENT's authority: its
//                    base_state.attr_machine points at the parent's attribute
//                    machine (one user registry) and its base_state.abe_mk is
//                    the parent's live MSK (borrowed — destroying the child
//                    never touches the parent's authority; the parent is the
//                    ONE owner). Nothing is re-enrolled: the child's
//                    config.bootstrap_admin records the blueprint's id
//                    (possibly empty; no user row is created — the shared
//                    registry already carries whoever it carries).
//   DELEGATED_COPY — a fresh CP-ABE authority is minted for the child via
//                    attribute_machine_create (§8.3 genesis: the bootstrap
//                    admin is registered IN the child's fresh registry with
//                    role:admin). The MSK is the child's own.
//   SOVEREIGN      — identical construction to DELEGATED_COPY; the only
//                    difference is recorded in the parent's manifest entry
//                    (LINEAGE_SOVEREIGN): the parent may only WITHDRAW its
//                    genesis stake (never dissolve) — enforced by Task 8's
//                    lineage ops.
//
// Genesis provenance: the parent's node key signs the canonical UNKEYED
// serialization of the child state (crabs_serialize_state — the genesis
// carries no sealed MSK section: provenance is not authority-at-rest). The
// blob's SHA-256 and the parent's ECDSA signature (over the genesis bytes
// EXPLICITLY — the child has no node key of its own yet; whoever loads the
// child sets one later) are stored in the parent's manifest entry, which is
// appended ONLY after the child is fully built — every earlier failure leaves
// no manifest residue.
//
// Parent binding on the child: lineage_parent_bound = true, lineage_self_id =
// blueprint->child_id, lineage_parent_public_key = the parent's node public
// key, and lineage_parent_id = parent->config.bootstrap_admin — in v1 a
// machine's identity IS its bootstrap_admin id (single-node machines), which
// is the same parent_id string attestations carry (spec §lineage_parent_id).
//
// Child op policies are the blueprint author's responsibility — spawn NEVER
// imposes custody guards (e.g. a "custody:<child_id>" token): that policy
// choice belongs to protocol authors.
//
// Error mapping (crabs.h has no policy/limit-specific enumerator):
//   structural garbage (invalid blueprint / no shared authority)
//                            → CRABS_ERR_INVALID_PARAM
//   manifest ceiling reached → CRABS_ERR_OOM (follows the op-handler
//                            registry's capacity precedent,
//                            state_machine_register_handler)
//   duplicate child_id (in parent->children or == parent->lineage_self_id)
//                            → CRABS_ERR_DUPLICATE_OPERATION
//   parent cannot sign (no node key / sign or hash failure)
//                            → CRABS_ERR_CRYPTOGRAPHIC_ERROR
//   genesis serialization failure → CRABS_ERR_SERIALIZATION_ERROR
//
// child_out receives a heap attribute_machine_t whose state is
// &child->base_state. Ownership: the caller destroys it via
// attribute_machine_destroy — that destroy detaches the child from the
// parent's resident-children registry (A10-6, lineage_resident_child_destroyed),
// so destroying a child out-of-band never leaves a dangling registry slot.
crabs_error_e lineage_spawn_machine(state_t* parent,
                                    const machine_blueprint_t* blueprint,
                                    attribute_machine_t** child_out);

// Borrowed lookup of a child machine this machine spawned and still holds
// resident (spawned in this process). Returns NULL when unknown, dissolved
// (slot cleared), destroyed out-of-band by the spawn caller (the destroy hook
// dropped the slot), or not present. The pointer stays owned by the child's
// creator — borrow only.
attribute_machine_t* lineage_query_resident_child(const state_t* state,
                                                  const char* child_id);

// A10-6: the child-side destroy hook. attribute_machine_destroy calls this
// FIRST, before freeing anything: when the child was registered as a resident
// lineage child (lineage_owner_state set), its slot in the owner's registry is
// dropped and the back-pointer detached, so no dangling pointer survives for a
// later __dissolve_machine__ or find-by-id to dereference. The back-pointer is
// NULLed BEFORE the registry drop so the machine is provably detached before
// the owner's registry is touched. No-op for a NULL machine or one that is not
// resident anywhere.
void lineage_resident_child_destroyed(attribute_machine_t* child);

// A10-6: the owner-side destroy complement. One of state_destroy or
// attribute_machine_destroy calls this on the OWNER state, BEFORE the owner's
// resident_children pointer array is freed: every resident child's weak
// lineage_owner_state back-pointer is NULLed. Without this, a child that
// outlives its parent would later pass a dangling owner pointer into
// lineage_resident_child_destroyed (heap write-after-free on the dead parent).
void lineage_detach_resident_children(state_t* owner);

// Borrowed view over this machine's child manifest (v11 persisted): *out
// entries receives a BORROWED pointer to the internal children array (the
// state owns it — never free or hold past the state's lifetime) and the
// return value is the entry count. Returns 0 and leaves *out_entries
// untouched when state or out_entries is NULL. A count of 0 with an empty
// manifest also leaves the internal pointer NULL.
uint32_t lineage_query_children(const state_t* state,
                                const child_manifest_entry_t** out_entries);

// Borrowed pointer to the manifest entry for child_id, or NULL. O(n) over the
// (small, capped) manifest; entries of every status resolve (callers
// interpret the status byte). Returns NULL on NULL inputs.
child_manifest_entry_t* lineage_find_manifest_entry(const state_t* state,
                                                    const char* child_id);

// Single store gate for a manifest entry's genesis attestation signature
// (snapshot v21). Deep-copies `signature` into the entry (releasing any
// previous block first) and stamps the scheme + exact length. Refuses
// (CRABS_ERR_INVALID_PARAM, leaving the entry untouched) when the entry is
// NULL, the signature is NULL/empty, the length is over CRABS_MAX_SIG_SIZE,
// or the length does not equal the scheme's registry-exact size — the same
// contract attestation_signature_set gives attestation structs.
crabs_error_e child_manifest_entry_genesis_signature_set(
    child_manifest_entry_t* entry, signature_scheme_e sig_scheme,
    const uint8_t* signature, uint32_t signature_len);

// Release one entry's heap genesis signature block: cleanses the bytes and
// frees them, then zeroes the scheme/pointer/length (an entry that has been
// released reads as unsigned). No-op on NULL. state_destroy runs this for
// every entry of the state-owned children array.
void child_manifest_entry_genesis_signature_release(
    child_manifest_entry_t* entry);

// A10-L1: re-verify a manifest child's genesis provenance.
//
// Exactly what is verified: at spawn, lineage_spawn_machine serialized the
// fresh child state canonically WITHOUT the sealed-MSK section and signed
// the result with the parent's node identity into
// genesis_attestation_signature. The genesis blob itself is neither
// persisted nor reconstructible parent-side (delegated/sovereign genesis
// mints fresh random authority parameters via crypto_abe_setup; shared-root
// genesis embeds the parent's user registry as it stood at that moment). The
// attestation the verifier checks therefore rides on the STORED DIGEST
// genesis_snapshot_hash == SHA-256(genesis blob):
//   - ECDSA_SECP256K1 (every wire version): crypto_ecdsa_sign signs
//     SHA-256(body) directly as the ECDSA digest, so the stored hash IS the
//     digest the signature covers — verified digest-level under the
//     resolved provenance key.
//   - ECDSA_P384 / DILITHIUM_3 (snapshot v21): the signature is
//     crypto_dispatch_sign over the 32-byte hash VALUE as the message, so
//     the verifier dispatches the stored hash as the message — no scheme
//     exposes a digest-level API and the P-384 ECDSA digest input differs
//     from the stored SHA-256 anyway.
// In both arms the signature proves the parent's identity key attested
// exactly this genesis hash at spawn — the manifest is fully self-checkable
// under the RESOLVED provenance key (the current identity for an
// up-to-date/unstamped key_version_at_spawn, the retirement history
// otherwise), which must be the SAME scheme as the entry's own signature
// tag. That cryptographically binds the entry's
// hash ↔ signature ↔ the parent's key, so tampering with either stored
// field is detected. (child_id itself is bound only by manifest row
// placement — it appears inside the unavailable blob, not the digest — so
// splicing a (hash, sig) pair onto a different child_id row would verify;
// spawn's id-uniqueness and the parent's custody of its manifest are the
// guards there.)
//
// Limits (documented, not silent): the genesis BODY preimage is unavailable,
// so this proves the parent attested this hash at spawn, not that the hash
// matches a body the caller can inspect. And because the parent retains only
// its current node key, a parent that rotated its node key after a spawn can
// no longer re-verify THAT child's provenance parent-side (the child's own
// lineage_key_chain entry [0] still pins the spawn key for child-side
// checks); such entries surface as cryptographic failures, not as "unknown".
//
// Results:
//   CRABS_SUCCESS                 — signature verifies over the stored hash
//   CRABS_ERR_INVALID_PARAM       — NULL parent_state or child_id
//   CRABS_ERR_RESOURCE_NOT_FOUND  — no manifest entry names child_id
//   CRABS_ERR_CRYPTOGRAPHIC_ERROR — parent has no valid node key, or the
//                                   signature does not verify (tampering or
//                                   post-rotation spawn key)
crabs_error_e lineage_verify_child_provenance(const state_t* parent_state,
                                              const char* child_id);

// Human-readable names for the lineage enums — the single source for every
// surface that renders lineage data humanly (CLI `machine children`, wasm
// devtools, the devtools snapshot JSON). Values outside the enum return
// "unknown".
const char* lineage_mode_name(lineage_trust_mode_e mode);
const char* lineage_status_name(lineage_status_e status);

// ============================================================
// Lineage ops: spawn / revoke attestation / dissolve / withdraw via the
// operation pipeline
// ============================================================

// Custom op types a lineage-eligible machine registers (lineage_install).
// All six are admin-gated user-defined operations — the state machine's
// builtin chain stays untouched; handlers run POST-authorization, so the
// handler bodies re-verify nothing about the caller.
#define CRABS_LINEAGE_OP_SPAWN               "__spawn_machine__"
#define CRABS_LINEAGE_OP_REVOKE_ATTESTATION  "__revoke_attestation__"
#define CRABS_LINEAGE_OP_DISSOLVE            "__dissolve_machine__"
#define CRABS_LINEAGE_OP_WITHDRAW_GENESIS    "__withdraw_genesis__"
#define CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION "__receive_dissolution__"
#define CRABS_LINEAGE_OP_PARENT_KEY_UPDATE   "__parent_key_update__"

// Forward declaration: operation_t is full-defined in state_machine.h (which
// itself includes this header). Pointer use only — safe on an incomplete type.
typedef struct crabs_operation operation_t;

// Convenience installer: registers the six op type definitions (DEDUP_NONE —
// per-child replay guards are a protocol author's choice), the default
// policies (all six "role:admin" — a protocol may override afterwards via
// state_add_policy), and the six handlers. IDEMPOTENT: registration paths
// update in place when already present, so calling it twice is a no-op —
// call once after machine creation.
void lineage_install(state_t* state);

// Handler bodies (op-handler signature; dispatched by state_machine_execute
// after the op's signature + policy authorization succeeded):
//
// lineage_op_spawn — payload is a full blueprint wire image
// (blueprint_serialize); deserializes + validates it, spawns the child, and
// registers it in the parent's runtime resident-children registry. Note the
// spawned CHILD is still owned by whoever holds the returned pointer — via
// the op pipeline the caller never sees it, so keep a reference (e.g. your
// own registry) or destroy nothing.
crabs_error_e lineage_op_spawn(state_t* state, operation_t* op);

// payload = child_id (raw NUL-terminated string). Finds the manifest entry
// and flips it to LINEAGE_ATTESTATION_REVOKED: the parent stops issuing
// attestations for this child (crabs_issue_attestation refuses) WITHOUT
// dissolving it — live attestations run out their TTL and dissolution stays
// available. Unknown child → CRABS_ERR_RESOURCE_NOT_FOUND; already revoked →
// CRABS_ERR_ALREADY_PERFORMED.
crabs_error_e lineage_op_revoke_attestation(state_t* state, operation_t* op);

// payload = child_id (raw string). Sovereign children CANNOT be dissolved
// (CRABS_ERR_UNAUTHORIZED — the parent may only withdraw a genesis stake):
// crabs.h has no NOT_PERMITTED enumerator, so trust-mode and lifecycle
// refusals surface as CRABS_ERR_UNAUTHORIZED (lineage.c's established
// nearest-error mapping). Sets the manifest entry DISSOLVED and, when the
// child is resident in-process, sets child lineage_parent_dissolved = true —
// every @parent/ endorsement on the child fails closed from that moment —
// and drops the child from the runtime registry (the child itself is NOT
// destroyed; it outlives the dissolve). Already dissolved →
// CRABS_ERR_ALREADY_PERFORMED. A dissolved but distant child learns about
// the severance by receiving the tombstone through __receive_dissolution__
// (see lineage_op_receive_dissolution).
crabs_error_e lineage_op_dissolve(state_t* state, operation_t* op);

// Tombstone body format version. The legacy tombstone wire had NO version
// byte — its first byte was the v0x01 LINEAGE_DISSOLVED status tag itself.
// DISAMBIGUATION RULE (pinned by tests): the leading byte partitions the
// wire families — 0x01 (the lineage status tag range, 0x00–0x03) is the
// LEGACY tombstone; 0x10 is the TAGGED tombstone; every other value is
// structural garbage (CRABS_ERR_INVALID_PARAM). 0x10 is deliberately ABOVE
// the entire lineage_status_e byte range so the two first-byte sets are
// disjoint by construction — a legacy-tombstone-looking body can never be
// misparsed as the tagged form and vice versa, and future tagged versions
// count upward from 0x11.
#define CRABS_DISSOLUTION_FORMAT_VERSION 0x10

// Off-chain dissolution proof: the parent machine's node-identity signature
// over the canonical tagged tombstone body. The tombstone wire carries its
// own BODY FORMAT VERSION byte (see CRABS_DISSOLUTION_FORMAT_VERSION below);
// the canonical body the signature covers is `u8 body_version (= 0x10) + u8
// tag (= LINEAGE_DISSOLVED) + string16 child_id + u64le parent_key_version`,
// and the after-body signature region carries its scheme tag — so a third
// party can verify a child's lineage was severed without the manifest being
// persisted anywhere. The key stamp (A11-4) binds the tombstone to the
// parent chain version at mint time; delivery verifies tip-only (see
// lineage_op_receive_dissolution), so a tombstone is re-issued under the
// current key whenever it is re-emitted after a rotation. Honesty gate: the
// manifest entry must exist and currently read DISSOLVED (signing a
// tombstone for a non-dissolved child is a lie). Unknown child →
// CRABS_ERR_RESOURCE_NOT_FOUND; not dissolved → CRABS_ERR_UNAUTHORIZED; no
// node key / signing failure → CRABS_ERR_CRYPTOGRAPHIC_ERROR.
//
// Out surface: the parent's node identity signs, so the signature is
// scheme-raw — *sig_scheme_out names the scheme (state_node_sig_scheme),
// *signature_len_out receives the registry-exact size, and the bytes land in
// signature_out (cap must fit that size, else CRABS_ERR_INVALID_PARAM).
// scheme + length mirror Task 1's attestation conventions (registry-exact
// sizes on every store path, no fixed secp slot).
crabs_error_e lineage_sign_dissolution(state_t* parent, const char* child_id,
                                       signature_scheme_e* sig_scheme_out,
                                       uint8_t* signature_out, size_t cap,
                                       uint32_t* signature_len_out);

// Tombstone WIRE image. TWO versions exist, distinguished by the FIRST body
// byte (the DISAMBIGUATION RULE — see CRABS_DISSOLUTION_FORMAT_VERSION):
//
// Legacy v1 (wire byte 0x01): `u8 tag (= LINEAGE_DISSOLVED) + string16
// child_id + u64le parent_key_version` + the 64-byte parent secp256k1
// signature appended — 3 + strlen(child_id) + 8 + CRABS_SIG_SIZE bytes, no
// length prefix (the op pipeline already transports payload_size). The wire
// byte 0x01 IS the v0x01 lineage status tag, so a legacy image can never be
// mistaken for a versioned one.
//
// Tagged body version 0x10 (the current writer): `u8 body_version (= 0x10) +
// u8 tag (= LINEAGE_DISSOLVED) + string16 child_id + u64le
// parent_key_version` + `sig_scheme(1) + sig_len(4le) + sig bytes`
// (registry-exact per crypto_dispatch_signature_size, up to
// CRABS_MAX_SIG_SIZE). Worst case 1 + 3 + (CRABS_MAX_USER_ID - 1) + 8 +
// CRABS_DISSOLUTION_SIG_TAG_BYTES + CRABS_MAX_SIG_SIZE, which
// CRABS_DISSOLUTION_WIRE_MAX bounds (it is the LARGER of the two encodings).
//
// This is the exact byte sequence a __receive_dissolution__ op transports
// and verifies, so delivery bytes can never drift from signing bytes. Writes
// *out_len and returns CRABS_SUCCESS; the error surface and honesty gate are
// lineage_sign_dissolution's exactly (manifest entry must currently read
// DISSOLVED); a buffer smaller than the wire is CRABS_ERR_INVALID_PARAM.
#define CRABS_DISSOLUTION_WIRE_LEGACY_MAX \
  (3 + (CRABS_MAX_USER_ID - 1) + 8 + CRABS_SIG_SIZE)
#define CRABS_DISSOLUTION_SIG_TAG_BYTES (1 + sizeof(uint32_t))
#define CRABS_DISSOLUTION_WIRE_TAGGED_MAX \
  (1 + 3 + (CRABS_MAX_USER_ID - 1) + 8 + CRABS_DISSOLUTION_SIG_TAG_BYTES + \
   CRABS_MAX_SIG_SIZE)
#define CRABS_DISSOLUTION_WIRE_MAX \
  (CRABS_DISSOLUTION_WIRE_TAGGED_MAX > CRABS_DISSOLUTION_WIRE_LEGACY_MAX \
      ? CRABS_DISSOLUTION_WIRE_TAGGED_MAX \
      : CRABS_DISSOLUTION_WIRE_LEGACY_MAX)
crabs_error_e lineage_dissolution_serialize(state_t* parent,
                                            const char* child_id,
                                            uint8_t* out_buf, size_t buf_len,
                                            size_t* out_len);

// payload = tombstone wire (either family: the legacy v1 fixed-slot form or
// lineage_dissolution_serialize's tagged v0x10 output — the leading byte
// disambiguates, see CRABS_DISSOLUTION_FORMAT_VERSION). Runs on
// the CHILD: flips lineage_parent_dissolved to true durably after the
// embedded tombstone proves the parent's decision. Refuses: missing/malformed
// payload, an unknown leading byte, or a tombstone naming a different machine
// → CRABS_ERR_INVALID_PARAM
// (a validly-signed tombstone for ANOTHER machine is refused the same way —
// the child_id check runs before verification cost); an unbound machine (no
// parent binding → no parent public key to verify against) →
// CRABS_ERR_UNAUTHORIZED; a failing signature → CRABS_ERR_CRYPTOGRAPHIC_ERROR;
// a re-delivery on an already-dissolved machine → CRABS_ERR_ALREADY_PERFORMED.
//
// AUTHENTICITY MODEL — two independent proofs, neither sufficient alone: the
// op pipeline already verified the submitting child admin's signature against
// the "role:admin" policy, which authorizes CARRIAGE of the payload but says
// nothing about its content; the tombstone's node-identity signature over the
// canonical body is the ONLY proof that the PARENT machine actually severed
// the lineage. That proof is TIP-ONLY (A11-4): the body's parent_key_version
// stamp must equal the accepted chain TIP's key_version AND the signature
// must verify under the tip's key — a retired chain key (the spawn pin after
// a rotation) can no longer deliver a dissolution, so a re-emitted tombstone
// must be re-issued under the parent's current key. Scheme-aware (tagged
// bodies): the tombstone's declared scheme must be registry-exact AND equal
// the chain TIP's tagged scheme with registry-exact key sizes — a legacy v1
// tombstone is always secp256k1 and keeps the byte-exact secp tip gate. The
// op's attestations play no part — a child admin carrying a forged parent
// "decision" must fail on the parent signature, and a raw-but-unroutable
// parent signature needs the authorized op carrier to reach the child
// machine at all.
crabs_error_e lineage_op_receive_dissolution(state_t* state, operation_t* op);

// payload = a key transition record (lineage_key_rotate's output / the
// stashed lineage_last_key_transition re-emitted after a restart). Runs on
// the CHILD: appends the new parent key to its lineage_key_chain when the
// record passes lineage_child_accept_key_transition's gates (the record's own
// parent signature is the authority — the op pipeline authorizes only its
// child-admin carrier, the same two-proof shape as __receive_dissolution__).
// The error surface is exactly the accept gate's (see
// lineage_child_accept_key_transition); the handler adds only the NULL /
// payload-cap pre-check (payload_size must not exceed
// LINEAGE_KEY_TRANSITION_WIRE_MAX — belt and braces with the deserializer's
// own bound).
crabs_error_e lineage_op_parent_key_update(state_t* state, operation_t* op);

// payload = child_id (raw string). Sovereign ONLY: the parent recovers its
// genesis stake by voiding the manifest entry (WITHDRAWN) — attestations for
// a withdrawn child stop being issued and the lineage ends without a
// dissolution. Non-sovereign → CRABS_ERR_UNAUTHORIZED (dissolve is a
// different op); unknown child → CRABS_ERR_RESOURCE_NOT_FOUND; already
// withdrawn → CRABS_ERR_ALREADY_PERFORMED.
crabs_error_e lineage_op_withdraw_genesis(state_t* state, operation_t* op);

// ============================================================
// Attestations: issue / verify / wire transport
// ============================================================

// Create an attestation and sign its canonical body with the parent
// machine's node identity (state_set_node_key[_ex] must have been called —
// a machine never reads the wall clock itself, so `now_ms` is supplied by
// the caller). The signing scheme is the parent's CURRENT node identity
// (state_node_sig_scheme): the secp256k1 fixed-slot gate is lifted, any
// registered scheme signs (attestation wire v3). Stamps parent_key_version
// with the parent's current lineage key version (an unversioned machine key
// IS the spawn generation — CRABS_LINEAGE_KEY_VERSION_START — mirroring
// lineage_key_rotate's normalization) and sig_scheme with the identity
// scheme. `expires_at` must not precede `now_ms`. attestation_out must be
// zero-initialized (or attestation_clear'ed) at the call site — create
// writes it wholesale and never frees memory it does not own, so a struct
// reused after a previous issue has its signature block released by the
// caller first. Returns
// CRABS_ERR_INVALID_PARAM on missing or structurally invalid inputs
// (unsafe/overlong ids or attributes), and CRABS_ERR_CRYPTOGRAPHIC_ERROR
// when the node key is invalid or signing fails.
crabs_error_e attestation_create(state_t* parent,
                                 attestation_t* attestation_out,
                                 const char* parent_id, const char* child_id,
                                 const char* user_id, const char* attributes,
                                 uint64_t now_ms, uint64_t expires_at);

// Single store path for the heap signature bytes (mirrors
// operation_signature_set): deep-copies `signature` into the struct and
// frees any previously owned block. The length must be the registry-exact
// size of `sig_scheme` (crypto_dispatch_signature_size) — an unregistered
// scheme or a size mismatch refuses without touching the struct. Used by
// attestation_create, the deserializer, and hand-building callers (the wasm
// op-attestation seam).
crabs_error_e attestation_signature_set(attestation_t* attestation,
                                        signature_scheme_e sig_scheme,
                                        const uint8_t* signature,
                                        uint32_t signature_len);

// Canonical checks: format_version match (v2 or v3), child_id exact match,
// validity window (not_before <= now_ms <= expires_at), and scheme-aware
// verify over the canonical body against `parent_public_key` (registered
// exact length): the attestation's sig_scheme must equal `expected_scheme` —
// a v2 struct (or its byte-exact wire form) verifies as ECDSA_SECP256K1.
// Fails closed on any mismatch, including verifying a P-384/PQ attestation
// against a secp256k1 key or vice versa. No heap use.
bool attestation_verify_ex(const uint8_t* parent_public_key,
                           uint32_t parent_public_key_len,
                           signature_scheme_e expected_scheme,
                           const char* child_id,
                           const attestation_t* attestation, uint64_t now_ms);

// Legacy secp256k1-only shape: verifies the attestation as
// ECDSA_SECP256K1 against the fixed 33-byte compressed key (the pre-v3
// boundary, byte-identical semantics for secp callers).
bool attestation_verify(const uint8_t parent_public_key[33],
                        const char* child_id,
                        const attestation_t* attestation, uint64_t now_ms);

// Chain-aware endorsement verification (A10-M6, A11-4 TIP-ONLY): the
// attestation's parent_key_version stamp must equal the child state's
// lineage_key_chain TIP entry's key_version AND the signature must verify
// under the tip's key. Retired (sub-tip) chain entries verify nothing — a
// compromised retired parent key can mint no fresh endorsement (its stamp
// can never equal the tip), and honestly-minted pre-rotation attestations
// stop verifying at the rotation: children re-attest after every rotation.
// Scheme-aware (wire v3): the attestation's effective scheme (v2 →
// ECDSA_SECP256K1, v3 → its sig_scheme) must equal the chain TIP's tagged
// scheme with registry-exact key sizes — a secp tip verifying a secp/v2
// attestation behaves byte-identically to the pre-v3 gate, and a P-384/PQ
// tip now accepts attestations signed with the matching identity.
// The child_id the canonical check matches is child_state->lineage_self_id.
// Fails closed (false) on an unbound machine or an empty chain; the
// caller's own lifecycle gates (dissolution etc.) stay separate. No heap
// use.
bool attestation_verify_by_lineage_key(const state_t* child_state,
                                       const attestation_t* attestation,
                                       uint64_t now_ms);

// Wire format: u32le total length (canonical body + signature region,
// excluding the prefix itself) + the canonical body + the signature region.
// v3 images carry sig_scheme(1) + sig_len(4le) + sig bytes with the length
// registry-exact against crypto_dispatch_signature_size; v2 structs (read
// from legacy images) re-serialize to the byte-exact fixed 64-byte slot
// form. Unregistered schemes, size mismatches, or empty signatures refuse
// pre-write (returns 0).
size_t attestation_serialize(const attestation_t* attestation,
                             uint8_t* out_buf, size_t buf_len);

// Parse a wire image back into a heap attestation_t (free with
// attestation_destroy). v3 images parse the tagged signature region
// (registry-exact length; bounds checked before any allocation; empty sig
// refuses); v2 images read the fixed 64-byte slot mapping sig_scheme =
// ECDSA_SECP256K1, byte-exact with the v2 writer's output. Returns NULL on
// malformed input.
attestation_t* attestation_deserialize(const uint8_t* buf, size_t len);

// Release a STACK/in-place attestation's owned member (the heap signature
// block) without freeing the struct itself — the complement of
// attestation_destroy for callers that declared the value on their own
// stack (attestation_create fills caller structs in place). NULL-tolerant;
// zeroes the pointer fields.
void attestation_clear(attestation_t* attestation);

void attestation_destroy(attestation_t* attestation);

// Convenience wrapper: issue an attestation for a child the parent
// MANIFESTS. The child's manifest entry must exist and be LINEAGE_ACTIVE —
// a child whose attestation authority was revoked (or dissolved/withdrawn)
// refuses new attestations with CRABS_ERR_UNAUTHORIZED (crabs.h has no
// NOT_PERMITTED enumerator), unknown child_id → CRABS_ERR_RESOURCE_NOT_FOUND.
// The expiry comes from the entry's recorded attestation_ttl_ms:
// expires_at = now_ms + ttl (a now_ms + ttl overflow refuses with
// CRABS_ERR_INVALID_PARAM). parent_id is the parent's own machine identity
// (config.bootstrap_admin); signing uses the parent's node key exactly like
// attestation_create.
crabs_error_e crabs_issue_attestation(state_t* parent,
                                      attestation_t* attestation_out,
                                      const char* child_id,
                                      const char* user_id,
                                      const char* attributes,
                                      uint64_t now_ms);

#endif // CRABS_LINEAGE_H
