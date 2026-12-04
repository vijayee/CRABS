//
// Created by victor on 4/30/25.
//

#ifndef CRABS_SERIALIZATION_H
#define CRABS_SERIALIZATION_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "../CRABS/crabs.h"
#include "../CRABS/data_model.h"
#include "../StateMachine/state_machine.h"
#include "../OT/ot_types.h"
#include "../OT/position_map.h"

// ============================================================
// Magic bytes and format version (§13.1)
// ============================================================
#define CRABS_SERIAL_MAGIC      0x42415243  // "CRAB" in little-endian
#define CRABS_SERIAL_VERSION    21          // v21 (PQ wire breaks): the child-manifest genesis attestation signature slot became scheme(1) + sig_len(4le) + sig bytes (registry-exact length on BOTH writer and reader — the genesis admin is the spawn-time parent, and P-384 / ML-DSA-65 parents sign genesis with their own identity; v20 and earlier keep the fixed 64-byte ECDSA slot, still read as ECDSA_SECP256K1, byte-exact); v20 (PQ identity): every identity public key field is scheme-tagged — the user registry's legacy slot, the parent-binding key, lineage key-chain entries, and retired-key entries all encode scheme(1) + len(4le) + bytes, with lengths validated against the registry and keys re-validated on read (crypto_dispatch_validate_public_key); a user whose identity lives only in the v1.3 keyring (non-secp register_user_ex) writes the slot as the absent marker SCHEME_UNSPECIFIED + len 0 and the fixed [33] slot stays zero-filled, while a pre-v20 user slot is only ever the frozen ECDSA_SECP256K1/33 fixed form (v19 and earlier keep the 33-byte fixed slot with the hard on-curve gate, still readable); the node-key trailer after the checksum became scheme(1) + len(4le) + sig bytes (v19 and earlier keep the fixed 64-byte ECDSA trailer, still readable); v19 (audit M-8): child-manifest entries carry a trailing u64le key_version_at_spawn (the parent key version the genesis attestation was signed under — pre-v19 entries read as 0/"unversioned" and verify against the current key), and a retired-lineage-keys tail section follows the raft module section (u32le count + per-entry {u64le key_version, 33-byte public key}, cap CRABS_MAX_LINEAGE_KEY_CHAIN — the parent's verifiable history of its own rotated node keys); v18: OT items open with a value-presence marker u8 before the value section (durable state form only — the chain preimage is unchanged) — 0x01 = ot_data bytes32 + type-state section follow, 0x00 = NO value at all (no bytes32, no type-state); the v17 writer omitted the type-state section for a valueless OT item while the v17 reader read it unconditionally, so any snapshot carrying one desynced the reader (pre-18 blobs keep the unmarked v17 layout and stay readable); v17 comment — raft module section — committed entries may carry wire_len 0 (leadership no-op entries, Raft §8) and a retry-shelf tail follows the pending proposals (ordered materialization retry: op wire + attempt count, one entry max while the pump blocks); v16 — appended a namespace-separated Raft ordering-module section after the lineage/MSK sections — attached flag u8, module_id u8, term u64le, voted-for string16, commit index u64, log u32 count + per-entry {u64 term, u64 proposal_id, u32 wire_len, op wire bytes}; pre-16 blobs load with no module attached (v15: struct-backed counter/register item values serialize logical content (node-sorted entries / register payload+ts+node), not the struct's first 8 bytes (a heap pointer) — fixes chain-digest determinism and struct-item restore)

// v18 OT value-presence marker bytes: an OT item whose value is absent
// writes CRABS_OT_VALUE_ABSENT and NO type-state section; the v17 writer
// silently omitted the type-state section there while the reader read it
// unconditionally — any snapshot carrying a valueless OT item desynced the
// reader. The marker makes the type-state section's presence
// self-describing. It appears ONLY in the durable state form; the chain
// preimage keeps the pre-marker bytes (a digest-stable form — the marker is
// state-wire evolution, not item content).
#define CRABS_OT_VALUE_PRESENT  0x01
#define CRABS_OT_VALUE_ABSENT   0x00

// Canonical-form version byte emitted by crabs_serialize_for_signing (§7.5).
// Purely domain-separation: nothing parses the signing form, so this MUST
// change whenever the signed field set changes. v4 (write domains) adds the
// per-resource sovereign chain prefixes to the signed bytes.
#define CRABS_SIGNING_FORMAT_VERSION 0x04

// ============================================================
// Serialized buffer
// ============================================================
typedef struct {
  uint8_t* data;
  size_t   len;
} serialized_buffer_t;

// ============================================================
// State serialization (§13.1)
// ============================================================
serialized_buffer_t* crabs_serialize_state(const state_t* state);
state_t*             crabs_deserialize_state(const uint8_t* data, size_t len);

// v10 keyed variants. crabs_serialize_state_sealed persists the machine's
// ABE master key sealed with AES-256-GCM under seal_key (32 bytes); it
// requires state->abe_mk and seal_key to be non-NULL (a "sealed" write
// without the machine's authority is not the sealed format at all). The
// unkeyed APIs keep v9 semantics: the MSK section is written with flag 0
// (substrate-only — the same loss-of-authority behavior as v9).
//
// crabs_deserialize_state_keys restores the sealed MSK when seal_key is
// provided and matches; when the file carries a sealed MSK but seal_key is
// NULL (or wrong), the state still loads with a FRESH MSK (substrate-only
// compatibility path) — the caller must treat authority as unproven in
// that case. Never leaves state->abe_mk NULL.
serialized_buffer_t* crabs_serialize_state_sealed(const state_t* state,
                                                    const uint8_t seal_key[32]);
state_t*             crabs_deserialize_state_keys(const uint8_t* data, size_t len,
                                                     const uint8_t seal_key[32]);

// v10+ load with restoration reporting: *authority_restored is true only when
// a sealed MSK section was present AND unsealed with the provided key;
// *msk_section_present reports whether the authority section existed at all.
// Either out-param may be NULL. Returns a state with a LIVE (restored or
// fresh) MSK in every case — see crabs_deserialize_state_keys's contract.
state_t*             crabs_deserialize_state_keys_reported(
                         const uint8_t* data, size_t len,
                         const uint8_t seal_key[32],
                         bool* authority_restored, bool* msk_section_present);

// R7-03: authenticated state snapshots. crabs_serialize_state_signed appends
// a node-key signature (from the state's scheme-tagged node identity) over
// the whole blob after the SHA-256 checksum — scheme(1) + len(4le) + sig bytes
// at serial v20, the legacy fixed 64-byte ECDSA slot at v19 and earlier;
// crabs_deserialize_state_signed verifies it with the node public key BEFORE
// parsing. The bare SHA-256 is only a corruption check — an attacker who can
// write the state file can recompute it, so snapshot load from untrusted
// sources must use the signed variants. The legacy API verifies exactly the
// ECDSA_SECP256K1 trailer (a v20 blob whose node key is another scheme
// refuses); the scheme-generic variant is crabs_deserialize_state_signed_ex.
serialized_buffer_t* crabs_serialize_state_signed(const state_t* state);
state_t*             crabs_deserialize_state_signed(const uint8_t* data, size_t len,
                                                     const uint8_t node_public_key[33]);

// Scheme-generic trailer verification: the caller's (scheme, pk, pk_len) must
// match the trailer's encoded scheme and registry-exact sizes; the signature
// is then verified with the scheme's own verifier before any parse. NULL on
// any mismatch, verification, or parse failure.
state_t*             crabs_deserialize_state_signed_ex(const uint8_t* data,
                                                       size_t len,
                                                       signature_scheme_e sig_scheme,
                                                       const uint8_t* node_public_key,
                                                       uint32_t node_public_key_len);

// Trailer shape for a signed snapshot blob (the trailer sits AFTER the
// checksummed payload). Resolves the payload length, trailer scheme, and a
// borrowed pointer into the trailer's signature bytes — enough for hosts that
// slice and defer verification (the CLI's pending-signature flow). sig_scheme
// is SCHEME_UNSPECIFIED and sig NULL when the blob is too short or the
// declared trailer does not fit the blob length (an unsigned blob reports
// that shape, never a fabricated one).
typedef struct {
  size_t         payload_len;   // bytes before the trailer
  uint8_t        sig_scheme;    // signature_scheme_e id
  const uint8_t* sig;           // borrowed view INTO data (no copy; lives
                                // as long as the caller keeps the blob)
  uint32_t       sig_len;
} crabs_state_signature_view_t;

bool crabs_state_signed_trailer_view(const uint8_t* data, size_t file_len,
                                     crabs_state_signature_view_t* view_out);

// Sealed + node-key-signed full snapshot: _serialize_state_internal with
// seal_key (requires state->abe_mk), then the scheme-generic node-identity
// trailer — scheme(1) + sig_len(4le) + signature over the whole sealed
// payload, signed with the node identity key via crypto_dispatch_sign
// (snapshot v20). Returns NULL when the state has no valid node key
// or no live master key to seal.
serialized_buffer_t* crabs_serialize_state_sealed_signed(
                         const state_t* state, const uint8_t seal_key[32]);

// ============================================================
// Operation serialization (§7.5)
// ============================================================
serialized_buffer_t* crabs_serialize_operation(const operation_t* op);
operation_t*         crabs_deserialize_operation(const uint8_t* data, size_t len);

// ============================================================
// Canonical encoding for signing (§7.5)
// ============================================================
serialized_buffer_t* crabs_serialize_for_signing(const operation_t* op);

// Serialize a single data item in exactly the per-item shape
// crabs_serialize_state writes (name/type/crdt/protocol_state/value/
// invariants/last_compaction_time). Used by the state serializer's per-item
// integrity path — protocol_state IS part of the durable snapshot.
// NOTE (v14): this preimage MUST keep covering the pre-domain (v13) item
// form only — the v14 domain tail (write_domain/writer/item_seq/
// item_digest/fork set) is emitted by the state serializer's per-item loop,
// not here, because folding item_digest into its own preimage is
// self-referential and folding item_seq in would couple the digest to chain
// position rather than content.
serialized_buffer_t* crabs_serialize_data_item(const data_item_t* item);

// Inverse of crabs_serialize_data_item for ONE wire-carried item (the
// __add_item__ op payload, audit M-11). Parses the exact bytes
// crabs_serialize_data_item emits at the CURRENT serial version and requires
// full consumption — trailing bytes refuse the parse (no smuggled tail).
// Beyond byte-level wellformedness the wire-carried-item validation gate from
// data_model.h applies BEFORE the item exists anywhere: the (type, crdt_type)
// pair must be canonical (data_item_type_crdt_pair_canonical), the name
// non-empty, and the carried protocol_state must be PROTOCOL_IDLE — a
// wire-minted item arrives unlocked; any other state would bypass the lock
// pipeline. The durable per-item form carries no v14 domain tail, so the
// result is FREE_MERGE with no writer by construction and must be planted via
// state_add_item (which re-checks domain legality). Caller owns the item
// (data_item_destroy). Returns NULL on any failure.
data_item_t*         crabs_deserialize_data_item(const uint8_t* data, size_t len);

// Sovereign chain-digest preimage (write-domains v1): identical field set
// to crabs_serialize_data_item MINUS the runtime protocol_state byte — the
// chain digest must be content-only. Runtime lock/MODIFIED state diverges
// across replicas (a lock taken on one replica); pre-fix that alone moved
// the digest, and at merge the equal-seq/different-digest rule convicted the
// writer and appended quarantine evidence. Excluding the byte keeps merge
// conviction as strong as digest determinism — only writer-mutable content
// (name/type/crdt_type/value/invariants/last_compaction_time) distinguishes
// heads. The v14 domain tail is excluded here for the same reason as the
// durable form: chain position and chain digest cannot be their own
// preimage.
serialized_buffer_t* crabs_serialize_data_item_chain_preimage(
    const data_item_t* item);

// ============================================================
// Struct-value logical bytes (value repr canonicalization)
// ============================================================
// Serialize a CRDT_STRUCT-tagged item's value to its LOGICAL content bytes
// — the same bytes the v15 value-slot envelope carries for struct-backed
// items (node-sorted g_counter entries / pn pos+neg entries / register
// payload+timestamp+node), sans the bytes32 envelope. Used by the lock
// snapshot, which must capture CONTENT (rollback rebuilds the struct from
// it via data_item_restore_value_from_logical_bytes) rather than the first
// 8 bytes of the struct (a heap address). Caller owns *out_bytes (free()).
// Errors: INVALID_PARAM on NULL args/value; TYPE_MISMATCH when the item is
// not CRDT_STRUCT-tagged or its crdt_type has no canonical logical form.
crabs_error_e crabs_serialize_item_value_logical(const data_item_t* item,
                                                 uint8_t** out_bytes,
                                                 size_t* out_len);

// Reconstruct item->value from the logical content bytes produced by
// crabs_serialize_item_value_logical, dispatched on the item's
// type+crdt_type pair (COUNTER/G_COUNTER, PN_COUNTER/PN_COUNTER,
// REGISTER/LWW_REG — the struct-backed shapes). Shared by the v15 state
// deserializer and the lock rollback deep-restore. The PREVIOUS item->value
// is NOT released here; ownership stays with the caller (the deserializer
// loads into a fresh item; the rollback destroys the old struct only after
// this returns success). On success item->value holds the new struct and
// value_repr == DATA_VALUE_REPR_CRDT_STRUCT; on failure item->value and
// value_repr are untouched. Errors: INVALID_PARAM on NULL/empty bytes;
// TYPE_MISMATCH on a non-struct (type, crdt_type) pair; INTERNAL on
// malformed bytes (mirrors the deserializer's rejection).
crabs_error_e data_item_restore_value_from_logical_bytes(data_item_t* item,
                                                         const uint8_t* bytes,
                                                         size_t len);

// ============================================================
// Buffer helpers
// ============================================================
serialized_buffer_t* serialized_buffer_create(size_t len);
void                 serialized_buffer_destroy(serialized_buffer_t* buf);

// ============================================================
// OT Serialization (v1.5 §9)
// ============================================================

// Serialize/deserialize an OT operation
serialized_buffer_t* crabs_serialize_ot_op(const crabs_ot_operation_t* op);
crabs_ot_operation_t* crabs_deserialize_ot_op(const uint8_t* data, size_t len);

// Serialize/deserialize an OT operation log (array of ops)
serialized_buffer_t* crabs_serialize_ot_op_log(const crabs_ot_operation_t* ops, uint32_t count);
uint32_t crabs_deserialize_ot_op_log(const uint8_t* data, size_t len,
                                      crabs_ot_operation_t** ops_out);

// Serialize/deserialize a BST position map
serialized_buffer_t* crabs_serialize_bst(const crabs_bst_node_t* root);
crabs_bst_node_t*    crabs_deserialize_bst(const uint8_t* data, size_t len);

// Serialize/deserialize an OT data item (op_log, position_map, priority_counters)
serialized_buffer_t* crabs_serialize_ot_data(const crabs_ot_data_item_t* item);
crabs_ot_data_item_t* crabs_deserialize_ot_data(const uint8_t* data, size_t len, uint32_t ot_type_id);

#endif // CRABS_SERIALIZATION_H
