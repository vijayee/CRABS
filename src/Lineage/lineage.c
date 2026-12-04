//
// Lineage (v1.7: machines mint machines) — blueprint data layer:
// create/destroy, append helpers, and full structural validation, plus the
// lineage ops (__spawn_machine__ / __revoke_attestation__ /
// __dissolve_machine__ / __withdraw_genesis__ / __receive_dissolution__ /
// __parent_key_update__) registered on a machine by lineage_install.
//
// Error mapping (crabs.h has no policy-specific enumerator, so the nearest
// real ones carry the semantics):
//   structural garbage           → CRABS_ERR_INVALID_PARAM
//   unparseable policy expression→ CRABS_ERR_UNAUTHORIZED (policy grammar)
//   duplicate item name          → CRABS_ERR_DUPLICATE_OPERATION
//                                   (mirrors state_add_item)
//

#include "lineage.h"
#include "../Attribute/attribute_machine.h"
#include "../Condition/condition.h"
#include "../Crypto/crypto.h"
#include "../HLC/hlc.h"
#include "../CRDT/crdt_merge.h"
#include "../CRDT/one_shot.h"
#include "../Serialization/serialization.h"
#include "../StateMachine/state_machine.h"
#include "../Util/allocator.h"
#include <openssl/crypto.h>  // OPENSSL_cleanse (probe signature wipe)
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

// Forward declaration: defined below (Policy expression parsing checks).
static bool _lineage_policy_expression_is_valid(const char* expression);
// Forward declaration: defined below (Blueprint validation); the
// deserializer's SOVEREIGN writer check needs it.
static bool _blueprint_id_field_is_safe(const char* field, size_t capacity);

// ============================================================
// Attestations: issue / verify / wire transport
// ============================================================

// Canonical signing body (EXACT layout, shared by create/sign, verify, and
// serialize so the three can never drift):
//   u8 format_version; string16 parent_id; string16 child_id;
//   string16 user_id; string16 attributes; u64le not_before; u64le expires_at;
//   u64le parent_key_version   (v2, A11-4: the minting parent's chain key
//   version — the sig covers it, and endorsement verification is tip-only)
// string16 = u16le byte length + bytes WITHOUT the trailing NUL.
// Worst case: 1 + (2+63)*3 + (2+255) + 8 + 8 + 8 = 477 bytes; the cap lives
// in lineage.h (CRABS_ATTESTATION_BODY_MAX) next to the wire cap that layers
// on top of it.

static bool _lineage_field_is_safe(const char* field, size_t capacity) {
  if (field == NULL || strnlen(field, capacity) >= capacity) return false;
  return attribute_machine_is_safe_user_id(field);
}

static void _lineage_u16le_write(uint8_t* out, uint16_t value) {
  out[0] = (uint8_t)(value & 0xFF);
  out[1] = (uint8_t)(value >> 8);
}

static void _lineage_u32le_write(uint8_t* out, uint32_t value) {
  _lineage_u16le_write(out, (uint16_t)(value & 0xFFFF));
  _lineage_u16le_write(out + 2, (uint16_t)(value >> 16));
}

static void _lineage_u64le_write(uint8_t* out, uint64_t value) {
  for (size_t byte_index = 0; byte_index < 8; byte_index++) {
    out[byte_index] = (uint8_t)(value >> (byte_index * 8));
  }
}

static bool _lineage_u32le_read(const uint8_t* buf, size_t len,
                                size_t* offset, uint32_t* out) {
  if (*offset + 4 > len) return false;
  *out = (uint32_t)buf[*offset] |
         ((uint32_t)buf[*offset + 1] << 8) |
         ((uint32_t)buf[*offset + 2] << 16) |
         ((uint32_t)buf[*offset + 3] << 24);
  *offset += 4;
  return true;
}

static bool _lineage_u64le_read(const uint8_t* buf, size_t len,
                                size_t* offset, uint64_t* out) {
  if (*offset + 8 > len) return false;
  *out = 0;
  for (size_t byte_index = 0; byte_index < 8; byte_index++) {
    *out |= ((uint64_t)buf[*offset + byte_index]) << (byte_index * 8);
  }
  *offset += 8;
  return true;
}

// string16 write: a capacity-full (unterminated) field is a caller bug and
// fails closed — the canonical body could not be reproduced by a verifier.
static bool _lineage_string16_write(uint8_t* out, size_t cap, size_t* offset,
                                    const char* field, size_t field_capacity) {
  size_t field_len = strnlen(field, field_capacity);
  if (field_len >= field_capacity) return false;
  if (*offset + 2 + field_len > cap) return false;
  _lineage_u16le_write(out + *offset, (uint16_t)field_len);
  memcpy(out + *offset + 2, field, field_len);
  *offset += 2 + field_len;
  return true;
}

static bool _lineage_string16_read(const uint8_t* buf, size_t len,
                                   size_t* offset, char* out,
                                   size_t out_capacity) {
  if (*offset + 2 > len) return false;
  uint16_t str_len = (uint16_t)(buf[*offset] | (buf[*offset + 1] << 8));
  *offset += 2;
  // Reject over-long strings instead of truncating — a truncated string could
  // alias a different legitimate value.
  if (str_len >= out_capacity || *offset + str_len > len) return false;
  memcpy(out, buf + *offset, str_len);
  out[str_len] = '\0';
  *offset += str_len;
  return true;
}

// Single shared canonical-body writer behind signing, verification, and wire
// serialization. Returns bytes written, or 0 when a struct field is
// unterminated or `cap` is too small.
static size_t _attestation_write_canonical_body(const attestation_t* attestation,
                                                uint8_t* out, size_t cap) {
  size_t offset = 0;
  if (cap < 1) return 0;
  out[offset++] = attestation->format_version;
  if (!_lineage_string16_write(out, cap, &offset, attestation->parent_id,
                               sizeof(attestation->parent_id)) ||
      !_lineage_string16_write(out, cap, &offset, attestation->child_id,
                               sizeof(attestation->child_id)) ||
      !_lineage_string16_write(out, cap, &offset, attestation->user_id,
                               sizeof(attestation->user_id)) ||
      !_lineage_string16_write(out, cap, &offset, attestation->attributes,
                               sizeof(attestation->attributes))) {
    return 0;
  }
  if (offset + 16 > cap) return 0;
  _lineage_u64le_write(out + offset, attestation->not_before);
  _lineage_u64le_write(out + offset + 8, attestation->expires_at);
  offset += 16;
  if (offset + 8 > cap) return 0;
  _lineage_u64le_write(out + offset, attestation->parent_key_version);
  offset += 8;
  return offset;
}

// ============================================================
// Scheme-aware lineage key helpers (snapshot v20)
// ============================================================

// Exact-byte equality for two scheme-tagged lineage keys: equal scheme, equal
// length, equal bytes. Both gates precede the compare — a length mismatch can
// never truncate-alias and a cross-scheme byte coincidence can never match.
static bool _lineage_public_key_equal(uint8_t sig_scheme_a,
                                      const uint8_t* public_key_a,
                                      uint32_t public_key_len_a,
                                      uint8_t sig_scheme_b,
                                      const uint8_t* public_key_b,
                                      uint32_t public_key_len_b) {
  if (sig_scheme_a != sig_scheme_b) return false;
  if (public_key_len_a != public_key_len_b) return false;
  return memcmp(public_key_a, public_key_b, public_key_len_a) == 0;
}

// The scheme an attestation struct's signature verifies under. v2 bodies
// predate the wire tag — their fixed 64-byte slot is always secp256k1; v3
// structures carry their own scheme (validated against the registry on
// every store path).
static signature_scheme_e _attestation_effective_scheme(
    const attestation_t* attestation) {
  if (attestation->format_version <= CRABS_ATTESTATION_FORMAT_VERSION_LEGACY) {
    return ECDSA_SECP256K1;
  }
  return (signature_scheme_e)attestation->sig_scheme;
}

crabs_error_e attestation_signature_set(attestation_t* attestation,
                                        signature_scheme_e sig_scheme,
                                        const uint8_t* signature,
                                        uint32_t signature_len) {
  if (attestation == NULL || signature == NULL || signature_len == 0 ||
      signature_len > CRABS_MAX_SIG_SIZE ||
      signature_len != crypto_dispatch_signature_size(sig_scheme)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  uint8_t* copy = get_clear_memory(signature_len);
  if (copy == NULL) {
    return CRABS_ERR_OOM;
  }
  memcpy(copy, signature, signature_len);
  if (attestation->signature != NULL) {
    free(attestation->signature);
  }
  attestation->signature = copy;
  attestation->signature_len = signature_len;
  attestation->sig_scheme = (uint8_t)sig_scheme;
  return CRABS_SUCCESS;
}

crabs_error_e child_manifest_entry_genesis_signature_set(
    child_manifest_entry_t* entry, signature_scheme_e sig_scheme,
    const uint8_t* signature, uint32_t signature_len) {
  if (entry == NULL || signature == NULL || signature_len == 0 ||
      signature_len > CRABS_MAX_SIG_SIZE ||
      signature_len != crypto_dispatch_signature_size(sig_scheme)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  uint8_t* copy = get_clear_memory(signature_len);
  if (copy == NULL) {
    return CRABS_ERR_OOM;
  }
  memcpy(copy, signature, signature_len);
  if (entry->genesis_attestation_signature != NULL) {
    free(entry->genesis_attestation_signature);
  }
  entry->genesis_attestation_signature = copy;
  entry->genesis_attestation_signature_len = signature_len;
  entry->genesis_attestation_sig_scheme = (uint8_t)sig_scheme;
  return CRABS_SUCCESS;
}

void child_manifest_entry_genesis_signature_release(
    child_manifest_entry_t* entry) {
  if (entry == NULL || entry->genesis_attestation_signature == NULL) return;
  OPENSSL_cleanse(entry->genesis_attestation_signature,
                  entry->genesis_attestation_signature_len);
  free(entry->genesis_attestation_signature);
  entry->genesis_attestation_signature = NULL;
  entry->genesis_attestation_signature_len = 0;
  entry->genesis_attestation_sig_scheme = SCHEME_UNSPECIFIED;
}

crabs_error_e attestation_create(state_t* parent,
                                 attestation_t* attestation_out,
                                 const char* parent_id, const char* child_id,
                                 const char* user_id, const char* attributes,
                                 uint64_t now_ms, uint64_t expires_at) {
  if (parent == NULL || attestation_out == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (!_lineage_field_is_safe(parent_id, sizeof(attestation_out->parent_id)) ||
      !_lineage_field_is_safe(child_id, sizeof(attestation_out->child_id)) ||
      !_lineage_field_is_safe(user_id, sizeof(attestation_out->user_id))) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (attributes == NULL || strnlen(attributes, CRABS_MAX_POLICY_EXPR) >=
                                CRABS_MAX_POLICY_EXPR) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (expires_at < now_ms) return CRABS_ERR_INVALID_PARAM;

  // The caller's struct is written wholesale — it must be zero-initialized
  // (or attestation_clear'ed) at the call site: create never frees memory it
  // does not own, so a struct reused after a previous issue must have its
  // signature block released by the caller first (attestation_clear).
  attestation_out->format_version = CRABS_ATTESTATION_FORMAT_VERSION;
  strncpy(attestation_out->parent_id, parent_id,
          sizeof(attestation_out->parent_id) - 1);
  strncpy(attestation_out->child_id, child_id,
          sizeof(attestation_out->child_id) - 1);
  strncpy(attestation_out->user_id, user_id,
          sizeof(attestation_out->user_id) - 1);
  strncpy(attestation_out->attributes, attributes,
          sizeof(attestation_out->attributes) - 1);
  attestation_out->not_before = now_ms;
  attestation_out->expires_at = expires_at;
  // A11-4 key-stamp: bind the body to the parent's CURRENT lineage key
  // version. An unversioned machine key IS the spawn generation
  // (CRABS_LINEAGE_KEY_VERSION_START) — lineage_key_rotate's normalization —
  // so a fresh root parent stamps 1 (matching every child's spawn pin), and
  // the chain-aware verifier's tip gate never sees stamp 0.
  attestation_out->parent_key_version = parent->lineage_key_version != 0
      ? parent->lineage_key_version
      : (uint64_t)CRABS_LINEAGE_KEY_VERSION_START;

  uint8_t canonical_body[CRABS_ATTESTATION_BODY_MAX];
  size_t body_len = _attestation_write_canonical_body(
      attestation_out, canonical_body, sizeof(canonical_body));
  if (body_len == 0) return CRABS_ERR_CRYPTOGRAPHIC_ERROR;

  // Scheme-generic signing (attestation wire v3): the scheme comes from the
  // parent's CURRENT node identity — a P-384/PQ parent signs with its own
  // identity instead of being gated to the fixed secp256k1 slot. The
  // "parent must have a valid node identity" semantics stay: no installed
  // key yields no signing material, and an unspecified identity cannot be
  // dispatched — both fail closed here.
  uint32_t signing_key_len = 0;
  const uint8_t* signing_key =
      state_node_private_key(parent, &signing_key_len);
  if (signing_key == NULL) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const signature_scheme_e signed_scheme =
      (signature_scheme_e)state_node_sig_scheme(parent);
  uint8_t signature[CRABS_MAX_SIG_SIZE];
  uint32_t signature_len = 0;
  if (crypto_dispatch_sign(signed_scheme, signing_key, signing_key_len,
                           canonical_body, body_len, signature,
                           sizeof(signature),
                           &signature_len) != CRABS_SUCCESS) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (attestation_signature_set(attestation_out, signed_scheme, signature,
                                signature_len) != CRABS_SUCCESS) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  return CRABS_SUCCESS;
}

bool attestation_verify_ex(const uint8_t* parent_public_key,
                           uint32_t parent_public_key_len,
                           signature_scheme_e expected_scheme,
                           const char* child_id,
                           const attestation_t* attestation, uint64_t now_ms) {
  if (parent_public_key == NULL || child_id == NULL || attestation == NULL) {
    return false;
  }
  // Only the accepted wire families verify: the current tagged form and the
  // byte-exact legacy v2 slot (whose effective scheme is secp256k1).
  if (attestation->format_version != CRABS_ATTESTATION_FORMAT_VERSION &&
      attestation->format_version !=
          CRABS_ATTESTATION_FORMAT_VERSION_LEGACY) {
    return false;
  }
  if (attestation->not_before > now_ms || now_ms > attestation->expires_at) {
    return false;
  }
  // The signature covers child_id, so it must match the challenger exactly.
  if (strnlen(attestation->child_id, sizeof(attestation->child_id)) >=
          sizeof(attestation->child_id) ||
      strcmp(attestation->child_id, child_id) != 0) {
    return false;
  }
  uint8_t canonical_body[CRABS_ATTESTATION_BODY_MAX];
  size_t body_len = _attestation_write_canonical_body(
      attestation, canonical_body, sizeof(canonical_body));
  if (body_len == 0) return false;
  // Scheme match is EXPLICIT, not just a length coincidence: the struct's
  // effective scheme must equal the caller's expected scheme (a v2 struct
  // is always secp256k1), so a P-384/ML-DSA attestation verified against a
  // secp256k1 key — or any cross-scheme pairing — refuses here.
  if (_attestation_effective_scheme(attestation) != expected_scheme) {
    return false;
  }
  return crypto_dispatch_verify(expected_scheme, parent_public_key,
                                parent_public_key_len, canonical_body,
                                body_len, attestation->signature,
                                attestation->signature_len) == CRABS_SUCCESS;
}

bool attestation_verify(const uint8_t parent_public_key[33],
                        const char* child_id,
                        const attestation_t* attestation, uint64_t now_ms) {
  return attestation_verify_ex(parent_public_key, 33, ECDSA_SECP256K1,
                               child_id, attestation, now_ms);
}

bool attestation_verify_by_lineage_key(const state_t* child_state,
                                       const attestation_t* attestation,
                                       uint64_t now_ms) {
  if (child_state == NULL || attestation == NULL) return false;
  // Unbound or never-chain-stamped: no accepted parent authority exists, so
  // nothing can verify (fail closed).
  if (!child_state->lineage_parent_bound) return false;
  // A bound state should always carry chain_count >= 1 (spawn stamps the
  // pin; the deserializer synthesizes one), but a hand-built state could
  // reach here with no chain — fail closed instead of underflowing.
  if (child_state->lineage_key_chain_count == 0) return false;
  // TIP-ONLY (A11-4): the body's parent_key_version stamp must equal the
  // chain tip's version AND the signature must verify under the tip's key.
  // A retired-key holder cannot satisfy the tip-version gate with its own
  // version, and a forged tip-stamp signature fails under the tip's key, so
  // retired keys verify nothing; honest pre-rotation attestations expire
  // with the rotation (children re-attest — see lineage.h).
  const lineage_key_chain_entry_t* tip_entry =
      &child_state->lineage_key_chain[
          child_state->lineage_key_chain_count - 1];
  if (attestation->parent_key_version != tip_entry->key_version) {
    return false;
  }
  // Wire v3: the attestation's effective scheme must match the chain TIP's
  // tagged scheme with registry-exact key lengths — a secp tip verifying a
  // secp (or byte-exact v2) attestation behaves identically to the pre-v3
  // secp-only gate, while a P-384/PQ tip now accepts attestations signed
  // under the matching identity. A cross-scheme pairing (e.g. an ML-DSA
  // attestation against a secp tip) refuses fail-closed.
  const signature_scheme_e effective_scheme =
      _attestation_effective_scheme(attestation);
  if (tip_entry->sig_scheme != (uint8_t)effective_scheme ||
      tip_entry->public_key_len !=
          crypto_dispatch_public_key_size(effective_scheme)) {
    return false;
  }
  return attestation_verify_ex(tip_entry->public_key,
                               tip_entry->public_key_len, effective_scheme,
                               child_state->lineage_self_id, attestation,
                               now_ms);
}

size_t attestation_serialize(const attestation_t* attestation,
                             uint8_t* out_buf, size_t buf_len) {
  if (attestation == NULL || out_buf == NULL) return 0;
  // Pre-write gate: an unsigned struct or an empty/misregistered signature
  // is structural garbage — refuse rather than emit an unverifiable image.
  if (attestation->signature == NULL) return 0;
  uint32_t signature_wire_len = 0;
  if (attestation->format_version == CRABS_ATTESTATION_FORMAT_VERSION_LEGACY) {
    // Byte-exact legacy emission: v2 re-serializes to the fixed 64-byte
    // secp256k1 slot its reader expects — nothing else is a valid v2 form.
    if (attestation->sig_scheme != (uint8_t)ECDSA_SECP256K1 ||
        attestation->signature_len != CRABS_SIG_SIZE) {
      return 0;
    }
    signature_wire_len = CRABS_SIG_SIZE;
  } else if (attestation->format_version ==
             CRABS_ATTESTATION_FORMAT_VERSION) {
    // Tagged emission: registry-exact signature size (crypto_dispatch gates
    // every other tag consumer the same way).
    signature_wire_len = crypto_dispatch_signature_size(
        (signature_scheme_e)attestation->sig_scheme);
    if (signature_wire_len == 0 ||
        attestation->signature_len != signature_wire_len) {
      return 0;
    }
    signature_wire_len = attestation->signature_len;
  } else {
    return 0;
  }

  uint8_t canonical_body[CRABS_ATTESTATION_BODY_MAX];
  size_t body_len = _attestation_write_canonical_body(
      attestation, canonical_body, sizeof(canonical_body));
  if (body_len == 0) return 0;
  // u32le total length of everything that follows the prefix.
  uint32_t total_len =
      (uint32_t)(body_len + signature_wire_len +
                 (attestation->format_version == CRABS_ATTESTATION_FORMAT_VERSION
                      ? CRABS_ATTESTATION_TAG_BYTES
                      : 0));
  if (buf_len < 4 + total_len) return 0;
  _lineage_u32le_write(out_buf, total_len);
  memcpy(out_buf + 4, canonical_body, body_len);
  size_t offset = 4 + body_len;
  if (attestation->format_version == CRABS_ATTESTATION_FORMAT_VERSION) {
    out_buf[offset++] = attestation->sig_scheme;
    _lineage_u32le_write(out_buf + offset, attestation->signature_len);
    offset += CRABS_ATTESTATION_TAG_BYTES - 1;
  }
  memcpy(out_buf + offset, attestation->signature, attestation->signature_len);
  return 4 + total_len;
}

attestation_t* attestation_deserialize(const uint8_t* buf, size_t len) {
  if (buf == NULL) return NULL;
  size_t offset = 0;
  uint32_t total_len;
  // The prefix must claim exactly the bytes that follow it. Floor: a
  // signature region plus the fixed section (u8 version + not_before +
  // expires_at + parent_key_version stamp) — the legacy 64-byte slot is the
  // smallest signature region both encodings can carry.
  if (!_lineage_u32le_read(buf, len, &offset, &total_len) ||
      total_len != len - 4 ||
      total_len < CRABS_SIG_SIZE + 1 + 16 + 8) {
    return NULL;
  }
  uint8_t format_version;
  if (offset + 1 > len) return NULL;
  format_version = buf[offset++];
  if (format_version != CRABS_ATTESTATION_FORMAT_VERSION &&
      format_version != CRABS_ATTESTATION_FORMAT_VERSION_LEGACY) {
    return NULL;
  }

  attestation_t* attestation = get_clear_memory(sizeof(*attestation));
  attestation->format_version = format_version;
  bool parsed =
      _lineage_string16_read(buf, len, &offset, attestation->parent_id,
                             sizeof(attestation->parent_id)) &&
      _lineage_string16_read(buf, len, &offset, attestation->child_id,
                             sizeof(attestation->child_id)) &&
      _lineage_string16_read(buf, len, &offset, attestation->user_id,
                             sizeof(attestation->user_id)) &&
      _lineage_string16_read(buf, len, &offset, attestation->attributes,
                             sizeof(attestation->attributes)) &&
      _lineage_u64le_read(buf, len, &offset, &attestation->not_before) &&
      _lineage_u64le_read(buf, len, &offset, &attestation->expires_at) &&
      _lineage_u64le_read(buf, len, &offset,
                          &attestation->parent_key_version);
  if (!parsed) {
    free(attestation);
    return NULL;
  }

  if (format_version == CRABS_ATTESTATION_FORMAT_VERSION_LEGACY) {
    // Byte-exact v2 read: the fixed 64-byte slot maps to the secp256k1 tag.
    if (offset + CRABS_SIG_SIZE != len) {
      free(attestation);
      return NULL;
    }
    attestation->sig_scheme = (uint8_t)ECDSA_SECP256K1;
    attestation->signature = get_clear_memory(CRABS_SIG_SIZE);
    if (attestation->signature == NULL) {
      free(attestation);
      return NULL;
    }
    memcpy(attestation->signature, buf + offset, CRABS_SIG_SIZE);
    attestation->signature_len = CRABS_SIG_SIZE;
    return attestation;
  }

  // Tagged read: scheme(1) + sig_len(4le) + sig bytes, registry-exact and
  // bounds-checked BEFORE any signature allocation (an over-long claimed
  // length must never reach get_clear_memory), and an empty signature
  // refuses.
  if (offset + 1 > len) {
    free(attestation);
    return NULL;
  }
  const signature_scheme_e signature_scheme =
      (signature_scheme_e)buf[offset++];
  const uint32_t registry_signature_size =
      crypto_dispatch_signature_size(signature_scheme);
  if (registry_signature_size == 0) {
    free(attestation);
    return NULL;
  }
  uint32_t signature_len = 0;
  if (!_lineage_u32le_read(buf, len, &offset, &signature_len) ||
      signature_len != registry_signature_size ||
      offset + signature_len != len) {
    free(attestation);
    return NULL;
  }
  attestation->signature = get_clear_memory(signature_len);
  if (attestation->signature == NULL) {
    free(attestation);
    return NULL;
  }
  memcpy(attestation->signature, buf + offset, signature_len);
  attestation->signature_len = signature_len;
  attestation->sig_scheme = (uint8_t)signature_scheme;
  return attestation;
}

void attestation_clear(attestation_t* attestation) {
  if (attestation == NULL) return;
  // Signatures are public material, but the blocks live in the same
  // freed-memory hygiene class as every other heap signature store here.
  if (attestation->signature != NULL) {
    OPENSSL_cleanse(attestation->signature, attestation->signature_len);
    free(attestation->signature);
  }
  attestation->signature = NULL;
  attestation->signature_len = 0;
  attestation->sig_scheme = 0;
}

void attestation_destroy(attestation_t* attestation) {
  if (attestation == NULL) return;
  attestation_clear(attestation);
  free(attestation);
}

// ============================================================
// Blueprint wire format: stamp / serialize / deserialize
// ============================================================

// Canonical blueprint body (EXACT layout, shared by hash stamping,
// serialization, and deserialization so the three can never drift):
//   u8 trust_mode; string16 child_id; string16 bootstrap_admin;
//   u64le attestation_ttl_ms;
//   u32le item_count;  per item: string16 name; u8 type; u8 crdt_type;
//   u32le policy_count;  per policy: string16 operation; string16 expression;
//   u32le op_type_def_count;  per def: string16 op_type; <dedup_spec>
// <dedup_spec> (mirrors serialization.c _serialize_dedup_spec):
//   u8 dedup type; string16 tracker_path; string16 flag_path;
//   string16 condition; u8 update type; string16 update.set_path;
//   string16 update.element_value; string16 update.flag_path;
//   string16 update.counter_path; i64le update.delta;
//   string16 update.target_path; string16 update.value;
//   string16 rejection_message
// The blueprint hash stamped on the wire is SHA-256 over EXACTLY these bytes.
// Worst case 77271 bytes; the cap lives in lineage.h
// (CRABS_BLUEPRINT_BODY_MAX) next to the wire cap layered on top of it.

// Fixed-capacity structured fields (dedup paths, rejection message) copied
// from hand-built structs may be filled to capacity with no NUL terminator —
// that has no reproducible canonical image and fails closed, mirroring the
// attestation body writer.
static bool _blueprint_dedup_field_write(uint8_t* out, size_t cap,
                                         size_t* offset, const char* field,
                                         size_t field_capacity) {
  if (strnlen(field, field_capacity) >= field_capacity) return false;
  return _lineage_string16_write(out, cap, offset, field, field_capacity);
}

static bool _blueprint_dedup_spec_write(uint8_t* out, size_t cap,
                                        size_t* offset,
                                        const dedup_spec_t* spec) {
  if (cap < *offset + 2) return false;
  out[(*offset)++] = (uint8_t)spec->type;
  bool written =
      _blueprint_dedup_field_write(out, cap, offset, spec->tracker_path,
                                   sizeof(spec->tracker_path)) &&
      _blueprint_dedup_field_write(out, cap, offset, spec->flag_path,
                                   sizeof(spec->flag_path)) &&
      _blueprint_dedup_field_write(out, cap, offset, spec->condition,
                                   sizeof(spec->condition));
  if (!written) return false;
  if (cap < *offset + 1) return false;
  out[(*offset)++] = (uint8_t)spec->update.type;
  written =
      _blueprint_dedup_field_write(out, cap, offset, spec->update.set_path,
                                   sizeof(spec->update.set_path)) &&
      _blueprint_dedup_field_write(out, cap, offset, spec->update.element_value,
                                   sizeof(spec->update.element_value)) &&
      _blueprint_dedup_field_write(out, cap, offset, spec->update.flag_path,
                                   sizeof(spec->update.flag_path)) &&
      _blueprint_dedup_field_write(out, cap, offset, spec->update.counter_path,
                                   sizeof(spec->update.counter_path));
  if (!written) return false;
  if (cap < *offset + 8) return false;
  _lineage_u64le_write(out + *offset, (uint64_t)spec->update.delta);
  *offset += 8;
  written =
      _blueprint_dedup_field_write(out, cap, offset, spec->update.target_path,
                                   sizeof(spec->update.target_path)) &&
      _blueprint_dedup_field_write(out, cap, offset, spec->update.value,
                                   sizeof(spec->update.value)) &&
      _blueprint_dedup_field_write(out, cap, offset, spec->rejection_message,
                                   sizeof(spec->rejection_message));
  return written;
}

static size_t _blueprint_write_body(const machine_blueprint_t* blueprint,
                                    uint8_t* out, size_t cap) {
  size_t offset = 0;
  if (cap < 1) return 0;
  // A hand-built struct may carry an out-of-range count or a NULL array —
  // the writer fails closed instead of dereferencing them.
  if (blueprint->item_count > CRABS_MAX_BLUEPRINT_ITEMS ||
      blueprint->policy_count > CRABS_MAX_BLUEPRINT_POLICIES ||
      blueprint->op_type_def_count > CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS) {
    return 0;
  }
  if ((blueprint->item_count > 0 && blueprint->items == NULL) ||
      (blueprint->policy_count > 0 && blueprint->policies == NULL) ||
      (blueprint->op_type_def_count > 0 && blueprint->op_type_defs == NULL)) {
    return 0;
  }
  // Format v2 (write-domains v1): the version byte heads the body so the
  // deserializer can gate the layout (per-item domain fields) — pre-v2
  // bodies were unversioned and are rejected outright.
  out[offset++] = (uint8_t)CRABS_BLUEPRINT_FORMAT_VERSION;
  out[offset++] = (uint8_t)blueprint->trust_mode;
  if (!_lineage_string16_write(out, cap, &offset, blueprint->child_id,
                               sizeof(blueprint->child_id)) ||
      !_lineage_string16_write(out, cap, &offset, blueprint->bootstrap_admin,
                               sizeof(blueprint->bootstrap_admin))) {
    return 0;
  }
  if (cap < offset + 8) return 0;
  _lineage_u64le_write(out + offset, blueprint->attestation_ttl_ms);
  offset += 8;

  if (cap < offset + 4) return 0;
  _lineage_u32le_write(out + offset, blueprint->item_count);
  offset += 4;
  for (uint32_t item_index = 0; item_index < blueprint->item_count;
       item_index++) {
    const blueprint_item_t* item = &blueprint->items[item_index];
    if (!_lineage_string16_write(out, cap, &offset, item->name,
                                 sizeof(item->name))) {
      return 0;
    }
    if (cap < offset + 3) return 0;
    out[offset++] = (uint8_t)item->type;
    out[offset++] = (uint8_t)item->crdt_type;
    out[offset++] = (uint8_t)item->write_domain;
    // Conditional domain payload (v2): SOVEREIGN carries its writer id;
    // GROUP_ORDERED carries the ordering module. Fork sets are NOT in
    // blueprints — quarantine is runtime state, serialized from v14 onward
    // on the item itself, never declared at mint.
    if ((uint8_t)item->write_domain == (uint8_t)CRABS_DOMAIN_SOVEREIGN) {
      if (!_lineage_string16_write(out, cap, &offset, item->writer,
                                   sizeof(item->writer))) {
        return 0;
      }
    } else if ((uint8_t)item->write_domain ==
               (uint8_t)CRABS_DOMAIN_GROUP_ORDERED) {
      if (cap < offset + 1) return 0;
      out[offset++] = item->ordering_module;
    }
  }

  if (cap < offset + 4) return 0;
  _lineage_u32le_write(out + offset, blueprint->policy_count);
  offset += 4;
  for (uint32_t policy_index = 0; policy_index < blueprint->policy_count;
       policy_index++) {
    const blueprint_policy_t* policy = &blueprint->policies[policy_index];
    if (!_lineage_string16_write(out, cap, &offset, policy->operation,
                                 sizeof(policy->operation)) ||
        !_lineage_string16_write(out, cap, &offset, policy->expression,
                                 sizeof(policy->expression))) {
      return 0;
    }
  }

  if (cap < offset + 4) return 0;
  _lineage_u32le_write(out + offset, blueprint->op_type_def_count);
  offset += 4;
  for (uint32_t def_index = 0; def_index < blueprint->op_type_def_count;
       def_index++) {
    const blueprint_op_type_def_t* definition =
        &blueprint->op_type_defs[def_index];
    if (!_lineage_string16_write(out, cap, &offset, definition->op_type,
                                 sizeof(definition->op_type)) ||
        !_blueprint_dedup_spec_write(out, cap, &offset, &definition->dedup)) {
      return 0;
    }
  }
  return offset;
}

crabs_error_e machine_blueprint_stamp_hash(machine_blueprint_t* blueprint) {
  if (blueprint == NULL) return CRABS_ERR_INVALID_PARAM;
  uint8_t body[CRABS_BLUEPRINT_BODY_MAX];
  size_t body_len = _blueprint_write_body(blueprint, body, sizeof(body));
  if (body_len == 0) return CRABS_ERR_INVALID_PARAM;
  return crypto_sha256(body, body_len, blueprint->blueprint_hash);
}

size_t blueprint_serialize(machine_blueprint_t* blueprint,
                           uint8_t* out_buf, size_t buf_len) {
  if (blueprint == NULL || out_buf == NULL) return 0;
  uint8_t body[CRABS_BLUEPRINT_BODY_MAX];
  size_t body_len = _blueprint_write_body(blueprint, body, sizeof(body));
  if (body_len == 0) return 0;
  // One body write serves both the image and the stamped hash — the hash is
  // always over the exact bytes serialized.
  if (crypto_sha256(body, body_len, blueprint->blueprint_hash) !=
      CRABS_SUCCESS) {
    return 0;
  }
  uint32_t total_len = (uint32_t)(body_len + CRABS_HASH_SIZE);
  if (buf_len < 4 + total_len) return 0;
  _lineage_u32le_write(out_buf, total_len);
  memcpy(out_buf + 4, body, body_len);
  memcpy(out_buf + 4 + body_len, blueprint->blueprint_hash, CRABS_HASH_SIZE);
  return 4 + total_len;
}

static bool _blueprint_dedup_field_read(const uint8_t* buf, size_t len,
                                        size_t* offset, char* out,
                                        size_t out_capacity) {
  return _lineage_string16_read(buf, len, offset, out, out_capacity);
}

// Wire enum whitelists (A10-L2). Raw bytes arriving over the wire (or from a
// hand-built struct) are cast to enum types in a handful of places; anything
// outside the enum's defined range must be rejected BEFORE the cast, or an
// admin-signed __spawn_machine__ blueprint could plant an unrecognized enum
// in a child's state. Both the deserializer below and the struct-level
// lineage_blueprint_validate fail closed against these lists.
static bool _lineage_enum_valid_data_type(uint8_t raw) {
  switch ((data_type_e)raw) {
    case DATA_TYPE_COUNTER:
    case DATA_TYPE_PN_COUNTER:
    case DATA_TYPE_SET:
    case DATA_TYPE_2P_SET:
    case DATA_TYPE_REGISTER:
    case DATA_TYPE_DOCUMENT:
    case DATA_TYPE_RESOURCE:
    case DATA_TYPE_ONE_SHOT_SET:
    case DATA_TYPE_ONE_SHOT_FLAG:
    case DATA_TYPE_OT_ORDERED_SET:
    case DATA_TYPE_OT_DOCUMENT:
    case DATA_TYPE_OT_TABLE:
    case DATA_TYPE_OT_TREE:
    case DATA_TYPE_OT_ORDERED_MAP:
    case DATA_TYPE_CUSTOM:
      return true;
    default:
      return false;
  }
}

static bool _lineage_enum_valid_crdt_type(uint8_t raw) {
  switch ((crdt_type_e)raw) {
    case CRDT_G_COUNTER:
    case CRDT_PN_COUNTER:
    case CRDT_OR_SET:
    case CRDT_2P_SET:
    case CRDT_LWW_REG:
    case CRDT_RGA:
    case CRDT_ONE_SHOT_SET:
    case CRDT_ONE_SHOT_FLAG:
    case CRDT_CUSTOM:
      return true;
    default:
      return false;
  }
}

// Write-domain whitelist (write-domains v1): the enum has exactly three
// defined values, so anything else must be rejected before the cast — an
// admin-signed blueprint could otherwise plant an unrecognized domain in a
// child's state (same A10-L2 argument as the type whitelists above).
static bool _lineage_enum_valid_write_domain(uint8_t raw) {
  switch ((crabs_write_domain_e)raw) {
    case CRABS_DOMAIN_FREE_MERGE:
    case CRABS_DOMAIN_SOVEREIGN:
    case CRABS_DOMAIN_GROUP_ORDERED:
      return true;
    default:
      return false;
  }
}

static bool _lineage_enum_valid_dedup_type(uint8_t raw) {
  switch ((dedup_type_e)raw) {
    case DEDUP_NONE:
    case DEDUP_PER_USER:
    case DEDUP_GLOBAL:
    case DEDUP_CUSTOM:
      return true;
    default:
      return false;
  }
}

static bool _lineage_enum_valid_mutation_type(uint8_t raw) {
  switch ((mutation_type_e)raw) {
    case MUTATION_SET_ADD:
    case MUTATION_FLAG_SET:
    case MUTATION_COUNTER_INCREMENT:
    case MUTATION_ASSIGN:
    case MUTATION_CUSTOM:
      return true;
    default:
      return false;
  }
}

// Returns false on ANY malformed input (truncated fields, capacity overflow,
// out-of-range enum bytes). No dedicated error channel: the sole caller
// (blueprint_deserialize) folds the failure into its `parsed` flag and
// destroys the partially filled blueprint, so no partial state escapes.
static bool _blueprint_dedup_spec_read(const uint8_t* buf, size_t len,
                                       size_t* offset, dedup_spec_t* spec) {
  uint8_t raw_dedup_type;
  uint8_t raw_mutation_type;
  uint64_t raw_delta;
  bool strings_ok;
  if (*offset + 1 > len) return false;
  raw_dedup_type = buf[(*offset)++];
  if (!_lineage_enum_valid_dedup_type(raw_dedup_type)) return false;
  strings_ok =
      _blueprint_dedup_field_read(buf, len, offset, spec->tracker_path,
                                  sizeof(spec->tracker_path)) &&
      _blueprint_dedup_field_read(buf, len, offset, spec->flag_path,
                                  sizeof(spec->flag_path)) &&
      _blueprint_dedup_field_read(buf, len, offset, spec->condition,
                                  sizeof(spec->condition));
  if (!strings_ok) return false;
  if (*offset + 1 > len) return false;
  raw_mutation_type = buf[(*offset)++];
  // update.type is consumed ONLY under DEDUP_CUSTOM (dedup.c switches on the
  // dedup type first and never reaches the mutation switch otherwise), so the
  // byte is inert for DEDUP_NONE/PER_USER/GLOBAL — existing images carry a
  // memset 0x00 there and must keep loading. The whitelist is therefore
  // enforced exactly where the value would reach a mutation switch.
  if ((dedup_type_e)raw_dedup_type == DEDUP_CUSTOM &&
      !_lineage_enum_valid_mutation_type(raw_mutation_type)) {
    return false;
  }
  strings_ok =
      _blueprint_dedup_field_read(buf, len, offset, spec->update.set_path,
                                  sizeof(spec->update.set_path)) &&
      _blueprint_dedup_field_read(buf, len, offset, spec->update.element_value,
                                  sizeof(spec->update.element_value)) &&
      _blueprint_dedup_field_read(buf, len, offset, spec->update.flag_path,
                                  sizeof(spec->update.flag_path)) &&
      _blueprint_dedup_field_read(buf, len, offset, spec->update.counter_path,
                                  sizeof(spec->update.counter_path));
  if (!strings_ok) return false;
  if (!_lineage_u64le_read(buf, len, offset, &raw_delta)) return false;
  spec->update.delta = (int64_t)raw_delta;
  strings_ok =
      _blueprint_dedup_field_read(buf, len, offset, spec->update.target_path,
                                  sizeof(spec->update.target_path)) &&
      _blueprint_dedup_field_read(buf, len, offset, spec->update.value,
                                  sizeof(spec->update.value)) &&
      _blueprint_dedup_field_read(buf, len, offset, spec->rejection_message,
                                  sizeof(spec->rejection_message));
  if (!strings_ok) return false;
  spec->type = (dedup_type_e)raw_dedup_type;
  spec->update.type = (mutation_type_e)raw_mutation_type;
  return true;
}

machine_blueprint_t* blueprint_deserialize(const uint8_t* buf, size_t len) {
  if (buf == NULL) return NULL;
  size_t offset = 0;
  uint32_t total_len;
  uint32_t item_count = 0;
  uint32_t policy_count = 0;
  uint32_t def_count = 0;
  size_t body_len;
  machine_blueprint_t* blueprint = NULL;
  bool parsed;
  uint8_t stored_hash[CRABS_HASH_SIZE];
  uint8_t recomputed_hash[CRABS_HASH_SIZE];

  // The prefix must claim exactly the bytes that follow it, and the smallest
  // possible v2 body (format version + trust mode + two empty strings16 +
  // ttl + three zero counts) is 26 bytes before the hash.
  if (!_lineage_u32le_read(buf, len, &offset, &total_len) ||
      total_len != len - 4 ||
      total_len < 26 + CRABS_HASH_SIZE) {
    return NULL;
  }
  body_len = total_len - CRABS_HASH_SIZE;

  blueprint = get_clear_memory(sizeof(*blueprint));
  // Format version gate: v2 bodies lead with the version byte; pre-v2
  // (unversioned) bodies and unknown future versions fail closed here
  // (established posture) rather than being parsed under a layout guess.
  parsed = offset + 2 <= len &&
           buf[offset] == (uint8_t)CRABS_BLUEPRINT_FORMAT_VERSION;
  if (parsed) {
    offset++;
    blueprint->trust_mode = (lineage_trust_mode_e)buf[offset++];
    parsed = blueprint->trust_mode == LINEAGE_SHARED_ROOT ||
             blueprint->trust_mode == LINEAGE_DELEGATED_COPY ||
             blueprint->trust_mode == LINEAGE_SOVEREIGN;
  }
  parsed = parsed &&
      _lineage_string16_read(buf, len, &offset, blueprint->child_id,
                             sizeof(blueprint->child_id)) &&
      _lineage_string16_read(buf, len, &offset, blueprint->bootstrap_admin,
                             sizeof(blueprint->bootstrap_admin)) &&
      _lineage_u64le_read(buf, len, &offset, &blueprint->attestation_ttl_ms);

  parsed = parsed &&
      _lineage_u32le_read(buf, len, &offset, &item_count) &&
      item_count <= CRABS_MAX_BLUEPRINT_ITEMS;
  if (parsed && item_count > 0) {
    // get_clear_memory aborts on exhaustion — allocation never fails here.
    blueprint->items = get_clear_memory(
        (size_t)item_count * sizeof(blueprint_item_t));
    blueprint->item_count = item_count;
  }

  // The ITEM section (its count was just consumed).
  for (uint32_t item_index = 0; parsed && item_index < item_count;
       item_index++) {
    blueprint_item_t* item = &blueprint->items[item_index];
    // The three enum bytes are whitelisted BEFORE the offset advances past
    // them or the type fields are cast/assigned — and any earlier stop on a
    // bad byte leaves parsed=false, so the partially read blueprint is
    // destroyed below with no partial state escaping (A10-L2).
    parsed = _lineage_string16_read(buf, len, &offset, item->name,
                                    sizeof(item->name)) &&
             offset + 3 <= len &&
             _lineage_enum_valid_data_type(buf[offset]) &&
             _lineage_enum_valid_crdt_type(buf[offset + 1]) &&
             _lineage_enum_valid_write_domain(buf[offset + 2]) &&
             // Canonical pairing too (write-domains follow-up): an in-range
             // but cross-paired (type, crdt_type) would spawn an item whose
             // value every crdt-dispatched consumer miscasts — fail closed
             // at LOAD, same as the range bytes above (A10-L2).
             data_item_type_crdt_pair_canonical((data_type_e)buf[offset],
                                                (crdt_type_e)buf[offset + 1]);
    if (parsed) {
      item->type = (data_type_e)buf[offset++];
      item->crdt_type = (crdt_type_e)buf[offset++];
      item->write_domain = (crabs_write_domain_e)buf[offset++];
      // Conditional domain payload (v2). SOVEREIGN without a writer is
      // un-spawnable (creation requires one), so the parse fails closed at
      // LOAD rather than at spawn; the writer must also be a safe id.
      if (item->write_domain == CRABS_DOMAIN_SOVEREIGN) {
        parsed = _lineage_string16_read(buf, len, &offset, item->writer,
                                        sizeof(item->writer)) &&
                 item->writer[0] != '\0' &&
                 _blueprint_id_field_is_safe(item->writer,
                                             sizeof(item->writer));
      } else if (item->write_domain == CRABS_DOMAIN_GROUP_ORDERED) {
        parsed = offset + 1 <= len;
        if (parsed) item->ordering_module = buf[offset++];
      }
    }
  }

  parsed = parsed &&
      _lineage_u32le_read(buf, len, &offset, &policy_count) &&
      policy_count <= CRABS_MAX_BLUEPRINT_POLICIES;
  if (parsed && policy_count > 0) {
    blueprint->policies = get_clear_memory(
        (size_t)policy_count * sizeof(blueprint_policy_t));
    blueprint->policy_count = policy_count;
  }

  // The POLICY section (its count was just consumed).
  for (uint32_t policy_index = 0; parsed && policy_index < policy_count;
       policy_index++) {
    blueprint_policy_t* policy = &blueprint->policies[policy_index];
    parsed =
        _lineage_string16_read(buf, len, &offset, policy->operation,
                               sizeof(policy->operation)) &&
        _lineage_string16_read(buf, len, &offset, policy->expression,
                               sizeof(policy->expression));
  }

  parsed = parsed &&
      _lineage_u32le_read(buf, len, &offset, &def_count) &&
      def_count <= CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS;
  if (parsed && def_count > 0) {
    blueprint->op_type_defs = get_clear_memory(
        (size_t)def_count * sizeof(blueprint_op_type_def_t));
    blueprint->op_type_def_count = def_count;
  }
  for (uint32_t def_index = 0; parsed && def_index < def_count; def_index++) {
    blueprint_op_type_def_t* definition = &blueprint->op_type_defs[def_index];
    parsed =
        _lineage_string16_read(buf, len, &offset, definition->op_type,
                               sizeof(definition->op_type)) &&
        _blueprint_dedup_spec_read(buf, len, &offset, &definition->dedup);
  }

  // Every field consumed EXACTLY the body; the hash closes the image.
  parsed = parsed && offset == body_len + 4;
  if (parsed) {
    memcpy(stored_hash, buf + offset, CRABS_HASH_SIZE);
    // NOTE: the hash is an integrity check recomputed at serialize time; a
    // deliberate tamperer can re-stamp it. Provenance/authenticity comes from
    // the signed __spawn_machine__ op, not from this hash.
    parsed = crypto_sha256(buf + 4, body_len, recomputed_hash) ==
                 CRABS_SUCCESS &&
             memcmp(recomputed_hash, stored_hash, CRABS_HASH_SIZE) == 0;
  }
  if (parsed) {
    memcpy(blueprint->blueprint_hash, stored_hash, CRABS_HASH_SIZE);
    return blueprint;
  }
  machine_blueprint_destroy(blueprint);
  return NULL;
}

// ============================================================
// Lifecycle
// ============================================================

machine_blueprint_t* machine_blueprint_create(void) {
  return get_clear_memory(sizeof(machine_blueprint_t));
}

void machine_blueprint_destroy(machine_blueprint_t* blueprint) {
  if (blueprint == NULL) return;
  if (blueprint->items != NULL) free(blueprint->items);
  if (blueprint->policies != NULL) free(blueprint->policies);
  if (blueprint->op_type_defs != NULL) free(blueprint->op_type_defs);
  free(blueprint);
}

// ============================================================
// Append helpers
// ============================================================

// Operation names follow the same rules as user ids — non-empty, safe
// charset, NUL-terminated within their fixed capacity — so a hand-built
// struct cannot smuggle an unterminated string or an operator keyword.
static bool _blueprint_op_name_is_valid(const char* op_name) {
  return attribute_machine_is_safe_user_id(op_name) &&
         strlen(op_name) < CRABS_MAX_OP_NAME;
}

static crabs_error_e _blueprint_array_append(void** array_slot,
                                             uint32_t* count_slot,
                                             uint32_t max_count,
                                             size_t element_size) {
  if (*count_slot >= max_count) return CRABS_ERR_INVALID_PARAM;
  void* grown = realloc(*array_slot, (*count_slot + 1) * element_size);
  if (grown == NULL) return CRABS_ERR_OOM;
  *array_slot = grown;
  // Zero-init the new slot so fixed-capacity string fields stay terminated
  // (realloc does not zero-fill the grown region).
  memset((uint8_t*)*array_slot + *count_slot * element_size, 0, element_size);
  *count_slot += 1;
  return CRABS_SUCCESS;
}

crabs_error_e blueprint_add_item(machine_blueprint_t* blueprint,
                                 const char* name, data_type_e type,
                                 crdt_type_e crdt_type) {
  // FREE_MERGE shorthand: same pre-v2 behavior for every legacy caller.
  return blueprint_add_item_with_domain(blueprint, name, type, crdt_type,
                                        CRABS_DOMAIN_FREE_MERGE, NULL, 0);
}

crabs_error_e blueprint_add_item_with_domain(
    machine_blueprint_t* blueprint, const char* name, data_type_e type,
    crdt_type_e crdt_type, crabs_write_domain_e write_domain,
    const char* writer, uint8_t ordering_module) {
  if (blueprint == NULL || !attribute_machine_is_safe_user_id(name)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Mirror data_item_create_with_options' domain rules (data_model.c) so
  // authoring fails with the SAME errors lineage_blueprint_validate / spawn
  // would return — no blueprint can be authored that the spawn pipeline
  // would refuse later.
  if (!_lineage_enum_valid_write_domain((uint8_t)write_domain)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  bool writer_set = (writer != NULL && writer[0] != '\0');
  if (ordering_module != 0 && write_domain != CRABS_DOMAIN_GROUP_ORDERED) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (write_domain == CRABS_DOMAIN_SOVEREIGN) {
    if (!writer_set || !attribute_machine_is_safe_user_id(writer)) {
      return CRABS_ERR_INVALID_PARAM;
    }
    // v1 restricts SOVEREIGN to COUNTER/REGISTER (well-defined serialized
    // post-state for the hash-chain digest — see data_model.c).
    if (type != DATA_TYPE_COUNTER && type != DATA_TYPE_REGISTER) {
      return CRABS_ERR_TYPE_MISMATCH;
    }
  } else {
    if (writer_set) return CRABS_ERR_INVALID_PARAM;
    // GROUP_ORDERED v1 seam: no ordering modules are registered, so only
    // module 0 (unset) is legal — a non-zero id could never resolve. The
    // spawned item is read-only until a module registers (DOMAIN_CHECK
    // fails closed with CRABS_ERR_ORDERING_PATH).
    if (ordering_module != 0) return CRABS_ERR_INVALID_PARAM;
  }
  for (uint32_t item_index = 0; item_index < blueprint->item_count;
       item_index++) {
    if (strcmp(blueprint->items[item_index].name, name) == 0) {
      return CRABS_ERR_DUPLICATE_OPERATION;
    }
  }
  crabs_error_e status = _blueprint_array_append(
      (void**)&blueprint->items, &blueprint->item_count,
      CRABS_MAX_BLUEPRINT_ITEMS, sizeof(blueprint_item_t));
  if (status != CRABS_SUCCESS) return status;

  blueprint_item_t* appended = &blueprint->items[blueprint->item_count - 1];
  strncpy(appended->name, name, sizeof(appended->name) - 1);
  appended->type = type;
  appended->crdt_type = crdt_type;
  appended->write_domain = write_domain;
  appended->ordering_module = ordering_module;
  if (writer_set) {
    strncpy(appended->writer, writer, sizeof(appended->writer) - 1);
  }
  return CRABS_SUCCESS;
}

crabs_error_e blueprint_add_policy(machine_blueprint_t* blueprint,
                                   const char* operation,
                                   const char* expression) {
  if (blueprint == NULL || !_blueprint_op_name_is_valid(operation) ||
      expression == NULL || strlen(expression) >= CRABS_MAX_POLICY_EXPR) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (!_lineage_policy_expression_is_valid(expression)) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  crabs_error_e status = _blueprint_array_append(
      (void**)&blueprint->policies, &blueprint->policy_count,
      CRABS_MAX_BLUEPRINT_POLICIES, sizeof(blueprint_policy_t));
  if (status != CRABS_SUCCESS) return status;

  blueprint_policy_t* appended = &blueprint->policies[blueprint->policy_count - 1];
  strncpy(appended->operation, operation, sizeof(appended->operation) - 1);
  strncpy(appended->expression, expression, sizeof(appended->expression) - 1);
  return CRABS_SUCCESS;
}

crabs_error_e blueprint_add_op_type_def(machine_blueprint_t* blueprint,
                                        const char* op_type,
                                        const dedup_spec_t* dedup) {
  if (blueprint == NULL || !_blueprint_op_name_is_valid(op_type) ||
      dedup == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  crabs_error_e status = _blueprint_array_append(
      (void**)&blueprint->op_type_defs, &blueprint->op_type_def_count,
      CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS, sizeof(blueprint_op_type_def_t));
  if (status != CRABS_SUCCESS) return status;

  blueprint_op_type_def_t* appended =
      &blueprint->op_type_defs[blueprint->op_type_def_count - 1];
  strncpy(appended->op_type, op_type, sizeof(appended->op_type) - 1);
  appended->dedup = *dedup;
  return CRABS_SUCCESS;
}

// ============================================================
// Policy expression parsing checks
// ============================================================

static bool _char_starts_identifier(char c) {
  return isalnum((unsigned char)c) || c == '_' || c == '-';
}

static bool _char_in_identifier(char c) {
  return isalnum((unsigned char)c) || c == '_' || c == '-' || c == ':' ||
         c == '.';
}

static bool _is_boolean_operator_word(const char* word, const char* canonical) {
  // The condition scanner (condition.c _lookup_keyword) matches keywords
  // case-INSENSITIVELY, but the ABE policy evaluator only honors UPPERCASE
  // operators — so the canonical form must be the exact spelling.
  return strcasecmp(word, canonical) == 0 && strcmp(word, canonical) != 0;
}

// Reject boolean operator words that are not exactly the uppercase canonical
// form ("or", "And", "oR"). The condition grammar would still parse them,
// but downstream the expression only reaches the ABE evaluator as a verbatim
// token — a non-canonical operator cannot act as a boolean separator there.
static bool _has_non_canonical_boolean_operator(const char* expression) {
  const char* cursor = expression;
  while (*cursor != '\0') {
    if (_char_starts_identifier(*cursor)) {
      const char* word_start = cursor;
      while (_char_in_identifier(*cursor)) cursor++;
      size_t word_len = (size_t)(cursor - word_start);
      char word[CRABS_MAX_POLICY_EXPR];
      if (word_len >= sizeof(word)) return false;
      memcpy(word, word_start, word_len);
      word[word_len] = '\0';
      if (_is_boolean_operator_word(word, "AND") ||
          _is_boolean_operator_word(word, "OR") ||
          _is_boolean_operator_word(word, "NOT")) {
        return true;
      }
      continue;
    }
    cursor++;
  }
  return false;
}

// A fixed-capacity field copied from a hand-built struct may be filled to
// capacity with no NUL terminator — strlen would read past the field. Check
// termination within capacity first, then apply the safe-id rules.
static bool _blueprint_id_field_is_safe(const char* field, size_t capacity) {
  if (field == NULL || strnlen(field, capacity) >= capacity) return false;
  return attribute_machine_is_safe_user_id(field);
}

// Structural validity shared by blueprint_add_policy and
// lineage_blueprint_validate. The authorization pipeline (condition.c
// preprocess_policy) accepts three expression families:
//   1. full condition grammar expressions (AND/OR/NOT/CONTAINS/comparisons);
//   2. bare attribute tokens — the "name:value" family condition_parse
//      rejects because ':' is not in the condition identifier charset, and
//      which preprocess_policy then passes through verbatim as the ABE
//      policy;
//   3. `@parent/<attr>` endorsement tokens (v1.7 §attestation bridge) —
//      resolved out of the expression by preprocess_policy and verified in
//      the auth pipeline against the op's attestations. Valid only at
//      parenthesis depth 0 and with a well-formed attribute part, mirroring
//      preprocess_policy's fail-closed rules.
// To validate the boolean structure of ALL with one call, every bare
// attribute token — and every well-formed endorsement token — is rewritten
// into a placeholder comparison "aN == aN" before condition_parse. Quoted
// operands are rejected up front, mirroring preprocess_policy's fail-closed
// rule. An empty expression is valid (an op with no auth requirement —
// state_add_policy accepts the same).
static bool _lineage_policy_expression_is_valid(const char* expression) {
  if (expression == NULL) return false;
  if (expression[0] == '\0') return true;
  if (strchr(expression, '"') != NULL) return false;
  if (_has_non_canonical_boolean_operator(expression)) return false;

  // Worst case: a 3-char "a:b" token plus a one-char separator expands to
  // "attrNN == attrNN " (~17 chars per 4 input) — the x8 margin stays safe
  // for a fully colon-dense expression; snprintf guards remain fail-closed.
  char transformed[CRABS_MAX_POLICY_EXPR * 8];
  size_t write_pos = 0;
  int token_index = 0;
  int paren_depth = 0;
  const char* cursor = expression;
  while (*cursor != '\0') {
    if (*cursor == '(') {
      paren_depth++;
    } else if (*cursor == ')') {
      if (paren_depth > 0) paren_depth--;
    }
    // Endorsement token: literal "@parent/" prefix at depth 0, non-empty
    // attribute run of the bare-attribute charset, no nested '@'. Rewritten
    // into the same placeholder comparison a colon token becomes, so the
    // boolean structure around it is still checked by condition_parse.
    if (*cursor == '@') {
      // An '@' glued to a preceding word is malformed (bare attribute tokens
      // never contain '@') — mirrors preprocess_policy's rule.
      if (paren_depth > 0 ||
          (cursor != expression && _char_in_identifier(cursor[-1]))) {
        return false;
      }
      if (strncmp(cursor, "@parent/", 8) != 0) return false;
      const char* attr_start = cursor + 8;
      const char* attr_end = attr_start;
      // The run stops at any non-identifier char; '@' is not one, so a
      // nested '@' terminates the run and is rejected below.
      while (_char_in_identifier(*attr_end)) {
        attr_end++;
      }
      if (attr_end == attr_start || *attr_end == '@') return false;
      int written = snprintf(transformed + write_pos,
                             sizeof(transformed) - write_pos,
                             "attr%d == attr%d ", token_index, token_index);
      if (written < 0 || (size_t)written >= sizeof(transformed) - write_pos) {
        return false;
      }
      write_pos += (size_t)written;
      token_index++;
      cursor = attr_end;
      continue;
    }
    if (_char_starts_identifier(*cursor)) {
      const char* run_start = cursor;
      bool has_colon = false;
      while (_char_in_identifier(*cursor)) {
        if (*cursor == ':') has_colon = true;
        cursor++;
      }
      if (has_colon) {
        int written = snprintf(transformed + write_pos,
                               sizeof(transformed) - write_pos,
                               "attr%d == attr%d ", token_index, token_index);
        if (written < 0 || (size_t)written >= sizeof(transformed) - write_pos) {
          return false;
        }
        write_pos += (size_t)written;
        token_index++;
      } else {
        size_t run_len = (size_t)(cursor - run_start);
        if (run_len >= sizeof(transformed) - write_pos) return false;
        memcpy(transformed + write_pos, run_start, run_len);
        write_pos += run_len;
      }
      continue;
    }
    if (write_pos + 1 >= sizeof(transformed)) return false;
    transformed[write_pos++] = *cursor++;
  }
  transformed[write_pos] = '\0';

  condition_node_t* ast = condition_parse(transformed);
  if (ast == NULL) return false;
  condition_node_destroy(ast);
  return true;
}

// ============================================================
// Blueprint validation
// ============================================================

crabs_error_e lineage_blueprint_validate(const machine_blueprint_t* blueprint) {
  if (blueprint == NULL) return CRABS_ERR_INVALID_PARAM;

  if (!_blueprint_id_field_is_safe(blueprint->child_id,
                                   sizeof(blueprint->child_id))) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (blueprint->trust_mode != LINEAGE_SHARED_ROOT &&
      blueprint->trust_mode != LINEAGE_DELEGATED_COPY &&
      blueprint->trust_mode != LINEAGE_SOVEREIGN) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // A fresh authority (DELEGATED_COPY / SOVEREIGN) has nobody to mint its
  // first roles until a bootstrap admin exists; a shared-root child borrows
  // the parent authority, so an empty bootstrap admin is acceptable there.
  bool bootstrap_admin_required =
      blueprint->trust_mode == LINEAGE_DELEGATED_COPY ||
      blueprint->trust_mode == LINEAGE_SOVEREIGN;
  if (bootstrap_admin_required && blueprint->bootstrap_admin[0] == '\0') {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (blueprint->bootstrap_admin[0] != '\0' &&
      !_blueprint_id_field_is_safe(blueprint->bootstrap_admin,
                                   sizeof(blueprint->bootstrap_admin))) {
    return CRABS_ERR_INVALID_PARAM;
  }

  if (blueprint->item_count > CRABS_MAX_BLUEPRINT_ITEMS ||
      blueprint->policy_count > CRABS_MAX_BLUEPRINT_POLICIES ||
      blueprint->op_type_def_count > CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // A hand-built struct with count>0 but a NULL section array must fail
  // closed here rather than dereference below — the deserializer can never
  // produce this shape; only a direct caller can (mirrors the writer's
  // guard in _blueprint_write_body).
  if ((blueprint->item_count > 0 && blueprint->items == NULL) ||
      (blueprint->policy_count > 0 && blueprint->policies == NULL) ||
      (blueprint->op_type_def_count > 0 && blueprint->op_type_defs == NULL)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  for (uint32_t item_index = 0; item_index < blueprint->item_count;
       item_index++) {
    const blueprint_item_t* item = &blueprint->items[item_index];
    if (!_blueprint_id_field_is_safe(item->name, sizeof(item->name))) {
      return CRABS_ERR_INVALID_PARAM;
    }
    // Enum whitelists (A10-L2): hand-built structs reach spawn without ever
    // touching the deserializer, so the same range checks run here too.
    if (!_lineage_enum_valid_data_type((uint8_t)item->type) ||
        !_lineage_enum_valid_crdt_type((uint8_t)item->crdt_type)) {
      return CRABS_ERR_INVALID_PARAM;
    }
    // Canonical (type, crdt_type) pairing (write-domains follow-up): range
    // whitelists alone admit cross-paired shapes (COUNTER + CRDT_LWW_REG),
    // and spawning such an item would mint a value every crdt-dispatched
    // consumer miscasts — the hole data_item_create_with_options closes for
    // direct creation. Mirror it here and at parse (deserializer item loop)
    // so no surface reaches spawn with a non-canonical pair.
    if (!data_item_type_crdt_pair_canonical(item->type, item->crdt_type)) {
      return CRABS_ERR_TYPE_MISMATCH;
    }
    // Write-domain declaration (write-domains v1): the same whitelist plus
    // the data_item_create_with_options presence rules, mirrored for the
    // hand-built-struct path.
    if (!_lineage_enum_valid_write_domain((uint8_t)item->write_domain)) {
      return CRABS_ERR_INVALID_PARAM;
    }
    if (item->write_domain == CRABS_DOMAIN_SOVEREIGN) {
      // v1 rule: the writer must be a safe, non-empty registered-id-SHAPED
      // string. Active-user enforcement happens at DOMAIN_CHECK (Task 1's
      // deferral) — the blueprint is minted before the child registry
      // exists, so validate can only require field safety here.
      if (!_blueprint_id_field_is_safe(item->writer, sizeof(item->writer))) {
        return CRABS_ERR_INVALID_PARAM;
      }
      if (item->ordering_module != 0) return CRABS_ERR_INVALID_PARAM;
      // v1 restriction (mirrors data_model.c): only COUNTER/REGISTER have a
      // well-defined serialized post-state for the sovereign hash-chain.
      if (item->type != DATA_TYPE_COUNTER &&
          item->type != DATA_TYPE_REGISTER) {
        return CRABS_ERR_TYPE_MISMATCH;
      }
    } else {
      if (item->writer[0] != '\0') return CRABS_ERR_INVALID_PARAM;
      // GROUP_ORDERED v1 seam: no ordering modules exist yet, so only module
      // 0 (unset) is legal — a non-zero id could never resolve. Non-GROUP
      // domains carry no module at all; either way non-zero is invalid here.
      if (item->ordering_module != 0) return CRABS_ERR_INVALID_PARAM;
    }
    for (uint32_t earlier_index = 0; earlier_index < item_index;
         earlier_index++) {
      if (strcmp(blueprint->items[item_index].name,
                 blueprint->items[earlier_index].name) == 0) {
        return CRABS_ERR_DUPLICATE_OPERATION;
      }
    }
  }
  for (uint32_t policy_index = 0; policy_index < blueprint->policy_count;
       policy_index++) {
    // A hand-built struct may have a capacity-full (unterminated) expression
    // field — strlen inside the predicate would read past it.
    if (memchr(blueprint->policies[policy_index].expression, '\0',
               CRABS_MAX_POLICY_EXPR) == NULL) {
      return CRABS_ERR_UNAUTHORIZED;
    }
    if (!_blueprint_id_field_is_safe(blueprint->policies[policy_index].operation,
                                     sizeof(blueprint->policies[policy_index].operation)) ||
        !_lineage_policy_expression_is_valid(
            blueprint->policies[policy_index].expression)) {
      return CRABS_ERR_UNAUTHORIZED;
    }
  }
  for (uint32_t def_index = 0; def_index < blueprint->op_type_def_count;
       def_index++) {
    const blueprint_op_type_def_t* definition =
        &blueprint->op_type_defs[def_index];
    if (!_blueprint_id_field_is_safe(definition->op_type,
                                     sizeof(definition->op_type))) {
      return CRABS_ERR_INVALID_PARAM;
    }
    // Enum whitelists (A10-L2): same defense-in-depth as the item checks.
    // update.type is enforced only under DEDUP_CUSTOM (the sole consumer —
    // mirrors the deserializer); elsewhere the byte is inert.
    if (!_lineage_enum_valid_dedup_type((uint8_t)definition->dedup.type) ||
        (definition->dedup.type == DEDUP_CUSTOM &&
         !_lineage_enum_valid_mutation_type(
             (uint8_t)definition->dedup.update.type))) {
      return CRABS_ERR_INVALID_PARAM;
    }
  }
  return CRABS_SUCCESS;
}

// ============================================================
// Spawn: the three trust modes
// ============================================================

// Runtime resident-child registry (state_t fields, UNOWNED views). A10-5:
// registry entries are matched by the child's lineage_self_id, NOT by
// manifest position — the manifest is persisted across a restart while the
// runtime registry starts empty, so positional alignment between the two
// arrays is a fiction (a post-restart spawn lands in registry slot 0 while
// its manifest entry sits at whatever index the reload left). NULL slots
// are holes (dissolved children) and are skipped. The manifest index is
// only used to find the manifest ENTRY (status etc.) — never to index the
// registry.
//
// A10-6 liveness invariant: every NON-NULL slot points at a LIVE machine.
// The child's weak lineage_owner_state back-pointer and its registry slot
// are paired: registration sets both, and EVERY removal path clears both —
// __dissolve_machine__ (severance), lineage_resident_child_destroyed (the
// attribute_machine_destroy hook, when the child dies first), and
// lineage_detach_resident_children (when the owner state dies first). The
// strcmp lookups below can therefore never read freed memory.

static attribute_machine_t* _lineage_find_resident_child(
    const state_t* parent, const char* child_id) {
  if (parent == NULL || child_id == NULL || parent->resident_children == NULL) {
    return NULL;
  }
  for (uint32_t slot_index = 0; slot_index < parent->resident_child_count;
       slot_index++) {
    attribute_machine_t* child = parent->resident_children[slot_index];
    if (child == NULL) continue;
    if (strcmp(child->base_state.lineage_self_id, child_id) == 0) {
      return child;
    }
  }
  return NULL;
}

static void _lineage_drop_resident_child(state_t* parent,
                                         const char* child_id) {
  if (parent == NULL || child_id == NULL ||
      parent->resident_children == NULL) {
    return;
  }
  for (uint32_t slot_index = 0; slot_index < parent->resident_child_count;
       slot_index++) {
    attribute_machine_t* child = parent->resident_children[slot_index];
    if (child == NULL) continue;
    if (strcmp(child->base_state.lineage_self_id, child_id) == 0) {
      parent->resident_children[slot_index] = NULL;
      return;
    }
  }
}

// Spawn appends the registry at the tail (slot resident_child_count). No
// positional relationship with the manifest entry is required or relied on —
// the lookups above key off lineage_self_id. A10-6: registration also sets
// the child's weak lineage_owner_state back-pointer (paired with the slot);
// a machine already resident somewhere else is a double-registration bug —
// refuse it rather than leak the old owner's slot as a dangling entry.
static crabs_error_e _lineage_register_resident_child(
    state_t* parent, attribute_machine_t* child) {
  if (child->lineage_owner_state != NULL) return CRABS_ERR_INVALID_PARAM;
  attribute_machine_t** grown = realloc(
      parent->resident_children,
      (size_t)(parent->resident_child_count + 1) * sizeof(attribute_machine_t*));
  if (grown == NULL) return CRABS_ERR_OOM;
  parent->resident_children = grown;
  parent->resident_children[parent->resident_child_count] = child;
  parent->resident_child_count += 1;
  child->lineage_owner_state = parent;
  return CRABS_SUCCESS;
}

void lineage_resident_child_destroyed(attribute_machine_t* child) {
  if (child == NULL || child->lineage_owner_state == NULL) return;
  state_t* owner = child->lineage_owner_state;
  // NULL the back-pointer FIRST: the machine is provably detached before the
  // owner's registry is touched, and a slot drop that (hypothetically)
  // re-entered this hook on the same machine would terminate instead of
  // looping.
  child->lineage_owner_state = NULL;
  _lineage_drop_resident_child(owner, child->base_state.lineage_self_id);
}

void lineage_detach_resident_children(state_t* owner) {
  if (owner == NULL || owner->resident_children == NULL) return;
  // The owner state is dying: NULL every resident child's back-pointer. The
  // caller frees the pointer array right after this returns; any child that
  // outlives the owner must not carry a dangling reference into the dead
  // parent's registry (its later destroy would otherwise write-after-free).
  for (uint32_t slot_index = 0; slot_index < owner->resident_child_count;
       slot_index++) {
    attribute_machine_t* child = owner->resident_children[slot_index];
    if (child == NULL) continue;
    child->lineage_owner_state = NULL;
    // Audit H-3: the dying owner's borrowed-authority aliases must not
    // survive in outliving children. SHARED_ROOT children alias BOTH the
    // parent's MSK and the parent's user-registry machine; leaving either in
    // place is a use-after-free the moment the child encrypts/keygens or
    // touches users. NULLing turns every later call into a fail-closed
    // NULL-guard rejection (the wasm wrapper's own abandoned-machine path
    // already treats resident children as an abandoned-machine hazard —
    // native teardown now matches that posture).
    if (child->base_state.abe_mk_borrowed) {
      child->base_state.abe_mk = NULL;
      child->base_state.abe_mk_borrowed = false;
    }
    // Only the SHARED-ROOT borrowing case (child_state->attr_machine =
    // parent->attr_machine) is unowned: DELEGATED_COPY/SOVEREIGN children
    // point attr_machine at themselves, and that registry outlives the
    // parent with them.
    if (child->base_state.attr_machine != NULL &&
        (attribute_machine_t*)child != child->base_state.attr_machine) {
      child->base_state.attr_machine = NULL;
    }
  }
}

// Apply the blueprint's items, policies, and op type definitions to the
// freshly built child state. Validation ran BEFORE any child allocation, so
// the only realistic failure here is a registry cap: the state's op type
// registry is the blueprint cap's own floor (CRABS_MAX_BLUEPRINT_OP_TYPE_DEFS
// <= CRABS_MAX_OP_TYPE_DEFS) and duplicate item names were checked across the
// whole blueprint — the child starts empty.
static crabs_error_e _spawn_apply_blueprint(state_t* child_state,
                                            const machine_blueprint_t* blueprint) {
  for (uint32_t item_index = 0; item_index < blueprint->item_count;
       item_index++) {
    const blueprint_item_t* item = &blueprint->items[item_index];
    // Genesis items are valueless shells: the initial value is the empty
    // CRDT, materialized by the first authorized mutation. The blueprint's
    // write-domain declaration (write-domains v1) rides the creation
    // options through, so a SOVEREIGN item is minted with its writer (and
    // the zeroed hash-chain head) from genesis. Validate ran before any
    // child allocation, so a rejection here is defensive coding only — the
    // error is propagated as-is.
    data_item_options_t options;
    options.write_domain = item->write_domain;
    options.writer = item->writer[0] != '\0' ? item->writer : NULL;
    options.ordering_module = item->ordering_module;
    data_item_t* created = NULL;
    crabs_error_e status = data_item_create_with_options(
        item->name, item->type, item->crdt_type, &options, &created);
    if (status != CRABS_SUCCESS) return status;
    // Sets/flags materialize their EMPTY struct at genesis — the same
    // invariant the state-wire load path enforces (the deserializer
    // reconstructs these types even from a zero-length value slot, audit
    // M-5, so a loaded state never carries a NULL struct value for them).
    // Valueless shells would break readers that assume the struct: a
    // carried DEDUP_PER_USER spec's tracker lookup (dedup.c), setContains,
    // and the one-shot merge arms all dereference item->value.
    if (created->value == NULL) {
      switch (created->type) {
        case DATA_TYPE_SET:
          created->value = or_set_create();
          created->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
          break;
        case DATA_TYPE_2P_SET:
          created->value = two_p_set_create();
          created->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
          break;
        case DATA_TYPE_ONE_SHOT_SET:
          created->value = one_shot_set_create();
          created->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
          break;
        case DATA_TYPE_ONE_SHOT_FLAG:
          created->value = one_shot_flag_create();
          created->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
          break;
        default:
          break;   // remaining types keep the valueless-shell genesis
      }
    }
    status = state_add_item(child_state, created);
    if (status != CRABS_SUCCESS) {
      data_item_destroy(created);
      return status;
    }
  }
  for (uint32_t policy_index = 0; policy_index < blueprint->policy_count;
       policy_index++) {
    const blueprint_policy_t* policy = &blueprint->policies[policy_index];
    crabs_error_e status = state_add_policy(child_state, policy->operation,
                                            policy->expression);
    if (status != CRABS_SUCCESS) return status;
  }
  for (uint32_t def_index = 0; def_index < blueprint->op_type_def_count;
       def_index++) {
    const blueprint_op_type_def_t* definition =
        &blueprint->op_type_defs[def_index];
    crabs_error_e status = state_register_op_type_def(
        child_state, definition->op_type, &definition->dedup);
    if (status != CRABS_SUCCESS) return status;
  }
  return CRABS_SUCCESS;
}

crabs_error_e lineage_spawn_machine(state_t* parent,
                                    const machine_blueprint_t* blueprint,
                                    attribute_machine_t** child_out) {
  if (parent == NULL || blueprint == NULL || child_out == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  *child_out = NULL;

  crabs_error_e status = lineage_blueprint_validate(blueprint);
  if (status != CRABS_SUCCESS) return status;

  // Genesis provenance is a parent identity signature — a machine that
  // cannot sign cannot mint. Snapshot v21 (PQ wire breaks): the genesis
  // signature slot is scheme-tagged, so the parent signs with its OWN
  // identity scheme (secp256k1 / P-384 / ML-DSA-65 alike) instead of being
  // gated to the fixed secp256k1 slot. Valid-identity semantics preserved:
  // a parent with no installed node key still refuses fail-closed here.
  if (!parent->node_key_valid) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }

  // The manifest ceiling bounds the serialized manifest and the spawn
  // lookup cost. crabs.h carries no dedicated limit enumerator; CRABS_ERR_OOM
  // follows the per-state registry precedent (state_machine_register_handler
  // returns CRABS_ERR_OOM at CRABS_MAX_OP_HANDLERS).
  if (parent->child_count >= CRABS_MAX_CHILD_MACHINES) {
    return CRABS_ERR_OOM;
  }

  // child_id uniqueness: among the parent's live children AND against the
  // parent's OWN machine id (a child may itself mint — its lineage_self_id
  // occupies the same machine-name space; a machine that was never spawned
  // has no lineage_self_id yet, and its identity is the root machine's id,
  // config.bootstrap_admin).
  for (uint32_t child_index = 0; child_index < parent->child_count;
       child_index++) {
    if (strcmp(parent->children[child_index].child_id,
               blueprint->child_id) == 0) {
      return CRABS_ERR_DUPLICATE_OPERATION;
    }
  }
  if ((parent->lineage_self_id[0] != '\0' &&
       strcmp(parent->lineage_self_id, blueprint->child_id) == 0) ||
      (parent->config.bootstrap_admin[0] != '\0' &&
       strcmp(parent->config.bootstrap_admin, blueprint->child_id) == 0)) {
    return CRABS_ERR_DUPLICATE_OPERATION;
  }

  attribute_machine_t* child;
  state_t* child_state;
  if (blueprint->trust_mode == LINEAGE_SHARED_ROOT) {
    // Shared root: the child BORROWS the parent's authority — one attribute
    // machine (one user registry) and one MSK serve both states. Nothing is
    // re-enrolled; the genesis-equivalent step would be meaningless here.
    if (parent->attr_machine == NULL || parent->abe_mk == NULL) {
      return CRABS_ERR_INVALID_PARAM;
    }
    child = get_clear_memory(sizeof(*child));
    child_state = &child->base_state;
    // Embedded base_state never runs state_create's defaults — seed the
    // same defaults attribute_machine_create seeds for its machines.
    child_state->config.max_lock_duration_ms = CRABS_DEFAULT_LOCK_MS;
    child_state->config.max_lock_extensions = CRABS_MAX_LOCK_EXTENDS;
    child_state->config.allow_force_unlock = true;
    child_state->max_occurrences_per_tick =
        CRABS_SCHEDULER_DEFAULT_MAX_OCCURRENCES_PER_TICK;
    // P2 Task 5: the embedded base_state never runs state_create — seed the
    // same runtime-only crypto selection default that attribute machines get
    // at construction (never serialized; a reload re-seeds it).
    child_state->crypto_config = crypto_config_default();
    strncpy(child_state->config.bootstrap_admin, blueprint->bootstrap_admin,
            CRABS_MAX_USER_ID - 1);
    child_state->attr_machine = parent->attr_machine;
    child_state->abe_mk = parent->abe_mk;
    child_state->abe_mk_borrowed = true;
  } else {
    // DELEGATED_COPY / SOVEREIGN: a fresh authority is minted via the
    // genesis-equivalent construction (§8.3 — attribute_machine_create
    // registers the bootstrap admin with role:admin under `admin_pk`). The
    // admin's key is the PARENT's node public key: the machine that mints
    // the child vouches for its genesis admin, and only it holds the
    // matching private key at this point (the child's own node key is set
    // later, by whoever loads it). Snapshot v21: a P-384 / ML-DSA-65 parent
    // registers the admin through the scheme-generic gate with an
    // installed keyring identity (the register_user_ex convention); a secp
    // parent keeps the legacy constructor so the fixed-slot admin shape is
    // byte-identical to every secp spawn that came before.
    if (state_node_key_is_scheme(parent, ECDSA_SECP256K1)) {
      child = attribute_machine_create(
          blueprint->bootstrap_admin,
          state_node_public_key(parent, NULL));
    } else {
      uint32_t admin_public_key_len = 0;
      const uint8_t* admin_public_key =
          state_node_public_key(parent, &admin_public_key_len);
      child = attribute_machine_create_ex(
          blueprint->bootstrap_admin,
          (signature_scheme_e)state_node_sig_scheme(parent),
          admin_public_key, admin_public_key_len);
    }
    if (child == NULL) return CRABS_ERR_OOM;
    child_state = &child->base_state;
    // The child's auth pipeline resolves users through ITS OWN registry.
    child_state->attr_machine = child;
  }

  // Genesis bytes must carry the parent binding (v11 persists it in the same
  // parent-binding block), so the binding is stamped BEFORE the snapshot.
  child_state->lineage_parent_bound = true;
  strncpy(child_state->lineage_parent_id, parent->config.bootstrap_admin,
          CRABS_MAX_USER_ID - 1);
  // Snapshot v20: the pin is the parent's scheme-tagged identity — copy the
  // scheme and exact length alongside the key bytes (the parent identity is
  // secp256k1 here by the gate above).
  uint32_t parent_public_key_len = 0;
  const uint8_t* parent_public_key =
      state_node_public_key(parent, &parent_public_key_len);
  child_state->lineage_parent_key_scheme =
      state_node_sig_scheme(parent);
  child_state->lineage_parent_public_key_len = parent_public_key_len;
  memcpy(child_state->lineage_parent_public_key, parent_public_key,
         parent_public_key_len);
  strncpy(child_state->lineage_self_id, blueprint->child_id,
          CRABS_MAX_USER_ID - 1);
  // A10-M6: chain entry [0] is the spawn pin — the parent's CURRENT node key
  // is the first accepted parent authority. Stamped at binding time so the
  // chain-aware verification surfaces (endorsements, tombstones) work from
  // genesis; __parent_key_update__ advances it forward-only from here. The
  // stamp MUST precede the genesis blob serialization below: the v13
  // serializer INCLUDES the stamped chain in the genesis blob, which is
  // hashed (genesis_hash) and signed (genesis_signature), so the spawn pin
  // is bound into the child's provenance rather than floating outside the
  // signed bytes. The pin's VERSION is the parent's version AT SPAWN (A11-4
  // reconciliation): a pre-rotated parent's first attestations stamp its
  // current version, so chain[0].key_version must equal it or the genesis
  // attestations would fail the tip gate. A never-rotated parent's key IS
  // the spawn generation (lineage_key_rotate's normalization).
  child_state->lineage_key_chain =
      get_clear_memory(sizeof(lineage_key_chain_entry_t));
  if (child_state->lineage_key_chain == NULL) {
    // No manifest/registry residue exists yet — destroying the child is the
    // whole cleanup (same failure shape as _spawn_apply_blueprint failures).
    attribute_machine_destroy(child);
    return CRABS_ERR_OOM;
  }
  child_state->lineage_key_chain[0].key_version = parent->lineage_key_version
      != 0 ? parent->lineage_key_version
           : (uint64_t)CRABS_LINEAGE_KEY_VERSION_START;
  child_state->lineage_key_chain[0].sig_scheme =
      child_state->lineage_parent_key_scheme;
  child_state->lineage_key_chain[0].public_key_len =
      child_state->lineage_parent_public_key_len;
  memcpy(child_state->lineage_key_chain[0].public_key,
         child_state->lineage_parent_public_key,
         child_state->lineage_parent_public_key_len);
  child_state->lineage_key_chain_count = 1;

  // Ordering continuity: a spawned machine is a first-class machine and
  // mints its OWN strictly-advancing ordering stamps (HLC node identity =
  // its lineage_self_id), exactly like a genesis machine's create path
  // (crabs_wasm_node_create / the CLI bootstrap). Without it every op the
  // child signs goes out UNSTAMPED — two ops from the same signer both read
  // as ordering stamp 0 and the executor's ordering-monotonicity check
  // refuses the second as a replay long before the carried dedup specs
  // (recipe 2 on a spawned child) ever get a word in. Runtime only: the
  // genesis blob below neither reads nor changes this state (hlc stays out
  // of the canonical state wire; restore re-seeds continuity separately).
  {
    crabs_ordering_config_t* child_ordering =
        get_memory(sizeof(crabs_ordering_config_t));
    if (child_ordering == NULL) {
      // The key-chain slot above is the only heap residue — release it so
      // attribute_machine_destroy stays a straight teardown.
      free(child_state->lineage_key_chain);
      child_state->lineage_key_chain = NULL;
      child_state->lineage_key_chain_count = 0;
      attribute_machine_destroy(child);
      return CRABS_ERR_OOM;
    }
    crabs_ordering_config_init_hlc(child_ordering, HLC_STRATEGY_BOUNDED);
    state_set_ordering_config(child_state, child_ordering);
    crabs_hlc_state_init(&child_state->hlc_state, blueprint->child_id);
    child_state->hlc_state_initialized = true;
  }

  status = _spawn_apply_blueprint(child_state, blueprint);
  if (status == CRABS_SUCCESS) {
    // Genesis snapshot: the canonical UNKEYED serialization (no sealed MSK
    // section — provenance is not authority-at-rest). The serializer embeds
    // the user registry the child's authority resolves through — for a
    // shared-root child that is the SHARED registry image, for a delegated
    // child the fresh genesis admin. Signed EXPLICITLY with the parent's
    // node key: the child shell has no node key of its own, so the
    // signed-serializer would fail closed.
    serialized_buffer_t* genesis_blob = crabs_serialize_state(child_state);
    if (genesis_blob == NULL) {
      status = CRABS_ERR_SERIALIZATION_ERROR;
    } else {
      uint8_t genesis_hash[CRABS_HASH_SIZE];
      uint8_t genesis_signature[CRABS_MAX_SIG_SIZE];
      uint32_t genesis_signature_len = 0;
      // The signing identity at genesis time: the manifest entry's scheme
      // tag and the key_version_at_spawn stamp both derive from it.
      const signature_scheme_e signing_scheme =
          (signature_scheme_e)state_node_sig_scheme(parent);
      status = crypto_sha256(genesis_blob->data, genesis_blob->len,
                             genesis_hash);
      if (status == CRABS_SUCCESS) {
        uint32_t signing_key_len = 0;
        const uint8_t* signing_key =
            state_node_private_key(parent, &signing_key_len);
        if (signing_key == NULL) {
          // Defensive complement to the valid-identity spawn gate.
          status = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
        } else if (signing_scheme == ECDSA_SECP256K1) {
          // The v20 legacy digest contract, kept byte-identical: secp256k1
          // genesis signatures are ECDSA over SHA-256(genesis blob) — the
          // value stored as genesis_snapshot_hash — so provenance verifies
          // at digest level WITHOUT the blob. crypto_dispatch_sign over the
          // blob bytes produces exactly those 64 bytes.
          if (signing_key_len != (uint32_t)crypto_dispatch_secret_key_size(
                                     signing_scheme)) {
            status = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
          } else {
            status = crypto_ecdsa_sign(signing_key,
                                       genesis_blob->data, genesis_blob->len,
                                       genesis_signature);
            if (status == CRABS_SUCCESS) {
              genesis_signature_len = CRABS_SIG_SIZE;
            }
          }
        } else {
          // P-384 / ML-DSA-65 (v21): the identity signs the 32-byte
          // genesis_hash VALUE as the message. EC schemes have no digest-
          // level API and the P-384 ECDSA digest input would differ from
          // the stored SHA-256 anyway, so signing the hash as the message
          // is the only form verifiable with just the manifest entry.
          status = crypto_dispatch_sign(signing_scheme,
                                        signing_key, signing_key_len,
                                        genesis_hash, CRABS_HASH_SIZE,
                                        genesis_signature,
                                        sizeof(genesis_signature),
                                        &genesis_signature_len);
        }
      }
      if (status == CRABS_SUCCESS) {
        // Runtime resident-child registry FIRST (fail-safe): a registry
        // failure here leaves the manifest unwritten and the child destroyed
        // below — no residue. UNOWNED pointer: the registry holds nothing
        // the caller does not own (see state_t.resident_children).
        status = _lineage_register_resident_child(parent, child);
      }
      if (status == CRABS_SUCCESS) {
        // Manifest append LAST — every earlier failure destroyed the child
        // and left the parent untouched (no partial residue).
        child_manifest_entry_t* grown = realloc(
            parent->children,
            (size_t)(parent->child_count + 1) * sizeof(child_manifest_entry_t));
        if (grown == NULL) {
          status = CRABS_ERR_OOM;
          // Roll back the registry slot appended just above — the child is
          // destroyed below and no residue may survive either array. Also
          // detach the back-pointer: the child destroy below runs the A10-6
          // hook, which would scan for an id whose slot just popped (a waste,
          // though harmless, while the back-pointer still names this parent).
          parent->resident_child_count -= 1;
          parent->resident_children[parent->resident_child_count] = NULL;
          child->lineage_owner_state = NULL;
        } else {
          parent->children = grown;
          child_manifest_entry_t* manifest_entry =
              &parent->children[parent->child_count];
          memset(manifest_entry, 0, sizeof(*manifest_entry));
          strncpy(manifest_entry->child_id, blueprint->child_id,
                  CRABS_MAX_USER_ID - 1);
          manifest_entry->mode = blueprint->trust_mode;
          memcpy(manifest_entry->genesis_snapshot_hash, genesis_hash,
                 CRABS_HASH_SIZE);
          // The signing scheme IS the parent's identity scheme; the setter
          // stamps it alongside the registry-exact bytes. The only failure
          // shape is OOM (the dispatcher already guaranteed the exact
          // registry size), which rolls the append back the same way the
          // realloc OOM arm does: the child is destroyed below and neither
          // the registry nor the manifest keeps residue.
          if (child_manifest_entry_genesis_signature_set(
                  manifest_entry, signing_scheme,
                  genesis_signature, genesis_signature_len) == CRABS_SUCCESS) {
            manifest_entry->attestation_ttl_ms = blueprint->attestation_ttl_ms;
            // The parent never reads the wall clock itself — spawn stamps the
            // manifest with the parent's HLC time source (state_get_time_ms;
            // 0 when the source reports no valid time — the default SYSTEM_
            // CLOCK source backs this with the unauthenticated platform clock,
            // so protocol authors needing authenticated spawn times configure
            // an authenticated source).
            if (!state_get_time_ms(parent, &manifest_entry->spawned_at)) {
              manifest_entry->spawned_at = 0;
            }
            manifest_entry->status = LINEAGE_ACTIVE;
            // Audit M-8: stamp the parent key version this attestation was
            // signed under — the same normalization the child's chain pin
            // uses — so provenance keeps resolving after lineage_key_rotate
            // replaces the parent's current key.
            manifest_entry->key_version_at_spawn =
                parent->lineage_key_version != 0
                    ? parent->lineage_key_version
                    : (uint64_t)CRABS_LINEAGE_KEY_VERSION_START;
            parent->child_count += 1;

            // Attribute the spawn to the parent's node identity (same HLC-id
            // idiom as the scheduler's change events): per-node devtools
            // drains and node.on('change') dispatch both filter by the node
            // field, so an un-attributed spawn event reaches no observer.
            const char* parent_node_id = parent->hlc_state_initialized
                ? parent->hlc_state.last.node_id
                : parent->config.bootstrap_admin;
            state_notify_change(parent, CRABS_CHANGE_SPAWN,
                                CRABS_LINEAGE_OP_SPAWN, NULL, NULL,
                                parent_node_id, blueprint->child_id,
                                "machine spawned", CRABS_SUCCESS);
            *child_out = child;
          } else {
            status = CRABS_ERR_OOM;
          }
        }
      }
      serialized_buffer_destroy(genesis_blob);
    }
  }
  if (status != CRABS_SUCCESS) {
    attribute_machine_destroy(child);
  }
  return status;
}

// ============================================================
// Lineage ops: spawn / revoke attestation / dissolve / withdraw /
// receive dissolution
// ============================================================

// Handlers run POST-authorization (dispatched by state_machine_execute after
// the op's signature + policy check passed) — they re-verify nothing about
// the caller. The parent manifest / trust-mode refusals use
// CRABS_ERR_UNAUTHORIZED and CRABS_ERR_ALREADY_PERFORMED: crabs.h has no
// dedicated NOT_PERMITTED enumerator (see lineage.h).

// Revoke / dissolve / withdraw carry the same payload shape: the raw
// child_id string (NUL-terminated, safe id charset). A payload that cannot
// be a safe id is structural garbage → CRABS_ERR_INVALID_PARAM.
static crabs_error_e _lineage_child_id_from_payload(const operation_t* op,
                                                    char* child_id_out,
                                                    size_t out_capacity) {
  if (op == NULL || op->payload == NULL ||
      out_capacity > CRABS_MAX_USER_ID) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // payload_size < out_capacity so the copy leaves room for the NUL.
  if (op->payload_size == 0 || op->payload_size >= out_capacity) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (memchr(op->payload, '\0', op->payload_size) != NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  memcpy(child_id_out, op->payload, op->payload_size);
  child_id_out[op->payload_size] = '\0';
  if (!attribute_machine_is_safe_user_id(child_id_out)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return CRABS_SUCCESS;
}

attribute_machine_t* lineage_query_resident_child(const state_t* state,
                                                  const char* child_id) {
  // A10-5: keyed by lineage_self_id over the registry, never by manifest
  // position — after a restart the manifest persists while the registry
  // starts empty, so only ids spawned in THIS process resolve.
  return _lineage_find_resident_child(state, child_id);
}

uint32_t lineage_query_children(const state_t* state,
                                const child_manifest_entry_t** out_entries) {
  if (state == NULL || out_entries == NULL) return 0;
  // Borrowed view: the state owns the array (state_destroy frees it); the
  // caller never gets ownership. NULL when the machine never spawned.
  *out_entries = state->children;
  return state->child_count;
}

child_manifest_entry_t* lineage_find_manifest_entry(const state_t* state,
                                                    const char* child_id) {
  if (state == NULL || child_id == NULL) return NULL;
  // Borrowed pointer into the state-owned manifest array; entries of every
  // status resolve — the caller interprets the status byte.
  for (uint32_t child_index = 0; child_index < state->child_count;
       child_index++) {
    if (strcmp(state->children[child_index].child_id, child_id) == 0) {
      return &state->children[child_index];
    }
  }
  return NULL;
}

crabs_error_e lineage_verify_child_provenance(const state_t* parent_state,
                                              const char* child_id) {
  if (parent_state == NULL || child_id == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  const child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(parent_state, child_id);
  if (manifest_entry == NULL) {
    return CRABS_ERR_RESOURCE_NOT_FOUND;
  }
  // A parent without a node key never spawned — a manifest entry it cannot
  // have authored is treated as corrupt, not merely unverifiable (spawn
  // itself refuses keyless parents, so reaching this means the key material
  // or the entry was tampered after the fact).
  if (!parent_state->node_key_valid) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  // The stored hash IS the ECDSA digest (see the header contract): the
  // digest-level verify proves the parent's node key attested exactly this
  // genesis hash at spawn, without needing the (unrecoverable) blob.
  // Audit M-8: the attestation is verified under the key that ACTUALLY
  // signed it. A stamped entry (v19+) resolves its spawn version — the
  // current key for an up-to-date stamp, the retirement history otherwise;
  // falling back to the current key can only produce an honest FALSE
  // negative (the current key never signed old attestations), never a false
  // positive. Unstamped entries (pre-v19 manifests) keep the pre-v19
  // behavior — they verify against the current key.
  uint64_t current_key_version =
      parent_state->lineage_key_version != 0
          ? parent_state->lineage_key_version
          : (uint64_t)CRABS_LINEAGE_KEY_VERSION_START;
  // Snapshot v20: the resolved provenance key is scheme-tagged (current
  // identity or a retired entry). Snapshot v21: the entry carries its OWN
  // genesis scheme tag, and the provenance key must be the SAME scheme —
  // a cross-scheme verify (a P-384 retiree checked against a secp-slot
  // genesis, or any swap) is refused fail-closed before any primitive runs.
  const lineage_key_chain_entry_t* provenance_entry = NULL;
  lineage_key_chain_entry_t current_as_entry;
  memset(&current_as_entry, 0, sizeof(current_as_entry));
  if (manifest_entry->key_version_at_spawn == 0 ||
      manifest_entry->key_version_at_spawn == current_key_version) {
    // Stage the heap-owned node identity into the inline scratch entry so
    // both resolution arms share one shape. Read through the accessors —
    // reaching into node_identity directly is forbidden (data_model.h).
    uint32_t current_public_key_len = 0;
    const uint8_t* current_public_key =
        state_node_public_key(parent_state, &current_public_key_len);
    if (current_public_key == NULL ||
        current_public_key_len > CRABS_MAX_PUBLIC_KEY) {
      return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    }
    current_as_entry.sig_scheme = state_node_sig_scheme(parent_state);
    current_as_entry.public_key_len = current_public_key_len;
    memcpy(current_as_entry.public_key, current_public_key,
           current_public_key_len);
    provenance_entry = &current_as_entry;
  } else {
    for (uint32_t retired_index = 0;
         retired_index < parent_state->lineage_retired_keys_count;
         retired_index++) {
      if (parent_state->lineage_retired_keys[retired_index].key_version ==
          manifest_entry->key_version_at_spawn) {
        provenance_entry =
            &parent_state->lineage_retired_keys[retired_index];
        break;
      }
    }
    if (provenance_entry == NULL) {
      // Unknown spawn version: fall back to the CURRENT key (the pre-v19
      // behavior — an honest false negative at worst; see the block comment).
      uint32_t current_public_key_len = 0;
      const uint8_t* current_public_key =
          state_node_public_key(parent_state, &current_public_key_len);
      if (current_public_key == NULL ||
          current_public_key_len > CRABS_MAX_PUBLIC_KEY) {
        return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
      }
      current_as_entry.sig_scheme = state_node_sig_scheme(parent_state);
      current_as_entry.public_key_len = current_public_key_len;
      memcpy(current_as_entry.public_key, current_public_key,
             current_public_key_len);
      provenance_entry = &current_as_entry;
    }
  }
  const signature_scheme_e genesis_scheme =
      (signature_scheme_e)manifest_entry->genesis_attestation_sig_scheme;
  if (provenance_entry == NULL ||
      provenance_entry->sig_scheme != (uint8_t)genesis_scheme ||
      provenance_entry->public_key_len !=
          crypto_dispatch_public_key_size(genesis_scheme)) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (manifest_entry->genesis_attestation_signature == NULL ||
      manifest_entry->genesis_attestation_signature_len !=
          crypto_dispatch_signature_size(genesis_scheme)) {
    // An unsigned/corrupt entry (SCHEME_UNSPECIFIED included) never verifies.
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (genesis_scheme == ECDSA_SECP256K1) {
    // Legacy digest contract (v21 keeps it byte-identical): the secp256k1
    // genesis signature is ECDSA over SHA-256(genesis blob) — the value
    // stored as genesis_snapshot_hash — so it verifies at digest level
    // without the blob.
    return crypto_ecdsa_verify_digest(
               provenance_entry->public_key,
               manifest_entry->genesis_snapshot_hash,
               manifest_entry->genesis_attestation_signature)
               ? CRABS_SUCCESS
               : CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  // ECDSA_P384 / DILITHIUM_3 (v21): the genesis signature was produced by
  // crypto_dispatch_sign over the 32-byte hash VALUE as the message, so the
  // stored hash doubles as the dispatched message.
  return crypto_dispatch_verify(
             genesis_scheme,
             provenance_entry->public_key, provenance_entry->public_key_len,
             manifest_entry->genesis_snapshot_hash, CRABS_HASH_SIZE,
             manifest_entry->genesis_attestation_signature,
             manifest_entry->genesis_attestation_signature_len)
                 == CRABS_SUCCESS
             ? CRABS_SUCCESS
             : CRABS_ERR_CRYPTOGRAPHIC_ERROR;
}

// ============================================================
// Enum name helpers (single source for CLI / wasm / devtools)
// ============================================================

const char* lineage_mode_name(lineage_trust_mode_e mode) {
  switch (mode) {
    case LINEAGE_SHARED_ROOT:    return "shared_root";
    case LINEAGE_DELEGATED_COPY: return "delegated_copy";
    case LINEAGE_SOVEREIGN:      return "sovereign";
    default:                     return "unknown";
  }
}

const char* lineage_status_name(lineage_status_e status) {
  switch (status) {
    case LINEAGE_ACTIVE:              return "active";
    case LINEAGE_DISSOLVED:           return "dissolved";
    case LINEAGE_WITHDRAWN:           return "withdrawn";
    case LINEAGE_ATTESTATION_REVOKED: return "attestation_revoked";
    default:                          return "unknown";
  }
}

crabs_error_e lineage_op_spawn(state_t* state, operation_t* op) {
  if (state == NULL || op == NULL || op->payload == NULL ||
      op->payload_size == 0) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Malformed wire image or hash mismatch → the blueprint never parsed.
  machine_blueprint_t* blueprint =
      blueprint_deserialize(op->payload, op->payload_size);
  if (blueprint == NULL) return CRABS_ERR_INVALID_PARAM;
  attribute_machine_t* child = NULL;
  crabs_error_e status = lineage_spawn_machine(state, blueprint, &child);
  machine_blueprint_destroy(blueprint);
  // Ownership note: the caller of the OP pipeline never sees `child` — spawn
  // registered it in the runtime resident-children registry so a later
  // dissolve can reach it (and protocol code may hold the pointer itself).
  return status;
}

crabs_error_e lineage_op_revoke_attestation(state_t* state, operation_t* op) {
  char child_id[CRABS_MAX_USER_ID];
  crabs_error_e status = _lineage_child_id_from_payload(
      op, child_id, sizeof(child_id));
  if (status != CRABS_SUCCESS) return status;
  if (state == NULL) return CRABS_ERR_INVALID_PARAM;

  child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(state, child_id);
  if (manifest_entry == NULL) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (manifest_entry->status == LINEAGE_ATTESTATION_REVOKED) {
    return CRABS_ERR_ALREADY_PERFORMED;
  }
  // Only an ACTIVE child has live attestations to stop issuing.
  if (manifest_entry->status != LINEAGE_ACTIVE) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  manifest_entry->status = LINEAGE_ATTESTATION_REVOKED;
  // Attribute via the op (signer/node/uuid) like the other lineage lifecycle
  // events — per-node devtools drains and node.on('change') dispatch both
  // filter by the node field.
  state_notify_change(state, CRABS_CHANGE_LINEAGE,
                      CRABS_LINEAGE_OP_REVOKE_ATTESTATION, op->uuid,
                      op->signer_id, op->node_id, child_id,
                      "attestation issuing revoked", CRABS_SUCCESS);
  return CRABS_SUCCESS;
}

crabs_error_e lineage_op_dissolve(state_t* state, operation_t* op) {
  char child_id[CRABS_MAX_USER_ID];
  crabs_error_e status = _lineage_child_id_from_payload(
      op, child_id, sizeof(child_id));
  if (status != CRABS_SUCCESS) return status;
  if (state == NULL) return CRABS_ERR_INVALID_PARAM;

  child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(state, child_id);
  if (manifest_entry == NULL) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (manifest_entry->status == LINEAGE_DISSOLVED) {
    return CRABS_ERR_ALREADY_PERFORMED;
  }
  // Sovereign children cannot be dissolved — the parent may only withdraw
  // its genesis stake; a withdrawn entry has nothing left to dissolve. A
  // revoked (attestation-issuing-stopped) entry is NOT past its lifecycle:
  // dissolution stays available after revoke (src/Lineage/lineage.h:514-520),
  // so it proceeds to the DISSOLVED transition below — which is also what
  // makes its tombstone mintable through the honesty gate.
  if (manifest_entry->mode == LINEAGE_SOVEREIGN ||
      manifest_entry->status == LINEAGE_WITHDRAWN) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  manifest_entry->status = LINEAGE_DISSOLVED;

  // In-process severance: the resident child (if any) loses every @parent/
  // endorsement IMMEDIATELY — its auth pipeline fails closed on
  // lineage_parent_dissolved — and it leaves the registry (the child itself
  // is NOT destroyed; it outlives the dissolution).
  attribute_machine_t* resident = _lineage_find_resident_child(state, child_id);
  if (resident != NULL) {
    resident->base_state.lineage_parent_dissolved = true;
    // A10-6: detach the back-pointer BEFORE dropping the slot — the child
    // may outlive this machine, and its post-dissolution destroy must not
    // walk back into the (possibly dead) parent's registry. Slot + back-
    // pointer are cleared as a pair (the registry liveness invariant).
    resident->lineage_owner_state = NULL;
    _lineage_drop_resident_child(state, child_id);
  }
  state_notify_change(state, CRABS_CHANGE_LINEAGE, CRABS_LINEAGE_OP_DISSOLVE,
                      op->uuid, op->signer_id, op->node_id, child_id,
                      "dissolved", CRABS_SUCCESS);
  return CRABS_SUCCESS;
}

crabs_error_e lineage_op_withdraw_genesis(state_t* state, operation_t* op) {
  char child_id[CRABS_MAX_USER_ID];
  crabs_error_e status = _lineage_child_id_from_payload(
      op, child_id, sizeof(child_id));
  if (status != CRABS_SUCCESS) return status;
  if (state == NULL) return CRABS_ERR_INVALID_PARAM;

  child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(state, child_id);
  if (manifest_entry == NULL) return CRABS_ERR_RESOURCE_NOT_FOUND;
  // Sovereign ONLY: the genesis stake recoverable by withdrawal exists only
  // where the child self-mints (LINEAGE_SOVEREIGN). Non-sovereign children
  // end through lineage_op_dissolve instead.
  if (manifest_entry->mode != LINEAGE_SOVEREIGN) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  if (manifest_entry->status == LINEAGE_WITHDRAWN) {
    return CRABS_ERR_ALREADY_PERFORMED;
  }
  if (manifest_entry->status != LINEAGE_ACTIVE) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  manifest_entry->status = LINEAGE_WITHDRAWN;
  state_notify_change(state, CRABS_CHANGE_LINEAGE,
                      CRABS_LINEAGE_OP_WITHDRAW_GENESIS, op->uuid,
                      op->signer_id, op->node_id, child_id,
                      "genesis attested chain withdrawn",
                      CRABS_SUCCESS);
  return CRABS_SUCCESS;
}

void lineage_install(state_t* state) {
  if (state == NULL) return;
  dedup_spec_t no_dedup;
  memset(&no_dedup, 0, sizeof(no_dedup));
  no_dedup.type = DEDUP_NONE;

  // Idempotent by construction: every registration path updates in place
  // when the name already exists (state_register_op_type_def /
  // state_add_policy / state_machine_register_handler all do). Return values
  // are deliberately ignored — registration only fails at the registry caps
  // (CRABS_MAX_OP_HANDLERS / CRABS_MAX_OP_TYPE_DEFS), where a silently
  // missing lineage handler simply makes the op unauthorized, and a
  // protocol wanting hard guarantees registers the pieces itself.
  state_register_op_type_def(state, CRABS_LINEAGE_OP_SPAWN, &no_dedup);
  state_register_op_type_def(state, CRABS_LINEAGE_OP_REVOKE_ATTESTATION,
                             &no_dedup);
  state_register_op_type_def(state, CRABS_LINEAGE_OP_DISSOLVE, &no_dedup);
  state_register_op_type_def(state, CRABS_LINEAGE_OP_WITHDRAW_GENESIS,
                             &no_dedup);
  state_register_op_type_def(state, CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION,
                             &no_dedup);
  state_register_op_type_def(state, CRABS_LINEAGE_OP_PARENT_KEY_UPDATE,
                             &no_dedup);
  state_add_policy(state, CRABS_LINEAGE_OP_SPAWN, "role:admin");
  state_add_policy(state, CRABS_LINEAGE_OP_REVOKE_ATTESTATION, "role:admin");
  state_add_policy(state, CRABS_LINEAGE_OP_DISSOLVE, "role:admin");
  state_add_policy(state, CRABS_LINEAGE_OP_WITHDRAW_GENESIS, "role:admin");
  state_add_policy(state, CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, "role:admin");
  state_add_policy(state, CRABS_LINEAGE_OP_PARENT_KEY_UPDATE, "role:admin");
  state_machine_register_handler(state, CRABS_LINEAGE_OP_SPAWN,
                                 lineage_op_spawn);
  state_machine_register_handler(state, CRABS_LINEAGE_OP_REVOKE_ATTESTATION,
                                 lineage_op_revoke_attestation);
  state_machine_register_handler(state, CRABS_LINEAGE_OP_DISSOLVE,
                                 lineage_op_dissolve);
  state_machine_register_handler(state, CRABS_LINEAGE_OP_WITHDRAW_GENESIS,
                                 lineage_op_withdraw_genesis);
  state_machine_register_handler(state, CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION,
                                 lineage_op_receive_dissolution);
  state_machine_register_handler(state, CRABS_LINEAGE_OP_PARENT_KEY_UPDATE,
                                 lineage_op_parent_key_update);
}

// Canonical tombstone body (tagged form, body version 0x10): `u8
// body_version (= CRABS_DISSOLUTION_FORMAT_VERSION) + u8 tag (=
// LINEAGE_DISSOLVED) + string16 child_id + u64le parent_key_version`
// (string length EXCLUDES the NUL). The stamp (A11-4) binds the tombstone to
// the parent chain version at mint time; the delivery side verifies
// TIP-ONLY (stamp == chain tip's key_version AND signature under the tip),
// so a tombstone re-emitted after a rotation must be re-issued under the
// current parent key. Sole writer for the signing surfaces —
// lineage_sign_dissolution signs it and lineage_dissolution_serialize
// appends the scheme-tagged signature region to it; the delivery op
// lineage_op_receive_dissolution PARSES the same layout (plus the byte-exact
// legacy form) and never writes, so delivery bytes can never drift from
// signing bytes. Worst case 1 + 3 + (CRABS_MAX_USER_ID - 1) + 8 bytes.
static bool _lineage_tombstone_write_body(uint8_t* out, size_t cap,
                                          size_t* offset_out,
                                          const char* child_id,
                                          uint64_t parent_key_version) {
  size_t offset = 0;
  if (cap < 2) return false;
  out[offset++] = CRABS_DISSOLUTION_FORMAT_VERSION;
  out[offset++] = (uint8_t)LINEAGE_DISSOLVED;
  // strlen + 1 is the string's real capacity here — the writer asserts the
  // field is NUL-terminated within it; the emitted length excludes the NUL.
  if (!_lineage_string16_write(out, cap, &offset, child_id,
                               strlen(child_id) + 1)) {
    return false;
  }
  if (offset + 8 > cap) return false;
  _lineage_u64le_write(out + offset, parent_key_version);
  offset += 8;
  *offset_out = offset;
  return true;
}

// Honest-tombstone gate shared by the signing surfaces: resolve the manifest
// entry, enforce the honesty gate (a tombstone proves a dissolution — never
// sign one for a child that is not dissolved), and resolve the parent's node
// identity. The signing scheme is the parent's CURRENT node identity
// (state_node_sig_scheme) — the old fixed secp256k1 gate is lifted exactly
// like attestation_create's; a machine with no usable identity still fails
// closed at the dispatch call below.
static crabs_error_e _lineage_dissolved_entry(state_t* parent,
                                              const char* child_id) {
  if (!attribute_machine_is_safe_user_id(child_id)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  const child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(parent, child_id);
  if (manifest_entry == NULL) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (manifest_entry->status != LINEAGE_DISSOLVED) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  return CRABS_SUCCESS;
}

// Off-chain dissolution proof: the parent's node-identity signature over the
// canonical tagged tombstone body `u8 body_version (= 0x10) + u8 tag (=
// LINEAGE_DISSOLVED) + string16 child_id + u64le parent_key_version`.
// Verifiable by any third party holding the parent's node public key — no
// manifest needed. The signing scheme is the parent's CURRENT node identity
// (scheme-tagged tombstone, wire body version 0x10): a P-384/PQ parent signs
// with its own identity instead of being gated to the fixed secp256k1
// slot. The "parent must have a valid node identity" semantics stay: no
// installed key yields no signing material and an unspecified identity
// cannot be dispatched — both fail closed. The stamp is the parent's current
// lineage key version (unversioned == the spawn generation, mirroring
// lineage_key_rotate's normalization).
crabs_error_e lineage_sign_dissolution(state_t* parent, const char* child_id,
                                       signature_scheme_e* sig_scheme_out,
                                       uint8_t* signature_out, size_t cap,
                                       uint32_t* signature_len_out) {
  if (parent == NULL || child_id == NULL || sig_scheme_out == NULL ||
      signature_out == NULL || signature_len_out == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  crabs_error_e status = _lineage_dissolved_entry(parent, child_id);
  if (status != CRABS_SUCCESS) return status;

  uint8_t tombstone[1 + 1 + 2 + CRABS_MAX_USER_ID + 8];
  size_t tombstone_len = 0;
  uint64_t parent_key_version = parent->lineage_key_version != 0
      ? parent->lineage_key_version
      : (uint64_t)CRABS_LINEAGE_KEY_VERSION_START;
  if (!_lineage_tombstone_write_body(tombstone, sizeof(tombstone),
                                     &tombstone_len, child_id,
                                     parent_key_version)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  uint32_t signing_key_len = 0;
  const uint8_t* signing_key = state_node_private_key(parent, &signing_key_len);
  if (signing_key == NULL) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const signature_scheme_e signed_scheme =
      (signature_scheme_e)state_node_sig_scheme(parent);
  if (cap < crypto_dispatch_signature_size(signed_scheme)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  uint32_t signature_len = 0;
  if (crypto_dispatch_sign(signed_scheme, signing_key, signing_key_len,
                           tombstone, tombstone_len, signature_out,
                           (uint32_t)cap, &signature_len) != CRABS_SUCCESS) {
    *sig_scheme_out = (signature_scheme_e)0;
    *signature_len_out = 0;
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  *sig_scheme_out = signed_scheme;
  *signature_len_out = signature_len;
  return CRABS_SUCCESS;
}

// Tombstone wire image for transport (see lineage.h): canonical body +
// scheme-tagged signature region (`sig_scheme(1) + sig_len(4le) + sig
// bytes`), no length prefix.
crabs_error_e lineage_dissolution_serialize(state_t* parent,
                                            const char* child_id,
                                            uint8_t* out_buf, size_t buf_len,
                                            size_t* out_len) {
  if (parent == NULL || child_id == NULL || out_buf == NULL ||
      out_len == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  crabs_error_e status = _lineage_dissolved_entry(parent, child_id);
  if (status != CRABS_SUCCESS) return status;

  size_t body_len = 0;
  uint64_t parent_key_version = parent->lineage_key_version != 0
      ? parent->lineage_key_version
      : (uint64_t)CRABS_LINEAGE_KEY_VERSION_START;
  if (!_lineage_tombstone_write_body(out_buf, buf_len, &body_len, child_id,
                                     parent_key_version)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  size_t signature_offset = body_len + CRABS_DISSOLUTION_SIG_TAG_BYTES;
  uint32_t serialize_signing_key_len = 0;
  const uint8_t* serialize_signing_key =
      state_node_private_key(parent, &serialize_signing_key_len);
  if (serialize_signing_key == NULL) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const signature_scheme_e serialize_scheme =
      (signature_scheme_e)state_node_sig_scheme(parent);
  if (buf_len < signature_offset ||
      buf_len - signature_offset < crypto_dispatch_signature_size(
                                       serialize_scheme)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  uint32_t signature_len = 0;
  if (crypto_dispatch_sign(serialize_scheme, serialize_signing_key,
                           serialize_signing_key_len, out_buf, body_len,
                           out_buf + signature_offset,
                           (uint32_t)(buf_len - signature_offset),
                           &signature_len) != CRABS_SUCCESS) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  out_buf[body_len] = (uint8_t)serialize_scheme;
  _lineage_u32le_write(out_buf + body_len + 1, signature_len);
  *out_len = signature_offset + signature_len;
  return CRABS_SUCCESS;
}

// Tombstone delivery on the child (see lineage.h for the authenticity model
// and the full refusal table). The payload is either tombstone family:
// the tagged wire image the parent's lineage_dissolution_serialize now
// produces, or the byte-exact legacy fixed-slot form — the FIRST body byte
// disambiguates (0x01 = legacy status tag, 0x10 = tagged version; all other
// values are structural garbage).
crabs_error_e lineage_op_receive_dissolution(state_t* state, operation_t* op) {
  if (state == NULL || op == NULL || op->payload == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Size window (coarse floor, exact bounds follow from the structural
  // parse): the smallest honest tombstone is the legacy form for a
  // 1-character id (3 + 1 + 8 + CRABS_SIG_SIZE — body carries the u64le
  // stamp); a safe id tops out at CRABS_MAX_USER_ID - 1 characters (it must
  // keep room for its NUL), and the tagged form can reach the larger
  // CRABS_DISSOLUTION_WIRE_MAX (registry-exact sig sizes up to
  // CRABS_MAX_SIG_SIZE).
  size_t tombstone_min = 3 + 1 + 8 + CRABS_SIG_SIZE;
  size_t tombstone_max = CRABS_DISSOLUTION_WIRE_MAX;
  if (op->payload_size < tombstone_min || op->payload_size > tombstone_max) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // An unbound machine carries no parent binding — and therefore no parent
  // public key to verify the tombstone against. Refuse outright.
  if (!state->lineage_parent_bound) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  // Idempotency: a re-delivery cannot re-sever or undo anything.
  if (state->lineage_parent_dissolved) {
    return CRABS_ERR_ALREADY_PERFORMED;
  }

  // Leading-byte disambiguation (CRABS_DISSOLUTION_FORMAT_VERSION): 0x01 —
  // the only status tag a tombstone ever carried — is the LEGACY form; 0x10
  // is the TAGGED form. 0x10 sits above the entire lineage_status_e range,
  // so the two first-byte sets are disjoint and neither parse can mistake
  // the other family's images.
  bool is_tagged;
  signature_scheme_e tombstone_scheme = ECDSA_SECP256K1;
  const uint8_t* signature = NULL;
  uint32_t signature_len = 0;
  size_t body_len = op->payload_size;
  if (op->payload[0] == (uint8_t)LINEAGE_DISSOLVED) {
    // Legacy v1: fixed 64-byte secp256k1 slot appended after the body.
    is_tagged = false;
    body_len -= CRABS_SIG_SIZE;
    signature = op->payload + body_len;
    signature_len = CRABS_SIG_SIZE;
  } else if (op->payload[0] == CRABS_DISSOLUTION_FORMAT_VERSION) {
    is_tagged = true;
    if (body_len < 2 || op->payload[1] != (uint8_t)LINEAGE_DISSOLVED) {
      return CRABS_ERR_INVALID_PARAM;
    }
  } else {
    return CRABS_ERR_INVALID_PARAM;
  }

  // Parse the tombstone's subject before spending verification work: the tag
  // must name a dissolution and the child_id must name THIS machine.
  size_t offset = is_tagged ? 2 : 1;
  char tombstone_child_id[CRABS_MAX_USER_ID];
  uint64_t tombstone_parent_key_version;
  if (!_lineage_string16_read(op->payload, body_len, &offset,
                              tombstone_child_id, sizeof(tombstone_child_id)) ||
      !_lineage_u64le_read(op->payload, body_len, &offset,
                           &tombstone_parent_key_version)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (is_tagged) {
    // Scheme tag: registry-exact signature size, bounds-checked BEFORE any
    // use (the same discipline as attestation wire v3's tagged read). The
    // signed canonical body ENDS where the sig tag begins — the tag itself
    // is transport framing, not signed bytes.
    if (body_len < offset + CRABS_DISSOLUTION_SIG_TAG_BYTES) {
      return CRABS_ERR_INVALID_PARAM;
    }
    const size_t sig_tag_offset = offset;
    tombstone_scheme = (signature_scheme_e)op->payload[offset];
    signature_len = crypto_dispatch_signature_size(tombstone_scheme);
    if (signature_len == 0) {
      return CRABS_ERR_INVALID_PARAM;
    }
    offset += 1;
    uint32_t claimed_sig_len = 0;
    if (!_lineage_u32le_read(op->payload, body_len, &offset,
                             &claimed_sig_len) ||
        claimed_sig_len != signature_len ||
        body_len != offset + signature_len) {
      return CRABS_ERR_INVALID_PARAM;
    }
    signature = op->payload + offset;
    body_len = sig_tag_offset;  // end of the signed canonical body
  } else if (offset != body_len) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (strcmp(tombstone_child_id, state->lineage_self_id) != 0) {
    return CRABS_ERR_INVALID_PARAM;
  }

  // Authenticity rests on the tombstone's own parent signature — NOT on the
  // op's signature or attestations: the pipeline already authorized the
  // child admin (carriage), this signature proves the parent decided
  // (content). TIP-ONLY (A11-4): the body's parent_key_version stamp must
  // equal the accepted chain TIP's version AND the signature must verify
  // under the tip's key — a retired chain key (the spawn pin after a
  // rotation) can no longer deliver a dissolution; re-emission after a
  // rotation is re-issued under the parent's current key. A bound state
  // SHOULD always carry a non-empty chain (spawn stamps the pin; the
  // deserializer synthesizes one); fail closed rather than underflowing if
  // not.
  if (state->lineage_key_chain_count == 0) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const lineage_key_chain_entry_t* tip_entry =
      &state->lineage_key_chain[state->lineage_key_chain_count - 1];
  // Scheme-aware: a legacy v1 tombstone is always secp256k1 (the fixed
  // 64-byte slot), so its tip gate stays the byte-exact secp precondition;
  // a tagged tombstone's declared scheme must match the chain TIP's tagged
  // scheme with registry-exact key sizes — a cross-scheme pairing refuses
  // fail-closed (P-384/PQ tips now accept the matching identity).
  if (tip_entry->sig_scheme != (uint8_t)tombstone_scheme ||
      tip_entry->public_key_len !=
          crypto_dispatch_public_key_size(tombstone_scheme)) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (tombstone_parent_key_version != tip_entry->key_version ||
      crypto_dispatch_verify(tombstone_scheme, tip_entry->public_key,
                             tip_entry->public_key_len, op->payload, body_len,
                             signature, signature_len) != CRABS_SUCCESS) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }

  state->lineage_parent_dissolved = true;
  state_notify_change(state, CRABS_CHANGE_LINEAGE,
                      CRABS_LINEAGE_OP_RECEIVE_DISSOLUTION, op->uuid,
                      op->signer_id, op->node_id, tombstone_child_id,
                      "dissolution received", CRABS_SUCCESS);
  return CRABS_SUCCESS;
}

crabs_error_e lineage_op_parent_key_update(state_t* state, operation_t* op) {
  // Belt-and-braces payload cap alongside the accept gate's own size window:
  // an oversized payload is structural garbage before it is a record. v20
  // widens the window for the scheme-tagged 'PKS' records (the legacy 'PKT'
  // cap still applies to fixed-form records on read).
  if (state == NULL || op == NULL || op->payload == NULL ||
      op->payload_size > LINEAGE_KEY_TRANSITION_WIRE_MAX_ANY) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // The record's embedded parent signature is the authority — the accept
  // gate validates structure, continuity, version, and the signature, and
  // appends ONLY on full admission (no partial mutation).
  crabs_error_e status =
      lineage_child_accept_key_transition(state, op->payload,
                                          op->payload_size);
  if (status != CRABS_SUCCESS) return status;
  // Attribute via the op (signer/node/uuid) like the other lineage lifecycle
  // events; the target is THIS machine (the mutated subject) — the
  // __receive_dissolution__ precedent for child-side ops.
  state_notify_change(state, CRABS_CHANGE_LINEAGE,
                      CRABS_LINEAGE_OP_PARENT_KEY_UPDATE, op->uuid,
                      op->signer_id, op->node_id, state->lineage_self_id,
                      "parent key accepted", CRABS_SUCCESS);
  return CRABS_SUCCESS;
}

// Manifest-backed attestation issuance convenience (see lineage.h).
crabs_error_e crabs_issue_attestation(state_t* parent,
                                      attestation_t* attestation_out,
                                      const char* child_id,
                                      const char* user_id,
                                      const char* attributes,
                                      uint64_t now_ms) {
  if (parent == NULL || attestation_out == NULL) return CRABS_ERR_INVALID_PARAM;
  const child_manifest_entry_t* manifest_entry =
      lineage_find_manifest_entry(parent, child_id);
  if (manifest_entry == NULL) return CRABS_ERR_RESOURCE_NOT_FOUND;
  // Only an ACTIVE child carries live attestation authority — a revoked,
  // dissolved, or withdrawn lineage stops issuing (existing attestations
  // from before the change run out their remaining TTL on their own).
  if (manifest_entry->status != LINEAGE_ACTIVE) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  // Saturate-check the ttl addition: a wrap would mint an attestation with
  // a PAST expiry (silent zero-window) instead of failing.
  if (manifest_entry->attestation_ttl_ms > UINT64_MAX - now_ms) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return attestation_create(parent, attestation_out,
                            parent->config.bootstrap_admin, child_id,
                            user_id, attributes, now_ms,
                            now_ms + manifest_entry->attestation_ttl_ms);
}

// ============================================================
// Parent key chain (A10-M6): rotate / accept (verification is tip-only —
// attestation_verify_by_lineage_key and lineage_op_receive_dissolution)
// ============================================================

// Canonical key transition body writer — the SINGLE writer shared by signing
// (lineage_key_rotate) and verification re-canonicalization, so signed bytes
// and verified bytes can never drift (lineage.h documents the layout):
//   'P','K','T' + u64le new_key_version + new_pk(33) + old_pk(33)
//   + string16 parent_id + u64le created_at
// The secp256k1-only legacy form (snapshot v20 keeps it byte-identical so
// legacy stashes and in-flight records stay verifiable); the scheme-tagged
// 'PKS' form is written by _lineage_key_transition_write_body_scheme_tagged.
// Returns bytes written, or 0 when cap is too small — true at EVERY stage,
// including the trailing created_at — or when parent_id is not NUL-terminated
// within CRABS_MAX_USER_ID (strnlen-bounded, like the attestation writer).
static size_t _lineage_key_transition_write_body(uint64_t new_key_version,
                                                 const uint8_t new_pk[33],
                                                 const uint8_t old_pk[33],
                                                 const char* parent_id,
                                                 uint64_t created_at,
                                                 uint8_t* out, size_t cap) {
  size_t offset = 0;
  if (cap < LINEAGE_KEY_TRANSITION_BODY_MIN) return 0;
  out[offset++] = 'P';
  out[offset++] = 'K';
  out[offset++] = 'T';
  _lineage_u64le_write(out + offset, new_key_version);
  offset += 8;
  memcpy(out + offset, new_pk, 33);
  offset += 33;
  memcpy(out + offset, old_pk, 33);
  offset += 33;
  // A11-L3: parent_id arrives as a pointer into a fixed char[CRABS_MAX_USER_ID]
  // field — bound the length read at that declared capacity (the attestation
  // writer's sizeof-field discipline): a capacity-full, unterminated field is
  // a caller bug and _lineage_string16_write fails closed on it.
  if (!_lineage_string16_write(out, cap, &offset, parent_id,
                               CRABS_MAX_USER_ID)) {
    return 0;
  }
  // A11-L2: the trailing write needs its own cap check — a cap in
  // (BODY_MIN, BODY_MIN + 8) with a long parent_id would otherwise write the
  // created_at out of bounds.
  if (offset + 8 > cap) return 0;
  _lineage_u64le_write(out + offset, created_at);
  offset += 8;
  return offset;
}

// scheme(1) + len(4le) tag writer — one shape for pk tags and the sig tag.
static void _lineage_key_transition_tag_write(uint8_t* out, size_t* offset,
                                              uint8_t sig_scheme,
                                              uint32_t key_len) {
  out[(*offset)++] = sig_scheme;
  out[(*offset)++] = (uint8_t)(key_len & 0xFF);
  out[(*offset)++] = (uint8_t)((key_len >> 8) & 0xFF);
  out[(*offset)++] = (uint8_t)((key_len >> 16) & 0xFF);
  out[(*offset)++] = (uint8_t)((key_len >> 24) & 0xFF);
}

// Snapshot v20: the scheme-tagged body ('P','K','S'), same field order as the
// legacy form but each pk carries its scheme tag:
//   'P','K','S' + u64le new_key_version + new_pk(scheme+len+bytes)
//   + old_pk(scheme+len+bytes) + string16 parent_id + u64le created_at
// The caller validates sizes against the registry before calling.
static size_t _lineage_key_transition_write_body_scheme_tagged(
    uint64_t new_key_version,
    uint8_t new_sig_scheme, const uint8_t* new_pk, uint32_t new_pk_len,
    uint8_t old_sig_scheme, const uint8_t* old_pk, uint32_t old_pk_len,
    const char* parent_id, uint64_t created_at,
    uint8_t* out, size_t cap) {
  if (out == NULL) return 0;
  size_t offset = 0;
  if (cap < LINEAGE_KEY_TRANSITION_BODY_MIN) return 0;
  out[offset++] = 'P';
  out[offset++] = 'K';
  out[offset++] = 'S';
  _lineage_u64le_write(out + offset, new_key_version);
  offset += 8;
  if (offset + LINEAGE_KEY_TRANSITION_TAG_BYTES + new_pk_len > cap) return 0;
  _lineage_key_transition_tag_write(out, &offset, new_sig_scheme, new_pk_len);
  memcpy(out + offset, new_pk, new_pk_len);
  offset += new_pk_len;
  if (offset + LINEAGE_KEY_TRANSITION_TAG_BYTES + old_pk_len > cap) return 0;
  _lineage_key_transition_tag_write(out, &offset, old_sig_scheme, old_pk_len);
  memcpy(out + offset, old_pk, old_pk_len);
  offset += old_pk_len;
  if (!_lineage_string16_write(out, cap, &offset, parent_id,
                               CRABS_MAX_USER_ID)) {
    return 0;
  }
  if (offset + 8 > cap) return 0;
  _lineage_u64le_write(out + offset, created_at);
  offset += 8;
  return offset;
}

// Reads the NEW pk of a key transition record (either form). The legacy 'PKT'
// body carries it at a FIXED offset — tag(3) + u64le new_version(8) = byte 11,
// 33 secp256k1 bytes; the v20 'PKS' body carries a scheme(1)+len(4le) tag at
// the same offset. Bounds-checked so a truncated stash can never read out of
// bounds. Returns false when the record is too short or carries an unknown
// tag.
static bool _lineage_key_transition_new_pk_of(const uint8_t* record,
                                              size_t record_len,
                                              uint8_t* sig_scheme_out,
                                              const uint8_t** public_key_out,
                                              uint32_t* public_key_len_out) {
  const size_t new_pk_offset = 3 + 8;  // tag(3) + new_key_version(8)
  if (record == NULL || public_key_out == NULL ||
      sig_scheme_out == NULL || public_key_len_out == NULL) {
    return false;
  }
  if (record_len >= new_pk_offset + 33 &&
      record[0] == 'P' && record[1] == 'K' && record[2] == 'T') {
    *sig_scheme_out = (uint8_t)ECDSA_SECP256K1;
    *public_key_out = record + new_pk_offset;
    *public_key_len_out = 33;
    return true;
  }
  // 'PKS': the tag names the new pk's scheme and length; the bytes follow.
  if (record_len >= new_pk_offset + LINEAGE_KEY_TRANSITION_TAG_BYTES + 1 &&
      record[0] == 'P' && record[1] == 'K' && record[2] == 'S') {
    size_t offset = new_pk_offset;
    uint32_t pk_len = (uint32_t)record[offset + 1] |
                      ((uint32_t)record[offset + 2] << 8) |
                      ((uint32_t)record[offset + 3] << 16) |
                      ((uint32_t)record[offset + 4] << 24);
    if ((size_t)pk_len >
        record_len - new_pk_offset - LINEAGE_KEY_TRANSITION_TAG_BYTES) {
      return false;
    }
    *sig_scheme_out = record[offset];
    *public_key_out = record + offset + LINEAGE_KEY_TRANSITION_TAG_BYTES;
    *public_key_len_out = pk_len;
    return true;
  }
  return false;
}

// Probe-consistency check shared by the rotation gates: the new private half
// must be able to sign under the advertised public half. Scheme-generic —
// sign a fixed probe with the new secret and verify it under the new public
// key through the dispatcher (the legacy secp256k1-only
// crypto_ecdsa_derive_public_key check cannot reach other schemes, and a
// sign-and-verify probe proves exactly the same pairing).
static const uint8_t _LINEAGE_KEYPAIR_PROBE_MESSAGE[] =
    "crabs-lineage-keypair-consistency-v1";

static bool _lineage_keypair_consistent(signature_scheme_e sig_scheme,
                                        const uint8_t* private_key,
                                        uint32_t private_key_len,
                                        const uint8_t* public_key,
                                        uint32_t public_key_len) {
  uint8_t probe_sig[CRABS_MAX_SIG_SIZE];
  uint32_t probe_sig_len = 0;
  crabs_error_e rc = crypto_dispatch_sign(
      sig_scheme, private_key, private_key_len,
      _LINEAGE_KEYPAIR_PROBE_MESSAGE,
      sizeof(_LINEAGE_KEYPAIR_PROBE_MESSAGE) - 1,
      probe_sig, sizeof(probe_sig), &probe_sig_len);
  if (rc == CRABS_SUCCESS) {
    rc = crypto_dispatch_verify(sig_scheme, public_key, public_key_len,
                                _LINEAGE_KEYPAIR_PROBE_MESSAGE,
                                sizeof(_LINEAGE_KEYPAIR_PROBE_MESSAGE) - 1,
                                probe_sig, probe_sig_len);
  }
  OPENSSL_cleanse(probe_sig, sizeof(probe_sig));
  return rc == CRABS_SUCCESS;
}

crabs_error_e lineage_key_rotate(state_t* parent_state,
                                 const uint8_t new_private_key[32],
                                 const uint8_t new_public_key[33],
                                 uint64_t now_ms,
                                 uint8_t** transition_out,
                                 size_t* transition_len) {
  if (parent_state == NULL || new_private_key == NULL ||
      new_public_key == NULL || transition_out == NULL ||
      transition_len == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return lineage_key_rotate_ex(parent_state, ECDSA_SECP256K1,
                               new_private_key, 32,
                               new_public_key, 33,
                               now_ms, transition_out, transition_len);
}

crabs_error_e lineage_key_rotate_ex(state_t* parent_state,
                                    signature_scheme_e new_sig_scheme,
                                    const uint8_t* new_private_key,
                                    uint32_t new_private_key_len,
                                    const uint8_t* new_public_key,
                                    uint32_t new_public_key_len,
                                    uint64_t now_ms,
                                    uint8_t** transition_out,
                                    size_t* transition_len) {
  if (parent_state == NULL || new_private_key == NULL ||
      new_public_key == NULL || transition_out == NULL ||
      transition_len == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  *transition_out = NULL;
  *transition_len = 0;

  // The signing scheme is the parent's CURRENT node identity — the record's
  // signature tag follows the signer, never the new key.
  const uint8_t signer_scheme = state_node_sig_scheme(parent_state);
  uint32_t signer_private_len = 0;
  uint32_t signer_public_len = 0;
  const uint8_t* signer_private =
      state_node_private_key(parent_state, &signer_private_len);
  const uint8_t* signer_public =
      state_node_public_key(parent_state, &signer_public_len);

  // A11-5: refuse to mint a new transition while the previous rotation's key
  // was never installed — an uninstalled rotation wedges every child's chain
  // (tip-gate + version-gap rejections are permanent in-band). The stashed
  // record's new_pk must equal the CURRENTLY-INSTALLED node key, i.e. the
  // caller paired the last rotate with state_set_node_key[_ex]. Both record
  // forms parse here (legacy 'PKT' stashes from pre-v20 states included).
  if (parent_state->lineage_last_key_transition != NULL) {
    uint8_t prior_sig_scheme = SCHEME_UNSPECIFIED;
    const uint8_t* prior_new_pk = NULL;
    uint32_t prior_public_len = 0;
    if (!_lineage_key_transition_new_pk_of(
            parent_state->lineage_last_key_transition,
            parent_state->lineage_last_key_transition_len,
            &prior_sig_scheme, &prior_new_pk, &prior_public_len) ||
        signer_public == NULL ||
        !_lineage_public_key_equal(prior_sig_scheme, prior_new_pk,
                                   prior_public_len,
                                   signer_scheme, signer_public,
                                   signer_public_len)) {
      return CRABS_ERR_INVALID_PARAM;
    }
  }

  // Validate first, mutate LAST: every refusal below leaves the lineage
  // version and the stashed transition untouched.
  if (!state_node_key_is_scheme(parent_state,
                                (signature_scheme_e)signer_scheme)) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (new_public_key_len !=
          crypto_dispatch_public_key_size(new_sig_scheme) ||
      new_private_key_len !=
          crypto_dispatch_secret_key_size(new_sig_scheme) ||
      !crypto_dispatch_validate_public_key(new_sig_scheme, new_public_key,
                                           new_public_key_len)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // The private half must match the advertised new public key — stashing a
  // transition toward a key the caller cannot wield would brick the next
  // rotation and every tombstone the new key should have signed.
  if (!_lineage_keypair_consistent(new_sig_scheme,
                                   new_private_key, new_private_key_len,
                                   new_public_key, new_public_key_len)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Forward-only: "rotating" to the CURRENT key is not a rotation (the chain
  // side would refuse it as a known key anyway; refuse before signing).
  if (_lineage_public_key_equal((uint8_t)new_sig_scheme,
                                new_public_key, new_public_key_len,
                                signer_scheme, signer_public,
                                signer_public_len)) {
    return CRABS_ERR_INVALID_PARAM;
  }

  // Version semantics: an unversioned machine key IS the spawn generation
  // (CRABS_LINEAGE_KEY_VERSION_START) — chain entry [0] on every child —
  // so the first rotation lands at START + 1.
  uint64_t current_key_version = parent_state->lineage_key_version != 0
      ? parent_state->lineage_key_version
      : (uint64_t)CRABS_LINEAGE_KEY_VERSION_START;
  if (current_key_version == UINT64_MAX) return CRABS_ERR_INVALID_PARAM;
  uint64_t new_key_version = current_key_version + 1;

  // The record names the PARENT machine in the lineage namespace. A spawned
  // parent carries its own lineage_self_id; a root machine falls back to its
  // v1 bootstrap_admin identity (the same string attestations carry).
  const char* parent_id = parent_state->lineage_self_id[0] != '\0'
      ? parent_state->lineage_self_id
      : parent_state->config.bootstrap_admin;

  // Record form selection (lineage.h): a fully-secp256k1 rotation keeps the
  // legacy 'PKT' wire byte-identical; every other scheme pairing mints the
  // scheme-tagged 'PKS' record.
  const bool legacy_form =
      new_sig_scheme == ECDSA_SECP256K1 &&
      signer_scheme == (uint8_t)ECDSA_SECP256K1;

  // The signed body is built first (legacy writer for 'PKT', tagged writer
  // for 'PKS'); the signature tag + bytes follow it in the record.
  uint8_t legacy_body[LINEAGE_KEY_TRANSITION_BODY_MAX];
  uint8_t* tagged_body = NULL;
  size_t body_len = 0;
  if (legacy_form) {
    body_len = _lineage_key_transition_write_body(
        new_key_version, new_public_key, signer_public,
        parent_id, now_ms, legacy_body, sizeof(legacy_body));
    if (body_len == 0) return CRABS_ERR_INVALID_PARAM;
  } else {
    tagged_body = get_clear_memory(LINEAGE_KEY_TRANSITION_BODY_MAX_V20);
    if (tagged_body == NULL) return CRABS_ERR_OOM;
    body_len = _lineage_key_transition_write_body_scheme_tagged(
        new_key_version,
        (uint8_t)new_sig_scheme, new_public_key, new_public_key_len,
        signer_scheme, signer_public, signer_public_len,
        parent_id, now_ms, tagged_body,
        LINEAGE_KEY_TRANSITION_BODY_MAX_V20);
    if (body_len == 0) {
      free(tagged_body);
      return CRABS_ERR_INVALID_PARAM;
    }
  }

  // Sign the body with the parent's CURRENT node identity (its own scheme —
  // the continuity proof of the record; the sig tag carries that scheme).
  uint8_t transition_sig[CRABS_MAX_SIG_SIZE];
  uint32_t transition_sig_len = 0;
  crabs_error_e sign_status = crypto_dispatch_sign(
      (signature_scheme_e)signer_scheme,
      signer_private, signer_private_len,
      legacy_form ? (const uint8_t*)legacy_body : tagged_body,
      body_len,
      transition_sig, sizeof(transition_sig), &transition_sig_len);
  if (sign_status == CRABS_SUCCESS &&
      transition_sig_len !=
          crypto_dispatch_signature_size((signature_scheme_e)signer_scheme)) {
    // Defensive post-condition: the trailer layout depends on the registry
    // size (legacy form books exactly CRABS_SIG_SIZE bytes for it).
    sign_status = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (sign_status != CRABS_SUCCESS) {
    OPENSSL_cleanse(transition_sig, sizeof(transition_sig));
    if (tagged_body != NULL) free(tagged_body);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const size_t record_len =
      legacy_form
          ? body_len + CRABS_SIG_SIZE
          : body_len + LINEAGE_KEY_TRANSITION_TAG_BYTES + transition_sig_len;
  uint8_t* record = get_clear_memory(record_len);
  if (record == NULL) {
    OPENSSL_cleanse(transition_sig, sizeof(transition_sig));
    free(tagged_body);
    return CRABS_ERR_OOM;
  }
  memcpy(record, legacy_form ? (const uint8_t*)legacy_body : tagged_body,
         body_len);
  if (legacy_form) {
    // Legacy 'PKT': the signature rides untagged at the CRABS_SIG_SIZE slot.
    memcpy(record + body_len, transition_sig, transition_sig_len);
  } else {
    size_t record_offset = body_len;
    _lineage_key_transition_tag_write(record, &record_offset,
                                      signer_scheme, transition_sig_len);
    memcpy(record + record_offset, transition_sig, transition_sig_len);
  }
  OPENSSL_cleanse(transition_sig, sizeof(transition_sig));
  free(tagged_body);

  // Stash a second copy for re-emission; the stash swap and the version bump
  // are the ONLY mutations, and both fallible steps above (allocation,
  // signing) preceded them.
  uint8_t* stashed = get_clear_memory(record_len);
  if (stashed == NULL) {
    free(record);
    return CRABS_ERR_OOM;
  }
  memcpy(stashed, record, record_len);
  // Audit M-8: RETAIN the retiring key's public half before it stops being
  // the node key — historical genesis attestations stamp manifest entries
  // with key_version_at_spawn and verify against THIS retained public key.
  // The private half is discarded with the rotation; a retained public key
  // verifies but cannot sign. Bounded like the child key chain; growth is
  // the last fallible step before the mutation tail, so an OOM here aborts
  // the whole rotation fail-closed instead of leaving a gap in the history.
  if (parent_state->lineage_retired_keys_count >= CRABS_MAX_LINEAGE_KEY_CHAIN) {
    free(record);
    free(stashed);
    return CRABS_ERR_INVALID_PARAM;
  }
  lineage_key_chain_entry_t* grown_retired = realloc(
      parent_state->lineage_retired_keys,
      (size_t)(parent_state->lineage_retired_keys_count + 1) *
          sizeof(lineage_key_chain_entry_t));
  if (grown_retired == NULL) {
    free(record);
    free(stashed);
    return CRABS_ERR_OOM;
  }
  parent_state->lineage_retired_keys = grown_retired;
  lineage_key_chain_entry_t* retired_entry =
      &parent_state->lineage_retired_keys[parent_state->lineage_retired_keys_count];
  retired_entry->key_version = current_key_version;
  retired_entry->sig_scheme = signer_scheme;
  retired_entry->public_key_len = signer_public_len;
  memcpy(retired_entry->public_key, signer_public, signer_public_len);
  parent_state->lineage_retired_keys_count++;
  if (parent_state->lineage_last_key_transition != NULL) {
    free(parent_state->lineage_last_key_transition);
  }
  parent_state->lineage_last_key_transition = stashed;
  parent_state->lineage_last_key_transition_len = (uint32_t)record_len;
  parent_state->lineage_key_version = new_key_version;
  *transition_out = record;
  *transition_len = record_len;
  return CRABS_SUCCESS;
}


crabs_error_e lineage_child_accept_key_transition(state_t* child_state,
                                                  const uint8_t* record,
                                                  size_t record_len) {
  if (child_state == NULL || record == NULL) return CRABS_ERR_INVALID_PARAM;
  // Size window: the smallest honest record carries an empty parent_id and a
  // zero created_at (LINEAGE_KEY_TRANSITION_BODY_MIN body) plus the signature;
  // the cap keeps a hostile payload from making the parser walk unbounded
  // bytes.
  if (record_len < LINEAGE_KEY_TRANSITION_BODY_MIN + CRABS_SIG_SIZE ||
      record_len > LINEAGE_KEY_TRANSITION_WIRE_MAX_ANY) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Lifecycle gates (cheapest first): an unbound machine has no chain to
  // advance, and a dissolved lineage accepts NO new parent key — severance
  // must not be quietly re-armed by a later rotation.
  if (!child_state->lineage_parent_bound) {
    return CRABS_ERR_UNAUTHORIZED;
  }
  if (child_state->lineage_parent_dissolved) {
    return CRABS_ERR_UNAUTHORIZED;
  }

  // Tag dispatch: 'PKT' is the legacy fixed-form record (33-byte secp256k1
  // pks, untagged 64-byte signature); 'PKS' is the snapshot-v20 scheme-tagged
  // form. The parsed fields converge below — both forms express exactly one
  // new pk, one old pk, one parent_id, and one signature.
  const bool legacy_record =
      record[0] == 'P' && record[1] == 'K' && record[2] == 'T';
  const bool tagged_record =
      record[0] == 'P' && record[1] == 'K' && record[2] == 'S';
  if (!legacy_record && !tagged_record) {
    return CRABS_ERR_INVALID_PARAM;
  }

  uint8_t new_sig_scheme = SCHEME_UNSPECIFIED;
  uint8_t old_sig_scheme = SCHEME_UNSPECIFIED;
  uint8_t record_sig_scheme = SCHEME_UNSPECIFIED;
  const uint8_t* new_public_key = NULL;
  const uint8_t* old_public_key = NULL;
  const uint8_t* signature = NULL;
  uint32_t new_public_key_len = 0;
  uint32_t old_public_key_len = 0;
  uint32_t record_sig_len = 0;
  uint64_t new_key_version = 0;
  size_t body_len = 0;

  if (legacy_record) {
    body_len = record_len - CRABS_SIG_SIZE;
    signature = record + body_len;
    record_sig_len = CRABS_SIG_SIZE;
    new_sig_scheme = old_sig_scheme = record_sig_scheme =
        (uint8_t)ECDSA_SECP256K1;
    size_t offset = 3;
    if (!_lineage_u64le_read(record, body_len, &offset, &new_key_version)) {
      return CRABS_ERR_INVALID_PARAM;
    }
    new_public_key = record + offset;
    new_public_key_len = 33;
    offset += 33;
    old_public_key = record + offset;
    old_public_key_len = 33;
    offset += 33;
    char legacy_parent_id[CRABS_MAX_USER_ID];
    uint64_t created_at = 0;
    // Full-consumption parse: trailing garbage could smuggle aliasing bytes
    // past the signature surface. The trailing created_at is informational
    // only (never fed into the accept gates — the version is the ordering
    // authority); it lands here so a future surface can read it without
    // re-canonicalizing.
    if (!_lineage_string16_read(record, body_len, &offset, legacy_parent_id,
                                sizeof(legacy_parent_id)) ||
        !_lineage_u64le_read(record, body_len, &offset, &created_at) ||
        offset != body_len) {
      return CRABS_ERR_INVALID_PARAM;
    }
    (void)created_at;
    // The record names the PARENT this machine is bound to — refuse records
    // minted by/for a different parent before spending verification work
    // (mirrors the tombstone child_id gate). One record serves every child of
    // the named parent, so this is an identity check, not a per-record target.
    if (strcmp(legacy_parent_id, child_state->lineage_parent_id) != 0) {
      return CRABS_ERR_INVALID_PARAM;
    }
  } else {
    // Tagged form: the signature tag rides at the tail as scheme(1) +
    // len(4le) + sig bytes — the sig LENGTH is not a back-offset field (the
    // sig bytes are last). The sig length is registry-determined by the
    // SIGNER's scheme, and the signer is the chain tip this record retires,
    // so the tail resolves against the tip's own scheme (deterministic; no
    // candidate scan, and the scheme-continuity gate holds structurally).
    const lineage_key_chain_entry_t* tail_tip_entry = NULL;
    if (child_state->lineage_key_chain_count == 0) {
      return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    }
    tail_tip_entry = &child_state->lineage_key_chain[
        child_state->lineage_key_chain_count - 1];
    const uint32_t tail_tip_sig_size = crypto_dispatch_signature_size(
        (signature_scheme_e)tail_tip_entry->sig_scheme);
    if (tail_tip_sig_size == 0 ||
        record_len <
            (size_t)tail_tip_sig_size + LINEAGE_KEY_TRANSITION_TAG_BYTES + 1) {
      return CRABS_ERR_INVALID_PARAM;
    }
    record_sig_scheme = record[record_len - tail_tip_sig_size -
                               LINEAGE_KEY_TRANSITION_TAG_BYTES];
    if (record_sig_scheme != tail_tip_entry->sig_scheme) {
      return CRABS_ERR_INVALID_PARAM;
    }
    record_sig_len = tail_tip_sig_size;
    signature = record + record_len - record_sig_len;
    body_len = record_len - LINEAGE_KEY_TRANSITION_TAG_BYTES - record_sig_len;
    size_t offset = 3;
    if (!_lineage_u64le_read(record, body_len, &offset, &new_key_version)) {
      return CRABS_ERR_INVALID_PARAM;
    }
    // scheme(1) + len(4le) + bytes, bounded by the body region and the
    // inline pk ceiling; the registry-exact size is enforced by the shared
    // validator after the parse.
    new_sig_scheme = record[offset];
    new_public_key_len = (uint32_t)record[offset + 1] |
                         ((uint32_t)record[offset + 2] << 8) |
                         ((uint32_t)record[offset + 3] << 16) |
                         ((uint32_t)record[offset + 4] << 24);
    offset += LINEAGE_KEY_TRANSITION_TAG_BYTES;
    if (new_public_key_len == 0 ||
        new_public_key_len > CRABS_MAX_PUBLIC_KEY ||
        offset + new_public_key_len > body_len) {
      return CRABS_ERR_INVALID_PARAM;
    }
    new_public_key = record + offset;
    offset += new_public_key_len;
    old_sig_scheme = record[offset];
    old_public_key_len = (uint32_t)record[offset + 1] |
                         ((uint32_t)record[offset + 2] << 8) |
                         ((uint32_t)record[offset + 3] << 16) |
                         ((uint32_t)record[offset + 4] << 24);
    offset += LINEAGE_KEY_TRANSITION_TAG_BYTES;
    if (old_public_key_len == 0 ||
        old_public_key_len > CRABS_MAX_PUBLIC_KEY ||
        offset + old_public_key_len > body_len) {
      return CRABS_ERR_INVALID_PARAM;
    }
    old_public_key = record + offset;
    offset += old_public_key_len;
    char tagged_parent_id[CRABS_MAX_USER_ID];
    uint64_t created_at = 0;
    if (!_lineage_string16_read(record, body_len, &offset, tagged_parent_id,
                                sizeof(tagged_parent_id)) ||
        !_lineage_u64le_read(record, body_len, &offset, &created_at) ||
        offset != body_len) {
      return CRABS_ERR_INVALID_PARAM;
    }
    (void)created_at;
    if (strcmp(tagged_parent_id, child_state->lineage_parent_id) != 0) {
      return CRABS_ERR_INVALID_PARAM;
    }
  }

  // Never install a key the identity validator refuses (off-curve secp, wrong
  // size for the scheme, unknown scheme) into the verification surface.
  if (!crypto_dispatch_validate_public_key((signature_scheme_e)new_sig_scheme,
                                           new_public_key,
                                           new_public_key_len)) {
    return CRABS_ERR_INVALID_PARAM;
  }

  // Forward-only, gapless version continuity: new == (max chain version) + 1.
  // A zero version can never satisfy it (also catches the UINT64_MAX wrap).
  uint64_t max_key_version = (uint64_t)CRABS_LINEAGE_KEY_VERSION_START - 1;
  for (uint32_t chain_index = 0;
       chain_index < child_state->lineage_key_chain_count; chain_index++) {
    if (child_state->lineage_key_chain[chain_index].key_version >
        max_key_version) {
      max_key_version =
          child_state->lineage_key_chain[chain_index].key_version;
    }
  }
  // Duplicated delivery before the generic forward-only refusal (A11-L5):
  // chain versions are append-only unique, so a record whose version AND
  // new_pk both match an accepted entry can only be a replay of THAT admitted
  // record. Answer ALREADY_PERFORMED (observable idempotence — mirrors the
  // dissolve/withdraw/tombstone re-delivery siblings) instead of letting the
  // version-continuity check below label it INVALID_PARAM. Distinct records
  // (a rollback or gap with a different key) keep the INVALID_PARAM refusal.
  for (uint32_t chain_index = 0;
       chain_index < child_state->lineage_key_chain_count; chain_index++) {
    if (child_state->lineage_key_chain[chain_index].key_version ==
            new_key_version &&
        _lineage_public_key_equal(
            child_state->lineage_key_chain[chain_index].sig_scheme,
            child_state->lineage_key_chain[chain_index].public_key,
            child_state->lineage_key_chain[chain_index].public_key_len,
            new_sig_scheme, new_public_key, new_public_key_len)) {
      return CRABS_ERR_ALREADY_PERFORMED;
    }
  }
  if (new_key_version == 0 || new_key_version != max_key_version + 1) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // The incoming key must be NEW — no chain key may appear twice (a replay
  // with a bumped version would otherwise alias an existing signer).
  for (uint32_t chain_index = 0;
       chain_index < child_state->lineage_key_chain_count; chain_index++) {
    if (_lineage_public_key_equal(
            child_state->lineage_key_chain[chain_index].sig_scheme,
            child_state->lineage_key_chain[chain_index].public_key,
            child_state->lineage_key_chain[chain_index].public_key_len,
            new_sig_scheme, new_public_key, new_public_key_len)) {
      return CRABS_ERR_INVALID_PARAM;
    }
  }
  // Bounded history: refuse overflow instead of truncating the spawn pin.
  if (child_state->lineage_key_chain_count >= CRABS_MAX_LINEAGE_KEY_CHAIN) {
    return CRABS_ERR_OOM;
  }

  // Continuity proof: the transition is authorized by the private half of
  // the chain TIP it retires. Tip-only admission is deliberate hardening:
  // every honest record (rotation signed with the current node key ==
  // chain tip; re-emission re-delivers that same record) names the tip, so
  // refusing retired-key records closes the "compromised retired key can
  // still advance the chain" hole with zero legitimate-traffic cost. Key
  // rotation retires the tip, and retired entries verify NOTHING afterwards
  // (A11-4 tip-only verification): their remaining purpose is the chain's
  // continuity history and the version-forward-only ordering.
  // Guard the tip index rather than assume it: a bound state SHOULD always
  // carry chain_count >= 1 (spawn stamps the pin; the deserializer
  // synthesizes one), but a hand-built state could reach here with no
  // chain — fail closed instead of underflowing.
  if (child_state->lineage_key_chain_count == 0) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const lineage_key_chain_entry_t* retired_entry =
      &child_state->lineage_key_chain[
          child_state->lineage_key_chain_count - 1];
  // The record's old_pk must BE the chain tip — scheme-tagged equality on
  // both forms (a legacy record's secp256k1 old_pk cannot equal a P-384 tip,
  // and a tagged record must declare the tip's scheme and bytes to pass).
  if (!_lineage_public_key_equal(retired_entry->sig_scheme,
                                 retired_entry->public_key,
                                 retired_entry->public_key_len,
                                 old_sig_scheme, old_public_key,
                                 old_public_key_len)) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  // The signer scheme must match the tip it retires — the record is signed
  // with the OLD key's private half, whose scheme is the tip's.
  if (record_sig_scheme != retired_entry->sig_scheme) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  bool transition_verified = false;
  if (legacy_record) {
    // Legacy 'PKT': the untagged fixed 64-byte ECDSA verification surface.
    transition_verified = crypto_verify_operation(retired_entry->public_key,
                                                  record, body_len,
                                                  signature);
  } else {
    transition_verified =
        crypto_dispatch_verify((signature_scheme_e)record_sig_scheme,
                               retired_entry->public_key,
                               retired_entry->public_key_len,
                               record, body_len, signature,
                               record_sig_len) == CRABS_SUCCESS;
  }
  if (!transition_verified) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }

  // Append with realloc semantics: on failure the old array is untouched and
  // still owned by the state (no rollback needed — this is the only mutation).
  lineage_key_chain_entry_t* grown = realloc(
      child_state->lineage_key_chain,
      (size_t)(child_state->lineage_key_chain_count + 1) *
          sizeof(lineage_key_chain_entry_t));
  if (grown == NULL) return CRABS_ERR_OOM;
  grown[child_state->lineage_key_chain_count].key_version = new_key_version;
  grown[child_state->lineage_key_chain_count].sig_scheme = new_sig_scheme;
  grown[child_state->lineage_key_chain_count].public_key_len =
      new_public_key_len;
  memcpy(grown[child_state->lineage_key_chain_count].public_key,
         new_public_key, new_public_key_len);
  child_state->lineage_key_chain = grown;
  child_state->lineage_key_chain_count += 1;
  return CRABS_SUCCESS;
}

