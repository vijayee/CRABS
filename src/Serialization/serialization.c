//
// Created by victor on 4/30/25.
//

#include "serialization.h"
#include "../Util/platform.h"
#include "../Util/allocator.h"
#include "../Crypto/crypto.h"
#include "../Crypto/crypto_dispatch.h"
#include "../OT/ot_ordered_set.h"
#include "../OT/ot_document.h"
#include "../OT/ot_tree.h"
#include "../OT/ot_transform.h"
#include "../Trigger/trigger.h"
#include "../Condition/condition.h"
#include "../Lineage/lineage.h"
#include "../Raft/raft_module.h"
#include "../StateMachine/state_machine.h"
#include <string.h>
#include <stdlib.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>

// Upper bounds on attacker-controlled counts read from the wire. Without
// these, a tiny crafted blob declaring log_count = 2^32 would force a
// multi-GB allocation (and the allocator aborts on OOM → DoS, audit M-2).
#define CRABS_DESER_MAX_ITEMS   100000
#define CRABS_DESER_MAX_POLICIES 10000
#define CRABS_DESER_MAX_LOG     1000000
// Audit A-3: bound the trigger array read from the wire the same way as the
// other attacker-controlled counts.
#define CRABS_DESER_MAX_TRIGGERS 100000
// Minimum wire size of one trigger: nine string16s (empty = 2 bytes each),
// the effect type byte, two bool8s, and five u64 timestamps. Used to bound
// the trigger count against the remaining buffer.
#define CRABS_DESER_MIN_TRIGGER_WIRE_BYTES 61
// R8-SER-2/3: bound the OT tree node count so the O(n²) duplicate-id and
// parent-lookup scans cannot be driven to a multi-minute CPU DoS by a crafted
// blob (CRABS_DESER_MAX_LOG allows 1M nodes → ~10¹² strcmp calls).
#define CRABS_DESER_MAX_TREE_NODES 10000
// A10-M7: bound ordered-set elements like the OT tree so the per-element
// duplicate-id scan cannot be driven to a multi-minute CPU DoS by a crafted
// blob, and bound the count by the bytes actually remaining.
#define CRABS_DESER_MAX_SET_ELEMENTS 10000
// Bound on a single scheduled operation's serialized payload read from the
// wire; blocks a tiny crafted blob from driving a huge allocation (audit M-2).
#define CRABS_DESER_MAX_SCHEDULE_OP_BYTES (1024u * 1024u)
// v10: bound the user-registry count read from the wire the same way as the
// other attacker-controlled counts.
#define CRABS_DESER_MAX_USERS 4096
// Minimum wire size of one user entry: user_id/status (2+1), three u64
// timestamps (24), attribute count (4), legacy public-key slot, default_key_id
// (2), key_count (4), temp count (4). The slot is 33 bytes fixed on v19 (= 74
// total) but on v20 its smallest form is the 5-byte absent marker — so a v20
// entry with an empty keyring weighs 46 bytes and that is the bound. User
// entries in a blob are bounded against the remaining buffer with this
// (attacker-controlled-count discipline, audit A-5 pattern).
#define CRABS_DESER_MIN_USER_WIRE_BYTES 46
// v10: a sealed MSK blob is bounded to the same ceiling the writer uses
// (16 KiB master-key buffer + seal overhead).
#define CRABS_DESER_MAX_SEALED_MSK_BYTES (16384u + CRABS_SEAL_OVERHEAD)
// v11: bound the lineage child-manifest count against the remaining buffer the
// same way as the other attacker-controlled counts.
#define CRABS_DESER_MAX_CHILDREN CRABS_MAX_CHILD_MACHINES
// Minimum wire size of one child-manifest entry: empty string16 id (2), mode
// (1), 32-byte genesis hash, 64-byte attestation signature, two u64s (16),
// status (1) = 116 bytes. v21: the genesis signature rides under its scheme
// tag (1 + 4 length bytes) — the tagged smallest form is secp256k1's 64-byte
// signature at 121 bytes, and the bound is version-selected by the reader.
#define CRABS_DESER_MIN_CHILD_ENTRY_WIRE_BYTES 116
#define CRABS_DESER_MIN_CHILD_ENTRY_WIRE_BYTES_V21 \
  (CRABS_DESER_MIN_CHILD_ENTRY_WIRE_BYTES + 1 + sizeof(uint32_t))
// v13: wire size of one lineage key-chain entry: u64 key version + a 33-byte
// compressed public key. v20: the key became scheme(1) + len(4le) + bytes —
// 33 bytes is still the smallest seeded scheme's pk, so the floor drops by
// the 5 tag bytes. Bounds the attacker-controlled chain count against
// the remaining buffer (same audit A-3/A-5 pattern as the sections above).
#define CRABS_DESER_LINEAGE_CHAIN_ENTRY_WIRE_BYTES (sizeof(uint64_t) + 33)
#define CRABS_DESER_LINEAGE_CHAIN_ENTRY_WIRE_BYTES_V20 \
  (sizeof(uint64_t) + 1 + sizeof(uint32_t) + 33)
// v19 fixed retired-key entry: u64 version + 33-byte key. v20 floors at
// u64 version + scheme(1) + len(4le) (the pk bytes ride on top).
#define CRABS_DESER_RETIRED_KEY_ENTRY_WIRE_BYTES (sizeof(uint64_t) + 33)
#define CRABS_DESER_RETIRED_KEY_ENTRY_WIRE_BYTES_V20 \
  (sizeof(uint64_t) + 1 + sizeof(uint32_t))
// v14: minimum wire size of one sovereign fork-evidence entry: an empty
// string16 writer (2) + a 32-byte evidence digest. Bounds the
// attacker-controlled fork count against the remaining buffer (same audit
// A-3/A-5 pattern as the sections above).
#define CRABS_DESER_FORK_ENTRY_WIRE_BYTES (2 + CRABS_HASH_SIZE)

// ============================================================
// Write buffer helper
// ============================================================
typedef struct {
  uint8_t* data;
  size_t   len;
  size_t   offset;
} write_buf_t;

static write_buf_t* _write_buf_create(size_t initial_cap) {
  write_buf_t* buf = get_clear_memory(sizeof(write_buf_t));
  buf->data = get_memory(initial_cap);
  buf->len = initial_cap;
  buf->offset = 0;
  return buf;
}

static void _write_buf_ensure(write_buf_t* buf, size_t additional) {
  if (buf->offset + additional <= buf->len) return;
  size_t new_len = buf->len * 2;
  while (new_len < buf->offset + additional) {
    new_len *= 2;
  }
  uint8_t* new_data = get_memory(new_len);
  memcpy(new_data, buf->data, buf->offset);
  free(buf->data);
  buf->data = new_data;
  buf->len = new_len;
}

static void _write_uint8(write_buf_t* buf, uint8_t val) {
  _write_buf_ensure(buf, 1);
  buf->data[buf->offset++] = val;
}

static void _write_uint16_le(write_buf_t* buf, uint16_t val) {
  _write_buf_ensure(buf, 2);
  buf->data[buf->offset++] = (uint8_t)(val & 0xFF);
  buf->data[buf->offset++] = (uint8_t)((val >> 8) & 0xFF);
}

static void _write_uint32_le(write_buf_t* buf, uint32_t val) {
  _write_buf_ensure(buf, 4);
  buf->data[buf->offset++] = (uint8_t)(val & 0xFF);
  buf->data[buf->offset++] = (uint8_t)((val >> 8) & 0xFF);
  buf->data[buf->offset++] = (uint8_t)((val >> 16) & 0xFF);
  buf->data[buf->offset++] = (uint8_t)((val >> 24) & 0xFF);
}

static void _write_uint64_le(write_buf_t* buf, uint64_t val) {
  _write_buf_ensure(buf, 8);
  for (int i = 0; i < 8; i++) {
    buf->data[buf->offset++] = (uint8_t)((val >> (i * 8)) & 0xFF);
  }
}

static void _write_int64_le(write_buf_t* buf, int64_t val) {
  _write_uint64_le(buf, (uint64_t)val);
}

static void _write_bytes(write_buf_t* buf, const uint8_t* data, size_t len) {
  if (data == NULL || len == 0) return;
  _write_buf_ensure(buf, len);
  memcpy(buf->data + buf->offset, data, len);
  buf->offset += len;
}

static void _write_string16(write_buf_t* buf, const char* str) {
  if (str == NULL) {
    _write_uint16_le(buf, 0);
    return;
  }
  uint16_t slen = (uint16_t)strlen(str);
  _write_uint16_le(buf, slen);
  _write_bytes(buf, (const uint8_t*)str, slen);
}

static void _write_bytes32(write_buf_t* buf, const uint8_t* data, uint32_t len) {
  _write_uint32_le(buf, len);
  if (data != NULL && len > 0) {
    _write_bytes(buf, data, len);
  }
}

static void _write_bool8(write_buf_t* buf, bool val) {
  _write_uint8(buf, val ? 1 : 0);
}

// ============================================================
// Scheme-tagged identity encoding (snapshot v20)
// ============================================================
// Every node-identity public key field writes scheme(1) + len(4le) + bytes.
// Before the first byte is emitted the key is validated against the registry
// (exact length + scheme-native N-3 check), so the writer can never emit a
// blob its own reader would refuse — the fail-loud discipline shared by the
// other sections. v19 and earlier carried fixed 33-byte secp256k1 slots and
// stay readable as the ECDSA_SECP256K1 identity.

// Writer: validate-and-emit. Returns false when the key is not a
// registry-exact, scheme-valid public key (the caller aborts the serialize).
static bool _write_scheme_tagged_public_key(write_buf_t* buf,
                                            uint8_t sig_scheme,
                                            const uint8_t* public_key,
                                            uint32_t public_key_len) {
  signature_scheme_e scheme = (signature_scheme_e)sig_scheme;
  if (!crypto_dispatch_validate_public_key(scheme, public_key, public_key_len)) {
    return false;
  }
  _write_uint8(buf, sig_scheme);
  _write_uint32_le(buf, public_key_len);
  _write_bytes(buf, public_key, public_key_len);
  return true;
}

// ============================================================
// Read buffer helper
// ============================================================
typedef struct {
  const uint8_t* data;
  size_t         len;
  size_t         offset;
} read_buf_t;

static bool _read_uint8(read_buf_t* buf, uint8_t* out) {
  if (buf->offset + 1 > buf->len) return false;
  *out = buf->data[buf->offset++];
  return true;
}

static bool _read_uint16_le(read_buf_t* buf, uint16_t* out) {
  if (buf->offset + 2 > buf->len) return false;
  *out = (uint16_t)(buf->data[buf->offset] |
                    (buf->data[buf->offset + 1] << 8));
  buf->offset += 2;
  return true;
}

static bool _read_uint32_le(read_buf_t* buf, uint32_t* out) {
  if (buf->offset + 4 > buf->len) return false;
  *out = (uint32_t)(buf->data[buf->offset] |
                     ((uint32_t)buf->data[buf->offset + 1] << 8) |
                     ((uint32_t)buf->data[buf->offset + 2] << 16) |
                     ((uint32_t)buf->data[buf->offset + 3] << 24));
  buf->offset += 4;
  return true;
}

static bool _read_uint64_le(read_buf_t* buf, uint64_t* out) {
  if (buf->offset + 8 > buf->len) return false;
  *out = 0;
  for (int i = 0; i < 8; i++) {
    *out |= ((uint64_t)buf->data[buf->offset + i]) << (i * 8);
  }
  buf->offset += 8;
  return true;
}

static bool _read_int64_le(read_buf_t* buf, int64_t* out) {
  return _read_uint64_le(buf, (uint64_t*)out);
}

static bool _read_bytes(read_buf_t* buf, uint8_t* out, size_t len) {
  if (buf->offset + len > buf->len) return false;
  memcpy(out, buf->data + buf->offset, len);
  buf->offset += len;
  return true;
}

static bool _read_string16(read_buf_t* buf, char* out, size_t max_len) {
  uint16_t slen;
  if (!_read_uint16_le(buf, &slen)) return false;
  if (slen > buf->len - buf->offset) return false;
  // R7-L-5: reject over-long strings instead of truncating. A truncated string
  // could alias a different legitimate value (e.g. "role:admi" matching a
  // truncated "role:admin").
  if (slen >= max_len) return false;
  if (slen > 0) {
    memcpy(out, buf->data + buf->offset, slen);
    buf->offset += slen;
  }
  out[slen] = '\0';
  return true;
}

static bool _read_bytes32(read_buf_t* buf, uint8_t** out, uint32_t* out_len) {
  uint32_t len;
  if (!_read_uint32_le(buf, &len)) return false;
  if (len > buf->len - buf->offset) return false;
  *out_len = len;
  if (len > 0) {
    *out = get_memory(len);
    memcpy(*out, buf->data + buf->offset, len);
    buf->offset += len;
  } else {
    *out = NULL;
  }
  return true;
}

// Reader: parse scheme(1) + len(4le) + bytes into a CRABS_MAX_PUBLIC_KEY
// inline slot. The length must be the registry-exact pk size for the scheme
// AND the bytes must pass the scheme-native validation — a blob may never
// install a key that state_set_node_key_ex would refuse.
static bool _read_scheme_tagged_public_key(
    read_buf_t* buf,
    uint8_t* sig_scheme_out,
    uint32_t* public_key_len_out,
    uint8_t* out_key /* capacity: CRABS_MAX_PUBLIC_KEY */) {
  uint8_t sig_scheme;
  uint32_t public_key_len;
  if (!_read_uint8(buf, &sig_scheme) || !_read_uint32_le(buf, &public_key_len)) {
    return false;
  }
  const signature_scheme_e scheme = (signature_scheme_e)sig_scheme;
  if (public_key_len > CRABS_MAX_PUBLIC_KEY ||
      public_key_len != crypto_dispatch_public_key_size(scheme)) {
    return false;
  }
  if (!_read_bytes(buf, out_key, public_key_len)) return false;
  if (!crypto_dispatch_validate_public_key(scheme, out_key, public_key_len)) {
    return false;
  }
  *sig_scheme_out = sig_scheme;
  *public_key_len_out = public_key_len;
  return true;
}

// Scheme-aware exact-byte equality for two encoded keys: equal scheme, equal
// length, equal bytes. Gating memcmp on the length keeps a short/long tail
// from truncation-aliasing a compare, and gating on the scheme keeps a
// cross-scheme byte coincidence from ever comparing equal.
static bool _scheme_tagged_public_key_equal(
    uint8_t sig_scheme_a, const uint8_t* public_key_a, uint32_t public_key_len_a,
    uint8_t sig_scheme_b, const uint8_t* public_key_b, uint32_t public_key_len_b) {
  if (sig_scheme_a != sig_scheme_b) return false;
  if (public_key_len_a != public_key_len_b) return false;
  return memcmp(public_key_a, public_key_b, public_key_len_a) == 0;
}

// ============================================================
// Serialized buffer helpers
// ============================================================
serialized_buffer_t* serialized_buffer_create(size_t len) {
  serialized_buffer_t* buf = get_clear_memory(sizeof(serialized_buffer_t));
  buf->data = get_clear_memory(len);
  buf->len = len;
  return buf;
}

void serialized_buffer_destroy(serialized_buffer_t* buf) {
  if (buf == NULL) return;
  if (buf->data != NULL) free(buf->data);
  free(buf);
}

// ============================================================
// OT Operation Serialization (v1.5 §9)
// ============================================================

// Wire size of one serialized op id: node_id[CRABS_MAX_USER_ID] + sequence_num
// (u64) + timestamp (u64). Used to bound attacker-controlled element counts
// against the remaining buffer (A10-M7).
#define CRABS_OT_OP_ID_WIRE_SIZE (CRABS_MAX_USER_ID + 2 * sizeof(uint64_t))

// Wire size an op occupies on the wire even when its payload and dependency
// list are EMPTY: fixed-width id + type + three u64 position fields + payload
// length + dep count + transform id (A10-M7 family — audit M-1b).
#define CRABS_OT_OP_MIN_WIRE_SIZE \
  (CRABS_OT_OP_ID_WIRE_SIZE + 4 * sizeof(uint32_t) + 3 * sizeof(uint64_t))

static void _serialize_ot_op_id(write_buf_t* buf, const crabs_ot_op_id_t* id) {
  _write_bytes(buf, (const uint8_t*)id->node_id, CRABS_MAX_USER_ID);
  _write_uint64_le(buf, id->sequence_num);
  _write_uint64_le(buf, id->timestamp);
}

static bool _deserialize_ot_op_id(read_buf_t* buf, crabs_ot_op_id_t* id) {
  if (!_read_bytes(buf, (uint8_t*)id->node_id, CRABS_MAX_USER_ID)) return false;
  id->node_id[CRABS_MAX_USER_ID - 1] = '\0';
  if (!_read_uint64_le(buf, &id->sequence_num)) return false;
  if (!_read_uint64_le(buf, &id->timestamp)) return false;
  return true;
}

static void _serialize_ot_op(write_buf_t* buf, const crabs_ot_operation_t* op) {
  _serialize_ot_op_id(buf, &op->id);
  _write_uint32_le(buf, (uint32_t)op->op_type);
  _write_uint64_le(buf, op->visible_pos);
  _write_uint64_le(buf, op->visible_pos_2);
  _write_uint64_le(buf, op->priority);
  _write_bytes32(buf, op->payload, op->payload_size);
  uint32_t dep_write_count = op->dep_count < CRABS_OT_MAX_DEPS ? op->dep_count : CRABS_OT_MAX_DEPS;
  _write_uint32_le(buf, dep_write_count);
  for (uint32_t i = 0; i < dep_write_count; i++) {
    _serialize_ot_op_id(buf, &op->deps[i]);
  }
  _write_uint32_le(buf, op->transform_fn_id);
}

static bool _deserialize_ot_op(read_buf_t* buf, crabs_ot_operation_t* op) {
  crabs_ot_operation_init(op);
  if (!_deserialize_ot_op_id(buf, &op->id)) return false;
  uint32_t op_type;
  if (!_read_uint32_le(buf, &op_type)) return false;
  op->op_type = (crabs_ot_op_type_e)op_type;
  if (!_read_uint64_le(buf, &op->visible_pos)) return false;
  if (!_read_uint64_le(buf, &op->visible_pos_2)) return false;
  if (!_read_uint64_le(buf, &op->priority)) return false;

  uint8_t* payload = NULL;
  uint32_t payload_size = 0;
  if (!_read_bytes32(buf, &payload, &payload_size)) return false;
  op->payload = payload;
  op->payload_size = payload_size;

  if (!_read_uint32_le(buf, &op->dep_count)) goto fail;
  // Audit M-E: reject (do not clamp) oversized dep_count. Clamping desynced
  // the parse — the writer emitted `dep_count` deps but we'd only consume
  // CRABS_OT_MAX_DEPS, leaving subsequent ops misaligned.
  if (op->dep_count > CRABS_OT_MAX_DEPS) goto fail;
  for (uint32_t i = 0; i < op->dep_count; i++) {
    if (!_deserialize_ot_op_id(buf, &op->deps[i])) goto fail;
  }
  if (!_read_uint32_le(buf, &op->transform_fn_id)) goto fail;
  return true;

fail:
  // R7-L-14: free the payload allocated above so a malformed op does not leak.
  if (op->payload != NULL) free(op->payload);
  op->payload = NULL;
  return false;
}

// ============================================================
// BST Position Map Serialization
// ============================================================

// BST serialization uses level-order traversal with explicit NULL markers
// Format: node_count(4) [value(8) deleted(1) has_left(1) has_right(1)]...

static void _serialize_bst_node(write_buf_t* buf, const crabs_bst_node_t* node) {
  if (node == NULL) return;
  _write_uint64_le(buf, node->value);
  _write_uint8(buf, node->deleted ? 1 : 0);
  _write_uint8(buf, (node->left != NULL) ? 1 : 0);
  _write_uint8(buf, (node->right != NULL) ? 1 : 0);
}

static uint32_t _count_bst_nodes(const crabs_bst_node_t* root) {
  if (root == NULL) return 0;
  return 1 + _count_bst_nodes(root->left) + _count_bst_nodes(root->right);
}

static void _serialize_bst_recursive(write_buf_t* buf, const crabs_bst_node_t* root) {
  if (root == NULL) return;
  _serialize_bst_node(buf, root);
  _serialize_bst_recursive(buf, root->left);
  _serialize_bst_recursive(buf, root->right);
}

// Maximum BST depth accepted during deserialization. A degenerate left-linked
// tree of depth ~100k+ would otherwise overflow the stack; reject deeper
// trees. 256 levels comfortably holds any balanced tree of >2^256 nodes.
#define CRABS_BST_MAX_DESERIALIZE_DEPTH 256

// pass-3 LOW: parsed_nodes (out-param, always non-NULL) accumulates the
// number of nodes actually parsed so callers can compare against the blob's
// declared count — a mismatch is a non-canonical blob and previously sailed
// through.
static crabs_bst_node_t* _deserialize_bst_recursive(read_buf_t* buf, uint32_t depth,
                                                    uint32_t* parsed_nodes) {
  if (depth > CRABS_BST_MAX_DESERIALIZE_DEPTH) return NULL;
  uint64_t value;
  if (!_read_uint64_le(buf, &value)) return NULL;
  uint8_t deleted;
  if (!_read_uint8(buf, &deleted)) return NULL;
  uint8_t has_left;
  if (!_read_uint8(buf, &has_left)) return NULL;
  uint8_t has_right;
  if (!_read_uint8(buf, &has_right)) return NULL;

  crabs_bst_node_t* node = crabs_bst_create(value);
  if (node == NULL) return NULL;
  node->deleted = (deleted != 0);
  (*parsed_nodes)++;

  if (has_left) {
    node->left = _deserialize_bst_recursive(buf, depth + 1, parsed_nodes);
    if (node->left == NULL) {
      crabs_bst_destroy(node);
      return NULL;
    }
  }
  if (has_right) {
    node->right = _deserialize_bst_recursive(buf, depth + 1, parsed_nodes);
    if (node->right == NULL) {
      crabs_bst_destroy(node);
      return NULL;
    }
  }

  // Recompute size and height from children
  uint32_t left_size = (node->left != NULL) ? crabs_bst_size(node->left) : 0;
  uint32_t right_size = (node->right != NULL) ? crabs_bst_size(node->right) : 0;
  node->size = 1 + left_size + right_size;
  uint32_t left_h = (node->left != NULL) ? node->left->height : 0;
  uint32_t right_h = (node->right != NULL) ? node->right->height : 0;
  node->height = 1 + (left_h > right_h ? left_h : right_h);

  return node;
}

// ============================================================
// OT Data Item Serialization
// ============================================================

static void _serialize_ot_type_state(write_buf_t* buf, const data_item_t* item) {
  switch (item->type) {
    case DATA_TYPE_OT_ORDERED_SET: {
      crabs_ot_ordered_set_t* set = (crabs_ot_ordered_set_t*)item->value;
      // Serialize elements as linked list
      uint32_t count = (set != NULL) ? set->count : 0;
      _write_uint32_le(buf, count);
      crabs_ordered_element_t* elem = (set != NULL) ? set->head : NULL;
      while (elem != NULL) {
        _serialize_ot_op_id(buf, &elem->id);
        _write_bytes32(buf, elem->value, elem->value_size);
        _write_uint8(buf, elem->deleted ? 1 : 0);
        _write_uint8(buf, elem->has_anchor ? 1 : 0);
        if (elem->has_anchor) _serialize_ot_op_id(buf, &elem->anchor_id);
        _serialize_ot_op_id(buf, &elem->placement_id);
        elem = elem->next;
      }
      break;
    }
    case DATA_TYPE_OT_DOCUMENT: {
      crabs_ot_document_t* doc = (crabs_ot_document_t*)item->value;
      // Serialize spans as linked list
      uint32_t span_count = (doc != NULL) ? doc->span_count : 0;
      _write_uint32_le(buf, span_count);
      crabs_span_t* span = (doc != NULL) ? doc->head : NULL;
      while (span != NULL) {
        _serialize_ot_op_id(buf, &span->id);
        _write_bytes32(buf, span->text, span->text_size);
        uint32_t style_write_count = span->style_count < CRABS_SPAN_MAX_STYLES ?
                                      span->style_count : CRABS_SPAN_MAX_STYLES;
        _write_uint32_le(buf, style_write_count);
        for (uint32_t s = 0; s < style_write_count; s++) {
          _write_string16(buf, span->styles[s].name);
          _write_string16(buf, span->styles[s].value);
        }
        _write_uint8(buf, span->deleted ? 1 : 0);
        span = span->next;
      }
      break;
    }
    case DATA_TYPE_OT_TREE: {
      crabs_ot_tree_t* tree = (crabs_ot_tree_t*)item->value;
      // Serialize tree nodes from pool
      uint32_t node_count = (tree != NULL) ? tree->node_count : 0;
      _write_uint32_le(buf, node_count);
      crabs_tree_node_t* node = (tree != NULL) ? tree->node_pool : NULL;
      while (node != NULL) {
        _write_string16(buf, node->id);
        _write_string16(buf, node->parent_id);
        _write_bytes32(buf, node->value, node->value_size);
        _write_uint8(buf, node->deleted ? 1 : 0);
        // Serialize the child position map
        uint32_t bst_count = _count_bst_nodes(node->child_position_map);
        _write_uint32_le(buf, bst_count);
        _serialize_bst_recursive(buf, node->child_position_map);
        node = node->pool_next;
      }
      // Root node id
      _write_string16(buf, (tree != NULL && tree->root != NULL) ? tree->root->id : "");
      break;
    }
    default:
      // No type-specific state for unimplemented OT types
      break;
  }
}

static bool _deserialize_ot_type_state(read_buf_t* buf, data_item_t* item,
                                       uint32_t version) {
  switch (item->type) {
    case DATA_TYPE_OT_ORDERED_SET: {
      crabs_ot_ordered_set_t* set = (crabs_ot_ordered_set_t*)item->value;
      if (set == NULL) return false;

      uint32_t count;
      if (!_read_uint32_le(buf, &count)) return false;
      if (count > CRABS_DESER_MAX_SET_ELEMENTS) return false;
      // A10-M7: each element carries at least one op id on the wire, so a
      // count above remaining/op-id-size cannot be satisfied by the blob —
      // reject before the per-element duplicate-id scan runs.
      if (count > (buf->len - buf->offset) / CRABS_OT_OP_ID_WIRE_SIZE) return false;

      crabs_ordered_element_t* tail = NULL;
      for (uint32_t i = 0; i < count; i++) {
        crabs_ot_op_id_t id;
        if (!_deserialize_ot_op_id(buf, &id)) return false;

        // Audit finding: reject duplicate element ids, matching the OT tree
        // path. Id-keyed lookups (crabs_ot_ordered_set_find and the merges)
        // become ambiguous when two elements share an id, and a crafted blob
        // could alias one element onto another.
        for (crabs_ordered_element_t* seen_element = set->head; seen_element != NULL;
             seen_element = seen_element->next) {
          if (crabs_ot_op_id_equal(&seen_element->id, &id)) return false;
        }

        uint8_t* value = NULL;
        uint32_t value_size = 0;
        if (!_read_bytes32(buf, &value, &value_size)) return false;

        uint8_t deleted;
        if (!_read_uint8(buf, &deleted)) { free(value); return false; }

        crabs_ordered_element_t* elem = crabs_ordered_element_create(&id, value, value_size);
        if (value != NULL) free(value);
        if (elem == NULL) return false;

        elem->deleted = (deleted != 0);

        if (version >= 8) {
          uint8_t has_anchor;
          if (!_read_uint8(buf, &has_anchor)) {
            crabs_ordered_element_destroy(elem);
            return false;
          }
          elem->has_anchor = has_anchor != 0;
          if (elem->has_anchor && !_deserialize_ot_op_id(buf, &elem->anchor_id)) {
            crabs_ordered_element_destroy(elem);
            return false;
          }
          if (!_deserialize_ot_op_id(buf, &elem->placement_id)) {
            crabs_ordered_element_destroy(elem);
            return false;
          }
        } else {
          elem->has_anchor = tail != NULL;
          if (tail != NULL) elem->anchor_id = tail->id;
          elem->placement_id = elem->id;
        }

        if (set->head == NULL) {
          set->head = elem;
          tail = elem;
        } else {
          tail->next = elem;
          elem->prev = tail;
          tail = elem;
        }
        set->count++;
        if (!elem->deleted) set->visible_count++;
      }
      set->tail = tail;
      break;
    }
    case DATA_TYPE_OT_DOCUMENT: {
      crabs_ot_document_t* doc = (crabs_ot_document_t*)item->value;
      if (doc == NULL) return false;

      uint32_t span_count;
      if (!_read_uint32_le(buf, &span_count)) return false;
      if (span_count > CRABS_DESER_MAX_LOG) return false;
      // pass-3 LOW: bound the count to the remaining buffer so a
      // multi-million-span declaration cannot be minted from a few bytes
      // (the same shape R8-SER-2/3 caps for tree nodes). Each span costs
      // >= 89 wire bytes: op id (64-byte node_id + u64 sequence + u64
      // timestamp = 80) + bytes32 text header (4, empty) + u32le
      // style_count (4, zero styles) + u8 deleted (1).
      // NOTE: span ids are deliberately NOT uniqueness-gated here. They are
      // never id-keyed queried (_find_span_at_char is the only lookup, and
      // it is positional), and crabs_ot_document_split_span plus compaction
      // legitimately share the originating op's id between the split halves
      // (ot_document.c, compact_op.c). The pass-3 dup-span-id scan was
      // reverted as a regression: it refused the project's own writer
      // output for any document containing a split span.
      if (span_count > (buf->len - buf->offset) / 89) return false;

      crabs_span_t* tail = NULL;
      crabs_span_t* span = NULL;
      for (uint32_t i = 0; i < span_count; i++) {
        crabs_ot_op_id_t id;
        if (!_deserialize_ot_op_id(buf, &id)) return false;

        uint8_t* text = NULL;
        uint32_t text_size = 0;
        if (!_read_bytes32(buf, &text, &text_size)) return false;

        span = crabs_span_create(&id, text, text_size);
        if (text != NULL) free(text);
        if (span == NULL) return false;

        uint32_t style_count;
        if (!_read_uint32_le(buf, &style_count)) goto span_fail;
        // Audit M-E: reject (do not clamp) oversized style_count. Clamping
        // desynced the parse.
        if (style_count > CRABS_SPAN_MAX_STYLES) goto span_fail;
        span->style_count = style_count;
        for (uint32_t s = 0; s < span->style_count; s++) {
          if (!_read_string16(buf, span->styles[s].name, CRABS_STYLE_NAME_MAX)) goto span_fail;
          if (!_read_string16(buf, span->styles[s].value, CRABS_STYLE_VALUE_MAX)) goto span_fail;
        }

        uint8_t deleted;
        if (!_read_uint8(buf, &deleted)) goto span_fail;
        span->deleted = (deleted != 0);

        if (doc->head == NULL) {
          doc->head = span;
          tail = span;
        } else {
          tail->next = span;
          span->prev = tail;
          tail = span;
        }
        doc->span_count++;
        if (!span->deleted) doc->visible_char_count += span->text_size;
      }
      doc->tail = tail;
      break;
      span_fail:  // Audit R7-L-6: the allocated span is unlinked — free it
                  // before the enclosing parse failure unwinds.
      crabs_span_destroy(span);
      return false;
    }
    case DATA_TYPE_OT_TREE: {
      crabs_ot_tree_t* tree = (crabs_ot_tree_t*)item->value;
      if (tree == NULL) return false;

      uint32_t node_count;
      if (!_read_uint32_le(buf, &node_count)) return false;
      if (node_count > CRABS_DESER_MAX_TREE_NODES) return false;

      crabs_tree_node_t* first_node = NULL;
      crabs_tree_node_t* prev_node = NULL;

      for (uint32_t i = 0; i < node_count; i++) {
        char id[CRABS_TREE_NODE_ID_MAX] = {0};
        char parent_id[CRABS_TREE_NODE_ID_MAX] = {0};
        if (!_read_string16(buf, id, CRABS_TREE_NODE_ID_MAX)) return false;
        if (!_read_string16(buf, parent_id, CRABS_TREE_NODE_ID_MAX)) return false;

        // Audit M-D: reject malformed trees. A self-parent (parent_id == id)
        // creates an immediate cycle, and a duplicate id would make the
        // later parent lookup ambiguous. Both can hang or overflow recursive
        // walkers downstream.
        if (parent_id[0] != '\0' && strcmp(parent_id, id) == 0) return false;
        for (crabs_tree_node_t* scan = first_node; scan != NULL; scan = scan->pool_next) {
          if (strcmp(scan->id, id) == 0) return false;
        }

        uint8_t* value = NULL;
        uint32_t value_size = 0;
        if (!_read_bytes32(buf, &value, &value_size)) return false;

        uint8_t deleted;
        if (!_read_uint8(buf, &deleted)) { free(value); return false; }

        crabs_tree_node_t* node = crabs_tree_node_create(id, parent_id[0] ? parent_id : NULL,
                                                           value, value_size);
        if (value != NULL) free(value);
        if (node == NULL) return false;
        node->deleted = (deleted != 0);

        // Deserialize child position map
        uint32_t bst_count;
        if (!_read_uint32_le(buf, &bst_count)) { crabs_tree_node_destroy(node); return false; }
        if (bst_count > 0) {
          // pass-3 LOW: the declared position-map entry count MUST equal the
          // number of BST nodes actually parsed — a mismatch is a
          // non-canonical blob smuggling extra (or phantom) entries.
          uint32_t parsed_nodes = 0;
          node->child_position_map =
              _deserialize_bst_recursive(buf, 0, &parsed_nodes);
          if (node->child_position_map == NULL || parsed_nodes != bst_count) {
            crabs_tree_node_destroy(node);
            return false;
          }
        }

        // Build pool linkage
        if (first_node == NULL) {
          first_node = node;
        }
        if (prev_node != NULL) {
          prev_node->pool_next = node;
        }
        prev_node = node;
        tree->node_count++;
        if (!node->deleted) tree->visible_count++;
        // Assign pool incrementally so early returns don't leak nodes
        tree->node_pool = first_node;
      }

      // Read root node id and link up tree structure
      char root_id[CRABS_TREE_NODE_ID_MAX] = {0};
      if (!_read_string16(buf, root_id, CRABS_TREE_NODE_ID_MAX)) return false;

      // Rebuild parent/child links
      if (root_id[0] != '\0') {
        // Find root and rebuild tree structure
        crabs_tree_node_t* node = tree->node_pool;
        while (node != NULL) {
          if (strcmp(node->id, root_id) == 0) {
            tree->root = node;
            // Root has no parent
            break;
          }
          node = node->pool_next;
        }

        // R8-SER-4: a non-empty root_id that matches no node leaves tree->root
        // NULL, which skips the cycle-detection walk below. Reject it so a
        // crafted blob with a parent cycle cannot pass deserialization.
        if (tree->root == NULL) return false;
      }

      // Link parent-child relationships. Audit finding: nodes with an
      // empty parent_id are legal additional roots (empty-parent insert,
      // reparent-to-root, merge cycle-break). Link them into the root
      // sibling chain exactly as crabs_ot_tree_insert_node and
      // ot_tree.c:_rebuild_links do, instead of leaving them unlinked and
      // failing the connectivity check below (which made the state
      // permanently unloadable). When the blob declared no root_id, the
      // first empty-parent node becomes the root.
      crabs_tree_node_t* node = tree->node_pool;
      while (node != NULL) {
        if (node->parent_id[0] == '\0') {
          if (tree->root == NULL) {
            tree->root = node;
          } else if (node != tree->root) {
            // Additional root: append to the root sibling chain.
            crabs_tree_node_t* last_root_sibling = tree->root;
            while (last_root_sibling->next_sibling != NULL) {
              last_root_sibling = last_root_sibling->next_sibling;
            }
            last_root_sibling->next_sibling = node;
            node->prev_sibling = last_root_sibling;
          }
        } else {
          // Find parent
          crabs_tree_node_t* parent = tree->node_pool;
          while (parent != NULL) {
            if (strcmp(parent->id, node->parent_id) == 0) {
              node->parent = parent;
              // Add to parent's children (as last child)
              if (parent->first_child == NULL) {
                parent->first_child = node;
              } else {
                crabs_tree_node_t* sibling = parent->first_child;
                while (sibling->next_sibling != NULL) {
                  sibling = sibling->next_sibling;
                }
                sibling->next_sibling = node;
                node->prev_sibling = sibling;
              }
              break;
            }
            parent = parent->pool_next;
          }
        }
        node = node->pool_next;
      }

      // Audit M-D: detect cycles and disconnected nodes from the parent links
      // (e.g. A→B and B→A from a crafted blob). Walk each declared-parent
      // node's parent chain bounded by node_count+1; it must reach A ROOT, else
      // the blob is cyclic or disconnected and downstream recursive walkers
      // would hang or overflow the stack. Empty-parent_id nodes were linked
      // as sibling roots above, so they have no parent chain to check.
      // With root-level positions honored (and on any multi-root tree), a
      // subtree legitimately roots at a SIBLING root — not just the chain
      // head tree->root — so the anchor is "parentless", not tree->root.
      if (tree->root != NULL) {
        crabs_tree_node_t* walk_node = tree->node_pool;
        while (walk_node != NULL) {
          if (walk_node->parent_id[0] != '\0') {
            uint32_t steps = 0;
            crabs_tree_node_t* ancestor = walk_node->parent;
            while (ancestor != NULL && ancestor->parent != NULL &&
                   steps <= node_count) {
              ancestor = ancestor->parent;
              steps++;
            }
            // Cyclic (the bound expired without a parentless anchor) or
            // disconnected (a declared parent_id that was never linked).
            if (ancestor == NULL || ancestor->parent != NULL) return false;
          }
          walk_node = walk_node->pool_next;
        }
      } else if (node_count > 0) {
        // No root and no empty-parent_id node: every node declares a parent.
        // This is reachable legitimately (a tree whose nodes are all deleted
        // merges back with cleared links and no root), so it must load — but
        // the reachability check above is skipped without a root. Bound-walk
        // each declared-parent chain here and require it to terminate, so a
        // crafted parent cycle (A→B, B→A) cannot pass deserialization.
        crabs_tree_node_t* forest_node = tree->node_pool;
        while (forest_node != NULL) {
          if (forest_node->parent_id[0] != '\0') {
            uint32_t steps = 0;
            crabs_tree_node_t* ancestor = forest_node->parent;
            while (ancestor != NULL && steps <= node_count) {
              ancestor = ancestor->parent;
              steps++;
            }
            if (ancestor != NULL) return false; // parent cycle
          }
          forest_node = forest_node->pool_next;
        }
      }
      break;
    }
    default:
      break;
  }
  return true;
}

// ============================================================
// CRDT value serialization (audit M-5): sets/flags previously lost their
// contents on round-trip (the serializer wrote a 0-length value). These
// helpers serialize or_set / two_p_set / one_shot_set / one_shot_flag into
// a length-prefixed blob that the deserializer reconstructs.
// ============================================================
#include "../CRDT/crdt_merge.h"
#include "../CRDT/one_shot.h"

static void _serialize_crdt_value(write_buf_t* buf, data_type_e type, const void* value) {
  if (value == NULL) { _write_bytes32(buf, NULL, 0); return; }
  write_buf_t* cb = _write_buf_create(64);
  switch (type) {
    case DATA_TYPE_SET: {
      const or_set_t* s = (const or_set_t*)value;
      _write_uint32_le(cb, s->element_count);
      for (uint32_t i = 0; i < s->element_count; i++) {
        _write_string16(cb, s->elements[i].element);
        _write_string16(cb, s->elements[i].tag);
      }
      _write_uint32_le(cb, s->tombstone_count);
      for (uint32_t i = 0; i < s->tombstone_count; i++) {
        _write_string16(cb, s->tombstones[i].element);
        _write_string16(cb, s->tombstones[i].tag);
      }
      break;
    }
    case DATA_TYPE_2P_SET: {
      const two_p_set_t* s = (const two_p_set_t*)value;
      _write_uint32_le(cb, s->add_count);
      for (uint32_t i = 0; i < s->add_count; i++) _write_string16(cb, s->add_set[i]);
      _write_uint32_le(cb, s->remove_count);
      for (uint32_t i = 0; i < s->remove_count; i++) _write_string16(cb, s->remove_set[i]);
      break;
    }
    case DATA_TYPE_ONE_SHOT_SET: {
      const one_shot_set_t* s = (const one_shot_set_t*)value;
      _write_uint32_le(cb, s->element_count);
      for (uint32_t i = 0; i < s->element_count; i++) _write_string16(cb, s->elements[i]);
      break;
    }
    case DATA_TYPE_ONE_SHOT_FLAG: {
      const one_shot_flag_t* f = (const one_shot_flag_t*)value;
      _write_bool8(cb, f->value);
      _write_string16(cb, f->set_by);
      _write_uint64_le(cb, f->set_at);
      break;
    }
    default:
      break;
  }
  _write_bytes32(buf, cb->data, (uint32_t)cb->offset);
  free(cb->data); free(cb);
}

static void* _deserialize_crdt_value(const uint8_t* data, uint32_t len, data_type_e type) {
  if (data == NULL || len == 0) return NULL;
  read_buf_t rb;
  rb.data = data; rb.len = len; rb.offset = 0;
  switch (type) {
    case DATA_TYPE_SET: {
      or_set_t* s = or_set_create();
      if (!s) return NULL;
      uint32_t ec;
      if (!_read_uint32_le(&rb, &ec)) { or_set_destroy(s); return NULL; }
      // Audit pass-3 M: cap (the ordered sets' rationale) AND a
      // remaining-bytes bound: each observed element pair costs >= 4 wire
      // bytes (two empty string16). Without these the parse loop is O(n^2)
      // pair-dedup strcmp + realloc-per-add churn before the buffer
      // exhaustion aborts it.
      if ((uint64_t)ec > CRABS_DESER_MAX_SET_ELEMENTS ||
          (uint64_t)ec * 4u > rb.len - rb.offset) { or_set_destroy(s); return NULL; }
      // Pre-reserve: or_set_add reallocs the whole array per add (the
      // pair-dedup scan stays — it is semantic). or_set_add's realloc to
      // element_count+1 (<= ec) against the pre-grown block is a same-or-
      // smaller realloc, so the growth churn collapses to no-op reallocs.
      if (ec > 0) {
        s->elements = (or_set_entry_t*)realloc(s->elements, sizeof(or_set_entry_t) * ec);
        if (!s->elements) { or_set_destroy(s); return NULL; }
      }
      for (uint32_t i = 0; i < ec; i++) {
        char elem[CRABS_MAX_USER_ID]; char tag[CRABS_MAX_USER_ID];
        if (!_read_string16(&rb, elem, sizeof(elem)) || !_read_string16(&rb, tag, sizeof(tag))) { or_set_destroy(s); return NULL; }
        or_set_add(s, elem, tag);
      }
      uint32_t tc;
      if (!_read_uint32_le(&rb, &tc)) { or_set_destroy(s); return NULL; }
      // Same cap + byte-bound for the tombstone count (4 wire bytes per
      // observed tombstone pair).
      if ((uint64_t)tc > CRABS_DESER_MAX_SET_ELEMENTS ||
          (uint64_t)tc * 4u > rb.len - rb.offset) { or_set_destroy(s); return NULL; }
      // Pre-reserve the tombstone array once instead of the per-iteration
      // realloc the reconstruction loop used to do.
      if (tc > 0) {
        s->tombstones = (or_set_entry_t*)realloc(s->tombstones, sizeof(or_set_entry_t) * tc);
        if (!s->tombstones) { or_set_destroy(s); return NULL; }
      }
      for (uint32_t tombstone_index = 0; tombstone_index < tc; tombstone_index++) {
        char elem[CRABS_MAX_USER_ID]; char tag[CRABS_MAX_USER_ID];
        if (!_read_string16(&rb, elem, sizeof(elem)) || !_read_string16(&rb, tag, sizeof(tag))) { or_set_destroy(s); return NULL; }
        // Reconstruct tombstone directly (or_set_remove would consume by element only)
        uint32_t tombstone_slot = s->tombstone_count;
        s->tombstones[tombstone_slot].element = platform_strdup(elem);
        s->tombstones[tombstone_slot].tag = platform_strdup(tag);
        s->tombstone_count = tombstone_slot + 1;
      }
      return s;
    }
    case DATA_TYPE_2P_SET: {
      two_p_set_t* s = two_p_set_create();
      if (!s) return NULL;
      uint32_t ac;
      if (!_read_uint32_le(&rb, &ac)) { two_p_set_destroy(s); return NULL; }
      // Audit pass-3 M: cap + remaining-bytes bound (each add-set element is
      // at least an empty string16 — 2 wire bytes) before the churning loop.
      if ((uint64_t)ac > CRABS_DESER_MAX_SET_ELEMENTS ||
          (uint64_t)ac * 2u > rb.len - rb.offset) { two_p_set_destroy(s); return NULL; }
      // Pre-reserve: two_p_set_add reallocs to add_count+1 (<= ac) per add.
      if (ac > 0) {
        s->add_set = (char**)realloc(s->add_set, sizeof(char*) * ac);
        if (!s->add_set) { two_p_set_destroy(s); return NULL; }
      }
      for (uint32_t i = 0; i < ac; i++) {
        char e[CRABS_MAX_USER_ID];
        if (!_read_string16(&rb, e, sizeof(e))) { two_p_set_destroy(s); return NULL; }
        two_p_set_add(s, e);
      }
      uint32_t rc2;
      if (!_read_uint32_le(&rb, &rc2)) { two_p_set_destroy(s); return NULL; }
      // same cap + wire bound as the add set (each entry >= 2 bytes)
      if ((uint64_t)rc2 > CRABS_DESER_MAX_SET_ELEMENTS ||
          (uint64_t)rc2 * 2u > rb.len - rb.offset) { two_p_set_destroy(s); return NULL; }
      if (rc2 > 0) {
        s->remove_set = (char**)realloc(s->remove_set, sizeof(char*) * rc2);
        if (!s->remove_set) { two_p_set_destroy(s); return NULL; }
      }
      for (uint32_t i = 0; i < rc2; i++) {
        char e[CRABS_MAX_USER_ID];
        if (!_read_string16(&rb, e, sizeof(e))) { two_p_set_destroy(s); return NULL; }
        two_p_set_remove(s, e);
      }
      return s;
    }
    case DATA_TYPE_ONE_SHOT_SET: {
      one_shot_set_t* s = one_shot_set_create();
      if (!s) return NULL;
      uint32_t ec;
      if (!_read_uint32_le(&rb, &ec)) { one_shot_set_destroy(s); return NULL; }
      // Audit pass-3 M: cap + remaining-bytes bound (2 wire bytes per
      // element). Past CRABS_ONE_SHOT_SET_MAX the adds are refused inside
      // one_shot_set_add, but the loop would still read/dedup-scan ec
      // entries without this gate.
      if ((uint64_t)ec > CRABS_DESER_MAX_SET_ELEMENTS ||
          (uint64_t)ec * 2u > rb.len - rb.offset) { one_shot_set_destroy(s); return NULL; }
      // Pre-reserve: one_shot_set_add reallocs to element_count+1 (<= ec).
      if (ec > 0) {
        s->elements = (char**)realloc(s->elements, sizeof(char*) * ec);
        if (!s->elements) { one_shot_set_destroy(s); return NULL; }
      }
      for (uint32_t i = 0; i < ec; i++) {
        char e[CRABS_MAX_USER_ID];
        if (!_read_string16(&rb, e, sizeof(e))) { one_shot_set_destroy(s); return NULL; }
        one_shot_set_add(s, e);
      }
      return s;
    }
    case DATA_TYPE_ONE_SHOT_FLAG: {
      one_shot_flag_t* f = one_shot_flag_create();
      if (!f) return NULL;
      uint8_t v; char setby[CRABS_MAX_USER_ID]; uint64_t at;
      if (!_read_uint8(&rb, &v) || !_read_string16(&rb, setby, sizeof(setby)) || !_read_uint64_le(&rb, &at)) {
        one_shot_flag_destroy(f); return NULL;
      }
      if (v) one_shot_flag_set(f, setby, at);
      return f;
    }
    default:
      return NULL;
  }
}

// ============================================================
// CRDT counter/register value serialization (chain-digest determinism,
// state-file durability). Counter/register items are struct-backed in
// production (g_counter_t / pn_counter_t / lww_register_t — created by
// crabs_wasm_add_counter et al., rebuilt by crdt_merge_value, stamped by
// compaction). Serializing the first 8 bytes of the struct writes the
// entries heap POINTER: the chain digest then hashes an address
// (cross-replica false forks; unstable across restart) and the state file
// deserializes it into a bare int64 whose re-cast to g_counter_t on the
// next increment dereferences stale memory. Serialize the LOGICAL content
// instead, canonically: entries sorted by node_id so insertion order on a
// replica does not move the digest.
// ============================================================

static int _g_counter_entry_cmp(const void* lhs, const void* rhs) {
  const g_counter_entry_t* entry_lhs = (const g_counter_entry_t*)lhs;
  const g_counter_entry_t* entry_rhs = (const g_counter_entry_t*)rhs;
  return strcmp(entry_lhs->node_id, entry_rhs->node_id);
}

static void _serialize_g_counter_entries(write_buf_t* buf,
                                         const g_counter_t* counter) {
  // Sort a copy — never reorder the live counter (its physical order is
  // insertion order; mutating it from a serializer breaks the caller's
  // invariants for free).
  uint32_t entry_count = counter != NULL ? counter->entry_count : 0;
  _write_uint32_le(buf, entry_count);
  if (entry_count == 0) return;
  g_counter_entry_t* sorted_entries =
      get_memory(entry_count * sizeof(g_counter_entry_t));
  memcpy(sorted_entries, counter->entries,
         entry_count * sizeof(g_counter_entry_t));
  qsort(sorted_entries, entry_count, sizeof(g_counter_entry_t),
        _g_counter_entry_cmp);
  for (uint32_t entry_index = 0; entry_index < entry_count; entry_index++) {
    _write_string16(buf, sorted_entries[entry_index].node_id);
    _write_int64_le(buf, sorted_entries[entry_index].count);
  }
  free(sorted_entries);
}

static bool _deserialize_g_counter_entries(read_buf_t* buf,
                                           g_counter_t* counter) {
  uint32_t entry_count = 0;
  if (!_read_uint32_le(buf, &entry_count)) return false;
  // Bound the attacker-controlled count against the remaining buffer before
  // looping: each entry is at least an empty string16 (2) + int64 (8).
  if ((uint64_t)entry_count * 10u > buf->len - buf->offset) return false;
  for (uint32_t entry_index = 0; entry_index < entry_count; entry_index++) {
    char node_id[CRABS_MAX_USER_ID];
    uint64_t raw_count = 0;
    if (!_read_string16(buf, node_id, sizeof(node_id))) return false;
    if (!_read_uint64_le(buf, &raw_count)) return false;
    int64_t count = (int64_t)raw_count;
    // g_counter_increment rejects negative deltas — the on-wire count of a
    // well-formed counter entry is non-negative, so a negative wire value
    // fails the load here rather than smuggling in a malformed map.
    if (g_counter_increment(counter, node_id, count) != CRABS_SUCCESS) {
      return false;
    }
  }
  return true;
}

// Logical content of a struct-backed counter/register value — the bytes the
// v15 value-slot envelope carries (node-sorted g_counter entries, PN pos+neg
// entry lists, register payload+timestamp+node). Shared by
// _serialize_struct_value (durable slot) and crabs_serialize_item_value_
// logical (lock snapshot) so both forms always stay byte-identical.
static void _serialize_struct_value_content(write_buf_t* content,
                                            const data_item_t* item) {
  switch (item->crdt_type) {
    case CRDT_G_COUNTER:
      _serialize_g_counter_entries(content, (const g_counter_t*)item->value);
      break;
    case CRDT_PN_COUNTER: {
      const pn_counter_t* counter = (const pn_counter_t*)item->value;
      _serialize_g_counter_entries(content, &counter->pos);
      _serialize_g_counter_entries(content, &counter->neg);
      break;
    }
    case CRDT_LWW_REG: {
      const lww_register_t* reg = (const lww_register_t*)item->value;
      _write_bytes32(content, reg->value, reg->value_size);
      _write_uint64_le(content, reg->timestamp);
      _write_string16(content, reg->node_id);
      break;
    }
    default:
      break;
  }
}

// True when data_item_restore_value_from_logical_bytes can reconstruct the
// value for this (type, crdt_type) pair — the three struct-backed shapes.
static bool _struct_value_has_logical_form(data_type_e type,
                                           crdt_type_e crdt_type) {
  return (type == DATA_TYPE_COUNTER && crdt_type == CRDT_G_COUNTER) ||
         (type == DATA_TYPE_PN_COUNTER && crdt_type == CRDT_PN_COUNTER) ||
         (type == DATA_TYPE_REGISTER && crdt_type == CRDT_LWW_REG);
}

// Value payload for a struct-backed counter/resource/register item, wrapped
// in the bytes32 envelope the value slot already uses. RESOURCE has no
// struct CRDT representation (dedup/state-machine treat it as raw int64),
// so it never arrives here.
static void _serialize_struct_value(write_buf_t* buf, const data_item_t* item) {
  if (item->value == NULL) { _write_bytes32(buf, NULL, 0); return; }
  write_buf_t* content = _write_buf_create(64);
  _serialize_struct_value_content(content, item);
  _write_bytes32(buf, content->data, (uint32_t)content->offset);
  free(content->data);
  free(content);
}

crabs_error_e crabs_serialize_item_value_logical(const data_item_t* item,
                                                 uint8_t** out_bytes,
                                                 size_t* out_len) {
  if (out_bytes == NULL || out_len == NULL) return CRABS_ERR_INVALID_PARAM;
  *out_bytes = NULL;
  *out_len = 0;
  if (item == NULL || item->value == NULL) return CRABS_ERR_INVALID_PARAM;
  if (item->value_repr != DATA_VALUE_REPR_CRDT_STRUCT) {
    return CRABS_ERR_TYPE_MISMATCH;
  }
  if (!_struct_value_has_logical_form(item->type, item->crdt_type)) {
    return CRABS_ERR_TYPE_MISMATCH;
  }
  write_buf_t* content = _write_buf_create(64);
  _serialize_struct_value_content(content, item);
  *out_bytes = content->data;
  *out_len = content->offset;
  free(content);
  return CRABS_SUCCESS;
}

crabs_error_e data_item_restore_value_from_logical_bytes(data_item_t* item,
                                                         const uint8_t* bytes,
                                                         size_t len) {
  if (item == NULL || bytes == NULL || len == 0) return CRABS_ERR_INVALID_PARAM;
  if (!_struct_value_has_logical_form(item->type, item->crdt_type)) {
    return CRABS_ERR_TYPE_MISMATCH;
  }
  read_buf_t value_reader;
  value_reader.data = bytes;
  value_reader.len = len;
  value_reader.offset = 0;
  void* restored = NULL;
  if (item->crdt_type == CRDT_G_COUNTER) {
    g_counter_t* counter = g_counter_create();
    if (!_deserialize_g_counter_entries(&value_reader, counter)) {
      g_counter_destroy(counter);
      return CRABS_ERR_INTERNAL;
    }
    restored = counter;
  } else if (item->crdt_type == CRDT_PN_COUNTER) {
    pn_counter_t* counter = pn_counter_create();
    if (!_deserialize_g_counter_entries(&value_reader, &counter->pos) ||
        !_deserialize_g_counter_entries(&value_reader, &counter->neg)) {
      pn_counter_destroy(counter);
      return CRABS_ERR_INTERNAL;
    }
    restored = counter;
  } else {  // CRDT_LWW_REG
    uint8_t* payload = NULL;
    uint32_t payload_len = 0;
    uint64_t timestamp = 0;
    char node_id[CRABS_MAX_USER_ID];
    bool parsed = _read_bytes32(&value_reader, &payload, &payload_len) &&
                  _read_uint64_le(&value_reader, &timestamp) &&
                  _read_string16(&value_reader, node_id, sizeof(node_id));
    if (parsed) {
      restored = lww_register_create(payload, payload_len, timestamp, node_id);
    }
    if (payload != NULL) free(payload);
    if (restored == NULL) return CRABS_ERR_INTERNAL;
  }
  item->value = restored;
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  return CRABS_SUCCESS;
}

// ============================================================
// Data item serialization (§13.2 + chain preimage, write-domains v1)
// ============================================================
// The sovereign hash-chain digest (state_item_digest_compute) is content-
// only — cross-replica COMPARABLE by content. Two fields must NOT move it:
//   (a) the v14 per-item domain tail (write_domain/writer/item_seq/
//       item_digest/fork set): folding item_digest into its own preimage is
//       self-referential, and folding item_seq in would couple the digest to
//       chain position rather than content. It is emitted by the per-item
//       call site that versions it (the state serializer's item loop), never
//       here.
//   (b) runtime protocol_state (lock taken/released, IDLE→LOCKED→MODIFIED
//       transitions): replica-local by definition. Including it lets a lock
//       taken on ONE replica change only that replica's digest, and at merge
//       "equal seq + different digest" convicts the writer and quarantines
//       them — a griefing vector where a runtime lock alone creates false
//       fork evidence. See the fix-note on
//       crabs_serialize_data_item_chain_preimage in serialization.h.
//
// The interior below emits name/type/crdt_type/value/invariants always, and
// gates BOTH replica-local metadata fields behind include_protocol_state:
// the protocol_state byte and last_compaction_time. True only for the
// durable-state form (_serialize_data_item / crabs_serialize_data_item);
// false for the sovereign chain preimage (_serialize_data_item_chain_
// preimage).
// v18 OT value-presence marker bytes — the definitions live in
// serialization.h next to the state-wire version they introduced.
static void _serialize_data_item_shape(write_buf_t* buf, const data_item_t* item,
                                       bool include_protocol_state) {
  // name_length + name
  _write_string16(buf, item->name);

  // type_id
  _write_uint8(buf, (uint8_t)item->type);

  // crdt_type_id
  _write_uint8(buf, (uint8_t)item->crdt_type);

  // protocol_state: durable-state integrity form ONLY (the state file's
  // checksum covers the byte). The sovereign chain preimage must exclude it —
  // runtime state is replica-local.
  if (include_protocol_state) {
    _write_uint8(buf, (uint8_t)item->protocol_state);
  }

  // value: struct-backed counters/registers serialize their LOGICAL content
  // (canonical node-sorted entries / register payload+timestamp+node — see
  // _serialize_struct_value); RESOURCE items and legacy raw-int64 values
  // keep the plain int64 form. For OT types, serialize the full OT data
  // item (op_log, position_map, etc.)
  if (item->value != NULL) {
    bool struct_backed =
      (item->type == DATA_TYPE_COUNTER && item->crdt_type == CRDT_G_COUNTER) ||
      (item->type == DATA_TYPE_PN_COUNTER && item->crdt_type == CRDT_PN_COUNTER) ||
      (item->type == DATA_TYPE_REGISTER && item->crdt_type == CRDT_LWW_REG);
    if (struct_backed) {
      _serialize_struct_value(buf, item);
    } else if (item->type == DATA_TYPE_COUNTER || item->type == DATA_TYPE_PN_COUNTER ||
        item->type == DATA_TYPE_RESOURCE) {
      // Legacy raw int64_t value (RESOURCE items carry no CRDT struct).
      uint8_t val_bytes[sizeof(int64_t)];
      int64_t val = *(int64_t*)item->value;
      for (int i = 0; i < 8; i++) {
        val_bytes[i] = (uint8_t)((val >> (i * 8)) & 0xFF);
      }
      _write_bytes32(buf, val_bytes, sizeof(int64_t));
    } else if (item->type == DATA_TYPE_REGISTER) {
      // Legacy raw int64_t register value (no LWW struct).
      uint8_t val_bytes[sizeof(int64_t)];
      int64_t val = *(int64_t*)item->value;
      for (int i = 0; i < 8; i++) {
        val_bytes[i] = (uint8_t)((val >> (i * 8)) & 0xFF);
      }
      _write_bytes32(buf, val_bytes, sizeof(int64_t));
    } else if (item->type >= DATA_TYPE_OT_ORDERED_SET && item->type <= DATA_TYPE_OT_ORDERED_MAP) {
      // v18: value-presence marker first, then the ot_data (op_log +
      // position_map + priority_counters) followed by type-specific state
      // (elements, spans, tree nodes). The value MUST be present for this
      // arm (a valueless OT item takes the marker-0 branch below).
      if (include_protocol_state) {
        _write_uint8(buf, CRABS_OT_VALUE_PRESENT);
      }
      if (item->ot_data != NULL) {
        serialized_buffer_t* ot_buf = crabs_serialize_ot_data(
          (crabs_ot_data_item_t*)item->ot_data);
        if (ot_buf != NULL) {
          _write_bytes32(buf, ot_buf->data, (uint32_t)ot_buf->len);
          serialized_buffer_destroy(ot_buf);
        } else {
          _write_bytes32(buf, NULL, 0);
        }
      } else {
        _write_bytes32(buf, NULL, 0);
      }

      // Type-specific state
      // NOTE: with a value present but ot_data unserializable/absent this
      // emits marker PRESENT + a zero-length value section + type-state —
      // the reader restores no OT struct and then FAILS on the type-state
      // read (set == NULL), refusing the blob. Same fail-closed shape as
      // the pre-marker reader for an in-memory item in that inconsistent
      // shape (value without an op log); no husk blob can desync.
      _serialize_ot_type_state(buf, item);
    } else if (item->type == DATA_TYPE_SET || item->type == DATA_TYPE_2P_SET ||
               item->type == DATA_TYPE_ONE_SHOT_SET || item->type == DATA_TYPE_ONE_SHOT_FLAG) {
      // CRDT sets/flags: serialize their full contents (audit M-5).
      _serialize_crdt_value(buf, item->type, item->value);
    } else {
      // Generic: just write 0 length for unsupported types
      _write_bytes32(buf, NULL, 0);
    }
  } else if (include_protocol_state &&
             item->type >= DATA_TYPE_OT_ORDERED_SET &&
             item->type <= DATA_TYPE_OT_ORDERED_MAP) {
    // v18 durable form: a valueless OT item writes the absence marker and
    // NOTHING else (no bytes32, no type-state section) — the section the
    // v17 reader unconditionally expected. The chain preimage keeps the
    // legacy zero-length value form so the digest stays form-stable.
    _write_uint8(buf, CRABS_OT_VALUE_ABSENT);
  } else {
    // Generic valueless item (any form) or the chain preimage of a valueless
    // OT item: the legacy zero-length value section.
    _write_bytes32(buf, NULL, 0);
  }

  // invariant_count
  _write_uint8(buf, (uint8_t)item->invariant_count);

  // invariants
  for (uint32_t i = 0; i < item->invariant_count; i++) {
    _write_uint8(buf, (uint8_t)item->invariants[i].type);
    _write_uint64_le(buf, (uint64_t)item->invariants[i].param);
    _write_string16(buf, item->invariants[i].error_message);
  }

  // last_compaction_time (v5: v1.5.2 §7): durable-state integrity form ONLY.
  // Like protocol_state it is replica-local runtime metadata (two compacted
  // replicas can stamp different times on identical content), so the
  // sovereign chain preimage excludes it — otherwise divergent compaction
  // timestamps alone would fabricate fork evidence at merge.
  if (include_protocol_state) {
    _write_uint64_le(buf, item->last_compaction_time);
  }
}

// Durable per-item shape (state-file integrity bytes + the public wrapper
// crabs_serialize_data_item). Includes the runtime protocol_state byte.
static void _serialize_data_item(write_buf_t* buf, const data_item_t* item) {
  _serialize_data_item_shape(buf, item, /*include_protocol_state=*/true);
}

// Chain-digest preimage: identical to the durable per-item shape MINUS the
// protocol_state byte and last_compaction_time. Runtime metadata is
// replica-local; folding it in would let a lock taken (or a compaction
// timestamp stamped) on one replica change only that replica's digest,
// which at cross-replica merge ("equal seq + different digest") reads as
// fork evidence and quarantines an honest writer.
static void _serialize_data_item_chain_preimage(write_buf_t* buf,
                                                const data_item_t* item) {
  _serialize_data_item_shape(buf, item, /*include_protocol_state=*/false);
}

static bool _deserialize_data_item(read_buf_t* buf, data_item_t* item, uint32_t version) {
  // name
  if (!_read_string16(buf, item->name, CRABS_MAX_USER_ID)) return false;

  // type_id
  uint8_t type_id;
  if (!_read_uint8(buf, &type_id)) return false;
  item->type = (data_type_e)type_id;

  // crdt_type_id
  uint8_t crdt_type_id;
  if (!_read_uint8(buf, &crdt_type_id)) return false;
  item->crdt_type = (crdt_type_e)crdt_type_id;

  // protocol_state
  uint8_t ps;
  if (!_read_uint8(buf, &ps)) return false;
  item->protocol_state = (protocol_state_e)ps;

  // value. v18 OT items open with a value-presence marker (see the writer's
  // CRABS_OT_VALUE_* comment): 0x01 = the value section AND the type-state
  // section follow; 0x00 = the item carries NO value at all (no bytes32, no
  // type-state — the section the v17 reader unconditionally expected while
  // the v17 writer omitted it, desyncing on any valueless OT item). The
  // marker reads as an enum whitelist: any other byte fails closed. Pre-18
  // blobs keep the unmarked v17 layout.
  bool ot_item = item->type >= DATA_TYPE_OT_ORDERED_SET &&
                 item->type <= DATA_TYPE_OT_ORDERED_MAP;
  bool ot_value_absent = false;
  if (ot_item && version >= 18) {
    uint8_t ot_value_marker = 0;
    if (!_read_uint8(buf, &ot_value_marker)) return false;
    if (ot_value_marker == CRABS_OT_VALUE_ABSENT) {
      ot_value_absent = true;
    } else if (ot_value_marker != CRABS_OT_VALUE_PRESENT) {
      return false;
    }
  }
  uint8_t* val_data = NULL;
  uint32_t val_len = 0;
  if (!ot_value_absent) {
    if (!_read_bytes32(buf, &val_data, &val_len)) return false;
  }

  if (val_data != NULL && val_len > 0) {
    bool struct_backed = version >= 15 &&
      ((item->type == DATA_TYPE_COUNTER && item->crdt_type == CRDT_G_COUNTER) ||
       (item->type == DATA_TYPE_PN_COUNTER && item->crdt_type == CRDT_PN_COUNTER) ||
       (item->type == DATA_TYPE_REGISTER && item->crdt_type == CRDT_LWW_REG));
    if (struct_backed) {
      // v15+: logical content written by _serialize_struct_value;
      // reconstruct the struct so dedup mutations / merges / further
      // increments operate on the same representation as the writer's live
      // item. The reconstruction helper is shared with the lock rollback
      // deep-restore (it tags value_repr = CRDT_STRUCT on success). (Older
      // versions wrote the first 8 bytes of the struct — a heap pointer;
      // those blobs fall through to the raw int64 arm below, matching
      // pre-fix load behavior.)
      crabs_error_e restore_rc =
        data_item_restore_value_from_logical_bytes(item, val_data, val_len);
      free(val_data);
      if (restore_rc != CRABS_SUCCESS) return false;
    } else if (item->type == DATA_TYPE_COUNTER || item->type == DATA_TYPE_PN_COUNTER ||
        item->type == DATA_TYPE_RESOURCE) {
      int64_t* val = get_memory(sizeof(int64_t));
      *val = 0;
      for (int i = 0; i < 8 && (size_t)i < val_len; i++) {
        *val |= ((int64_t)val_data[i]) << (i * 8);
      }
      item->value = val;
      // Raw int64 heap value (legacy load or non-struct counter/resource).
      item->value_repr = DATA_VALUE_REPR_RAW_INT64;
      free(val_data);
    } else if (item->type == DATA_TYPE_REGISTER) {
      int64_t* val = get_memory(sizeof(int64_t));
      *val = 0;
      for (int i = 0; i < 8 && (size_t)i < val_len; i++) {
        *val |= ((int64_t)val_data[i]) << (i * 8);
      }
      item->value = val;
      // Raw int64 heap value (legacy load or non-struct register).
      item->value_repr = DATA_VALUE_REPR_RAW_INT64;
      free(val_data);
    } else if (item->type >= DATA_TYPE_OT_ORDERED_SET && item->type <= DATA_TYPE_OT_ORDERED_MAP) {
      // OT type: deserialize ot_data
      crabs_ot_data_item_t* ot_data = crabs_deserialize_ot_data(val_data, val_len, item->type);
      free(val_data);
      if (ot_data == NULL) return false;
      item->ot_data = ot_data;

      // Create the type-specific value and link ot_data
      switch (item->type) {
        case DATA_TYPE_OT_ORDERED_SET: {
          crabs_ot_ordered_set_t* set = crabs_ot_ordered_set_create();
          if (set == NULL) return false;
          // Replace the set's ot_data with the deserialized one
          if (set->ot_data != NULL) crabs_ot_data_item_destroy(set->ot_data);
          set->ot_data = ot_data;
          item->value = set;
          item->ot_data = ot_data;
          break;
        }
        case DATA_TYPE_OT_DOCUMENT: {
          crabs_ot_document_t* doc = crabs_ot_document_create();
          if (doc == NULL) return false;
          if (doc->ot_data != NULL) crabs_ot_data_item_destroy(doc->ot_data);
          doc->ot_data = ot_data;
          item->value = doc;
          item->ot_data = ot_data;
          break;
        }
        case DATA_TYPE_OT_TREE: {
          crabs_ot_tree_t* tree = crabs_ot_tree_create();
          if (tree == NULL) return false;
          if (tree->ot_data != NULL) crabs_ot_data_item_destroy(tree->ot_data);
          tree->ot_data = ot_data;
          item->value = tree;
          item->ot_data = ot_data;
          break;
        }
        default:
          item->value = NULL;
          break;
      }
      // OT values are heap structs (crabs_ot_*_t); tag the repr for
      // symmetry even though data_item_destroy dispatches OT by type.
      if (item->value != NULL) {
        item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
      }
    } else if (item->type == DATA_TYPE_SET || item->type == DATA_TYPE_2P_SET ||
               item->type == DATA_TYPE_ONE_SHOT_SET || item->type == DATA_TYPE_ONE_SHOT_FLAG) {
      // CRDT sets/flags: reconstruct the struct (audit M-5).
      void* v = _deserialize_crdt_value(val_data, val_len, item->type);
      free(val_data);
      item->value = v;
      if (v != NULL) {
        item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
      }
    } else {
      // Store as raw bytes for unknown types
      item->value = get_memory(val_len);
      memcpy(item->value, val_data, val_len);
      free(val_data);
      // Raw heap blob — no struct ownership.
      item->value_repr = DATA_VALUE_REPR_RAW_INT64;
    }
  } else {
    item->value = NULL;
  }

  // For OT types, deserialize type-specific state (elements, spans, tree
  // nodes). A v18 marker-0 item carries no value and NO type-state section.
  if (ot_item && !ot_value_absent) {
    if (!_deserialize_ot_type_state(buf, item, version)) return false;
  }

  // invariant_count
  uint8_t inv_count;
  if (!_read_uint8(buf, &inv_count)) return false;
  item->invariant_count = inv_count;

  // invariants - allocate invariants array with enough extra space
  // to embed the error_message strings inline after the array, so that
  // free(item->invariants) also frees the string data
  if (inv_count > 0) {
    // First pass: compute total string space needed
    size_t str_space = 0;
    size_t saved_offset = buf->offset;
    // The uint16 lens live after the uint8 count section in the same block;
    // the u16 section starts at an EVEN offset so the uint16_t stores are
    // correctly aligned (UBSan: the previous odd-offset cast stored u16s
    // misaligned).
    size_t u8_section = (size_t)inv_count;
    size_t u16_start = (u8_section + 1) & ~(size_t)1;
    uint8_t* msg_lens = get_clear_memory(u16_start + inv_count * sizeof(uint16_t));
    uint16_t* msg_lens_arr = (uint16_t*)(msg_lens + u16_start);
    for (uint8_t i = 0; i < inv_count; i++) {
      uint8_t inv_type;
      if (!_read_uint8(buf, &inv_type)) { free(msg_lens); return false; }
      uint64_t param;
      if (!_read_uint64_le(buf, &param)) { free(msg_lens); return false; }
      uint16_t msg_len;
      if (!_read_uint16_le(buf, &msg_len)) { free(msg_lens); return false; }
      msg_lens_arr[i] = msg_len;
      // R7-12: only accumulate str_space for in-bounds messages, mirroring
      // the second pass. The prior code added msg_len+1 unconditionally, so a
      // crafted msg_len of 0xFFFF with a nearly-empty buffer forced a ~16.7 MB
      // allocation per item (get_clear_memory aborts on OOM → remote crash).
      if (msg_len > 0 && msg_len <= buf->len - buf->offset) {
        str_space += msg_len + 1; // +1 for null terminator
        buf->offset += msg_len;
      }
    }
    buf->offset = saved_offset;

    // Allocate invariants array + string space
    item->invariants = get_clear_memory(inv_count * sizeof(invariant_t) + str_space);
    char* str_pool = (char*)(item->invariants + inv_count);

    // Second pass: deserialize
    for (uint8_t i = 0; i < inv_count; i++) {
      uint8_t inv_type;
      if (!_read_uint8(buf, &inv_type)) { free(msg_lens); return false; }
      item->invariants[i].type = (invariant_type_e)inv_type;

      uint64_t param;
      if (!_read_uint64_le(buf, &param)) { free(msg_lens); return false; }
      item->invariants[i].param = (int64_t)param;

      uint16_t msg_len;
      if (!_read_uint16_le(buf, &msg_len)) { free(msg_lens); return false; }
      if (msg_len > 0 && msg_len <= buf->len - buf->offset) {
        memcpy(str_pool, buf->data + buf->offset, msg_len);
        str_pool[msg_len] = '\0';
        item->invariants[i].error_message = str_pool;
        str_pool += msg_len + 1;
        buf->offset += msg_len;
      } else {
        item->invariants[i].error_message = NULL;
      }
    }
    free(msg_lens);
  } else {
    item->invariants = NULL;
  }

  // Initialize lock_state
  memset(&item->lock_state, 0, sizeof(lock_state_t));
  item->next = NULL;

  // last_compaction_time (v5+: v1.5.2 §7)
  // Backward compat: older versions default to 0
  if (version >= 5) {
    uint64_t lct;
    if (!_read_uint64_le(buf, &lct)) return false;
    item->last_compaction_time = lct;
  } else {
    item->last_compaction_time = 0;
  }

  return true;
}

// Public single-item durable form (write-domains v1): delegates to
// _serialize_data_item so the state serializer's per-item integrity bytes
// hash exactly the shape written to the state file (protocol_state included
// — durable state IS the file's checksum subject). Deliberately covers the
// pre-domain (v13) item form only — see the NOTE on the declaration in
// serialization.h. Chain digests must instead go through
// crabs_serialize_data_item_chain_preimage below.
serialized_buffer_t* crabs_serialize_data_item(const data_item_t* item) {
  if (item == NULL) return NULL;
  write_buf_t* buf = _write_buf_create(256);
  _serialize_data_item(buf, item);
  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;
  free(buf->data);
  free(buf);
  return result;
}

// Public single-item reader for the __add_item__ op payload (audit M-11):
// parses exactly the bytes crabs_serialize_data_item emits, at the current
// serial version, with FULL consumption required and the wire-carried-item
// validation gate (canonical type/crdt pair, non-empty name, IDLE protocol
// state) applied before the item is handed out — see the header contract.
data_item_t* crabs_deserialize_data_item(const uint8_t* data, size_t len) {
  if (data == NULL || len == 0 || len > UINT32_MAX) return NULL;
  read_buf_t buf;
  buf.data = data;
  buf.len = len;
  buf.offset = 0;
  data_item_t* item = get_clear_memory(sizeof(data_item_t));
  if (!_deserialize_data_item(&buf, item, CRABS_SERIAL_VERSION)) {
    data_item_destroy(item);
    return NULL;
  }
  // Full consumption: the payload must be exactly one item — trailing bytes
  // would be an unvalidated smuggled tail.
  if (buf.offset != buf.len) {
    data_item_destroy(item);
    return NULL;
  }
  // The wire-carried-item gate (data_model.h): refuse a non-canonical
  // (type, crdt_type) pair (every repr/crdt-dispatched consumer would
  // miscast it), an empty name, or a carried runtime protocol_state other
  // than IDLE — a wire-minted item has never been through the lock pipeline
  // and must arrive in the same shape data_item_create_with_options mints.
  if (item->name[0] == '\0' ||
      !data_item_type_crdt_pair_canonical(item->type, item->crdt_type) ||
      item->protocol_state != PROTOCOL_IDLE) {
    data_item_destroy(item);
    return NULL;
  }
  return item;
}

// Public single-item chain-preimage form (write-domains v1): delegates to
// _serialize_data_item_chain_preimage so the sovereign hash chain digests
// exactly the content-only per-item shape — protocol_state excluded. See
// the notes above _serialize_data_item_shape and the chain-preimage
// declaration in serialization.h.
serialized_buffer_t* crabs_serialize_data_item_chain_preimage(
    const data_item_t* item) {
  if (item == NULL) return NULL;
  write_buf_t* buf = _write_buf_create(256);
  _serialize_data_item_chain_preimage(buf, item);
  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;
  free(buf->data);
  free(buf);
  return result;
}

// v14 (write-domains v1): the per-item write-domain tail. Emitted by the
// state serializer's item loop AFTER _serialize_data_item's pre-domain
// bytes — never inside either per-item shape, because neither the durable
// form (crabs_serialize_data_item) nor the chain preimage
// (crabs_serialize_data_item_chain_preimage) carries it; folding
// item_seq/item_digest into the digest's own preimage is self-referential.
//
// Layout: u8 write_domain, then a domain-specific arm:
//   FREE_MERGE:    nothing more — a default item's tail is one 0x00 byte.
//   SOVEREIGN:     string16 writer + u64le item_seq + 32B item_digest +
//                  u8 fork_count + per entry string16 fork_writer + 32B
//                  evidence digest. The fork (quarantine) block lives inside
//                  the SOVEREIGN arm — quarantine is a sovereign-item
//                  property — and its count byte is ALWAYS present (the
//                  entry bytes exist only when fork_count > 0), so the
//                  reader never needs a separate presence signal.
//   GROUP_ORDERED: u8 ordering_module.
//
// Fail-loud validation (the writer never emits a blob its own reader
// rejects — same discipline as the v13 lineage key chain): an unknown
// domain, a SOVEREIGN item with an empty writer, an item_seq/item_digest
// pair violating "seq == 0 exactly when the digest is all-zero", an
// over-cap or empty-writer fork set, fork evidence (or any sovereign chain
// field) on a non-sovereign item — each would either be rejected by the
// reader or silently lost on reload — all return false and abort the whole
// serialize.
static bool _serialize_data_item_domain_tail(write_buf_t* buf,
                                             const data_item_t* item) {
  static const uint8_t zero_digest[CRABS_HASH_SIZE] = {0};
  bool digest_is_zero =
      (memcmp(item->item_digest, zero_digest, CRABS_HASH_SIZE) == 0);
  if (item->write_domain != CRABS_DOMAIN_FREE_MERGE &&
      item->write_domain != CRABS_DOMAIN_SOVEREIGN &&
      item->write_domain != CRABS_DOMAIN_GROUP_ORDERED) return false;
  if (item->write_domain == CRABS_DOMAIN_SOVEREIGN) {
    // No unterminated field may reach _write_string16's strlen: the reader
    // caps strings at CRABS_MAX_USER_ID - 1 and always NUL-terminates, so a
    // non-terminated in-memory string can't round-trip.
    if (memchr(item->writer, '\0', CRABS_MAX_USER_ID) == NULL) return false;
    if (item->writer[0] == '\0') return false;
    if ((item->item_seq == 0) != digest_is_zero) return false;
    if (item->fork_count > CRABS_MAX_FORK_WRITERS) return false;
    for (uint32_t fork_index = 0; fork_index < item->fork_count; fork_index++) {
      if (memchr(item->fork_writers[fork_index], '\0',
                 CRABS_MAX_USER_ID) == NULL ||
          item->fork_writers[fork_index][0] == '\0') {
        return false;
      }
    }
  } else {
    // writer/item_seq/item_digest and the fork set are SOVEREIGN-only: no
    // wire arm writes them for other domains, so carrying them silently
    // would lose data on reload. Refuse and abort the serialize.
    if (item->writer[0] != '\0' || item->item_seq != 0 || !digest_is_zero ||
        item->fork_count > 0) {
      return false;
    }
  }

  _write_uint8(buf, (uint8_t)item->write_domain);
  if (item->write_domain == CRABS_DOMAIN_SOVEREIGN) {
    _write_string16(buf, item->writer);
    _write_uint64_le(buf, item->item_seq);
    _write_bytes(buf, item->item_digest, CRABS_HASH_SIZE);
    _write_uint8(buf, (uint8_t)item->fork_count);
    for (uint32_t fork_index = 0; fork_index < item->fork_count; fork_index++) {
      _write_string16(buf, item->fork_writers[fork_index]);
      _write_bytes(buf, item->fork_evidence_digests[fork_index],
                   CRABS_HASH_SIZE);
    }
  } else if (item->write_domain == CRABS_DOMAIN_GROUP_ORDERED) {
    _write_uint8(buf, item->ordering_module);
  }
  return true;
}

// v14 reader arm, mirroring _serialize_data_item_domain_tail exactly. Every
// validation fires BEFORE committing to the value (fail-closed, A10-L2
// pattern): an unknown-domain byte, an empty SOVEREIGN writer, a violated
// seq/digest consistency rule, an over-cap fork count, or a fork count the
// remaining bytes cannot satisfy all refuse the load. An item deserialized
// from a pre-v14 blob never passes through here and keeps the zeroed
// (FREE_MERGE) defaults from get_clear_memory.
static bool _deserialize_data_item_domain_tail(read_buf_t* buf,
                                               data_item_t* item) {
  uint8_t domain_byte;
  if (!_read_uint8(buf, &domain_byte)) return false;
  if (domain_byte > (uint8_t)CRABS_DOMAIN_GROUP_ORDERED) return false;
  item->write_domain = (crabs_write_domain_e)domain_byte;

  if (item->write_domain == CRABS_DOMAIN_SOVEREIGN) {
    if (!_read_string16(buf, item->writer, CRABS_MAX_USER_ID)) return false;
    if (item->writer[0] == '\0') return false;
    if (!_read_uint64_le(buf, &item->item_seq)) return false;
    if (!_read_bytes(buf, item->item_digest, CRABS_HASH_SIZE)) return false;
    static const uint8_t zero_digest[CRABS_HASH_SIZE] = {0};
    bool digest_is_zero =
        (memcmp(item->item_digest, zero_digest, CRABS_HASH_SIZE) == 0);
    // A hand-created sovereign item (never written) has seq 0 with a zero
    // digest; the chain advances both together. One moving without the
    // other is corruption.
    if ((item->item_seq == 0) != digest_is_zero) return false;
    uint8_t fork_count;
    if (!_read_uint8(buf, &fork_count)) return false;
    if (fork_count > CRABS_MAX_FORK_WRITERS) return false;
    if (fork_count >
        (buf->len - buf->offset) / CRABS_DESER_FORK_ENTRY_WIRE_BYTES) {
      return false;
    }
    item->fork_count = fork_count;
    for (uint32_t fork_index = 0; fork_index < fork_count; fork_index++) {
      if (!_read_string16(buf, item->fork_writers[fork_index],
                          CRABS_MAX_USER_ID)) return false;
      if (item->fork_writers[fork_index][0] == '\0') return false;
      if (!_read_bytes(buf, item->fork_evidence_digests[fork_index],
                       CRABS_HASH_SIZE)) return false;
    }
  } else if (item->write_domain == CRABS_DOMAIN_GROUP_ORDERED) {
    if (!_read_uint8(buf, &item->ordering_module)) return false;
  }
  return true;
}

// ============================================================
// Policy serialization
// ============================================================
static void _serialize_policy(write_buf_t* buf, const policy_t* policy) {
  _write_string16(buf, policy->operation);
  _write_string16(buf, policy->expression);

  // v1.3: scheme constraints (clamp to MAX_ALLOWED_SCHEMES)
  uint32_t scheme_count = policy->allowed_scheme_count < CRABS_MAX_ALLOWED_SCHEMES ?
                          policy->allowed_scheme_count : CRABS_MAX_ALLOWED_SCHEMES;
  _write_uint32_le(buf, scheme_count);
  for (uint32_t i = 0; i < scheme_count; i++) {
    _write_uint8(buf, (uint8_t)policy->allowed_schemes[i]);
  }
  _write_uint64_le(buf, policy->min_key_version);
}

static bool _deserialize_policy(read_buf_t* buf, policy_t* policy, uint32_t serial_version) {
  if (!_read_string16(buf, policy->operation, CRABS_MAX_OP_NAME)) return false;
  if (!_read_string16(buf, policy->expression, CRABS_MAX_POLICY_EXPR)) return false;

  if (serial_version >= 2) {
    // v1.3: scheme constraints
    uint32_t scheme_count;
    if (!_read_uint32_le(buf, &scheme_count)) return false;
    // Audit M-E: reject (do not clamp) oversized scheme_count. Clamping
    // desynced the parse.
    if (scheme_count > CRABS_MAX_ALLOWED_SCHEMES) return false;
    policy->allowed_scheme_count = scheme_count;
    for (uint32_t i = 0; i < policy->allowed_scheme_count; i++) {
      uint8_t scheme;
      if (!_read_uint8(buf, &scheme)) return false;
      policy->allowed_schemes[i] = (signature_scheme_e)scheme;
    }
    if (!_read_uint64_le(buf, &policy->min_key_version)) return false;
  }
  // v1: allowed_schemes and min_key_version remain zero-initialized (defaults)

  return true;
}

// ============================================================
// Config serialization
// ============================================================
static void _serialize_config(write_buf_t* buf, const machine_config_t* config) {
  _write_uint64_le(buf, config->max_lock_duration_ms);
  _write_uint32_le(buf, config->max_lock_extensions);
  _write_bool8(buf, config->allow_force_unlock);
  _write_string16(buf, config->bootstrap_admin);

  // v1.3: sig_config
  _write_uint8(buf, (uint8_t)config->sig_config.default_scheme);
  _write_uint32_le(buf, config->sig_config.max_keys_per_user);
  _write_bool8(buf, config->sig_config.key_rotation_enabled);
  _write_uint32_le(buf, config->sig_config.co_sign_threshold);
  _write_bool8(buf, config->sig_config.key_expiry_enabled);
  _write_uint64_le(buf, config->sig_config.default_key_ttl_ms);
  _write_uint64_le(buf, config->sig_config.max_key_age_ms);

  // v1.3: vault_config
  _write_uint8(buf, (uint8_t)config->vault_config.provider);
  _write_string16(buf, config->vault_config.address);
  _write_string16(buf, config->vault_config.auth_token);
  _write_bool8(buf, config->vault_config.signing_delegated);
  _write_bool8(buf, config->vault_config.rotation_delegated);
}

static bool _deserialize_config(read_buf_t* buf, machine_config_t* config, uint32_t serial_version) {
  if (!_read_uint64_le(buf, &config->max_lock_duration_ms)) return false;
  uint32_t max_ext;
  if (!_read_uint32_le(buf, &max_ext)) return false;
  config->max_lock_extensions = max_ext;
  uint8_t allow;
  if (!_read_uint8(buf, &allow)) return false;
  config->allow_force_unlock = (allow != 0);
  if (!_read_string16(buf, config->bootstrap_admin, CRABS_MAX_USER_ID)) return false;

  // v2 fields: sig_config and vault_config
  if (serial_version >= 2) {
    // sig_config
    uint8_t scheme;
    if (!_read_uint8(buf, &scheme)) return false;
    config->sig_config.default_scheme = (signature_scheme_e)scheme;
    uint32_t max_keys;
    if (!_read_uint32_le(buf, &max_keys)) return false;
    config->sig_config.max_keys_per_user = max_keys;
    uint8_t rot_enabled;
    if (!_read_uint8(buf, &rot_enabled)) return false;
    config->sig_config.key_rotation_enabled = (rot_enabled != 0);
    uint32_t co_sign;
    if (!_read_uint32_le(buf, &co_sign)) return false;
    config->sig_config.co_sign_threshold = co_sign;
    uint8_t expiry_en;
    if (!_read_uint8(buf, &expiry_en)) return false;
    config->sig_config.key_expiry_enabled = (expiry_en != 0);
    if (!_read_uint64_le(buf, &config->sig_config.default_key_ttl_ms)) return false;
    if (!_read_uint64_le(buf, &config->sig_config.max_key_age_ms)) return false;

    // vault_config
    uint8_t provider;
    if (!_read_uint8(buf, &provider)) return false;
    config->vault_config.provider = (vault_provider_e)provider;
    if (!_read_string16(buf, config->vault_config.address, CRABS_VAULT_ADDRESS_MAX)) return false;
    if (!_read_string16(buf, config->vault_config.auth_token, CRABS_VAULT_TOKEN_MAX)) return false;
    uint8_t sig_del;
    if (!_read_uint8(buf, &sig_del)) return false;
    config->vault_config.signing_delegated = (sig_del != 0);
    uint8_t rot_del;
    if (!_read_uint8(buf, &rot_del)) return false;
    config->vault_config.rotation_delegated = (rot_del != 0);
  }
  // v1: sig_config and vault_config remain zero-initialized (defaults)

  return true;
}

// ============================================================
// Log entry serialization
// ============================================================
static void _serialize_log_entry(write_buf_t* buf, const log_entry_t* entry) {
  _write_uint64_le(buf, entry->version);
  _write_bytes(buf, entry->uuid, CRABS_UUID_SIZE);
  _write_string16(buf, entry->type);
  _write_string16(buf, entry->signer_id);
  _write_uint64_le(buf, entry->lamport_time);
  _write_string16(buf, entry->node_id);
  _write_bytes(buf, entry->state_hash, CRABS_HASH_SIZE);
  // v1.6 Amd6: ordering fields
  _write_uint8(buf, (uint8_t)entry->ordering_system);
  if (entry->ordering_system == CRABS_ORDERING_HLC) {
    _write_uint64_le(buf, entry->hlc.physical_seconds);
    _write_uint64_le(buf, entry->hlc.physical_nanos);
    _write_uint64_le(buf, entry->hlc.logical_counter);
    _write_string16(buf, entry->hlc.node_id);
  }
}

static bool _deserialize_log_entry(read_buf_t* buf, log_entry_t* entry) {
  if (!_read_uint64_le(buf, &entry->version)) return false;
  if (!_read_bytes(buf, entry->uuid, CRABS_UUID_SIZE)) return false;
  if (!_read_string16(buf, entry->type, CRABS_MAX_OP_NAME)) return false;
  if (!_read_string16(buf, entry->signer_id, CRABS_MAX_USER_ID)) return false;
  if (!_read_uint64_le(buf, &entry->lamport_time)) return false;
  if (!_read_string16(buf, entry->node_id, CRABS_MAX_USER_ID)) return false;
  if (!_read_bytes(buf, entry->state_hash, CRABS_HASH_SIZE)) return false;
  // v1.6 Amd6: ordering fields (backward compatible — defaults to LAMPORT if absent)
  entry->ordering_system = CRABS_ORDERING_LAMPORT;
  memset(&entry->hlc, 0, sizeof(crabs_hlc_t));
  if (buf->offset < buf->len) {
    if (!_read_uint8(buf, (uint8_t*)&entry->ordering_system)) return false;
    if (entry->ordering_system == CRABS_ORDERING_HLC) {
      if (!_read_uint64_le(buf, &entry->hlc.physical_seconds)) return false;
      if (!_read_uint64_le(buf, &entry->hlc.physical_nanos)) return false;
      // Audit A-4: enforce the same nanos bound crabs_hlc_deserialize does.
      // A log entry with nanos >= 1e9 would poison the R7-11 replay backstop
      // and the chain hash comparisons once HLC receive is wired.
      if (entry->hlc.physical_nanos >= 1000000000ULL) return false;
      if (!_read_uint64_le(buf, &entry->hlc.logical_counter)) return false;
      if (!_read_string16(buf, entry->hlc.node_id, CRABS_HLC_NODE_ID_SIZE)) return false;
    }
  }
  return true;
}

// ============================================================
// State serialization (§13.1)
// ============================================================

// Audit A-3: triggers were never serialized, so save/load silently dropped
// every trigger definition. v9 persists all trigger_t fields (the condition
// AST is runtime state re-derived from the condition string on load).
static void _serialize_trigger(write_buf_t* buf, const trigger_t* trigger) {
  _write_string16(buf, trigger->trigger_id);
  _write_string16(buf, trigger->description);
  _write_string16(buf, trigger->condition);
  _write_uint8(buf, (uint8_t)trigger->effect.type);
  _write_string16(buf, trigger->effect.issue_attribute);
  _write_string16(buf, trigger->effect.target_role);
  _write_uint64_le(buf, trigger->effect.duration_ms);
  _write_string16(buf, trigger->effect.attribute_value);
  _write_string16(buf, trigger->effect.policy_operation);
  _write_string16(buf, trigger->effect.policy_expression);
  _write_uint64_le(buf, trigger->cooldown_ms);
  _write_uint64_le(buf, trigger->last_triggered_at);
  _write_bool8(buf, trigger->one_shot);
  _write_bool8(buf, trigger->enabled);
  _write_uint64_le(buf, trigger->expires_at);
  _write_uint64_le(buf, trigger->created_at);
  _write_string16(buf, trigger->created_by);
}

static bool _deserialize_trigger(read_buf_t* buf, trigger_t* trigger) {
  if (!_read_string16(buf, trigger->trigger_id, CRABS_MAX_USER_ID)) return false;
  if (!_read_string16(buf, trigger->description, CRABS_MAX_POLICY_EXPR)) return false;
  if (!_read_string16(buf, trigger->condition, CRABS_MAX_POLICY_EXPR)) return false;
  uint8_t effect_type;
  if (!_read_uint8(buf, &effect_type)) return false;
  trigger->effect.type = (trigger_effect_type_e)effect_type;
  if (!_read_string16(buf, trigger->effect.issue_attribute, CRABS_MAX_POLICY_EXPR)) return false;
  if (!_read_string16(buf, trigger->effect.target_role, CRABS_MAX_USER_ID)) return false;
  if (!_read_uint64_le(buf, &trigger->effect.duration_ms)) return false;
  if (!_read_string16(buf, trigger->effect.attribute_value, CRABS_MAX_POLICY_EXPR)) return false;
  if (!_read_string16(buf, trigger->effect.policy_operation, CRABS_MAX_OP_NAME)) return false;
  if (!_read_string16(buf, trigger->effect.policy_expression, CRABS_MAX_POLICY_EXPR)) return false;
  if (!_read_uint64_le(buf, &trigger->cooldown_ms)) return false;
  if (!_read_uint64_le(buf, &trigger->last_triggered_at)) return false;
  uint8_t one_shot;
  if (!_read_uint8(buf, &one_shot)) return false;
  trigger->one_shot = (one_shot != 0);
  uint8_t enabled;
  if (!_read_uint8(buf, &enabled)) return false;
  trigger->enabled = (enabled != 0);
  if (!_read_uint64_le(buf, &trigger->expires_at)) return false;
  if (!_read_uint64_le(buf, &trigger->created_at)) return false;
  if (!_read_string16(buf, trigger->created_by, CRABS_MAX_USER_ID)) return false;
  // Re-derive the AST so the restored trigger can fire. Fail closed when the
  // condition does not parse — state_machine_op_create_trigger never stores
  // such a trigger, so a blob carrying one is malformed.
  trigger->condition_ast = condition_parse(trigger->condition);
  if (trigger->condition_ast == NULL) return false;
  return true;
}

// ============================================================
// v10: op_type_def (dedup registry) and user-registry writers
// ============================================================

static void _serialize_dedup_spec(write_buf_t* buf, const dedup_spec_t* spec) {
  _write_uint8(buf, (uint8_t)spec->type);
  _write_string16(buf, spec->tracker_path);
  _write_string16(buf, spec->flag_path);
  _write_string16(buf, spec->condition);
  _write_uint8(buf, (uint8_t)spec->update.type);
  _write_string16(buf, spec->update.set_path);
  _write_string16(buf, spec->update.element_value);
  _write_string16(buf, spec->update.flag_path);
  _write_string16(buf, spec->update.counter_path);
  _write_uint64_le(buf, (uint64_t)spec->update.delta);
  _write_string16(buf, spec->update.target_path);
  _write_string16(buf, spec->update.value);
  _write_string16(buf, spec->rejection_message);
}

// Snapshot v20: a user's legacy public-key slot is scheme-tagged like every
// other identity slot — scheme(1) + len(4le) + bytes. A user registered on
// the legacy path carries a real secp256k1 slot and writes
// ECDSA_SECP256K1(1) + 33(4le) + the 33 bytes (the same identity bytes the
// v19 wire carried, plus the tag); a user whose identity lives only in the
// keyring (non-secp register_user_ex registration) has a zero-filled slot and
// writes the "absent" marker SCHEME_UNSPECIFIED(1) + len 0(4le). Fail loud:
// a non-zero slot that is not a crypto-valid secp256k1 key would emit a blob
// the v20 reader refuses, so the writer aborts the whole serialize instead.
// The keyring entries get the same gate: each entry's public key is validated
// before emission so a v19→v20 re-save cannot produce a snapshot its own
// reader refuses (see the write loop below).
// Returns false and leaves the buffer mid-write when the user cannot be
// encoded; the caller must discard the buffer entirely.
static bool _serialize_user(write_buf_t* buf, const user_t* user) {
  _write_string16(buf, user->user_id);
  _write_uint8(buf, (uint8_t)user->status);
  _write_uint64_le(buf, user->key_version);
  _write_uint64_le(buf, user->created_at);
  _write_uint64_le(buf, user->updated_at);
  _write_uint32_le(buf, user->attribute_count);
  // Attributes persist verbatim: attribute_value_t stores the whole
  // "name:value" pair in value (the attribute machine's lookup convention,
  // _attribute_matches_name / _extract_name), so there is no separate name
  // field to write — value round-trips byte-for-byte.
  for (uint32_t attribute_index = 0; attribute_index < user->attribute_count;
       attribute_index++) {
    const attribute_value_t* attribute = &user->attributes[attribute_index];
    _write_string16(buf, attribute->value);
    _write_string16(buf, attribute->verified_by);
    _write_uint64_le(buf, attribute->verified_at);
    _write_uint64_le(buf, attribute->expires_at);
  }
  bool legacy_slot_zeroed = true;
  for (uint32_t slot_index = 0; slot_index < sizeof(user->public_key);
       slot_index++) {
    if (user->public_key[slot_index] != 0) {
      legacy_slot_zeroed = false;
      break;
    }
  }
  if (legacy_slot_zeroed) {
    _write_uint8(buf, (uint8_t)SCHEME_UNSPECIFIED);
    _write_uint32_le(buf, 0);
  } else if (!_write_scheme_tagged_public_key(buf, (uint8_t)ECDSA_SECP256K1,
                                              user->public_key,
                                              (uint32_t)sizeof(user->public_key))) {
    return false;
  }
  _write_string16(buf, user->default_key_id);
  // The key count is derived by walking the list (same derivation as the
  // user-registry and temp-attr counts): a stale in-memory key_count would
  // disagree with the entries actually written and corrupt round-trips.
  uint32_t wire_key_count = 0;
  for (const user_key_t* key = user->keys; key != NULL; key = key->next)
    wire_key_count++;
  _write_uint32_le(buf, wire_key_count);
  for (const user_key_t* key = user->keys; key != NULL; key = key->next) {
    // v19→v20 re-save gate: a v19 keyring may hold a scheme the v20 reader
    // refuses (e.g. SCHNORR_SECP256K1 — unregistered in the dispatch table,
    // previously accepted by the secp-shaped v19 load validation). Emitting
    // such an entry would produce a v20 snapshot the machine's own reader
    // refuses to load, so every entry's public key is validated before a
    // byte is written and the whole serialize aborts on refusal — the same
    // fail-loud shape as the legacy slot above: a v19→v20 re-save must never
    // produce self-unloadable state.
    if (!crypto_dispatch_validate_public_key(key->scheme, key->public_key,
                                             key->public_key_len)) {
      return false;
    }
    _write_string16(buf, key->key_id);
    _write_uint8(buf, (uint8_t)key->scheme);
    _write_uint32_le(buf, key->public_key_len);
    _write_bytes(buf, key->public_key, key->public_key_len);
    _write_string16(buf, key->label);
    _write_uint64_le(buf, key->registered_at);
    _write_uint64_le(buf, key->last_used_at);
    _write_uint8(buf, (uint8_t)key->status);
    _write_uint64_le(buf, key->expires_at);
    _write_uint64_le(buf, key->suspended_at);
    _write_uint64_le(buf, key->revoked_at);
    _write_string16(buf, key->predecessor_key_id);
  }
  // temp attrs: the linked list has no count field — count first.
  uint32_t temp_count = 0;
  for (const temp_attr_list_t* temp = user->temp_attrs; temp != NULL; temp = temp->next)
    temp_count++;
  _write_uint32_le(buf, temp_count);
  for (const temp_attr_list_t* temp = user->temp_attrs; temp != NULL; temp = temp->next) {
    _write_string16(buf, temp->name);
    _write_string16(buf, temp->value);
    _write_uint64_le(buf, temp->issued_at);
    _write_uint64_le(buf, temp->expires_at);
  }
  return true;
}

// Core state writer. seal_key selects the v10 MSK section behavior:
//  - seal_key == NULL (unkeyed, crabs_serialize_state): the MSK section is
//    written with flag 0 — v9 semantics, substrate only.
//  - seal_key != NULL (crabs_serialize_state_sealed): the ABE master key is
//    sealed and written (flag 1). A sealed write whose blob carries no
//    sealable master key fails the whole serialize.
static serialized_buffer_t* _serialize_state_internal(const state_t* state,
                                                      const uint8_t seal_key[32]) {
  if (state == NULL) return NULL;

  write_buf_t* buf = _write_buf_create(4096);

  // Magic bytes: "CRAB" = 0x43, 0x52, 0x41, 0x42
  _write_uint8(buf, 0x43);
  _write_uint8(buf, 0x52);
  _write_uint8(buf, 0x41);
  _write_uint8(buf, 0x42);

  // Version
  _write_uint32_le(buf, CRABS_SERIAL_VERSION);

  // state_version
  _write_uint64_le(buf, state->version);

  // Count items
  uint32_t item_count = 0;
  data_item_t* item = state->items;
  while (item != NULL) {
    item_count++;
    item = item->next;
  }

  // item_count
  _write_uint32_le(buf, item_count);

  // policy_count
  _write_uint32_le(buf, state->policy_count);

  // log_count
  _write_uint32_le(buf, (uint32_t)state->log_count);

  // items
  item = state->items;
  while (item != NULL) {
    _serialize_data_item(buf, item);
    // v14: per-item write-domain tail. The tail goes HERE (the state's item
    // stream), not into either per-item shape — both the durable form
    // (_serialize_data_item) and the chain preimage share the v13 field set
    // and must stay free of domain/chain-position metadata. Fail-loud:
    // the writer never emits a blob its own reader would reject.
    if (!_serialize_data_item_domain_tail(buf, item)) {
      free(buf->data);
      free(buf);
      return NULL;
    }
    item = item->next;
  }

  // policies
  for (uint32_t i = 0; i < state->policy_count; i++) {
    _serialize_policy(buf, &state->policies[i]);
  }

  // config
  _serialize_config(buf, &state->config);

  // log entries
  for (uint64_t i = 0; i < state->log_count; i++) {
    _serialize_log_entry(buf, &state->log[i]);
  }

  // schedules (v6): pending timed transactions
  _write_uint64_le(buf, state->schedule_seq);
  uint32_t schedule_count = 0;
  for (const scheduled_operation_t* schedule_entry = state->scheduled_operations;
       schedule_entry != NULL; schedule_entry = schedule_entry->next) {
    schedule_count++;
  }
  _write_uint32_le(buf, schedule_count);
  for (const scheduled_operation_t* schedule_entry = state->scheduled_operations;
       schedule_entry != NULL; schedule_entry = schedule_entry->next) {
    _write_uint64_le(buf, schedule_entry->schedule_id);
    _write_uint64_le(buf, schedule_entry->execute_at_ms);
    _write_uint64_le(buf, schedule_entry->interval_ms);
    _write_uint64_le(buf, schedule_entry->repeat_count);
    _write_uint64_le(buf, schedule_entry->end_at_ms);
    _write_bytes(buf, (const uint8_t*)schedule_entry->submitter, CRABS_MAX_USER_ID);
    _write_uint32_le(buf, schedule_entry->op_len);
    _write_bytes(buf, schedule_entry->op_bytes, schedule_entry->op_len);
  }

  // triggers (v9): persisted trigger definitions
  _write_uint32_le(buf, state->trigger_count);
  for (uint32_t trigger_index = 0; trigger_index < state->trigger_count; trigger_index++) {
    _serialize_trigger(buf, &state->triggers[trigger_index]);
  }

  // op_type_defs (v10): the dedup registry — it was previously not persisted.
  // The section order from here to the checksum is contractual (sequential
  // blob).
  _write_uint32_le(buf, state->op_type_def_count);
  for (uint32_t def_index = 0; def_index < state->op_type_def_count; def_index++) {
    _write_string16(buf, state->op_type_defs[def_index].op_type);
    _serialize_dedup_spec(buf, &state->op_type_defs[def_index].dedup);
  }

  // user registry (v10): users live on the linked attribute machine. The
  // count is derived by walking the list (same as items above) so the wire
  // count can never disagree with the entries actually written, even if the
  // machine's cached user_count were ever out of sync.
  uint32_t user_count = 0;
  if (state->attr_machine != NULL) {
    const user_t* user = state->attr_machine->users;
    while (user != NULL) {
      user_count++;
      user = user->next;
    }
  }
  _write_uint32_le(buf, user_count);
  if (state->attr_machine != NULL) {
    for (const user_t* user = state->attr_machine->users; user != NULL; user = user->next) {
      if (!_serialize_user(buf, user)) {
        // Fail loud (v20 identity discipline): a user entry the v20 reader
        // would refuse (e.g. a legacy slot that is neither zeroed nor a
        // crypto-valid secp256k1 key) must never reach a serialized blob.
        free(buf->data);
        free(buf);
        return NULL;
      }
    }
  }

  // child manifest (v11): the position v10 booked as a strictly-zero u32
  // count now carries the count plus one fixed-order entry per spawned child.
  // Entries are written from the state's heap array in index order with
  // fixed-width fields, so re-serializing a restored state is byte-identical
  // (canonical wire). The writer derives nothing from the entries — the count
  // is state->child_count, matching the state-owned array invariant (children
  // non-NULL iff child_count > 0; state_destroy frees the array wholesale).
  // v21: the genesis attestation signature slot is scheme-tagged
  // (sig_scheme(1) + sig_len(4le) + bytes, registry-exact) with the entry's
  // scheme/length pair pre-validated before the section emits.
  _write_uint32_le(buf, state->child_count);
  for (uint32_t child_index = 0; child_index < state->child_count; child_index++) {
    const child_manifest_entry_t* manifest_entry = &state->children[child_index];
    // v21: the genesis signature is validated BEFORE the first entry byte is
    // emitted — fail loud (v20 identity discipline) when an entry could not
    // have been authored by a spawn or a load (no signature, or a scheme /
    // length pair the registry refuses). The failure shape matches the user
    // registry section (free buf, NULL).
    const signature_scheme_e genesis_scheme =
        (signature_scheme_e)manifest_entry->genesis_attestation_sig_scheme;
    const uint32_t genesis_sig_len =
        manifest_entry->genesis_attestation_signature_len;
    if (manifest_entry->genesis_attestation_signature == NULL ||
        genesis_sig_len == 0 ||
        genesis_sig_len !=
            crypto_dispatch_signature_size(genesis_scheme)) {
      free(buf->data);
      free(buf);
      return NULL;
    }
    _write_string16(buf, manifest_entry->child_id);
    _write_uint8(buf, (uint8_t)manifest_entry->mode);
    _write_bytes(buf, manifest_entry->genesis_snapshot_hash, CRABS_HASH_SIZE);
    // v21: sig_scheme(1) + sig_len(4le) + signature bytes (registry-exact).
    _write_uint8(buf, (uint8_t)genesis_scheme);
    _write_uint32_le(buf, genesis_sig_len);
    _write_bytes(buf, manifest_entry->genesis_attestation_signature,
                 genesis_sig_len);
    _write_uint64_le(buf, manifest_entry->attestation_ttl_ms);
    _write_uint64_le(buf, manifest_entry->spawned_at);
    _write_uint8(buf, (uint8_t)manifest_entry->status);
    // v19 (audit M-8): the parent key version the genesis attestation was
    // signed under; 0 for entries restored from pre-v19 manifests (the
    // verifier falls back to the current key — the pre-v19 behavior).
    _write_uint64_le(buf, manifest_entry->key_version_at_spawn);
  }

  // parent binding (v11): present only for spawned children. lineage_self_id
  // travels WITH the binding (required) — it is the child_id the machine's
  // genesis attestation names, so endorsement checks survive restart. v20:
  // the parent pin is scheme(1) + len(4le) + bytes, validated before the
  // first byte is emitted so the writer never produces a blob its reader
  // refuses.
  _write_uint8(buf, state->lineage_parent_bound ? 1 : 0);
  if (state->lineage_parent_bound) {
    // v20: the whole binding block is validated BEFORE the chain writes — the
    // failure shape (free buf, NULL) matches the other fail-loud sections.
    _write_string16(buf, state->lineage_parent_id);
    bool binding_ok = _write_scheme_tagged_public_key(
        buf, state->lineage_parent_key_scheme,
        state->lineage_parent_public_key,
        state->lineage_parent_public_key_len);
    if (binding_ok) {
      _write_string16(buf, state->lineage_self_id);
      // v12: the dissolve tombstone flag rides at the END of the binding block
      // (v11 tail position). A v11 reader stops before this byte and leaves the
      // runtime default — the flag is additive, not a layout change.
      _write_uint8(buf, state->lineage_parent_dissolved ? 1 : 0);
      // v13 (A10-M6): child-side parent key chain, count >= 1 (entry [0] is
      // the spawn pin == the binding block's public key). A bound state whose
      // chain was never stamped (hand-built, or bound before chains existed)
      // writes the synthetic single-entry pin chain — entry [0] derives from
      // the binding block's own key, so the reader's pin-equality gate cannot
      // refuse it. A stamped chain is validated before writing so the writer
      // never emits a blob its own reader would reject. v20: entries are
      // scheme-tagged — every key re-validated against the registry here.
      if (state->lineage_key_chain_count > 0) {
        if (state->lineage_key_chain_count > CRABS_MAX_LINEAGE_KEY_CHAIN ||
            state->lineage_key_chain == NULL ||
            !_scheme_tagged_public_key_equal(
                state->lineage_key_chain[0].sig_scheme,
                state->lineage_key_chain[0].public_key,
                state->lineage_key_chain[0].public_key_len,
                state->lineage_parent_key_scheme,
                state->lineage_parent_public_key,
                state->lineage_parent_public_key_len)) {
          binding_ok = false;
        }
        for (uint32_t chain_index = 1;
             binding_ok && chain_index < state->lineage_key_chain_count;
             chain_index++) {
          if (state->lineage_key_chain[chain_index].key_version <=
              state->lineage_key_chain[chain_index - 1].key_version) {
            binding_ok = false;
          }
        }
      }
      if (binding_ok && state->lineage_key_chain_count > 0) {
        _write_uint8(buf, (uint8_t)state->lineage_key_chain_count);
        for (uint32_t chain_index = 0;
             chain_index < state->lineage_key_chain_count; chain_index++) {
          _write_uint64_le(buf, state->lineage_key_chain[chain_index].key_version);
          if (!_write_scheme_tagged_public_key(
                  buf, state->lineage_key_chain[chain_index].sig_scheme,
                  state->lineage_key_chain[chain_index].public_key,
                  state->lineage_key_chain[chain_index].public_key_len)) {
            binding_ok = false;
            break;
          }
        }
      } else if (binding_ok) {
        _write_uint8(buf, 1);
        _write_uint64_le(buf, CRABS_LINEAGE_KEY_VERSION_START);
        binding_ok = _write_scheme_tagged_public_key(
            buf, state->lineage_parent_key_scheme,
            state->lineage_parent_public_key,
            state->lineage_parent_public_key_len);
      }
    }
    if (!binding_ok) {
      free(buf->data);
      free(buf);
      return NULL;
    }
  }
  // v13 (A10-M6): parent-side lineage key version + last signed transition.
  // Fail-loud validation, mirroring the chain block above: a length above the
  // wire cap, or a non-zero length with no bytes, would produce a blob the
  // reader rejects — refuse instead of emitting it.
  if (state->lineage_last_key_transition_len > LINEAGE_KEY_TRANSITION_WIRE_MAX ||
      (state->lineage_last_key_transition_len > 0 &&
       state->lineage_last_key_transition == NULL)) {
    free(buf->data);
    free(buf);
    return NULL;
  }
  _write_uint64_le(buf, state->lineage_key_version);
  _write_bytes32(buf, state->lineage_last_key_transition,
                 state->lineage_last_key_transition_len);

  // MSK (v10): sealed under seal_key when both the machine's authority and a
  // seal key are present. The unkeyed serializer omits the MSK (flag 0) —
  // persisting an UNSEALED master key is never valid, and losing it (v9
  // behavior) is the substrate-only compat path.
  if (state->abe_mk != NULL && seal_key != NULL) {
    uint8_t msk_blob[16384];
    size_t msk_len = crypto_master_key_serialize(
        (const abe_master_key_t*)state->abe_mk, msk_blob, sizeof(msk_blob));
    uint8_t sealed_msk[sizeof(msk_blob) + CRABS_SEAL_OVERHEAD];
    size_t sealed_len = sizeof(sealed_msk);
    if (msk_len == 0 ||
        crypto_seal(seal_key, msk_blob, msk_len, sealed_msk, &sealed_len) != CRABS_SUCCESS) {
      // Fail loud: cannot persist authority. The caller sees a NULL buffer.
      OPENSSL_cleanse(sealed_msk, sizeof(sealed_msk));
      OPENSSL_cleanse(msk_blob, sizeof(msk_blob));
      free(buf->data);
      free(buf);
      return NULL;
    }
    OPENSSL_cleanse(msk_blob, sizeof(msk_blob));
    _write_uint8(buf, 1);
    _write_uint32_le(buf, (uint32_t)sealed_len);
    _write_bytes(buf, sealed_msk, sealed_len);
    OPENSSL_cleanse(sealed_msk, sizeof(sealed_msk));
  } else {
    _write_uint8(buf, 0);
  }

  // Raft ordering module (v16): the namespace-separated module-state
  // section, appended after the lineage/MSK sections. The section comes from
  // the ATTACHED module's live export when one is attached; otherwise from
  // the carried v16 snapshot of a loaded-but-never-reimported state — the
  // import/emit drop hazard: emitting attached=0 there would silently DROP
  // the machine's durable Raft history on the very next save. Pre-16 states
  // carry neither → attached flag 0 ("no module", the pre-16 default). Fail
  // loud: never emit a section the reader would reject.
  // The section tail carries the two-phase pipeline's pending proposals
  // (uuid + op bytes each, capped by CRABS_RAFT_MAX_PENDING_PROPOSALS) so a
  // LEADER restart resumes its in-flight proposals; follower deliveries do
  // not read this tail (they ride the commit-delivery credential).
  crabs_raft_module_state_t* exported_module_state = NULL;
  const crabs_raft_module_state_t* module_state = NULL;
  if (state->raft_module != NULL) {
    exported_module_state = crabs_raft_module_export_state(
        (crabs_raft_module_t*)state->raft_module);
    module_state = exported_module_state;
  } else {
    // No attached module object: re-emit the LAST-KNOWN module state from
    // the carried v16 snapshot (loaded state that was never re-imported).
    module_state = (const crabs_raft_module_state_t*)state->raft_module_state;
  }
  _write_uint8(buf, module_state != NULL ? 1 : 0);
  if (module_state != NULL) {
    bool module_state_ok = module_state->log_count <= CRABS_RAFT_MAX_LOG_ENTRIES &&
                           module_state->commit_index <= module_state->log_count;
    for (const crabs_raft_entry_persisted_t* entry = module_state->log;
         module_state_ok && entry != NULL; entry = entry->next) {
      // wire_len 0 is the leadership NO-OP entry (Raft §8, v17).
      module_state_ok = entry->wire_len <= CRABS_RAFT_MAX_OP_WIRE_BYTES;
    }
    uint32_t pending_count = 0;
    for (const raft_pending_proposal_t* pending =
             (const raft_pending_proposal_t*)state->raft_pending_proposals;
         module_state_ok && pending != NULL; pending = pending->next) {
      pending_count++;
      module_state_ok = pending->op_len >= 1 &&
                        pending->op_len <= CRABS_RAFT_MAX_OP_WIRE_BYTES;
    }
    module_state_ok = module_state_ok &&
                      pending_count <= CRABS_RAFT_MAX_PENDING_PROPOSALS;
    if (module_state_ok) {
      _write_uint8(buf, module_state->module_id);
      _write_uint64_le(buf, module_state->term);
      _write_string16(buf, module_state->voted_for);
      _write_uint64_le(buf, module_state->commit_index);
      _write_uint32_le(buf, module_state->log_count);
      for (const crabs_raft_entry_persisted_t* entry = module_state->log;
           entry != NULL; entry = entry->next) {
        _write_uint64_le(buf, entry->term);
        _write_uint64_le(buf, entry->proposal_id);
        _write_uint32_le(buf, entry->wire_len);
        _write_bytes(buf, entry->op_wire, entry->wire_len);
      }
      _write_uint32_le(buf, pending_count);
      for (const raft_pending_proposal_t* pending =
               (const raft_pending_proposal_t*)state->raft_pending_proposals;
           pending != NULL; pending = pending->next) {
        _write_bytes(buf, pending->uuid, CRABS_UUID_SIZE);
        _write_uint32_le(buf, pending->op_len);
        _write_bytes(buf, pending->op_bytes, pending->op_len);
      }
      // v17 retry-shelf tail (carried item C): the blocked committed op
      // rides the module section so a restart resumes ordering. The strict
      // ordering rule bounds it to ONE entry while the pump is blocked.
      const raft_retry_shelf_t* shelf =
          (const raft_retry_shelf_t*)state->raft_retry_shelf;
      bool shelf_ok = shelf == NULL ||
                      (shelf->op_len >= 1 &&
                       shelf->op_len <= CRABS_RAFT_MAX_OP_WIRE_BYTES &&
                       shelf->next == NULL);
      if (!shelf_ok) {
        free(buf->data);
        free(buf);
        return NULL;
      }
      _write_uint8(buf, shelf != NULL ? 1 : 0);
      if (shelf != NULL) {
        _write_uint32_le(buf, shelf->attempt_count);
        _write_uint32_le(buf, shelf->op_len);
        _write_bytes(buf, shelf->op_wire, shelf->op_len);
      }
    }
    if (exported_module_state != NULL) {
      crabs_raft_module_state_destroy(exported_module_state);
    }
    if (!module_state_ok) {
      free(buf->data);
      free(buf);
      return NULL;
    }
  }

  // Retired lineage keys (v19, audit M-8): the parent's retention of the
  // public halves of keys lineage_key_rotate has retired, so historical
  // child-manifest attestations (stamped key_version_at_spawn) stay
  // verifiable after rotation. Bounded by the same cap as the child key
  // chain; v20 gates every entry through the scheme-tagged validator before
  // the first byte is written — fail loud rather than emit a blob the reader
  // would refuse.
  if (state->lineage_retired_keys_count > CRABS_MAX_LINEAGE_KEY_CHAIN ||
      (state->lineage_retired_keys_count > 0 &&
       state->lineage_retired_keys == NULL)) {
    free(buf->data);
    free(buf);
    return NULL;
  }
  bool retired_ok = true;
  _write_uint32_le(buf, state->lineage_retired_keys_count);
  for (uint32_t retired_index = 0; retired_index < state->lineage_retired_keys_count;
       retired_index++) {
    _write_uint64_le(buf, state->lineage_retired_keys[retired_index].key_version);
    if (!_write_scheme_tagged_public_key(
            buf, state->lineage_retired_keys[retired_index].sig_scheme,
            state->lineage_retired_keys[retired_index].public_key,
            state->lineage_retired_keys[retired_index].public_key_len)) {
      retired_ok = false;
      break;
    }
  }
  if (!retired_ok) {
    free(buf->data);
    free(buf);
    return NULL;
  }

  // Checksum: SHA-256 of all preceding bytes.
  // NOTE: this is an INTEGRITY/CORRUPTION check, NOT authentication. An
  // attacker who can modify the blob can recompute this hash. Loading state
  // blobs from untrusted sources requires an external signature (e.g. by the
  // node key) over the whole blob — the load API does not currently accept a
  // key, so adding HMAC would require an API change (audit M-1 follow-up).
  uint8_t hash[CRABS_HASH_SIZE];
  SHA256(buf->data, buf->offset, hash);
  _write_bytes(buf, hash, CRABS_HASH_SIZE);

  // Create output
  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;

  free(buf->data);
  free(buf);
  return result;
}

serialized_buffer_t* crabs_serialize_state(const state_t* state) {
  return _serialize_state_internal(state, NULL);
}

serialized_buffer_t* crabs_serialize_state_sealed(const state_t* state,
                                                    const uint8_t seal_key[32]) {
  if (state == NULL || seal_key == NULL) return NULL;
  // Fail loud: a "sealed" write without the machine's authority is not the
  // sealed format at all.
  if (state->abe_mk == NULL) return NULL;
  return _serialize_state_internal(state, seal_key);
}

// v10: read one user entry from the wire into the attribute machine's user
// list (the attribute machine owns the registry; see state_destroy and
// attribute_machine_destroy's ownership contract). `version` selects the wire
// shape of the legacy public-key slot: v20 entries carry the scheme-tagged
// form, v19 and earlier the fixed 33-byte slot with the frozen hard secp
// validation. Returns false and frees the partially built record on any
// malformed field.
static bool _deserialize_user(read_buf_t* buf, attribute_machine_t* machine,
                              uint32_t version) {
  user_t* user = get_clear_memory(sizeof(user_t));
  if (user == NULL) return false;

  if (!_read_string16(buf, user->user_id, CRABS_MAX_USER_ID)) goto fail;
  // Audit H-3: the live registration path refuses ids outside the safe
  // charset (policy-keyword/placeholder injection and ':' separators); a
  // crafted snapshot must not be able to install what registration would
  // reject. Key ids and labels carry the same wire-id discipline below.
  if (!attribute_machine_is_safe_user_id(user->user_id)) goto fail;
  uint8_t user_status;
  if (!_read_uint8(buf, &user_status)) goto fail;
  user->status = (user_status_e)user_status;
  if (!_read_uint64_le(buf, &user->key_version)) goto fail;
  if (!_read_uint64_le(buf, &user->created_at)) goto fail;
  if (!_read_uint64_le(buf, &user->updated_at)) goto fail;
  if (!_read_uint32_le(buf, &user->attribute_count)) goto fail;
  if (user->attribute_count > CRABS_MAX_ATTRIBUTES) goto fail;
  for (uint32_t attribute_index = 0; attribute_index < user->attribute_count;
       attribute_index++) {
    attribute_value_t* attribute = &user->attributes[attribute_index];
    // Attributes persist verbatim as "name:value" pairs: the attribute name
    // precedes the first ':' in the stored value (the attribute machine's
    // lookup convention — _extract_name). There is no separate name field
    // in attribute_value_t, so nothing else needs reconstructing.
    if (!_read_string16(buf, attribute->value, CRABS_MAX_POLICY_EXPR)) goto fail;
    if (!_read_string16(buf, attribute->verified_by, CRABS_MAX_USER_ID)) goto fail;
    if (!_read_uint64_le(buf, &attribute->verified_at)) goto fail;
    if (!_read_uint64_le(buf, &attribute->expires_at)) goto fail;
  }
  if (version >= 20) {
    // Snapshot v20: the legacy slot is scheme(1) + len(4le) + bytes. The
    // zeroed identity (non-secp register_user_ex user whose keyring carries
    // the identity) reads as the SCHEME_UNSPECIFIED + len-0 absent marker and
    // leaves the fixed slot zero-filled. Any other form must be exactly the
    // ECDSA_SECP256K1 33-byte registry key and pass its native validation —
    // the slot structurally holds 33 bytes, so a non-secp scheme (or any
    // other length) cannot be installed and refuses instead. Fail closed,
    // preserving the v19 hard-gate behavior for garbage.
    uint8_t slot_scheme;
    uint32_t slot_len;
    if (!_read_uint8(buf, &slot_scheme) || !_read_uint32_le(buf, &slot_len)) goto fail;
    if (slot_scheme == (uint8_t)SCHEME_UNSPECIFIED) {
      if (slot_len != 0) goto fail;
    } else if (slot_scheme == (uint8_t)ECDSA_SECP256K1 && slot_len == 33) {
      if (!_read_bytes(buf, user->public_key, 33)) goto fail;
      // Load is the only gate a (possibly unsigned) wire blob passes, so the
      // secp256k1 key read into the legacy slot is validated as a real curve
      // point — not just at register_user. An invalid point is ECDH poison
      // and ECDSA garbage; refuse rather than install.
      if (!crypto_ecdsa_validate_public_key(user->public_key)) goto fail;
    } else {
      goto fail;
    }
  } else {
    // v19 frozen wire semantics: fixed 33-byte slot, hard secp validation.
    if (!_read_bytes(buf, user->public_key, 33)) goto fail;
    if (!crypto_ecdsa_validate_public_key(user->public_key)) goto fail;
  }
  if (!_read_string16(buf, user->default_key_id, CRABS_MAX_KEY_ID)) goto fail;
  if (!_read_uint32_le(buf, &user->key_count)) goto fail;
  if (user->key_count > CRABS_MAX_KEYS_PER_USER) goto fail;
  user_key_t** key_tail = &user->keys;
  for (uint32_t key_index = 0; key_index < user->key_count; key_index++) {
    user_key_t* key = get_clear_memory(sizeof(user_key_t));
    if (key == NULL) goto fail;
    // A partially read key is NOT in the list yet, so the shared cleanup
    // below cannot free it — release it at every malformed-field exit.
    if (!_read_string16(buf, key->key_id, CRABS_MAX_KEY_ID)) { free(key); goto fail; }
    uint8_t key_scheme;
    if (!_read_uint8(buf, &key_scheme)) { free(key); goto fail; }
    key->scheme = (signature_scheme_e)key_scheme;
    if (!_read_uint32_le(buf, &key->public_key_len)) { free(key); goto fail; }
    if (key->public_key_len > CRABS_MAX_PUBLIC_KEY) { free(key); goto fail; }
    if (!_read_bytes(buf, key->public_key, key->public_key_len)) { free(key); goto fail; }
    if (version >= 20) {
      // Snapshot v20: every keyring key is validated scheme-generically —
      // registry-exact length plus the scheme's native validation (the same
      // gate user_key_register applies on the live path). Unknown/unverifiable
      // schemes and mismatched lengths refuse the whole snapshot (fail closed,
      // matching the hardened live-path registration).
      if (!crypto_dispatch_validate_public_key(key->scheme, key->public_key,
                                               key->public_key_len)) {
        free(key);
        goto fail;
      }
    } else {
      // v19 frozen wire semantics: the on-curve gate applies to the secp256k1
      // schemes whose keys are 33-byte compressed points. Other schemes'
      // material is opaque to the ECDSA validator and is left to its own
      // verification path.
      if (key->public_key_len == 33 &&
          (key->scheme == ECDSA_SECP256K1 || key->scheme == SCHNORR_SECP256K1) &&
          !crypto_ecdsa_validate_public_key(key->public_key)) {
        free(key);
        goto fail;
      }
    }
    if (!_read_string16(buf, key->label, CRABS_MAX_KEY_LABEL)) { free(key); goto fail; }
    if (!_read_uint64_le(buf, &key->registered_at)) { free(key); goto fail; }
    if (!_read_uint64_le(buf, &key->last_used_at)) { free(key); goto fail; }
    uint8_t key_status;
    if (!_read_uint8(buf, &key_status)) { free(key); goto fail; }
    key->status = (key_status_e)key_status;
    if (!_read_uint64_le(buf, &key->expires_at)) { free(key); goto fail; }
    if (!_read_uint64_le(buf, &key->suspended_at)) { free(key); goto fail; }
    if (!_read_uint64_le(buf, &key->revoked_at)) { free(key); goto fail; }
    if (!_read_string16(buf, key->predecessor_key_id, CRABS_MAX_KEY_ID)) { free(key); goto fail; }
    *key_tail = key;
    key_tail = &key->next;
  }
  uint32_t temp_count;
  if (!_read_uint32_le(buf, &temp_count)) goto fail;
  // Each temp entry is at least two string16s (4 bytes); a larger count
  // cannot be satisfied by the remaining buffer.
  if (temp_count > (buf->len - buf->offset) / 4) goto fail;
  temp_attr_list_t** temp_tail = &user->temp_attrs;
  for (uint32_t temp_index = 0; temp_index < temp_count; temp_index++) {
    temp_attr_list_t* temp = get_clear_memory(sizeof(temp_attr_list_t));
    if (temp == NULL) goto fail;
    if (!_read_string16(buf, temp->name, CRABS_MAX_POLICY_EXPR) ||
        !_read_string16(buf, temp->value, CRABS_MAX_POLICY_EXPR) ||
        !_read_uint64_le(buf, &temp->issued_at) ||
        !_read_uint64_le(buf, &temp->expires_at)) {
      free(temp);
      goto fail;
    }
    *temp_tail = temp;
    temp_tail = &temp->next;
  }
  // register_user refuses duplicate ids on the live path; a crafted snapshot
  // must not alias one user through two registry entries either (it would
  // shadow Mode B trial order and duplicate attribute grants).
  for (user_t* existing = machine->users; existing != NULL;
       existing = existing->next) {
    if (strcmp(existing->user_id, user->user_id) == 0) goto fail;
  }
  // Splice into the machine's list (the attribute machine is the owner).
  user_t** user_tail = &machine->users;
  while (*user_tail != NULL) user_tail = &(*user_tail)->next;
  *user_tail = user;
  user->next = NULL;
  machine->user_count++;
  return true;
fail:
  // Same teardown the registry uses on destroy — the entry is NOT spliced
  // into the machine's list yet on this path, so release it in isolation.
  user_destroy(user);
  return false;
}

// authority_restored is set true only when a sealed MSK section unsealed and
// deserialized with the provided key; msk_section_present reports whether the
// sealed authority section existed at all. Both are nullable.
static state_t* _deserialize_state_internal(const uint8_t* data, size_t len,
                                            const uint8_t seal_key[32],
                                            bool* authority_restored,
                                            bool* msk_section_present) {
  // Reporters default false; the sealed path below sets them true.
  if (authority_restored != NULL) *authority_restored = false;
  if (msk_section_present != NULL) *msk_section_present = false;
  if (data == NULL || len < CRABS_HASH_SIZE + 4 + 4 + 8 + 4 + 4 + 4) {
    return NULL;
  }

  read_buf_t buf;
  buf.data = data;
  buf.len = len;
  buf.offset = 0;

  // Verify checksum first
  uint8_t computed_hash[CRABS_HASH_SIZE];
  SHA256(data, len - CRABS_HASH_SIZE, computed_hash);
  if (memcmp(computed_hash, data + len - CRABS_HASH_SIZE, CRABS_HASH_SIZE) != 0) {
    return NULL;
  }

  // Magic bytes
  uint8_t magic[4];
  for (int i = 0; i < 4; i++) {
    if (!_read_uint8(&buf, &magic[i])) return NULL;
  }
  if (magic[0] != 0x43 || magic[1] != 0x52 || magic[2] != 0x41 || magic[3] != 0x42) {
    return NULL;
  }

  // Version
  uint32_t version;
  if (!_read_uint32_le(&buf, &version)) return NULL;
  if (version < 1 || version > CRABS_SERIAL_VERSION) return NULL;

  state_t* state = state_create();

  // state_version
  if (!_read_uint64_le(&buf, &state->version)) goto fail;

  // item_count
  uint32_t item_count;
  if (!_read_uint32_le(&buf, &item_count)) goto fail;
  if (item_count > CRABS_DESER_MAX_ITEMS) goto fail;

  // policy_count
  uint32_t policy_count;
  if (!_read_uint32_le(&buf, &policy_count)) goto fail;
  if (policy_count > CRABS_DESER_MAX_POLICIES) goto fail;

  // log_count
  uint32_t log_count;
  if (!_read_uint32_le(&buf, &log_count)) goto fail;
  // Audit A-5: bound the allocation to the remaining buffer like the other
  // counters (see pc_count below). A log entry occupies at least 64 wire
  // bytes, so a count above remaining/64 cannot be satisfied by the blob;
  // without this a few-byte blob could drive a multi-GB allocation (the
  // aborting allocator turns it into a DoS).
  if (log_count > CRABS_DESER_MAX_LOG ||
      log_count > (buf.len - buf.offset) / 64) {
    goto fail;
  }

  // items
  data_item_t* tail = NULL;
  for (uint32_t i = 0; i < item_count; i++) {
    data_item_t* item = get_clear_memory(sizeof(data_item_t));
    if (!_deserialize_data_item(&buf, item, version)) {
      data_item_destroy(item);
      goto fail;
    }
    // v14: per-item write-domain tail, read exactly as the writer emits it.
    // Pre-v14 blobs carry no tail and keep the zeroed defaults the item was
    // allocated with (FREE_MERGE, empty writer, seq 0) — the upgrade path
    // is a zero-default additive section, same as v11->v13.
    if (version >= 14) {
      if (!_deserialize_data_item_domain_tail(&buf, item)) {
        data_item_destroy(item);
        goto fail;
      }
    }
    // pass-3 M: the single-item reader refuses non-canonical (type,
    // crdt_type) pairs (see crabs_deserialize_data_item) because every
    // crdt-dispatched consumer (crdt_merge_value) miscasts the value slot.
    // The state-file item loop skipped that gate, letting a crafted blob
    // mint a raw int64 tagged as e.g. CRDT_OR_SET — merge then dereferences
    // attacker bytes. NOTE: only the pair is gated here — persisted items
    // legitimately carry protocol_state != PROTOCOL_IDLE (the lock pipeline
    // mid-flight), so the single-item reader's protocol_state clause must
    // NOT apply to the state file.
    if (!data_item_type_crdt_pair_canonical(item->type, item->crdt_type)) {
      data_item_destroy(item);
      goto fail;
    }
    if (state->items == NULL) {
      state->items = item;
      tail = item;
    } else {
      tail->next = item;
      tail = item;
    }
  }

  // policies
  if (policy_count > 0) {
    state->policies = get_clear_memory(policy_count * sizeof(policy_t));
    state->policy_count = policy_count;
    for (uint32_t i = 0; i < policy_count; i++) {
      if (!_deserialize_policy(&buf, &state->policies[i], version)) goto fail;
    }
  }

  // config
  if (!_deserialize_config(&buf, &state->config, version)) goto fail;

  // log entries
  if (log_count > 0) {
    state->log = get_clear_memory(log_count * sizeof(log_entry_t));
    state->log_count = log_count;
    for (uint32_t i = 0; i < log_count; i++) {
      if (!_deserialize_log_entry(&buf, &state->log[i])) goto fail;
    }
  }

  // schedules (v6+): pending timed transactions
  if (version >= 6) {
    if (!_read_uint64_le(&buf, &state->schedule_seq)) goto fail;
    uint32_t schedule_count;
    if (!_read_uint32_le(&buf, &schedule_count)) goto fail;
    if (schedule_count > CRABS_DESER_MAX_ITEMS) goto fail;
    for (uint32_t schedule_index = 0; schedule_index < schedule_count; schedule_index++) {
      scheduled_operation_t* entry =
          (scheduled_operation_t*)get_clear_memory(sizeof(scheduled_operation_t));
      if (!_read_uint64_le(&buf, &entry->schedule_id) ||
          !_read_uint64_le(&buf, &entry->execute_at_ms)) {
        free(entry);
        goto fail;
      }
      // v7: recurring cadence fields, written right after execute_at_ms (a
      // v6 blob does not contain them).
      if (version >= 7) {
        if (!_read_uint64_le(&buf, &entry->interval_ms) ||
            !_read_uint64_le(&buf, &entry->repeat_count) ||
            !_read_uint64_le(&buf, &entry->end_at_ms)) {
          free(entry);
          goto fail;
        }
      }
      if (!_read_bytes(&buf, (uint8_t*)entry->submitter, CRABS_MAX_USER_ID)) {
        free(entry);
        goto fail;
      }
      if (!_read_uint32_le(&buf, &entry->op_len) || entry->op_len == 0 ||
          entry->op_len > CRABS_DESER_MAX_SCHEDULE_OP_BYTES) {
        free(entry);
        goto fail;
      }
      entry->op_bytes = (uint8_t*)get_clear_memory(entry->op_len);
      if (!_read_bytes(&buf, entry->op_bytes, entry->op_len)) {
        free(entry->op_bytes);
        free(entry);
        goto fail;
      }
      // Append at the tail so the restored list follows submission order,
      // matching scheduler_schedule's insertion order.
      if (state->scheduled_operations == NULL) {
        state->scheduled_operations = entry;
      } else {
        scheduled_operation_t* tail = state->scheduled_operations;
        while (tail->next != NULL) tail = tail->next;
        tail->next = entry;
      }
    }
    // Defense against a hostile blob carrying a low schedule_seq alongside
    // high entry ids: the next scheduled id must not collide with any
    // restored entry. Blobs require external authentication (M-1), so this
    // is hardening, not a trust boundary.
    for (const scheduled_operation_t* schedule_entry = state->scheduled_operations;
         schedule_entry != NULL; schedule_entry = schedule_entry->next) {
      if (state->schedule_seq < schedule_entry->schedule_id) {
        state->schedule_seq = schedule_entry->schedule_id;
      }
    }
  }

  // triggers (v9+): persisted trigger definitions. The section is absent in
  // pre-v9 blobs, which restore with zero triggers.
  if (version >= 9) {
    uint32_t trigger_count;
    if (!_read_uint32_le(&buf, &trigger_count)) goto fail;
    // Audit A-3: bound the allocation to the remaining buffer. Each trigger
    // occupies at least CRABS_DESER_MIN_TRIGGER_WIRE_BYTES wire bytes, so a
    // count above remaining/min cannot be satisfied by the blob.
    if (trigger_count > CRABS_DESER_MAX_TRIGGERS ||
        trigger_count > (buf.len - buf.offset) / CRABS_DESER_MIN_TRIGGER_WIRE_BYTES) {
      goto fail;
    }
    if (trigger_count > 0) {
      state->triggers = get_clear_memory(trigger_count * sizeof(trigger_t));
      state->trigger_count = trigger_count;
      for (uint32_t trigger_index = 0; trigger_index < trigger_count; trigger_index++) {
        if (!_deserialize_trigger(&buf, &state->triggers[trigger_index])) goto fail;
      }
    }
  }

  // v10 sections: op_type_defs, user registry, child manifest space, MSK.
  // The section order is contractual (the blob is sequential).
  if (version >= 10) {
    // op_type_defs (v10): the dedup registry — previously not persisted.
    uint32_t def_count;
    if (!_read_uint32_le(&buf, &def_count)) goto fail;
    if (def_count > CRABS_MAX_OP_TYPE_DEFS) goto fail;
    if (def_count > 0) {
      state->op_type_defs = get_clear_memory(def_count * sizeof(op_type_def_t));
      if (state->op_type_defs == NULL) goto fail;
      state->op_type_def_count = def_count;
      for (uint32_t def_index = 0; def_index < def_count; def_index++) {
        op_type_def_t* def = &state->op_type_defs[def_index];
        if (!_read_string16(&buf, def->op_type, CRABS_MAX_OP_NAME)) goto fail;
        uint8_t dedup_type;
        if (!_read_uint8(&buf, &dedup_type)) goto fail;
        def->dedup.type = (dedup_type_e)dedup_type;
        if (!_read_string16(&buf, def->dedup.tracker_path, CRABS_MAX_DEDUP_PATH)) goto fail;
        if (!_read_string16(&buf, def->dedup.flag_path, CRABS_MAX_DEDUP_PATH)) goto fail;
        if (!_read_string16(&buf, def->dedup.condition, CRABS_MAX_POLICY_EXPR)) goto fail;
        uint8_t mutation_type;
        if (!_read_uint8(&buf, &mutation_type)) goto fail;
        def->dedup.update.type = (mutation_type_e)mutation_type;
        if (!_read_string16(&buf, def->dedup.update.set_path, CRABS_MAX_DEDUP_PATH)) goto fail;
        if (!_read_string16(&buf, def->dedup.update.element_value, CRABS_MAX_USER_ID)) goto fail;
        if (!_read_string16(&buf, def->dedup.update.flag_path, CRABS_MAX_DEDUP_PATH)) goto fail;
        if (!_read_string16(&buf, def->dedup.update.counter_path, CRABS_MAX_DEDUP_PATH)) goto fail;
        uint64_t dedup_delta;
        if (!_read_uint64_le(&buf, &dedup_delta)) goto fail;
        def->dedup.update.delta = (int64_t)dedup_delta;
        if (!_read_string16(&buf, def->dedup.update.target_path, CRABS_MAX_DEDUP_PATH)) goto fail;
        if (!_read_string16(&buf, def->dedup.update.value, CRABS_MAX_DEDUP_PATH)) goto fail;
        if (!_read_string16(&buf, def->dedup.rejection_message, CRABS_MAX_DEDUP_MESSAGE)) goto fail;
      }
    }

    // user registry (v10): users live on the linked attribute machine. The
    // registry is non-empty in the blob only when the source machine had
    // users, so a shell attribute machine is built here (base_state is the
    // FIRST member of attribute_machine_t — the returned state pointer is
    // also the shell allocation, so state_destroy releases it). Bare states
    // (empty registry) keep attr_machine NULL.
    uint32_t user_count;
    if (!_read_uint32_le(&buf, &user_count)) goto fail;
    if (user_count > CRABS_DESER_MAX_USERS ||
        user_count > (buf.len - buf.offset) / CRABS_DESER_MIN_USER_WIRE_BYTES) {
      goto fail;
    }
    if (user_count > 0) {
      attribute_machine_t* shell = get_clear_memory(sizeof(attribute_machine_t));
      if (shell == NULL) goto fail;
      shell->base_state = *state;
      shell->base_state.attr_machine = shell;
      free(state);
      state = &shell->base_state;
    }
    for (uint32_t user_index = 0; user_index < user_count; user_index++) {
      if (!_deserialize_user(&buf, state->attr_machine, version)) goto fail;
    }

    // child manifest: v10 booked a strictly-zero u32 count at this position;
    // v11 fills it with the count plus one entry per spawned child, followed
    // by the parent-binding block. The count is ALWAYS consumed here so v10
    // and v11 blobs stay byte-aligned through this section.
    uint32_t child_manifest_count;
    if (!_read_uint32_le(&buf, &child_manifest_count)) goto fail;
    if (version < 11) {
      // v10: the manifest section is count-only — it must be empty.
      if (child_manifest_count != 0) goto fail;
    } else {
      // v11: entries + parent binding. Both counts above are bounded by the
      // cap and by the remaining buffer (audit A-3/A-5 pattern).
      if (child_manifest_count > CRABS_DESER_MAX_CHILDREN ||
          child_manifest_count >
              (buf.len - buf.offset) / (version >= 21
                  ? CRABS_DESER_MIN_CHILD_ENTRY_WIRE_BYTES_V21
                  : CRABS_DESER_MIN_CHILD_ENTRY_WIRE_BYTES)) {
        goto fail;
      }
      if (child_manifest_count > 0) {
        state->children =
            get_clear_memory(child_manifest_count * sizeof(child_manifest_entry_t));
        if (state->children == NULL) goto fail;
        state->child_count = child_manifest_count;
        for (uint32_t child_index = 0; child_index < child_manifest_count;
             child_index++) {
          child_manifest_entry_t* manifest_entry = &state->children[child_index];
          if (!_read_string16(&buf, manifest_entry->child_id, CRABS_MAX_USER_ID)) {
            goto fail;
          }
          uint8_t entry_mode;
          if (!_read_uint8(&buf, &entry_mode)) goto fail;
          if (entry_mode < (uint8_t)LINEAGE_SHARED_ROOT ||
              entry_mode > (uint8_t)LINEAGE_SOVEREIGN) {
            goto fail;
          }
          manifest_entry->mode = (lineage_trust_mode_e)entry_mode;
          if (!_read_bytes(&buf, manifest_entry->genesis_snapshot_hash,
                           CRABS_HASH_SIZE)) {
            goto fail;
          }
          // v21: the genesis attestation signature is scheme-tagged —
          // sig_scheme(1) + sig_len(4le) + bytes, with the length validated
          // against the registry BEFORE any allocation (bounds-before-alloc,
          // audit A-3 discipline); an unknown scheme or a non-registry length
          // refuses. v20 and earlier carry the fixed 64-byte ECDSA slot,
          // which maps to the ECDSA_SECP256K1 identity byte-exactly (the
          // child-manifest analog of the identity/trailer legacy reads).
          if (version >= 21) {
            uint8_t entry_sig_scheme;
            uint32_t entry_sig_len;
            if (!_read_uint8(&buf, &entry_sig_scheme)) goto fail;
            if (!_read_uint32_le(&buf, &entry_sig_len)) goto fail;
            if (entry_sig_len == 0 ||
                entry_sig_len != crypto_dispatch_signature_size(
                                     (signature_scheme_e)entry_sig_scheme)) {
              goto fail;
            }
            if (entry_sig_len > buf.len - buf.offset) goto fail;
            uint8_t* sig_bytes = get_clear_memory(entry_sig_len);
            if (sig_bytes == NULL) goto fail;
            if (!_read_bytes(&buf, sig_bytes, entry_sig_len)) {
              free(sig_bytes);
              goto fail;
            }
            manifest_entry->genesis_attestation_sig_scheme = entry_sig_scheme;
            manifest_entry->genesis_attestation_signature = sig_bytes;
            manifest_entry->genesis_attestation_signature_len = entry_sig_len;
          } else {
            uint8_t* legacy_sig = get_clear_memory(CRABS_SIG_SIZE);
            if (legacy_sig == NULL) goto fail;
            if (!_read_bytes(&buf, legacy_sig, CRABS_SIG_SIZE)) {
              free(legacy_sig);
              goto fail;
            }
            // The pre-v21 fixed slot is the frozen secp256k1 form by
            // definition (v20-and-earlier identity convention).
            manifest_entry->genesis_attestation_sig_scheme =
                (uint8_t)ECDSA_SECP256K1;
            manifest_entry->genesis_attestation_signature = legacy_sig;
            manifest_entry->genesis_attestation_signature_len = CRABS_SIG_SIZE;
          }
          if (!_read_uint64_le(&buf, &manifest_entry->attestation_ttl_ms)) goto fail;
          if (!_read_uint64_le(&buf, &manifest_entry->spawned_at)) goto fail;
          uint8_t entry_status;
          if (!_read_uint8(&buf, &entry_status)) goto fail;
          // Wire-compatible enum extension: 0..3 (ATTESTATION_REVOKED added
          // without a format bump — the status stays a u8).
          if (entry_status > (uint8_t)LINEAGE_ATTESTATION_REVOKED) goto fail;
          manifest_entry->status = (lineage_status_e)entry_status;
          // v19 (audit M-8): the parent key version the genesis attestation
          // was signed under; pre-v19 entries keep the zero default — the
          // verifier falls back to the current key (the pre-v19 behavior).
          if (version >= 19) {
            if (!_read_uint64_le(&buf, &manifest_entry->key_version_at_spawn)) {
              goto fail;
            }
          }
        }
      }

      // parent binding (v11): the flag is boolean on the wire — strictly
      // 0 or 1. When set, all three binding fields are required: parent id,
      // the parent's public key, and THIS machine's id. v20 carries the pin
      // scheme-tagged; v19 and earlier carried the fixed 33-byte secp256k1
      // slot, which the reader maps to the ECDSA_SECP256K1 identity. It is
      // read even when the manifest is empty — a spawned child may have no
      // children of its own but still carry its binding.
      uint8_t parent_bound;
      if (!_read_uint8(&buf, &parent_bound)) goto fail;
      if (parent_bound > 1) goto fail;
      if (parent_bound == 1) {
        if (!_read_string16(&buf, state->lineage_parent_id,
                            CRABS_MAX_USER_ID)) {
          goto fail;
        }
        if (version >= 20) {
          if (!_read_scheme_tagged_public_key(
                  &buf, &state->lineage_parent_key_scheme,
                  &state->lineage_parent_public_key_len,
                  state->lineage_parent_public_key)) {
            goto fail;
          }
        } else {
          // v19 and earlier: the fixed 33-byte compressed secp256k1 slot is
          // the ECDSA_SECP256K1 identity by definition.
          if (!_read_bytes(&buf, state->lineage_parent_public_key, 33)) goto fail;
          state->lineage_parent_key_scheme = (uint8_t)ECDSA_SECP256K1;
          state->lineage_parent_public_key_len = 33;
        }
        if (!_read_string16(&buf, state->lineage_self_id,
                            CRABS_MAX_USER_ID)) {
          goto fail;
        }
        // v12: the dissolve tombstone flag follows the binding block's fixed
        // fields; the v13 key-chain section follows the block. v11 and older
        // blobs end the block at the self id — the flag byte does not exist
        // there, so the read is gated on version >= 12 and older files keep
        // the fresh-state default (dissolved false).
        if (version >= 12) {
          uint8_t parent_dissolved;
          if (!_read_uint8(&buf, &parent_dissolved)) goto fail;
          if (parent_dissolved > 1) goto fail;
          state->lineage_parent_dissolved = (parent_dissolved == 1);
        }
        state->lineage_parent_bound = true;
        // A10-M6 (T12/T13): exactly ONE chain-construction site per load
        // path. v13 blobs carry the chain on the wire at the end of the
        // binding block; pre-v13 formats persist only the spawn pin, so the
        // chain is synthesized as the single-entry pin chain. A failed
        // allocation refuses the load: a child that trusts nothing silently
        // is worse than no load at all.
        if (version >= 13) {
          // v13: child-side parent key chain. Fail-closed validation: the
          // count is in [1, CRABS_MAX_LINEAGE_KEY_CHAIN] and bounded by the
          // remaining bytes; key versions are strictly increasing (a
          // rotation history cannot revisit or skip-back a version); entry
          // [0].public_key MUST equal the binding block's public key — the
          // chain IS the spawn pin's history, so a mismatch is corruption.
          // entry [0].key_version is NOT pinned to
          // CRABS_LINEAGE_KEY_VERSION_START: forward-only continuity is the
          // accept gate's concern (lineage_child_accept_key_transition),
          // not the loader's.
          uint8_t chain_count;
          if (!_read_uint8(&buf, &chain_count)) goto fail;
          if (chain_count == 0 || chain_count > CRABS_MAX_LINEAGE_KEY_CHAIN) {
            goto fail;
          }
          // v20 entries are scheme-tagged, so the per-entry floor drops to
          // u64 version + scheme(1) + len(4le) + smallest seeded scheme pk.
          const size_t chain_entry_wire_floor =
              version >= 20 ? CRABS_DESER_LINEAGE_CHAIN_ENTRY_WIRE_BYTES_V20
                            : CRABS_DESER_LINEAGE_CHAIN_ENTRY_WIRE_BYTES;
          if (chain_count > (buf.len - buf.offset) / chain_entry_wire_floor) {
            goto fail;
          }
          state->lineage_key_chain = get_clear_memory(
              chain_count * sizeof(lineage_key_chain_entry_t));
          if (state->lineage_key_chain == NULL) goto fail;
          state->lineage_key_chain_count = chain_count;
          for (uint32_t chain_index = 0; chain_index < chain_count;
               chain_index++) {
            lineage_key_chain_entry_t* chain_entry =
                &state->lineage_key_chain[chain_index];
            if (!_read_uint64_le(&buf, &chain_entry->key_version)) goto fail;
            if (version >= 20) {
              if (!_read_scheme_tagged_public_key(
                      &buf, &chain_entry->sig_scheme,
                      &chain_entry->public_key_len,
                      chain_entry->public_key)) {
                goto fail;
              }
            } else {
              // v19 and earlier: fixed 33-byte compressed secp256k1 slot.
              if (!_read_bytes(&buf, chain_entry->public_key, 33)) goto fail;
              chain_entry->sig_scheme = (uint8_t)ECDSA_SECP256K1;
              chain_entry->public_key_len = 33;
            }
            if (chain_index > 0 &&
                chain_entry->key_version <= chain_entry[-1].key_version) {
              goto fail;
            }
          }
          if (!_scheme_tagged_public_key_equal(
                  state->lineage_key_chain[0].sig_scheme,
                  state->lineage_key_chain[0].public_key,
                  state->lineage_key_chain[0].public_key_len,
                  state->lineage_parent_key_scheme,
                  state->lineage_parent_public_key,
                  state->lineage_parent_public_key_len)) {
            goto fail;
          }
        } else {
          // v11/v12: back-fill chain entry [0] from the spawn pin — the pin
          // IS chain[0] by the state's own definition — so the chain-aware
          // verification surfaces (endorsements, tombstones) keep working
          // for revived bound machines.
          state->lineage_key_chain =
              get_clear_memory(sizeof(lineage_key_chain_entry_t));
          if (state->lineage_key_chain == NULL) goto fail;
          state->lineage_key_chain[0].key_version =
              CRABS_LINEAGE_KEY_VERSION_START;
          state->lineage_key_chain[0].sig_scheme =
              state->lineage_parent_key_scheme;
          state->lineage_key_chain[0].public_key_len =
              state->lineage_parent_public_key_len;
          if (state->lineage_parent_public_key_len > CRABS_MAX_PUBLIC_KEY) {
            goto fail;
          }
          memcpy(state->lineage_key_chain[0].public_key,
                 state->lineage_parent_public_key,
                 state->lineage_parent_public_key_len);
          state->lineage_key_chain_count = 1;
        }
      }
      // v13 (A10-M6): parent-side lineage key version + last signed key
      // transition. Present on every v13 blob (bound or not — a root parent
      // carries no binding block but still rotates). Older blobs keep the
      // fresh-state defaults (0 / empty). The transition length is capped by
      // LINEAGE_KEY_TRANSITION_WIRE_MAX AND the remaining buffer before any
      // allocation.
      if (version >= 13) {
        if (!_read_uint64_le(&buf, &state->lineage_key_version)) goto fail;
        uint32_t transition_len;
        if (!_read_uint32_le(&buf, &transition_len)) goto fail;
        if (transition_len > LINEAGE_KEY_TRANSITION_WIRE_MAX) goto fail;
        if (transition_len > buf.len - buf.offset) goto fail;
        if (transition_len > 0) {
          state->lineage_last_key_transition = get_memory(transition_len);
          if (state->lineage_last_key_transition == NULL) goto fail;
          if (!_read_bytes(&buf, state->lineage_last_key_transition,
                           transition_len)) {
            goto fail;
          }
          state->lineage_last_key_transition_len = transition_len;
        }
      }
    }

    // MSK (v10): u8 flag; when 1, u32 sealed_len + sealed bytes. A wrong or
    // absent seal key keeps the FRESH master key from state_create (the
    // substrate-only compat path) — never NULL.
    uint8_t msk_present;
    if (!_read_uint8(&buf, &msk_present)) goto fail;
    if (msk_present > 1) goto fail;   // the flag is boolean on the wire
    if (msk_present != 0) {
      if (msk_section_present != NULL) *msk_section_present = true;
      uint32_t sealed_len;
      if (!_read_uint32_le(&buf, &sealed_len)) goto fail;
      if (sealed_len == 0 || sealed_len > CRABS_DESER_MAX_SEALED_MSK_BYTES) goto fail;
      uint8_t* sealed_blob = get_memory(sealed_len);
      if (sealed_blob == NULL) goto fail;
      if (!_read_bytes(&buf, sealed_blob, sealed_len)) {
        free(sealed_blob);
        goto fail;
      }
      if (seal_key != NULL) {
        uint8_t msk_plain[16384];
        size_t msk_plain_len = 0;
        if (crypto_unseal(seal_key, sealed_blob, sealed_len,
                          msk_plain, sizeof(msk_plain), &msk_plain_len) == CRABS_SUCCESS) {
          abe_master_key_t* restored_master_key =
              crypto_master_key_deserialize(msk_plain, msk_plain_len);
          if (restored_master_key != NULL) {
            crypto_abe_master_key_destroy(state->abe_mk);   // discard fresh key
            state->abe_mk = restored_master_key;
            if (authority_restored != NULL) *authority_restored = true;
          }
        }
        // Cleanse the recovered plaintext whether or not the unseal or the
        // deserialize succeeded — plaintext key material never lingers.
        OPENSSL_cleanse(msk_plain, sizeof(msk_plain));
      }
      OPENSSL_cleanse(sealed_blob, sealed_len);
      free(sealed_blob);
    }
  }

  // Raft ordering module (v16): the namespace-separated module-state
  // section, appended after the lineage/MSK sections. The parse result is
  // stored as a RUNTIME-ONLY snapshot (state->raft_module_state) — the
  // module OBJECT itself is host-created; the host imports the snapshot
  // with crabs_raft_module_import_state. Pre-16 blobs leave the snapshot
  // NULL (no module attached — the zero-default behavior).
  if (version >= 16) {
    uint8_t module_attached;
    if (!_read_uint8(&buf, &module_attached)) goto fail;
    if (module_attached > 1) goto fail;   // the flag is boolean on the wire
    if (module_attached == 1) {
      crabs_raft_module_state_t* module_state =
          (crabs_raft_module_state_t*)get_clear_memory(
              sizeof(crabs_raft_module_state_t));
      if (module_state == NULL) goto fail;
      bool ok = _read_uint8(&buf, &module_state->module_id) &&
                _read_uint64_le(&buf, &module_state->term) &&
                _read_string16(&buf, module_state->voted_for,
                               CRABS_MAX_USER_ID) &&
                _read_uint64_le(&buf, &module_state->commit_index) &&
                _read_uint32_le(&buf, &module_state->log_count);
      ok = ok && module_state->log_count <= CRABS_RAFT_MAX_LOG_ENTRIES &&
           module_state->commit_index <= module_state->log_count;
      // Every entry needs its full framing plus at least one op-wire byte;
      // a count above what the remaining bytes could satisfy refuses the
      // load (same bound-then-allocate discipline as every section above).
      ok = ok && (size_t)module_state->log_count <=
                      (buf.len - buf.offset) / (8 + 8 + 4);

      crabs_raft_entry_persisted_t** entry_tail = &module_state->log;
      for (uint32_t entry_index = 0; ok && entry_index < module_state->log_count;
           entry_index++) {
        crabs_raft_entry_persisted_t* entry =
            (crabs_raft_entry_persisted_t*)get_clear_memory(
                sizeof(crabs_raft_entry_persisted_t));
        ok = ok && _read_uint64_le(&buf, &entry->term) &&
             _read_uint64_le(&buf, &entry->proposal_id) &&
             _read_uint32_le(&buf, &entry->wire_len);
        // v17: wire_len 0 is the leadership NO-OP entry (Raft §8) — a
        // zero-length payload frame is legitimate module history here.
        ok = ok && entry->wire_len <= CRABS_RAFT_MAX_OP_WIRE_BYTES &&
             (size_t)entry->wire_len <= buf.len - buf.offset;
        if (!ok) {
          free(entry);
          break;
        }
        entry->op_wire = entry->wire_len > 0
            ? (uint8_t*)get_memory(entry->wire_len) : NULL;
        if (entry->wire_len > 0 &&
            (entry->op_wire == NULL ||
             !_read_bytes(&buf, entry->op_wire, entry->wire_len))) {
          free(entry->op_wire);
          free(entry);
          ok = false;
          break;
        }
        *entry_tail = entry;
        entry_tail = &entry->next;
      }
      if (!ok) {
        crabs_raft_module_state_destroy(module_state);
        goto fail;
      }
      // Pending-proposal tail (v16 module section, leader-restart resume):
      // uuid + op bytes per entry, restored in traversal order so a
      // save→load→save round-trip is byte-stable. Follower deliveries never
      // read this tail (they ride the commit-delivery credential).
      uint32_t pending_count = 0;
      if (!_read_uint32_le(&buf, &pending_count)) {
        crabs_raft_module_state_destroy(module_state);
        goto fail;
      }
      ok = pending_count <= CRABS_RAFT_MAX_PENDING_PROPOSALS &&
           (size_t)pending_count <= buf.len - buf.offset;
      raft_pending_proposal_t** pending_tail =
          (raft_pending_proposal_t**)&state->raft_pending_proposals;
      for (uint32_t pending_index = 0; ok && pending_index < pending_count;
           pending_index++) {
        raft_pending_proposal_t* pending =
            (raft_pending_proposal_t*)get_clear_memory(
                sizeof(raft_pending_proposal_t));
        ok = ok && _read_bytes(&buf, pending->uuid, CRABS_UUID_SIZE);
        uint32_t pending_op_len = 0;
        if (ok) {
          ok = _read_uint32_le(&buf, &pending_op_len);
        }
        // The pending op is a whole serialized op — the same bound the op
        // cap gives the module log entries; the by-remaining-bytes check
        // completes the bound-then-allocate discipline.
        ok = ok && pending_op_len >= 1 &&
             pending_op_len <= CRABS_RAFT_MAX_OP_WIRE_BYTES &&
             (size_t)pending_op_len <= buf.len - buf.offset;
        if (!ok) {
          free(pending);
          break;
        }
        pending->op_bytes = (uint8_t*)get_memory(pending_op_len);
        if (pending->op_bytes == NULL ||
            !_read_bytes(&buf, pending->op_bytes, pending_op_len)) {
          free(pending->op_bytes);
          free(pending);
          ok = false;
          break;
        }
        pending->op_len = pending_op_len;
        *pending_tail = pending;
        pending_tail = &pending->next;
      }
      if (!ok) {
        crabs_raft_module_state_destroy(module_state);
        goto fail;
      }
      // v17 retry-shelf tail (carried item C): one blocked committed op
      // (op wire + consecutive-failure count) resumes ordering after a
      // restart. Pre-17 blobs carry no tail (that format could not hold a
      // shelf).
      if (version >= 17) {
        uint8_t shelf_present = 0;
        if (!_read_uint8(&buf, &shelf_present) || shelf_present > 1) {
          crabs_raft_module_state_destroy(module_state);
          goto fail;
        }
        if (shelf_present == 1) {
          raft_retry_shelf_t* shelf =
              (raft_retry_shelf_t*)get_clear_memory(sizeof(raft_retry_shelf_t));
          uint32_t shelf_attempt = 0;
          uint32_t shelf_op_len = 0;
          ok = _read_uint32_le(&buf, &shelf_attempt) &&
               _read_uint32_le(&buf, &shelf_op_len);
          ok = ok && shelf_op_len >= 1 &&
               shelf_op_len <= CRABS_RAFT_MAX_OP_WIRE_BYTES &&
               (size_t)shelf_op_len <= buf.len - buf.offset;
          if (ok) {
            shelf->op_wire = (uint8_t*)get_memory(shelf_op_len);
            ok = shelf->op_wire != NULL &&
                 _read_bytes(&buf, shelf->op_wire, shelf_op_len);
          }
          if (!ok) {
            free(shelf->op_wire);
            free(shelf);
            crabs_raft_module_state_destroy(module_state);
            goto fail;
          }
          shelf->op_len = shelf_op_len;
          shelf->attempt_count = shelf_attempt;
          state->raft_retry_shelf = shelf;
        }
      }
      state->raft_module_state = module_state;
    }
  }

  // Retired lineage keys (v19, audit M-8): {key_version, public_key} pairs
  // retained by lineage_key_rotate so stamped manifest attestations stay
  // verifiable after rotation. Pre-v19 blobs carry none (the fields stay at
  // their state_create defaults). v20 keys are scheme-tagged and validated
  // against the registry on read.
  if (version >= 19) {
    uint32_t retired_keys_count = 0;
    if (!_read_uint32_le(&buf, &retired_keys_count)) goto fail;
    // Audit M-4: structural validation mirroring the v13 child key chain —
    // versions strictly increasing (a rotation history cannot revisit or
    // skip-back a version, which also rejects duplicates), the CURRENT
    // installed key version must never appear (a key is retired only after
    // it stops being current), and every stored public key is re-validated
    // (v20: per-scheme; v19: on-curve secp256k1). Without these, an
    // attacker-written blob could inject a fabricated "retired" foreign key
    // and then legitimize it inside stamped manifest provenance.
    // v19 entry wire is a u64 version + 33-byte key = 41 bytes minimum; the
    // v20 floor drops to u64 version + scheme(1) + len(4le) (the pk bytes
    // ride on top and re-validate individually).
    const size_t retired_entry_wire_floor =
        version >= 20 ? CRABS_DESER_RETIRED_KEY_ENTRY_WIRE_BYTES_V20
                      : CRABS_DESER_RETIRED_KEY_ENTRY_WIRE_BYTES;
    if (retired_keys_count > CRABS_MAX_LINEAGE_KEY_CHAIN ||
        (size_t)retired_keys_count > (buf.len - buf.offset) / retired_entry_wire_floor) {
      goto fail;
    }
    if (retired_keys_count > 0) {
      state->lineage_retired_keys =
          get_clear_memory((size_t)retired_keys_count *
                           sizeof(lineage_key_chain_entry_t));
      if (state->lineage_retired_keys == NULL) goto fail;
      state->lineage_retired_keys_count = retired_keys_count;
      for (uint32_t retired_index = 0; retired_index < retired_keys_count;
           retired_index++) {
        lineage_key_chain_entry_t* retired_entry =
            &state->lineage_retired_keys[retired_index];
        if (!_read_uint64_le(&buf, &retired_entry->key_version)) goto fail;
        if (version >= 20) {
          if (!_read_scheme_tagged_public_key(
                  &buf, &retired_entry->sig_scheme,
                  &retired_entry->public_key_len,
                  retired_entry->public_key)) {
            goto fail;
          }
        } else {
          // v19 and earlier: fixed 33-byte compressed secp256k1 slot.
          if (!_read_bytes(&buf, retired_entry->public_key, 33)) goto fail;
          retired_entry->sig_scheme = (uint8_t)ECDSA_SECP256K1;
          retired_entry->public_key_len = 33;
        }
        if (retired_index > 0 &&
            retired_entry->key_version <= retired_entry[-1].key_version) {
          goto fail;
        }
        if (retired_entry->key_version == state->lineage_key_version) {
          goto fail;
        }
        if (!crypto_dispatch_validate_public_key(
                (signature_scheme_e)retired_entry->sig_scheme,
                retired_entry->public_key,
                retired_entry->public_key_len)) {
          goto fail;
        }
      }
      // Audit M-4 (byte-level complement to the version check): the machine's
      // current public key can never co-occur in the retired tail — a blob
      // claiming "the installed key is retired" is self-contradictory.
      // node_identity is host-injected AFTER parse on most load paths, so
      // this fires only where the deserializer embeds it (keys variants
      // restore it inside the same payload); harmless no-op otherwise.
      for (uint32_t retired_index = 0; retired_index < retired_keys_count;
           retired_index++) {
        // Against a host-injected identity (public_key NULL, len 0) the
        // scheme+length gate short-circuits before the byte compare — the
        // gate only fires where the deserializer embedded the identity.
        if (_scheme_tagged_public_key_equal(
                state->lineage_retired_keys[retired_index].sig_scheme,
                state->lineage_retired_keys[retired_index].public_key,
                state->lineage_retired_keys[retired_index].public_key_len,
                state->node_identity.sig_scheme,
                state->node_identity.public_key,
                state->node_identity.public_key_len)) {
          goto fail;
        }
      }
    }
  }

  // A10-L6: require the payload to be fully consumed — every section must end
  // exactly where the checksum begins (the op deserializer precedent, R7-L-6).
  // Trailing bytes mean corruption or a crafted dual-parse blob. All version-
  // gated sections are consumed to the same end for every accepted version, and
  // the sealed path consumes the MSK section identically with or without a seal
  // key, so this invariant holds for every legitimate blob.
  if (buf.offset != buf.len - CRABS_HASH_SIZE) goto fail;

  return state;

fail:
  state_destroy(state);
  return NULL;
}

state_t* crabs_deserialize_state(const uint8_t* data, size_t len) {
  return _deserialize_state_internal(data, len, NULL, NULL, NULL);
}

state_t* crabs_deserialize_state_keys(const uint8_t* data, size_t len,
                                      const uint8_t seal_key[32]) {
  return _deserialize_state_internal(data, len, seal_key, NULL, NULL);
}

state_t* crabs_deserialize_state_keys_reported(const uint8_t* data, size_t len,
                                               const uint8_t seal_key[32],
                                               bool* authority_restored,
                                               bool* msk_section_present) {
  return _deserialize_state_internal(data, len, seal_key, authority_restored,
                                     msk_section_present);
}

// R7-03: append the node-key trailer over the whole blob. The bare SHA-256 is
// not authentication — an attacker who can write the state file can recompute
// it. v20 encodes scheme(1) + len(4le) + sig (the v19-and-earlier blobs kept
// the fixed 64-byte ECDSA slot — still readable); the signing scheme is the
// state's own node identity, so P-384 (and later PQ) identities sign under
// their registry sizes through the generic dispatcher. Returns NULL without
// touching the blob when the state has no valid node key.
static serialized_buffer_t* _append_state_signature(
    serialized_buffer_t* blob, const state_t* state) {
  if (blob == NULL || state == NULL) return NULL;
  if (!state->node_key_valid) return NULL;

  const signature_scheme_e sig_scheme =
      (signature_scheme_e)state->node_identity.sig_scheme;
  const uint32_t signature_size =
      crypto_dispatch_signature_size(sig_scheme);
  if (state->node_identity.private_key == NULL ||
      state->node_identity.private_key_len !=
          crypto_dispatch_secret_key_size(sig_scheme) ||
      signature_size == 0) {
    // An identity whose sizes diverge from the registry must never sign a
    // blob (the verifier would refuse the trailer anyway — refuse loudly).
    return NULL;
  }

  // Trailer = scheme(1) + len(4le) + sig bytes.
  const size_t trailer_len = 1 + sizeof(uint32_t) + signature_size;
  serialized_buffer_t* result =
      serialized_buffer_create(blob->len + trailer_len);
  if (result == NULL) return NULL;
  memcpy(result->data, blob->data, blob->len);

  uint8_t trailer_sig[CRABS_MAX_SIG_SIZE];
  uint32_t trailer_sig_len = 0;
  crabs_error_e rc = crypto_dispatch_sign(
      sig_scheme,
      state->node_identity.private_key, state->node_identity.private_key_len,
      blob->data, blob->len,
      trailer_sig, sizeof(trailer_sig), &trailer_sig_len);
  if (rc == CRABS_SUCCESS) {
    // Defensive post-condition: the dispatcher guarantees the exact registry
    // size, and the trailer layout depends on it.
    if (trailer_sig_len != signature_size) {
      rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    }
  }
  if (rc == CRABS_SUCCESS) {
    uint8_t* trailer = result->data + blob->len;
    trailer[0] = (uint8_t)sig_scheme;
    trailer[1] = (uint8_t)(signature_size & 0xFF);
    trailer[2] = (uint8_t)((signature_size >> 8) & 0xFF);
    trailer[3] = (uint8_t)((signature_size >> 16) & 0xFF);
    trailer[4] = (uint8_t)((signature_size >> 24) & 0xFF);
    memcpy(trailer + 5, trailer_sig, signature_size);
    result->len = blob->len + trailer_len;
  } else {
    serialized_buffer_destroy(result);
    result = NULL;
  }
  OPENSSL_cleanse(trailer_sig, sizeof(trailer_sig));
  return result;
}

// R7-03: authenticated state snapshot. Serializes the state (with its SHA-256
// corruption checksum) and appends a node-key signature over the whole blob
// from the state's node identity.
serialized_buffer_t* crabs_serialize_state_signed(const state_t* state) {
  if (state == NULL) return NULL;
  if (!state->node_key_valid) return NULL;

  serialized_buffer_t* payload = crabs_serialize_state(state);
  if (payload == NULL) return NULL;

  serialized_buffer_t* result = _append_state_signature(payload, state);
  if (result == NULL) {
    serialized_buffer_destroy(payload);
    return NULL;
  }
  serialized_buffer_destroy(payload);
  return result;
}

// Sealed + signed: the full snapshot seals the MSK under seal_key, then the
// node-key trailer covers the WHOLE sealed payload. cli_node_save is the
// canonical caller; the CLI's durability path keeps both at-rest guarantees
// (authority persistence + snapshot authentication) in one serialized form.
serialized_buffer_t* crabs_serialize_state_sealed_signed(
    const state_t* state, const uint8_t seal_key[32]) {
  if (state == NULL || seal_key == NULL) return NULL;
  if (!state->node_key_valid) return NULL;

  serialized_buffer_t* sealed_payload =
      crabs_serialize_state_sealed(state, seal_key);
  if (sealed_payload == NULL) return NULL;

  serialized_buffer_t* result = _append_state_signature(sealed_payload, state);
  if (result == NULL) {
    serialized_buffer_destroy(sealed_payload);
    return NULL;
  }
  serialized_buffer_destroy(sealed_payload);
  return result;
}

// Trailer shape resolution for one known scheme: the sig_len is registry-
// determined, so the scheme byte's position is computable (the sig bytes are
// last, the scheme(1)+len(4le) tag sits directly before them). Both the byte
// at that position AND the 4-byte len field must match — the scheme byte
// alone is a 1-in-256 coincidence, and a shorter registered scheme's
// candidate position can land inside a longer scheme's signature bytes, where
// a payload byte equal to the shorter scheme's id would otherwise split the
// trailer into a wrong shape. A payload must carry at least its magic +
// version header past the trailer.
static bool _state_trailer_shape_for_scheme(
    const uint8_t* data, size_t file_len, uint8_t sig_scheme, uint32_t sig_size,
    crabs_state_signature_view_t* view_out) {
  if (view_out == NULL || sig_size == 0 ||
      file_len < 5 + (size_t)sig_size + 8) {
    return false;
  }
  const size_t tag_offset = file_len - 5 - sig_size;
  if (data[tag_offset] != sig_scheme) {
    return false;
  }
  const uint32_t tag_len =
      (uint32_t)data[tag_offset + 1] | ((uint32_t)data[tag_offset + 2] << 8) |
      ((uint32_t)data[tag_offset + 3] << 16) |
      ((uint32_t)data[tag_offset + 4] << 24);
  if (tag_len != sig_size) {
    return false;
  }
  view_out->payload_len = tag_offset;
  view_out->sig_scheme = sig_scheme;
  view_out->sig = data + file_len - sig_size;
  view_out->sig_len = sig_size;
  return true;
}

// Resolve the trailer shape of a signed snapshot blob: the trailer sits after
// the checksummed payload, and its layout follows the PAYLOAD's serial
// version — v20 and later carry scheme(1) + len(4le) + sig, v19 and earlier
// the fixed CRABS_SIG_SIZE ECDSA slot. The reader peeks the version field at
// bytes 4..8 (magic precedes it). The v20 sig length is registry-determined
// (not a back-offset field — the sig bytes are last), so the shape resolves
// over the seeded scheme candidates — each must match BOTH its scheme byte and
// its registry-exact len field — and exactly one can match an honest blob.
// Returns false when the blob is too short for even a header + trailer or no
// candidate's shape fits — an unsigned blob reports that shape, never a
// fabricated view.
static bool _state_signed_trailer_view(const uint8_t* data, size_t file_len,
                                       crabs_state_signature_view_t* view_out) {
  if (view_out != NULL) {
    view_out->payload_len = 0;
    view_out->sig_scheme = SCHEME_UNSPECIFIED;
    view_out->sig = NULL;
    view_out->sig_len = 0;
  }
  if (data == NULL || file_len < 8 + CRABS_SIG_SIZE || view_out == NULL) {
    return false;
  }
  // bytes 0..4 are the magic; 4..8 the serial version (u32le).
  uint32_t serial_version = (uint32_t)data[4] |
                            ((uint32_t)data[5] << 8) |
                            ((uint32_t)data[6] << 16) |
                            ((uint32_t)data[7] << 24);
  if (serial_version >= 20) {
    signature_scheme_e registered_schemes[CRABS_MAX_REGISTERED_SCHEMES];
    uint32_t registered_count = crypto_sig_scheme_list(
        registered_schemes, CRABS_MAX_REGISTERED_SCHEMES);
    for (uint32_t scheme_index = 0; scheme_index < registered_count;
         scheme_index++) {
      const uint8_t candidate_scheme = (uint8_t)registered_schemes[scheme_index];
      const uint32_t candidate_sig_size = crypto_dispatch_signature_size(
          registered_schemes[scheme_index]);
      if (candidate_sig_size == 0) continue;
      if (_state_trailer_shape_for_scheme(data, file_len, candidate_scheme,
                                          candidate_sig_size, view_out)) {
        return true;
      }
    }
    return false;
  }
  // v19 and earlier: the fixed 64-byte ECDSA trailer, ECDSA_SECP256K1.
  view_out->payload_len = file_len - CRABS_SIG_SIZE;
  view_out->sig_scheme = (uint8_t)ECDSA_SECP256K1;
  view_out->sig = data + file_len - CRABS_SIG_SIZE;
  view_out->sig_len = CRABS_SIG_SIZE;
  return true;
}

bool crabs_state_signed_trailer_view(const uint8_t* data, size_t file_len,
                                     crabs_state_signature_view_t* view_out) {
  return _state_signed_trailer_view(data, file_len, view_out);
}

// R7-03: verify the node-key signature over the blob BEFORE parsing, then
// delegate to the plain deserializer (which checks the SHA-256 corruption
// checksum). The (scheme, pk, pk_len) triple must match the trailer's
// encoded scheme and registry-exact sizes — verification runs through the
// scheme's own dispatcher. The trailer shape resolves from the EXPECTED
// scheme (registry-determined sig size, not a candidate scan) so the verify
// is deterministic; a blob whose trailer does not fit that shape refuses.
// Returns NULL on any verification or parse failure.
state_t* crabs_deserialize_state_signed_ex(const uint8_t* data, size_t len,
                                           signature_scheme_e sig_scheme,
                                           const uint8_t* node_public_key,
                                           uint32_t node_public_key_len) {
  if (data == NULL || node_public_key == NULL) return NULL;
  const uint32_t expected_sig_size = crypto_dispatch_signature_size(sig_scheme);
  const uint32_t expected_pk_size = crypto_dispatch_public_key_size(sig_scheme);
  if (expected_sig_size == 0 || expected_pk_size == 0 ||
      node_public_key_len != expected_pk_size) {
    return NULL;
  }
  // bytes 0..4 are the magic; 4..8 the serial version (u32le). Pre-v20
  // blobs carry the fixed 64-byte ECDSA trailer and verify only under
  // ECDSA_SECP256K1.
  if (len < 8 + expected_sig_size) return NULL;
  const uint32_t serial_version = (uint32_t)data[4] |
                                  ((uint32_t)data[5] << 8) |
                                  ((uint32_t)data[6] << 16) |
                                  ((uint32_t)data[7] << 24);
  crabs_state_signature_view_t view;
  if (serial_version >= 20) {
    if (!_state_trailer_shape_for_scheme(data, len, (uint8_t)sig_scheme,
                                         expected_sig_size, &view)) {
      return NULL;
    }
  } else {
    if (sig_scheme != ECDSA_SECP256K1 || len <= CRABS_SIG_SIZE) return NULL;
    view.payload_len = len - CRABS_SIG_SIZE;
    view.sig = data + len - CRABS_SIG_SIZE;
    view.sig_len = CRABS_SIG_SIZE;
    view.sig_scheme = (uint8_t)ECDSA_SECP256K1;
  }
  if (crypto_dispatch_verify(sig_scheme, node_public_key, node_public_key_len,
                             data, view.payload_len, view.sig, view.sig_len)
          != CRABS_SUCCESS) {
    return NULL;
  }
  return crabs_deserialize_state(data, view.payload_len);
}

// Legacy fixed-size verification surface: ECDSA_SECP256K1 only. A v20 blob
// whose trailer names another scheme refuses here (the trailer genuinely was
// not made by a secp256k1 key).
state_t* crabs_deserialize_state_signed(const uint8_t* data, size_t len,
                                         const uint8_t node_public_key[33]) {
  if (data == NULL || node_public_key == NULL) return NULL;
  return crabs_deserialize_state_signed_ex(data, len, ECDSA_SECP256K1,
                                           node_public_key, 33);
}

// ============================================================
// Operation serialization
// ============================================================
// A10-L7: the op's effective wire/canonical version. Ops parsed from the
// wire carry their stored version (validated 1..CRABS_OP_FORMAT_VERSION);
// in-memory memset-constructed ops may carry 0, which reads as the current
// version. Never invent a future version here.
static uint32_t _op_format_version(const operation_t* op) {
  if (op->op_version >= 1 && op->op_version <= CRABS_OP_FORMAT_VERSION) {
    return op->op_version;
  }
  return CRABS_OP_FORMAT_VERSION;
}

serialized_buffer_t* crabs_serialize_operation(const operation_t* op) {
  if (op == NULL) return NULL;

  // A10-L7: emit the op's declared version so a serialized→deserialized
  // round-trip preserves it (and with it the signed canonical form). The
  // version number tells the reader which of the tail sections below
  // follow, so a low declared version cannot carry content the reader of
  // that version will not parse — refuse such ops instead of silently
  // truncating (silent truncation is the strip attack this audit closes,
  // and would also break the reader's full-consumption check).
  uint32_t wire_version = _op_format_version(op);
  if ((wire_version < 3 && op->dedup.type != DEDUP_NONE) ||
      (wire_version < 4 && op->ordering_system != CRABS_ORDERING_LAMPORT) ||
      (wire_version < 5 && op->attestation_count > 0) ||
      // Write domains: an op declaring v<=5 cannot represent sovereign
      // prefixes on the wire (the reader of that version would not parse the
      // section) — refuse rather than silently drop signed content.
      (wire_version < 6 && op->sovereign_prefix_count > 0)) {
    return NULL;
  }

  write_buf_t* buf = _write_buf_create(1024);

  // Operation format version
  _write_uint32_le(buf, wire_version);
  // v3: adds dedup_spec; v4: adds ordering_system + HLC;
  // v5: adds the parent-attestation section; v6: adds the per-resource
  // sovereign chain prefix section

  // type (length-prefixed string)
  _write_string16(buf, op->type);

  // uuid (16 bytes raw)
  _write_bytes(buf, op->uuid, CRABS_UUID_SIZE);

  // payload (length-prefixed bytes)
  _write_bytes32(buf, op->payload, op->payload_size);

  // resource_count
  _write_uint32_le(buf, op->resource_count);

  // resources (array of length-prefixed strings)
  for (uint32_t i = 0; i < op->resource_count; i++) {
    _write_string16(buf, op->resources[i]);
  }

  // required_state (array of uint8)
  _write_uint32_le(buf, op->resource_count);
  for (uint32_t i = 0; i < op->resource_count; i++) {
    _write_uint8(buf, (uint8_t)op->required_state[i]);
  }

  // next_state (array of uint8)
  _write_uint32_le(buf, op->resource_count);
  for (uint32_t i = 0; i < op->resource_count; i++) {
    _write_uint8(buf, (uint8_t)op->next_state[i]);
  }

  // lock_claim_count
  _write_uint32_le(buf, op->lock_claim_count);

  // lock_claims (for each: resource string + lock_token 32 bytes)
  for (uint32_t i = 0; i < op->lock_claim_count; i++) {
    _write_string16(buf, op->lock_claims[i].resource);
    _write_bytes(buf, op->lock_claims[i].lock_token, CRABS_LOCK_TOKEN_SIZE);
  }

  // policy (length-prefixed string)
  _write_string16(buf, op->policy);

  // signature. v7 replaced the fixed 64-byte slot with a scheme-tagged,
  // length-prefixed form so PQ signatures (ML-DSA-65 is 3309 bytes) round
  // trip without truncation:  sig_scheme(1) + sig_len(4le) + sig bytes.
  // Versions <= 6 keep the fixed 64-byte raw ECDSA slot (unsigned ops there
  // write 64 zero bytes, matching the pre-v7 writer exactly).
  if (wire_version >= 7) {
    _write_uint8(buf, (uint8_t)op->sig_scheme);
    if ((op->signature == NULL) != (op->signature_len == 0)) {
      // Incoherent op state in either direction — NULL sig with a declared
      // length, or bytes with a zero length (which would reparse as an
      // unsigned op) — refuse rather than emit a lying section.
      free(buf->data);
      free(buf);
      return NULL;
    }
    if (op->signature_len > CRABS_MAX_SIG_SIZE) {
      free(buf->data);
      free(buf);
      return NULL;
    }
    _write_uint32_le(buf, op->signature_len);
    if (op->signature != NULL) {
      _write_bytes(buf, op->signature, op->signature_len);
    }
  } else if (op->signature == NULL || op->signature_len == 0) {
    // Unsigned op under the legacy layout: 64 zero bytes.
    uint8_t zero_signature[CRABS_SIG_SIZE] = {0};
    _write_bytes(buf, zero_signature, CRABS_SIG_SIZE);
  } else if (op->signature_len != CRABS_SIG_SIZE) {
    // A v<=6 op must carry the legacy 64-byte signature form; anything else
    // cannot be represented without changing that layout — refuse.
    free(buf->data);
    free(buf);
    return NULL;
  } else {
    _write_bytes(buf, op->signature, CRABS_SIG_SIZE);
  }

  // signer_id (length-prefixed string)
  _write_string16(buf, op->signer_id);

  // signer_key_version
  _write_uint64_le(buf, op->signer_key_version);

  // lamport_time
  _write_uint64_le(buf, op->lamport_time);

  // node_id (length-prefixed string)
  _write_string16(buf, op->node_id);

  // payload_format
  _write_uint8(buf, op->payload_format);

  // v1.3: sig_scheme
  _write_uint8(buf, (uint8_t)op->sig_scheme);

  // v1.3: key_id (length-prefixed string)
  _write_string16(buf, op->key_id);

  // v1.3: co_signer_count + co_signers
  _write_uint32_le(buf, op->co_signer_count);
  for (uint32_t i = 0; i < op->co_signer_count; i++) {
    _write_string16(buf, op->co_signers[i].signer_id);
    _write_string16(buf, op->co_signers[i].key_id);
    _write_uint8(buf, (uint8_t)op->co_signers[i].sig_scheme);
    _write_bytes32(buf, op->co_signers[i].signature, op->co_signers[i].signature_len);
  }

  // v3 (v1.4): dedup_spec. A10-L7: gated on the op's declared version so the
  // wire header and the section set never disagree.
  if (wire_version >= 3) {
    _write_uint8(buf, (uint8_t)op->dedup.type);
    if (op->dedup.type != DEDUP_NONE) {
      _write_string16(buf, op->dedup.tracker_path);
      _write_string16(buf, op->dedup.flag_path);
      _write_string16(buf, op->dedup.condition);
      _write_string16(buf, op->dedup.rejection_message);
      // state_mutation
      _write_uint8(buf, (uint8_t)op->dedup.update.type);
      // R7-L-15: always write all 7 mutation fields, matching the canonical
      // signing form. The prior conditional dropped them for MUTATION_CUSTOM, so
      // an op carrying such fields failed verification after gossip.
      _write_string16(buf, op->dedup.update.set_path);
      _write_string16(buf, op->dedup.update.element_value);
      _write_string16(buf, op->dedup.update.flag_path);
      _write_string16(buf, op->dedup.update.counter_path);
      _write_int64_le(buf, op->dedup.update.delta);
      _write_string16(buf, op->dedup.update.target_path);
      _write_string16(buf, op->dedup.update.value);
    }
  }

  // v4: ordering_system + HLC fields (v1.6 Amd6 §6.2). R7-15: the wire format
  // must cover the same field set as the canonical signing form, otherwise an
  // HLC-ordered op cannot verify after gossip (the deserialized op re-serializes
  // to different bytes).
  if (wire_version >= 4) {
    _write_uint8(buf, (uint8_t)op->ordering_system);
    if (op->ordering_system == CRABS_ORDERING_HLC) {
      _write_uint64_le(buf, op->hlc.physical_seconds);
      _write_uint64_le(buf, op->hlc.physical_nanos);
      _write_uint64_le(buf, op->hlc.logical_counter);
      _write_string16(buf, op->hlc.node_id);
    }
  }

  // v5 (v1.7 §attestation bridge): parent attestations carried by the op.
  // Each entry reuses the attestation wire format verbatim (u32le total
  // length + canonical body + signature, lineage.h), prefixed here by its
  // own u32le length so the transport can never drift from the format
  // attestation_verify consumes. Attestations are NOT part of the canonical
  // signing form: each carries the parent's signature over its own body.
  // Symmetric with the reader's count cap: an over-cap op would serialize
  // into wire the deserializer fail-closes on, so refuse it here instead.
  if (wire_version >= 5) {
    if (op->attestation_count > CRABS_MAX_OP_ATTESTATIONS) {
      free(buf->data);
      free(buf);
      return NULL;
    }
    _write_uint32_le(buf, op->attestation_count);
    for (uint32_t attestation_index = 0;
         attestation_index < op->attestation_count; attestation_index++) {
      uint8_t attestation_wire[CRABS_ATTESTATION_WIRE_MAX];
      size_t attestation_wire_len = attestation_serialize(
          &op->attestations[attestation_index],
          attestation_wire, sizeof(attestation_wire));
      if (attestation_wire_len == 0) {
        // A structurally broken attestation (unterminated field) cannot be
        // faithfully transported — refuse the op instead of truncating it.
        free(buf->data);
        free(buf);
        return NULL;
      }
      _write_uint32_le(buf, (uint32_t)attestation_wire_len);
      _write_bytes(buf, attestation_wire, attestation_wire_len);
    }
  }

  // v6 (write domains): per-resource sovereign chain prefixes. This is the
  // LAST section on the wire. Presence convention mirrors the attestation
  // section: the u8 count is ALWAYS written under the version gate (no
  // absence flag), so a v6 reader consumes exactly one byte even for a
  // non-sovereign op. Unlike attestations, the prefixes ARE part of the
  // canonical signing form (v4) — they are DOMAIN_CHECK inputs, so a relay
  // must not be able to rewire them. Symmetric with the reader's count cap:
  // an over-cap op would serialize into wire the deserializer fail-closes
  // on, so refuse it here instead.
  if (wire_version >= 6) {
    if (op->sovereign_prefix_count > CRABS_MAX_RESOURCES) {
      free(buf->data);
      free(buf);
      return NULL;
    }
    _write_uint8(buf, (uint8_t)op->sovereign_prefix_count);
    for (uint32_t prefix_index = 0;
         prefix_index < op->sovereign_prefix_count; prefix_index++) {
      _write_uint64_le(buf, op->sovereign_prefixes[prefix_index].item_seq);
      _write_bytes(buf, op->sovereign_prefixes[prefix_index].prev_item_digest,
                   CRABS_HASH_SIZE);
    }
  }

  // Create output
  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;

  free(buf->data);
  free(buf);
  return result;
}

operation_t* crabs_deserialize_operation(const uint8_t* data, size_t len) {
  if (data == NULL || len == 0) return NULL;

  read_buf_t buf;
  buf.data = data;
  buf.len = len;
  buf.offset = 0;

  operation_t* op = operation_create("");
  if (op == NULL) return NULL;

  // Operation format version
  uint32_t op_version;
  if (!_read_uint32_le(&buf, &op_version)) goto fail;
  if (op_version < 1 || op_version > CRABS_OP_FORMAT_VERSION) goto fail;
  // A10-L7: keep the parsed version on the op. It is part of the signed
  // canonical form (signing format v3), so verify paths must re-serialize
  // the op at exactly the version the signer declared. Discarding it (the
  // prior behavior) let a relay strip the attestation/dedup/HLC tail by
  // downgrading the version byte while the signature still verified.
  op->op_version = op_version;

  // type
  if (!_read_string16(&buf, op->type, CRABS_MAX_OP_NAME)) goto fail;

  // uuid
  if (!_read_bytes(&buf, op->uuid, CRABS_UUID_SIZE)) goto fail;

  // payload
  uint8_t* payload = NULL;
  uint32_t payload_size = 0;
  if (!_read_bytes32(&buf, &payload, &payload_size)) goto fail;
  op->payload = payload;
  op->payload_size = payload_size;

  // resource_count
  uint32_t resource_count;
  if (!_read_uint32_le(&buf, &resource_count)) goto fail;
  if (resource_count > CRABS_MAX_RESOURCES) goto fail;
  op->resource_count = resource_count;

  // resources
  if (resource_count > 0) {
    op->resources = get_clear_memory(resource_count * CRABS_MAX_USER_ID);
    for (uint32_t i = 0; i < resource_count; i++) {
      if (!_read_string16(&buf, op->resources[i], CRABS_MAX_USER_ID)) goto fail;
    }
  }

  // required_state
  uint32_t rs_count;
  if (!_read_uint32_le(&buf, &rs_count)) goto fail;
  if (rs_count > CRABS_MAX_RESOURCES) goto fail;
  // The executor indexes op->required_state[i] for i < resource_count, so the
  // counts must match to avoid an out-of-bounds read on a malformed op.
  if (rs_count != resource_count) goto fail;
  if (rs_count > 0) {
    op->required_state = get_clear_memory(rs_count * sizeof(protocol_state_e));
    for (uint32_t i = 0; i < rs_count; i++) {
      uint8_t ps;
      if (!_read_uint8(&buf, &ps)) goto fail;
      op->required_state[i] = (protocol_state_e)ps;
    }
  }

  // next_state
  uint32_t ns_count;
  if (!_read_uint32_le(&buf, &ns_count)) goto fail;
  if (ns_count > CRABS_MAX_RESOURCES) goto fail;
  if (ns_count != resource_count) goto fail;
  if (ns_count > 0) {
    op->next_state = get_clear_memory(ns_count * sizeof(protocol_state_e));
    for (uint32_t i = 0; i < ns_count; i++) {
      uint8_t ps;
      if (!_read_uint8(&buf, &ps)) goto fail;
      op->next_state[i] = (protocol_state_e)ps;
    }
  }

  // lock_claim_count
  uint32_t lc_count;
  if (!_read_uint32_le(&buf, &lc_count)) goto fail;
  if (lc_count > CRABS_MAX_RESOURCES) goto fail;
  op->lock_claim_count = lc_count;

  // lock_claims
  if (lc_count > 0) {
    op->lock_claims = get_clear_memory(lc_count * sizeof(lock_claim_t));
    for (uint32_t i = 0; i < lc_count; i++) {
      if (!_read_string16(&buf, op->lock_claims[i].resource, CRABS_MAX_USER_ID)) goto fail;
      if (!_read_bytes(&buf, op->lock_claims[i].lock_token, CRABS_LOCK_TOKEN_SIZE)) goto fail;
    }
  }

  // policy
  if (!_read_string16(&buf, op->policy, CRABS_MAX_POLICY_EXPR)) goto fail;

  // signature. v7 form: sig_scheme(1) + sig_len(4le) + sig bytes — with
  // bounds validated BEFORE any allocation. Version <= 6 form: the fixed
  // 64-byte raw ECDSA slot, parsed into the same heap representation with
  // signature_len = CRABS_SIG_SIZE. sig_len == 0 is the wire form of an
  // unsigned op (the pre-v7 64-zero-bytes slot) and parses to
  // signature == NULL — the verify step fails closed on it.
  uint8_t signature_scheme_leading = 0;
  if (op_version >= 7) {
    if (!_read_uint8(&buf, &signature_scheme_leading)) goto fail;
    uint32_t sig_len;
    if (!_read_uint32_le(&buf, &sig_len)) goto fail;
    if (sig_len > CRABS_MAX_SIG_SIZE) goto fail;
    if (sig_len > buf.len - buf.offset) goto fail;
    if (sig_len > 0) {
      uint8_t* sig_bytes = get_memory(sig_len);
      if (sig_bytes == NULL) goto fail;
      if (!_read_bytes(&buf, sig_bytes, sig_len)) {
        free(sig_bytes);
        goto fail;
      }
      op->signature = sig_bytes;
      op->signature_len = sig_len;
    }
  } else {
    uint8_t legacy_signature[CRABS_SIG_SIZE];
    if (!_read_bytes(&buf, legacy_signature, CRABS_SIG_SIZE)) goto fail;
    if (operation_signature_set(op, legacy_signature, CRABS_SIG_SIZE) !=
        CRABS_SUCCESS) {
      goto fail;
    }
  }

  // signer_id
  if (!_read_string16(&buf, op->signer_id, CRABS_MAX_USER_ID)) goto fail;

  // signer_key_version
  if (!_read_uint64_le(&buf, &op->signer_key_version)) goto fail;

  // lamport_time
  if (!_read_uint64_le(&buf, &op->lamport_time)) goto fail;

  // node_id
  if (!_read_string16(&buf, op->node_id, CRABS_MAX_USER_ID)) goto fail;

  // payload_format
  uint8_t pf;
  if (!_read_uint8(&buf, &pf)) goto fail;
  op->payload_format = pf;

  // v1.3: sig_scheme
  uint8_t scheme;
  if (!_read_uint8(&buf, &scheme)) goto fail;
  op->sig_scheme = (signature_scheme_e)scheme;
  // v7 carries the scheme tag beside the signature too (writer emits the
  // same op->sig_scheme in both places) — a mismatching wire is a forged or
  // hand-built op; fail closed rather than trust the trailing byte alone.
  if (op_version >= 7 && signature_scheme_leading != scheme) goto fail;

  // v1.3: key_id (length-prefixed string)
  if (!_read_string16(&buf, op->key_id, CRABS_MAX_KEY_ID)) goto fail;

  // v1.3: co_signer_count + co_signers
  uint32_t cs_count;
  if (!_read_uint32_le(&buf, &cs_count)) goto fail;
  op->co_signer_count = cs_count;
  if (cs_count > 0) {
    if (cs_count > CRABS_MAX_CO_SIGNERS) goto fail;
    op->co_signers = get_clear_memory(cs_count * sizeof(co_signature_t));
    for (uint32_t co_signer_index = 0; co_signer_index < cs_count;
         co_signer_index++) {
      co_signature_t* co_signer = &op->co_signers[co_signer_index];
      if (!_read_string16(&buf, co_signer->signer_id, CRABS_MAX_USER_ID)) goto fail;
      if (!_read_string16(&buf, co_signer->key_id, CRABS_MAX_KEY_ID)) goto fail;
      uint8_t cs_scheme;
      if (!_read_uint8(&buf, &cs_scheme)) goto fail;
      co_signer->sig_scheme = (signature_scheme_e)cs_scheme;
      uint8_t* cs_sig = NULL;
      uint32_t cs_sig_len = 0;
      if (!_read_bytes32(&buf, &cs_sig, &cs_sig_len)) goto fail;
      // Co-signatures are variable length (op-wire v7 heap form; PQ schemes
      // fit). Bound before keeping the allocation; an empty entry stays
      // NULL/0 (fails closed at verify, same as the pre-v7 64-zero-pad).
      if (cs_sig != NULL && cs_sig_len > CRABS_MAX_SIG_SIZE) {
        free(cs_sig);
        goto fail;
      }
      co_signer->signature = cs_sig;      // ownership moves into op
      co_signer->signature_len = cs_sig_len;
    }
  }

  // v3: dedup_spec (only for version >= 3)
  if (op_version >= 3) {
    uint8_t dedup_type;
    if (!_read_uint8(&buf, &dedup_type)) goto fail;
    op->dedup.type = (dedup_type_e)dedup_type;

    if (op->dedup.type != DEDUP_NONE) {
      if (!_read_string16(&buf, op->dedup.tracker_path, CRABS_MAX_DEDUP_PATH)) goto fail;
      if (!_read_string16(&buf, op->dedup.flag_path, CRABS_MAX_DEDUP_PATH)) goto fail;
      if (!_read_string16(&buf, op->dedup.condition, CRABS_MAX_POLICY_EXPR)) goto fail;
      if (!_read_string16(&buf, op->dedup.rejection_message, CRABS_MAX_DEDUP_MESSAGE)) goto fail;

      // state_mutation
      uint8_t mut_type;
      if (!_read_uint8(&buf, &mut_type)) goto fail;
      op->dedup.update.type = (mutation_type_e)mut_type;

      // R7-L-15: always read all 7 mutation fields, matching the canonical
      // signing form (the writer now always emits them).
      if (!_read_string16(&buf, op->dedup.update.set_path, CRABS_MAX_DEDUP_PATH)) goto fail;
      if (!_read_string16(&buf, op->dedup.update.element_value, CRABS_MAX_USER_ID)) goto fail;
      if (!_read_string16(&buf, op->dedup.update.flag_path, CRABS_MAX_DEDUP_PATH)) goto fail;
      if (!_read_string16(&buf, op->dedup.update.counter_path, CRABS_MAX_DEDUP_PATH)) goto fail;
      if (!_read_int64_le(&buf, &op->dedup.update.delta)) goto fail;
      if (!_read_string16(&buf, op->dedup.update.target_path, CRABS_MAX_DEDUP_PATH)) goto fail;
      if (!_read_string16(&buf, op->dedup.update.value, CRABS_MAX_DEDUP_PATH)) goto fail;
    }
  }

  // v4: ordering_system + HLC fields (v1.6 Amd6 §6.2). Older versions default
  // to LAMPORT (zero-init) with no HLC fields.
  if (op_version >= 4) {
    uint8_t ordering;
    if (!_read_uint8(&buf, &ordering)) goto fail;
    op->ordering_system = (crabs_ordering_system_e)ordering;
    if (op->ordering_system == CRABS_ORDERING_HLC) {
      if (!_read_uint64_le(&buf, &op->hlc.physical_seconds)) goto fail;
      if (!_read_uint64_le(&buf, &op->hlc.physical_nanos)) goto fail;
      // Audit A-4: fail closed on nanos >= 1e9, matching
      // crabs_hlc_deserialize. A nanos overflow on the wire would freeze
      // crabs_hlc_next (the normalize carry never terminates in one step and
      // the comparisons misorder) if the received HLC were ever adopted.
      if (op->hlc.physical_nanos >= 1000000000ULL) goto fail;
      if (!_read_uint64_le(&buf, &op->hlc.logical_counter)) goto fail;
      if (!_read_string16(&buf, op->hlc.node_id, CRABS_HLC_NODE_ID_SIZE)) goto fail;
    }
  }

  // v5 (v1.7 §attestation bridge): parent attestations. Older versions
  // default to none (zero-init).
  if (op_version >= 5) {
    uint32_t attestation_count;
    if (!_read_uint32_le(&buf, &attestation_count)) goto fail;
    if (attestation_count > CRABS_MAX_OP_ATTESTATIONS) goto fail;
    op->attestation_count = attestation_count;
    if (attestation_count > 0) {
      op->attestations = get_clear_memory(attestation_count * sizeof(attestation_t));
      for (uint32_t attestation_index = 0;
           attestation_index < attestation_count; attestation_index++) {
        uint32_t attestation_wire_len;
        if (!_read_uint32_le(&buf, &attestation_wire_len)) goto fail;
        if (attestation_wire_len > CRABS_ATTESTATION_WIRE_MAX ||
            buf.offset + attestation_wire_len > buf.len) {
          goto fail;
        }
        attestation_t* parsed = attestation_deserialize(
            buf.data + buf.offset, attestation_wire_len);
        if (parsed == NULL) goto fail;
        // Value copy borrows the heap signature block (the attestation_t
        // convention): move ownership into the op's array slot and free
        // only the shell struct.
        op->attestations[attestation_index] = *parsed;
        parsed->signature = NULL;
        attestation_destroy(parsed);
        buf.offset += attestation_wire_len;
      }
    }
  }

  // v6 (write domains): per-resource sovereign chain prefixes. Older
  // versions carry none (zero-init). The u8 count is always present under
  // the version gate (writer mirrors this), so there is no absence flag.
  if (op_version >= 6) {
    uint8_t prefix_count;
    if (!_read_uint8(&buf, &prefix_count)) goto fail;
    if (prefix_count > CRABS_MAX_RESOURCES) goto fail;
    // Bound the section against remaining bytes before consuming entries:
    // each entry costs 8 (u64le item_seq) + CRABS_HASH_SIZE wire bytes.
    if (prefix_count >
        (buf.len - buf.offset) / (sizeof(uint64_t) + CRABS_HASH_SIZE)) {
      goto fail;
    }
    op->sovereign_prefix_count = prefix_count;
    for (uint32_t prefix_index = 0; prefix_index < prefix_count;
         prefix_index++) {
      if (!_read_uint64_le(&buf,
              &op->sovereign_prefixes[prefix_index].item_seq)) goto fail;
      if (!_read_bytes(&buf,
              op->sovereign_prefixes[prefix_index].prev_item_digest,
              CRABS_HASH_SIZE)) goto fail;
    }
  }

  // R7-L-6: require full consumption of the buffer. Trailing bytes would let
  // arbitrary data be appended to a signed op without invalidating it.
  if (buf.offset != buf.len) goto fail;

  return op;

fail:
  operation_destroy(op);
  return NULL;
}

// ============================================================
// ============================================================
// Public OT Serialization Functions
// ============================================================

serialized_buffer_t* crabs_serialize_ot_op(const crabs_ot_operation_t* op) {
  if (op == NULL) return NULL;
  write_buf_t* buf = _write_buf_create(256);
  _serialize_ot_op(buf, op);

  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;
  free(buf->data);
  free(buf);
  return result;
}

crabs_ot_operation_t* crabs_deserialize_ot_op(const uint8_t* data, size_t len) {
  if (data == NULL || len == 0) return NULL;
  read_buf_t buf;
  buf.data = data;
  buf.len = len;
  buf.offset = 0;

  crabs_ot_operation_t* op = crabs_ot_operation_create();
  if (op == NULL) return NULL;
  if (!_deserialize_ot_op(&buf, op)) {
    crabs_ot_operation_destroy(op);
    return NULL;
  }
  // pass-3 LOW: full consumption — trailing bytes are an unvalidated tail
  // (R7-L-6 discipline; the state-file and operation readers enforce this,
  // the OT op reader did not).
  if (buf.offset != buf.len) {
    crabs_ot_operation_destroy(op);
    return NULL;
  }
  return op;
}

serialized_buffer_t* crabs_serialize_ot_op_log(const crabs_ot_operation_t* ops, uint32_t count) {
  if (ops == NULL || count == 0) return NULL;
  write_buf_t* buf = _write_buf_create(64 + count * 256);

  _write_uint32_le(buf, count);
  for (uint32_t i = 0; i < count; i++) {
    _serialize_ot_op(buf, &ops[i]);
  }

  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;
  free(buf->data);
  free(buf);
  return result;
}

uint32_t crabs_deserialize_ot_op_log(const uint8_t* data, size_t len,
                                      crabs_ot_operation_t** ops_out) {
  if (data == NULL || len < 4 || ops_out == NULL) return 0;

  read_buf_t buf;
  buf.data = data;
  buf.len = len;
  buf.offset = 0;

  uint32_t count;
  if (!_read_uint32_le(&buf, &count)) return 0;
  if (count == 0 || count > 1024) return 0;

  crabs_ot_operation_t* ops = get_clear_memory(sizeof(crabs_ot_operation_t) * count);
  if (ops == NULL) return 0;

  for (uint32_t i = 0; i < count; i++) {
    crabs_ot_operation_init(&ops[i]);
    if (!_deserialize_ot_op(&buf, &ops[i])) {
      // Free already-parsed ops
      for (uint32_t j = 0; j < i; j++) {
        if (ops[j].payload != NULL) free(ops[j].payload);
      }
      free(ops);
      *ops_out = NULL;
      return 0;
    }
  }

  // pass-3 LOW: full consumption — trailing bytes are an unvalidated tail
  // (R7-L-6 discipline).
  if (buf.offset != buf.len) {
    for (uint32_t op_index = 0; op_index < count; op_index++) {
      if (ops[op_index].payload != NULL) free(ops[op_index].payload);
    }
    free(ops);
    *ops_out = NULL;
    return 0;
  }

  *ops_out = ops;
  return count;
}

serialized_buffer_t* crabs_serialize_bst(const crabs_bst_node_t* root) {
  write_buf_t* buf = _write_buf_create(128);

  uint32_t node_count = _count_bst_nodes(root);
  _write_uint32_le(buf, node_count);
  _serialize_bst_recursive(buf, root);

  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;
  free(buf->data);
  free(buf);
  return result;
}

crabs_bst_node_t* crabs_deserialize_bst(const uint8_t* data, size_t len) {
  if (data == NULL || len < 4) return NULL;

  read_buf_t buf;
  buf.data = data;
  buf.len = len;
  buf.offset = 0;

  uint32_t node_count;
  if (!_read_uint32_le(&buf, &node_count)) return NULL;
  if (node_count == 0) return NULL;

  // pass-3 LOW: the declared node count MUST equal the number of nodes the
  // tree actually parses to — a mismatch is a non-canonical blob (an
  // under-declared count smuggles trailing structure; an over-declared one
  // misreports the tree).
  uint32_t parsed_nodes = 0;
  crabs_bst_node_t* root = _deserialize_bst_recursive(&buf, 0, &parsed_nodes);
  if (root == NULL) return NULL;
  if (parsed_nodes != node_count) {
    crabs_bst_destroy(root);
    return NULL;
  }
  return root;
}

serialized_buffer_t* crabs_serialize_ot_data(const crabs_ot_data_item_t* item) {
  if (item == NULL) return NULL;

  write_buf_t* buf = _write_buf_create(512);

  // ot_type_id
  _write_uint32_le(buf, item->ot_type_id);

  // op_log
  _write_uint32_le(buf, item->op_log_count);
  for (uint32_t i = 0; i < item->op_log_count; i++) {
    _serialize_ot_op(buf, &item->op_log[i]);
  }

  // position_map (BST)
  uint32_t bst_count = _count_bst_nodes(item->position_map);
  _write_uint32_le(buf, bst_count);
  _serialize_bst_recursive(buf, item->position_map);

  // priority_counters
  _write_uint32_le(buf, item->priority_counter_count);
  for (uint32_t i = 0; i < item->priority_counter_count; i++) {
    _write_uint64_le(buf, item->priority_counters[i]);
  }

  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;
  free(buf->data);
  free(buf);
  return result;
}

crabs_ot_data_item_t* crabs_deserialize_ot_data(const uint8_t* data, size_t len,
                                                  uint32_t ot_type_id) {
  if (data == NULL || len == 0) return NULL;

  read_buf_t buf;
  buf.data = data;
  buf.len = len;
  buf.offset = 0;

  crabs_ot_data_item_t* item = crabs_ot_data_item_create(ot_type_id);
  if (item == NULL) return NULL;

  // ot_type_id
  uint32_t type_id;
  if (!_read_uint32_le(&buf, &type_id)) goto fail;
  // pass-3 LOW: the wire-carried type id MUST agree with the caller's
  // expected type — a disagreeing id is a smuggled cross-type blob.
  if (type_id != ot_type_id) goto fail;

  // op_log
  uint32_t op_count;
  if (!_read_uint32_le(&buf, &op_count)) goto fail;
  if (op_count > CRABS_OT_OP_LOG_MAX) goto fail;
  // Audit H-G: bound the allocation to remaining buffer. Audit M-1b: the
  // true per-op wire minimum is ~120 bytes (80-byte op id + fixed-width
  // fields, zero-length payload and deps), not 1 — the old 1-byte/op bound
  // let a ~1MB blob drive a ~1.4GB pre-allocation (each op is ~1.4KB in
  // RAM) and the aborting allocator turned that into a remote crash.
  if (op_count > (buf.len - buf.offset) / CRABS_OT_OP_MIN_WIRE_SIZE) goto fail;
  if (op_count > 0) {
    free(item->op_log);
    item->op_log = get_clear_memory(sizeof(crabs_ot_operation_t) * op_count);
    if (item->op_log == NULL) goto fail;
    item->op_log_capacity = op_count;
    for (uint32_t i = 0; i < op_count; i++) {
      crabs_ot_operation_init(&item->op_log[i]);
      if (!_deserialize_ot_op(&buf, &item->op_log[i])) {
        item->op_log_count = i; // Free payloads of already-parsed ops
        goto fail;
      }
    }
    item->op_log_count = op_count;
  }

  // position_map (BST)
  uint32_t bst_count;
  if (!_read_uint32_le(&buf, &bst_count)) goto fail;
  if (bst_count > 0) {
    // pass-3 LOW: the declared position-map count MUST equal the number of
    // BST nodes actually parsed (same canonicality gate as
    // crabs_deserialize_bst).
    uint32_t parsed_nodes = 0;
    item->position_map = _deserialize_bst_recursive(&buf, 0, &parsed_nodes);
    if (item->position_map == NULL) goto fail;
    if (parsed_nodes != bst_count) goto fail;
  }

  // priority_counters
  uint32_t pc_count;
  if (!_read_uint32_le(&buf, &pc_count)) goto fail;
  // Audit H-G: bound the allocation to remaining buffer. 4 wire bytes could
  // request ~34 GiB; the aborting allocator turns a tiny packet into a DoS.
  if (pc_count > (buf.len - buf.offset) / sizeof(uint64_t)) goto fail;
  if (pc_count > 0) {
    item->priority_counters = get_clear_memory(sizeof(uint64_t) * pc_count);
    if (item->priority_counters == NULL) goto fail;
    item->priority_counter_count = pc_count;
    for (uint32_t i = 0; i < pc_count; i++) {
      if (!_read_uint64_le(&buf, &item->priority_counters[i])) goto fail;
    }
  }

  // pass-3 LOW: full consumption — trailing bytes are an unvalidated tail
  // (R7-L-6 discipline; every other reader in this file enforces it).
  if (buf.offset != buf.len) goto fail;

  // Initialize transform matrix for this type
  crabs_transform_matrix_init(item);

  return item;

fail:
  crabs_ot_data_item_destroy(item);
  return NULL;
}

// ============================================================
// Canonical encoding for signing (§7.5)
// ============================================================
serialized_buffer_t* crabs_serialize_for_signing(const operation_t* op) {
  if (op == NULL) return NULL;
  // An over-cap prefix count would index past the inline array on
  // operation_t — refuse, mirroring the wire serializer's discipline.
  if (op->sovereign_prefix_count > CRABS_MAX_RESOURCES) return NULL;

  write_buf_t* buf = _write_buf_create(1024);

  // 0. Domain-separation tag + canonical-form version. This MUST change
  // whenever the signed field set changes, so that signatures from one
  // version do not verify against another.
  _write_uint8(buf, 0x43); // 'C'
  _write_uint8(buf, 0x52); // 'R'
  _write_uint8(buf, 0x41); // 'A'
  _write_uint8(buf, 0x42); // 'B'
  // signing-format version 4 (write domains): adds the per-resource
  // sovereign chain prefixes to the signed bytes (field 19 below). Under
  // version 4's predecessor, a writer could sign an op and then rewire its
  // item_seq prefix — the same rewind-to-strip class the version-3 bump
  // closed for op_version. v3 (A10-L7) had added op_version to the signed
  // bytes for the analogous attestation/dedup/HLC downgrade-strip attack.
  // Signatures minted under earlier versions no longer verify — the version
  // byte is consumed only as domain separation (nothing parses the signing
  // form), so every signer and every verifier must run the same
  // signing-format version.
  _write_uint8(buf, CRABS_SIGNING_FORMAT_VERSION);

  // 1. op.type (length-prefixed string)
  _write_string16(buf, op->type);

  // 1b. op.op_version (uint32) — A10-L7: binds the declared wire version to
  // the signature, so the downgrade-strip rewrite above re-serializes to
  // different bytes and fails verification.
  _write_uint32_le(buf, _op_format_version(op));

  // 2. op.uuid (16 bytes raw)
  _write_bytes(buf, op->uuid, CRABS_UUID_SIZE);

  // 3. op.payload_format (uint8) — included so the format byte cannot be
  // flipped after signing without invalidating the signature.
  _write_uint8(buf, op->payload_format);

  // 4. op.payload (length-prefixed bytes)
  _write_bytes32(buf, op->payload, op->payload_size);

  // 5. op.resources (length-prefixed array of length-prefixed strings)
  _write_uint32_le(buf, op->resource_count);
  for (uint32_t i = 0; i < op->resource_count; i++) {
    _write_string16(buf, op->resources[i]);
  }

  // 6. op.required_state (array of uint8)
  _write_uint32_le(buf, op->resource_count);
  for (uint32_t i = 0; i < op->resource_count; i++) {
    _write_uint8(buf, (uint8_t)op->required_state[i]);
  }

  // 7. op.next_state (array of uint8)
  _write_uint32_le(buf, op->resource_count);
  for (uint32_t i = 0; i < op->resource_count; i++) {
    _write_uint8(buf, (uint8_t)op->next_state[i]);
  }

  // 8. op.lock_claims (for each: resource length-prefixed string, then 32 bytes lock_token)
  _write_uint32_le(buf, op->lock_claim_count);
  for (uint32_t i = 0; i < op->lock_claim_count; i++) {
    _write_string16(buf, op->lock_claims[i].resource);
    _write_bytes(buf, op->lock_claims[i].lock_token, CRABS_LOCK_TOKEN_SIZE);
  }

  // 9. op.policy (length-prefixed string)
  _write_string16(buf, op->policy);

  // 10. op.signer_id (length-prefixed string)
  _write_string16(buf, op->signer_id);

  // 11. op.signer_key_version (uint64)
  _write_uint64_le(buf, op->signer_key_version);

  // 12. op.lamport_time (uint64)
  _write_uint64_le(buf, op->lamport_time);

  // 13. op.node_id (length-prefixed string)
  _write_string16(buf, op->node_id);

  // 14. op.sig_scheme (uint8)
  _write_uint8(buf, (uint8_t)op->sig_scheme);

  // 15. op.key_id (length-prefixed string)
  _write_string16(buf, op->key_id);

  // 16. op.dedup (v1.4 — full spec included in canonical form per §7.5).
  // The state_mutation and rejection_message MUST be signed, otherwise a
  // relay could tamper with the mutation (e.g., change a counter delta)
  // without invalidating the signature.
  _write_uint8(buf, (uint8_t)op->dedup.type);
  _write_string16(buf, op->dedup.tracker_path);
  _write_string16(buf, op->dedup.flag_path);
  _write_string16(buf, op->dedup.condition);
  _write_string16(buf, op->dedup.rejection_message);
  // state_mutation
  _write_uint8(buf, (uint8_t)op->dedup.update.type);
  _write_string16(buf, op->dedup.update.set_path);
  _write_string16(buf, op->dedup.update.element_value);
  _write_string16(buf, op->dedup.update.flag_path);
  _write_string16(buf, op->dedup.update.counter_path);
  _write_int64_le(buf, op->dedup.update.delta);
  _write_string16(buf, op->dedup.update.target_path);
  _write_string16(buf, op->dedup.update.value);

  // 17. op.ordering_system (v1.6 Amd6 §6.2: uint8 discriminator)
  _write_uint8(buf, (uint8_t)op->ordering_system);

  // 18. Ordering fields (v1.6 Amd6 §6.2: conditional on ordering_system)
  if (op->ordering_system == CRABS_ORDERING_HLC) {
    // HLC: physical_seconds, physical_nanos, logical_counter, node_id
    _write_uint64_le(buf, op->hlc.physical_seconds);
    _write_uint64_le(buf, op->hlc.physical_nanos);
    _write_uint64_le(buf, op->hlc.logical_counter);
    _write_string16(buf, op->hlc.node_id);
  }
  // Lamport: lamport_time is already included at position 12

  // 19. op.sovereign_prefixes (write domains, op format v6): per-resource
  // chain prefixes. Signed unconditionally — the prefixes are part of the
  // op's identity as DOMAIN_CHECK inputs regardless of the declared wire
  // version (the WIRE serializer refuses to emit a v<=5 op carrying prefix
  // content; the canonical form always covers what the op carries). The
  // count byte is always written, mirroring fields 5..8, so a non-sovereign
  // op contributes exactly one 0x00 byte here.
  _write_uint8(buf, (uint8_t)op->sovereign_prefix_count);
  for (uint32_t prefix_index = 0;
       prefix_index < op->sovereign_prefix_count; prefix_index++) {
    _write_uint64_le(buf, op->sovereign_prefixes[prefix_index].item_seq);
    _write_bytes(buf, op->sovereign_prefixes[prefix_index].prev_item_digest,
                 CRABS_HASH_SIZE);
  }

  // Create output
  serialized_buffer_t* result = serialized_buffer_create(buf->offset);
  memcpy(result->data, buf->data, buf->offset);
  result->len = buf->offset;

  free(buf->data);
  free(buf);
  return result;
}
