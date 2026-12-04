//
// Created by victor on 3/30/25.
//

#include "data_model.h"
#include "../Attribute/attribute_machine.h"
#include "../Lineage/lineage.h"
#include "../Scheduler/scheduler.h"
#include "../Trigger/trigger.h"
#include "../Crypto/crypto.h"
#include "../TxManager/tx_manager.h"
#include "../OT/ot_ordered_set.h"
#include "../OT/ot_document.h"
#include "../OT/ot_tree.h"
#include "../CRDT/crdt_merge.h"
#include "../CRDT/one_shot.h"
#include "../Raft/raft_module.h"
#include "../Serialization/serialization.h"
#include "../Util/allocator.h"
#include <openssl/crypto.h>
#include <string.h>
#include <stdlib.h>

const data_type_definition_t CRABS_BUILTIN_TYPES[10] = {
  {0x01, "COUNTER",        false},
  {0x02, "PN_COUNTER",     true},
  {0x03, "SET",            false},
  {0x04, "2P_SET",         false},
  {0x05, "REGISTER",       false},
  {0x06, "DOCUMENT",       false},
  {0x07, "RESOURCE",       true},
  {0x08, "ONE_SHOT_SET",   false},
  {0x09, "ONE_SHOT_FLAG",  false},
  {0xFF, "CUSTOM",         false},
};

// Canonical (data_type, crdt_type) pairs — each built-in type has exactly
// ONE backing CRDT shape (RESOURCE is PN-Counter + lock per §5.1). The three
// struct-backed pairs (COUNTER/G, PN_COUNTER/PN, REGISTER/LWW) are also the
// arms the v15 serializer and the lock-rollback rebuild treat as having a
// logical content form; the mapping there and HERE must stay in lockstep.
// A pair outside this table is never valid — a value built for one shape and
// tagged with another's crdt_type miscasts on every repr/crdt-dispatched
// consumer (destroy, chain digest, merge), which is exactly the reviewed
// wasm define_item hole (COUNTER + CRDT_PN_COUNTER minted a g_counter value
// that destroy cast to pn_counter_t).
typedef struct {
  data_type_e data_type;
  crdt_type_e crdt_type;
} data_type_crdt_pair_t;

static const data_type_crdt_pair_t CRABS_CANONICAL_TYPE_CRDT_PAIRS[] = {
  {DATA_TYPE_COUNTER,        CRDT_G_COUNTER},
  {DATA_TYPE_PN_COUNTER,     CRDT_PN_COUNTER},
  {DATA_TYPE_SET,            CRDT_OR_SET},
  {DATA_TYPE_2P_SET,         CRDT_2P_SET},
  {DATA_TYPE_REGISTER,       CRDT_LWW_REG},
  {DATA_TYPE_DOCUMENT,       CRDT_RGA},
  {DATA_TYPE_RESOURCE,       CRDT_PN_COUNTER},
  {DATA_TYPE_ONE_SHOT_SET,   CRDT_ONE_SHOT_SET},
  {DATA_TYPE_ONE_SHOT_FLAG,  CRDT_ONE_SHOT_FLAG},
  // OT types carry their own value objects (crabs_ot_*_t); no basic CRDT
  // merge applies, so the crdt_type slot is CRDT_CUSTOM (the value the OT
  // execution path already creates them with).
  {DATA_TYPE_OT_ORDERED_SET, CRDT_CUSTOM},
  {DATA_TYPE_OT_DOCUMENT,    CRDT_CUSTOM},
  {DATA_TYPE_OT_TABLE,       CRDT_CUSTOM},
  {DATA_TYPE_OT_TREE,        CRDT_CUSTOM},
  {DATA_TYPE_OT_ORDERED_MAP, CRDT_CUSTOM},
  {DATA_TYPE_CUSTOM,         CRDT_CUSTOM},
};

crabs_error_e data_item_canonical_crdt_for_type(data_type_e type,
                                                crdt_type_e* out_crdt) {
  if (out_crdt == NULL) return CRABS_ERR_INVALID_PARAM;
  for (size_t pair_index = 0;
       pair_index < sizeof(CRABS_CANONICAL_TYPE_CRDT_PAIRS) /
                    sizeof(CRABS_CANONICAL_TYPE_CRDT_PAIRS[0]);
       pair_index++) {
    if (CRABS_CANONICAL_TYPE_CRDT_PAIRS[pair_index].data_type == type) {
      *out_crdt = CRABS_CANONICAL_TYPE_CRDT_PAIRS[pair_index].crdt_type;
      return CRABS_SUCCESS;
    }
  }
  return CRABS_ERR_TYPE_MISMATCH;
}

bool data_item_type_crdt_pair_canonical(data_type_e type,
                                        crdt_type_e crdt_type) {
  crdt_type_e canonical_crdt;
  return data_item_canonical_crdt_for_type(type, &canonical_crdt) ==
             CRABS_SUCCESS &&
         canonical_crdt == crdt_type;
}

bool data_item_type_legal_for_domain(crabs_write_domain_e write_domain,
                                     data_type_e type) {
  if (write_domain == CRABS_DOMAIN_SOVEREIGN) {
    // v1 restricts SOVEREIGN to COUNTER/REGISTER: the v15 per-item
    // serializer emits their struct content in a canonical order (counter
    // entries sorted by node_id; register payload+timestamp+node), so the
    // hash-chain digest is well-defined and content-comparable. Set/document
    // types carry unbounded serializations whose canonical chain order is
    // not pinned for v1 — widen only after defining one.
    return type == DATA_TYPE_COUNTER || type == DATA_TYPE_REGISTER;
  }
  // FREE_MERGE accepts every type; GROUP_ORDERED has no type restriction in
  // v1 (its ordering module, not the type set, governs commit legality).
  return true;
}

data_item_t* data_item_create(const char* name, data_type_e type, crdt_type_e crdt_type) {
  data_item_t* item = get_clear_memory(sizeof(data_item_t));
  if (name != NULL) {
    strncpy(item->name, name, CRABS_MAX_USER_ID - 1);
  }
  item->type = type;
  item->crdt_type = crdt_type;
  item->protocol_state = PROTOCOL_IDLE;
  item->invariants = NULL;
  item->invariant_count = 0;
  item->value = NULL;
  // value_repr stays DATA_VALUE_REPR_RAW_INT64 (the get_clear_memory zero)
  // until an assignment site re-tags it with the value it installs.
  item->next = NULL;
  return item;
}

crabs_error_e data_item_create_with_options(const char* name,
                                            data_type_e type,
                                            crdt_type_e crdt_type,
                                            const data_item_options_t* options,
                                            data_item_t** out_item) {
  if (out_item == NULL) return CRABS_ERR_INVALID_PARAM;
  *out_item = NULL;

  // NULL or zeroed options reproduce data_item_create's defaults exactly:
  // FREE_MERGE, no writer, no ordering module (pre-v14 upgrade semantics).
  crabs_write_domain_e write_domain = CRABS_DOMAIN_FREE_MERGE;
  const char* writer = NULL;
  uint8_t ordering_module = 0;
  if (options != NULL) {
    write_domain = options->write_domain;
    writer = options->writer;
    ordering_module = options->ordering_module;
  }
  // Canonical (type, crdt_type) pairing, checked for EVERY domain before any
  // domain rule: crdt_type arrives as an attacker-chosen int on the wire/JS
  // creation surfaces, and a non-canonical pair means every later value
  // install and every repr/crdt-dispatched consumer miscasts. Fail closed
  // (final-review carry-in of the crabs_wasm_define_item miscast hole).
  if (!data_item_type_crdt_pair_canonical(type, crdt_type)) {
    return CRABS_ERR_TYPE_MISMATCH;
  }
  if (write_domain != CRABS_DOMAIN_FREE_MERGE &&
      write_domain != CRABS_DOMAIN_SOVEREIGN &&
      write_domain != CRABS_DOMAIN_GROUP_ORDERED) {
    return CRABS_ERR_INVALID_PARAM;
  }
  bool writer_set = (writer != NULL && writer[0] != '\0');
  if (ordering_module != 0 && write_domain != CRABS_DOMAIN_GROUP_ORDERED) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (write_domain == CRABS_DOMAIN_SOVEREIGN) {
    if (!writer_set) return CRABS_ERR_INVALID_PARAM;
    if (strlen(writer) >= CRABS_MAX_USER_ID) return CRABS_ERR_INVALID_PARAM;
    // v1 restricts SOVEREIGN to COUNTER/REGISTER (the rule shared through
    // data_item_type_legal_for_domain — the merge layer's fresh-adopt arm
    // re-checks it): the v15 per-item serializer emits their struct content
    // in a canonical order (counter entries sorted by node_id; register
    // payload+timestamp+node), so the hash-chain digest is well-defined and
    // content-comparable. Set/document types carry unbounded serializations
    // whose canonical chain order is not pinned for v1 — widen only after
    // defining one.
    if (!data_item_type_legal_for_domain(write_domain, type)) {
      return CRABS_ERR_TYPE_MISMATCH;
    }
  } else {
    if (writer_set) return CRABS_ERR_INVALID_PARAM;
    // GROUP_ORDERED in v1: no ordering modules are registered, so the only
    // creatable state is ordering_module == 0 (unset). Such an item exists
    // but every write to it fails DOMAIN_CHECK with CRABS_ERR_ORDERING_PATH —
    // it is read-only until a module is registered (the spec's fail-closed
    // seam). A non-zero module id could never resolve; refuse it here.
    if (write_domain == CRABS_DOMAIN_GROUP_ORDERED && ordering_module != 0) {
      return CRABS_ERR_INVALID_PARAM;
    }
  }

  data_item_t* item = data_item_create(name, type, crdt_type);
  item->write_domain = write_domain;
  item->ordering_module = ordering_module;
  if (writer_set) {
    strncpy(item->writer, writer, CRABS_MAX_USER_ID - 1);
    item->writer[CRABS_MAX_USER_ID - 1] = '\0';
  }
  // item_seq stays 0 and item_digest zeroed until the first accepted
  // sovereign op (spec: the digest is zeroed while item_seq == 0).
  *out_item = item;
  return CRABS_SUCCESS;
}

void data_item_destroy(data_item_t* item) {
  if (item == NULL) return;
  if (item->invariants != NULL) free(item->invariants);
  if (item->lock_state.pre_lock_snapshot != NULL) free(item->lock_state.pre_lock_snapshot);
  // OT types need special cleanup — destroy functions handle ot_data
  if (item->value != NULL) {
    switch (item->type) {
      case DATA_TYPE_OT_ORDERED_SET:
        crabs_ot_ordered_set_destroy((crabs_ot_ordered_set_t*)item->value);
        item->ot_data = NULL; // Destroyed by set destroy
        break;
      case DATA_TYPE_OT_DOCUMENT:
        crabs_ot_document_destroy((crabs_ot_document_t*)item->value);
        item->ot_data = NULL;
        break;
      case DATA_TYPE_OT_TREE:
        crabs_ot_tree_destroy((crabs_ot_tree_t*)item->value);
        item->ot_data = NULL;
        break;
      case DATA_TYPE_SET:
        or_set_destroy((or_set_t*)item->value);
        break;
      case DATA_TYPE_2P_SET:
        two_p_set_destroy((two_p_set_t*)item->value);
        break;
      case DATA_TYPE_ONE_SHOT_SET:
        one_shot_set_destroy((one_shot_set_t*)item->value);
        break;
      case DATA_TYPE_ONE_SHOT_FLAG:
        one_shot_flag_destroy((one_shot_flag_t*)item->value);
        break;
      // COUNTER/PN_COUNTER/REGISTER/RESOURCE (and unknown) values are
      // representation-polymorphic: struct-backed or bare heap int64. The
      // type+crdt_type pair cannot discriminate (pre-v15 loads tag a raw
      // int64 with CRDT_G_COUNTER), so dispatch on the assignment-pinned
      // value_repr: struct values release their internals through
      // crdt_value_destroy, raw values free directly.
      default:
        if (item->value_repr == DATA_VALUE_REPR_CRDT_STRUCT) {
          crdt_value_destroy(item->crdt_type, item->value);
        } else {
          free(item->value);
        }
        break;
    }
  }
  if (item->ot_data != NULL) {
    crabs_ot_data_item_destroy((crabs_ot_data_item_t*)item->ot_data);
  }
  free(item);
}

bool data_item_has_struct_value(const data_item_t* item) {
  return item != NULL && item->value != NULL &&
         item->value_repr == DATA_VALUE_REPR_CRDT_STRUCT;
}

void data_item_set_int64_value(data_item_t* item, int64_t value) {
  if (item == NULL) return;
  if (item->value != NULL) {
    if (item->value_repr == DATA_VALUE_REPR_CRDT_STRUCT) {
      crdt_value_destroy(item->crdt_type, item->value);
    } else {
      free(item->value);
    }
  }
  int64_t* heap_value = (int64_t*)get_memory(sizeof(int64_t));
  *heap_value = value;
  item->value = heap_value;
  item->value_repr = DATA_VALUE_REPR_RAW_INT64;
}

crabs_error_e data_item_logical_value(const data_item_t* item, int64_t* out) {
  if (item == NULL || out == NULL) return CRABS_ERR_INVALID_PARAM;
  if (item->value == NULL) return CRABS_ERR_INVALID_PARAM;
  if (item->value_repr == DATA_VALUE_REPR_CRDT_STRUCT) {
    switch (item->crdt_type) {
      case CRDT_G_COUNTER:
        *out = g_counter_value((const g_counter_t*)item->value);
        return CRABS_SUCCESS;
      case CRDT_PN_COUNTER:
        *out = pn_counter_value((const pn_counter_t*)item->value);
        return CRABS_SUCCESS;
      case CRDT_LWW_REG: {
        const lww_register_t* reg = (const lww_register_t*)item->value;
        if (reg->value == NULL || reg->value_size < sizeof(int64_t)) {
          return CRABS_ERR_TYPE_MISMATCH;
        }
        memcpy(out, reg->value, sizeof(int64_t));
        return CRABS_SUCCESS;
      }
      default:
        // Sets/documents/OT/... have no numeric logical value.
        return CRABS_ERR_TYPE_MISMATCH;
    }
  }
  // RAW_INT64: numeric item types store a bare heap int64_t (legacy
  // pre-v15 loads, RESOURCE items, plain adders).
  switch (item->type) {
    case DATA_TYPE_COUNTER:
    case DATA_TYPE_PN_COUNTER:
    case DATA_TYPE_REGISTER:
    case DATA_TYPE_RESOURCE:
      *out = *(const int64_t*)item->value;
      return CRABS_SUCCESS;
    default:
      return CRABS_ERR_TYPE_MISMATCH;
  }
}

state_t* state_create(void) {
  state_t* state = get_clear_memory(sizeof(state_t));
  state->version = 0;
  state->items = NULL;
  state->policies = NULL;
  state->policy_count = 0;
  state->log = NULL;
  state->log_count = 0;
  state->triggers = NULL;
  state->trigger_count = 0;
  state->attr_machine = NULL;
  state->max_occurrences_per_tick = CRABS_SCHEDULER_DEFAULT_MAX_OCCURRENCES_PER_TICK;
  state->config.max_lock_duration_ms = CRABS_DEFAULT_LOCK_MS;
  state->config.max_lock_extensions = CRABS_MAX_LOCK_EXTENDS;
  state->config.allow_force_unlock = true;
  state->config.bootstrap_admin[0] = '\0';
  state->abe_mk = crypto_abe_setup();
  // A10-M6 parent key chain fields: get_clear_memory already zeroed them; the
  // assignments below pin that contract explicitly (a chain is ALWAYS NULL/0
  // until spawn binds or a transition lands — serialized in the v13 block).
  state->lineage_key_chain = NULL;
  state->lineage_key_chain_count = 0;
  state->lineage_key_version = 0;
  state->lineage_last_key_transition = NULL;
  state->lineage_last_key_transition_len = 0;
  // Audit M-8 (v19): retired lineage keys — empty until lineage_key_rotate
  // begins retiring; serialized in the v19 tail section.
  state->lineage_retired_keys = NULL;
  state->lineage_retired_keys_count = 0;
  // Snapshot v20 node identity: get_clear_memory already zeroed the struct
  // (SCHEME_UNSPECIFIED = 0); the explicit pins document the contract that an
  // identity only exists after a state_set_node_key[_ex] call.
  state->node_identity.private_key = NULL;
  state->node_identity.private_key_len = 0;
  state->node_identity.public_key = NULL;
  state->node_identity.public_key_len = 0;
  state->node_identity.sig_scheme = SCHEME_UNSPECIFIED;
  // P2 Task 5: process-local crypto selection — fresh default on every
  // materialization; never serialized (reload re-seeds here).
  state->crypto_config = crypto_config_default();
  state->node_key_valid = false;
  // Snapshot v20 parent-binding key: unbound until spawn stamps the scheme-
  // tagged pin (lineage_parent_public_key is inline storage — no heap pin).
  state->lineage_parent_key_scheme = SCHEME_UNSPECIFIED;
  state->lineage_parent_public_key_len = 0;
  return state;
}

void state_destroy(state_t* state) {
  if (state == NULL) return;
  // Snapshot v20: the identity heap material cleanses the private half and
  // frees both halves, then zeroes the struct (node_key_valid becomes false
  // with the state itself).
  state_node_identity_cleanse(&state->node_identity);
  if (state->last_refresh_envelope != NULL) {
    crypto_key_envelope_destroy(state->last_refresh_envelope);
  }
  // Borrowed MSK (spawned shared-root child): the parent's live authority
  // stays owned by the parent — skip the destroy here.
  if (state->abe_mk != NULL && !state->abe_mk_borrowed) {
    crypto_abe_master_key_destroy(state->abe_mk);
  }
  // Release the user registry ONLY when the attached attribute machine is
  // embedded in this very allocation (v10 durability: crabs_deserialize_
  // state[_keys] builds an attribute machine shell whose base_state is the
  // FIRST member of attribute_machine_t and returns &shell->base_state, so
  // the restored state_t pointer IS the shell allocation; free(state) below
  // releases the shell wholesale, and without this block its user list —
  // users, keys, temporary attributes — would leak).
  // Externally owned machines (fixture/CLI/wasm wiring:
  // state->attr_machine = am where &am->base_state != state) keep their
  // separate owner — attribute_machine_destroy — and must NOT be touched
  // here.
  if (state->attr_machine != NULL &&
      state->attr_machine == (attribute_machine_t*)state) {
    // base_state must remain the first member of attribute_machine_t for
    // this ownership identity.
    attribute_users_destroy_all(state->attr_machine);
  }
  data_item_t* item = state->items;
  while (item != NULL) {
    data_item_t* next = item->next;
    data_item_destroy(item);
    item = next;
  }
  if (state->policies != NULL) free(state->policies);
  if (state->log != NULL) free(state->log);
  if (state->op_type_defs != NULL) free(state->op_type_defs);
  if (state->op_handlers != NULL) free(state->op_handlers);
  // Lineage child manifest: heap array owned by this state (spawn appends,
  // deserialization restores). Snapshot v21: each entry carries a heap-owned
  // genesis signature block first cleansed + released, then the array is
  // freed wholesale.
  if (state->children != NULL) {
    for (uint32_t child_index = 0; child_index < state->child_count;
         child_index++) {
      child_manifest_entry_genesis_signature_release(
          &state->children[child_index]);
    }
    free(state->children);
  }
  // A10-M6 parent key chain + stashed last transition: state-owned heap
  // (accept appends the chain, rotate stashes the record).
  if (state->lineage_key_chain != NULL) free(state->lineage_key_chain);
  if (state->lineage_retired_keys != NULL) free(state->lineage_retired_keys);
  if (state->lineage_last_key_transition != NULL) {
    free(state->lineage_last_key_transition);
  }
  // Lineage resident-child registry: runtime-only UNOWNED views (each child
  // is owned by whoever spawned/holds it) — free the pointer array only.
  // A10-6: this state is the registry OWNER dying first — detach every
  // resident child's weak lineage_owner_state back-pointer before the array
  // is freed, or a child that outlives this state would later walk a dangling
  // owner pointer in lineage_resident_child_destroyed (heap write-after-free
  // on this state), exactly the reverse order of the dissolve UAF.
  lineage_detach_resident_children(state);
  if (state->resident_children != NULL) free(state->resident_children);
  if (state->triggers != NULL) {
    for (uint32_t i = 0; i < state->trigger_count; i++) {
      if (state->triggers[i].condition_ast != NULL) {
        condition_node_destroy(state->triggers[i].condition_ast);
      }
    }
    free(state->triggers);
  }
  scheduler_destroy_all(state);
  // Raft ordering module runtime state (Phase 1): the pending-proposal list
  // is state-owned heap; raft_module_state was parsed from a loaded v16
  // section (state-owned raft_module_state_destroy). Never touch
  // state->raft_module — the module object is host-created and host-owned.
  state_raft_destroy_pending(state);
  if (state->raft_module_state != NULL) {
    crabs_raft_module_state_destroy(
        (crabs_raft_module_state_t*)state->raft_module_state);
    state->raft_module_state = NULL;
  }
  if (state->tx_manager != NULL) {
    crabs_tx_manager_t* tx = (crabs_tx_manager_t*)state->tx_manager;
    if (tx->vtable.destroy != NULL) tx->vtable.destroy(tx);
  }
  free(state);
}

void state_set_crypto_config(state_t* state, const crypto_config_t* config) {
  if (state == NULL || config == NULL) return;
  // Runtime-only (never serialized): a wholesale swap is safe — machine
  // materializations always run before/without this setter, so there is no
  // heap ownership to release.
  state->crypto_config = *config;
  // The sig write side is identity-derived once an identity exists: an
  // explicit config cannot demand a scheme the node key cannot wield.
  if (state->node_key_valid) {
    state->crypto_config.sig_write_scheme =
        (signature_scheme_e)state->node_identity.sig_scheme;
  }
}

const crypto_config_t* state_get_crypto_config(const state_t* state) {
  if (state == NULL) return NULL;
  return &state->crypto_config;
}

void state_node_identity_cleanse(node_identity_t* identity) {
  if (identity == NULL) return;
  if (identity->private_key != NULL) {
    OPENSSL_cleanse(identity->private_key, identity->private_key_len);
    free(identity->private_key);
  }
  // The public half cannot forge anything — freed uncleanly on purpose.
  if (identity->public_key != NULL) {
    free(identity->public_key);
  }
  memset(identity, 0, sizeof(*identity));
}

crabs_error_e state_set_node_key_ex(state_t* state,
                                    signature_scheme_e sig_scheme,
                                    const uint8_t* private_key,
                                    uint32_t private_key_len,
                                    const uint8_t* public_key,
                                    uint32_t public_key_len) {
  if (state == NULL || private_key == NULL || public_key == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Registry-exact sizes: an unknown scheme resolves to 0-size properties and
  // refuses here, so only seeded schemes can ever become an identity.
  if (private_key_len != crypto_dispatch_secret_key_size(sig_scheme) ||
      public_key_len != crypto_dispatch_public_key_size(sig_scheme)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (!crypto_dispatch_validate_public_key(sig_scheme, public_key,
                                           public_key_len)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Validate first, mutate last: allocate the deep copies before touching the
  // state, so a rejection (or OOM) leaves the prior identity intact.
  uint8_t* private_copy = get_memory(private_key_len);
  uint8_t* public_copy = get_memory(public_key_len);
  if (private_copy == NULL || public_copy == NULL) {
    if (private_copy != NULL) {
      OPENSSL_cleanse(private_copy, private_key_len);
      free(private_copy);
    }
    free(public_copy);
    return CRABS_ERR_OOM;
  }
  memcpy(private_copy, private_key, private_key_len);
  memcpy(public_copy, public_key, public_key_len);
  // Replacing an existing identity cleanses its secret material before the
  // swap (state_set_node_key's re-install path relied on the same overwrite).
  state_node_identity_cleanse(&state->node_identity);
  state->node_identity.private_key = private_copy;
  state->node_identity.private_key_len = private_key_len;
  state->node_identity.public_key = public_copy;
  state->node_identity.public_key_len = public_key_len;
  state->node_identity.sig_scheme = (uint8_t)sig_scheme;
  state->node_key_valid = true;
  // P2 Task 5: the op-signing write scheme follows the identity — the SAME
  // key signs ops and snapshot trailers, so the config's earlier
  // sig_write_scheme value (default P-384 or an operator pin) is overwritten
  // here. Envelope/content config fields are untouched. This is the ONE
  // place identities are installed, so config and identity can never drift.
  state->crypto_config.sig_write_scheme = sig_scheme;
  return CRABS_SUCCESS;
}

crabs_error_e state_set_node_key(state_t* state,
                                  const uint8_t private_key[32],
                                  const uint8_t public_key[33]) {
  if (state == NULL || private_key == NULL || public_key == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // The legacy fixed-size signature maps onto the scheme-generic identity —
  // 32-byte secrets and compressed 33-byte publics are the ECDSA_SECP256K1
  // registry sizes, and every other scheme refuses by size mismatch.
  return state_set_node_key_ex(state,
                               ECDSA_SECP256K1,
                               private_key, crypto_dispatch_secret_key_size(ECDSA_SECP256K1),
                               public_key, crypto_dispatch_public_key_size(ECDSA_SECP256K1));
}

const uint8_t* state_node_public_key(const state_t* state,
                                     uint32_t* public_key_len) {
  if (public_key_len != NULL) *public_key_len = 0;
  if (state == NULL || !state->node_key_valid ||
      state->node_identity.public_key == NULL) {
    return NULL;
  }
  if (public_key_len != NULL) *public_key_len = state->node_identity.public_key_len;
  return state->node_identity.public_key;
}

const uint8_t* state_node_private_key(const state_t* state,
                                      uint32_t* private_key_len) {
  if (private_key_len != NULL) *private_key_len = 0;
  if (state == NULL || !state->node_key_valid ||
      state->node_identity.private_key == NULL) {
    return NULL;
  }
  if (private_key_len != NULL) *private_key_len = state->node_identity.private_key_len;
  return state->node_identity.private_key;
}

uint8_t state_node_sig_scheme(const state_t* state) {
  if (state == NULL || !state->node_key_valid) return SCHEME_UNSPECIFIED;
  return state->node_identity.sig_scheme;
}

bool state_node_key_is_scheme(const state_t* state, signature_scheme_e sig_scheme) {
  if (state == NULL || !state->node_key_valid) return false;
  if (state->node_identity.sig_scheme != (uint8_t)sig_scheme) return false;
  // Registry-exact sizes on BOTH halves — a scheme id alone is not a promise
  // the carried bytes fit the registry (hand-built states could diverge).
  return state->node_identity.private_key_len ==
             crypto_dispatch_secret_key_size(sig_scheme) &&
         state->node_identity.public_key_len ==
             crypto_dispatch_public_key_size(sig_scheme);
}

void state_set_compaction_config(state_t* state, void* config) {
  if (state == NULL) return;
  state->compaction_config = config;
}

void state_set_compaction_engine(state_t* state, void* engine) {
  if (state == NULL) return;
  state->compaction_engine = engine;
}

void state_set_ordering_config(state_t* state, crabs_ordering_config_t* config) {
  if (state == NULL) return;
  state->ordering_config = config;
}

crabs_ordering_config_t* state_get_ordering_config(state_t* state) {
  if (state == NULL) return NULL;
  return (crabs_ordering_config_t*)state->ordering_config;
}

// R7-01: attach an authenticated time source to the HLC state. The state does
// not own the ops — the caller keeps it alive and destroys it after the state.
void state_set_time_source(state_t* state, void* time_source_ops) {
  if (state == NULL) return;
  state->hlc_state.time_source_ops = (crabs_time_source_ops_t*)time_source_ops;
}

// ============================================================
// State query helpers
// ============================================================
data_item_t* state_find_item(state_t* state, const char* name) {
  data_item_t* item = state->items;
  while (item != NULL) {
    if (strcmp(item->name, name) == 0) return item;
    item = item->next;
  }
  return NULL;
}

crabs_error_e state_add_item(state_t* state, data_item_t* item) {
  if (state == NULL || item == NULL) return CRABS_ERR_INVALID_PARAM;
  // Write-domains v1: fail closed on a malformed domain declaration from a
  // hand-built item (data_item_create_with_options is the validating path,
  // but item fields are public). The caller keeps ownership on failure.
  if (item->write_domain != CRABS_DOMAIN_FREE_MERGE &&
      item->write_domain != CRABS_DOMAIN_SOVEREIGN &&
      item->write_domain != CRABS_DOMAIN_GROUP_ORDERED) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (item->write_domain == CRABS_DOMAIN_SOVEREIGN && item->writer[0] == '\0') {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Check for duplicate name
  if (state_find_item(state, item->name) != NULL) return CRABS_ERR_DUPLICATE_OPERATION;
  item->next = state->items;
  state->items = item;
  return CRABS_SUCCESS;
}

crabs_error_e state_add_policy(state_t* state, const char* operation, const char* expression) {
  if (state == NULL || operation == NULL || expression == NULL) return CRABS_ERR_INVALID_PARAM;
  // Update-in-place if a policy for this operation already exists, so the
  // first-registered policy (returned by state_find_policy) reflects the
  // latest expression. Otherwise append a new entry.
  for (uint32_t i = 0; i < state->policy_count; i++) {
    if (strcmp(state->policies[i].operation, operation) == 0) {
      strncpy(state->policies[i].expression, expression, CRABS_MAX_POLICY_EXPR - 1);
      state->policies[i].expression[CRABS_MAX_POLICY_EXPR - 1] = '\0';
      return CRABS_SUCCESS;
    }
  }
  uint32_t new_count = state->policy_count + 1;
  policy_t* new_policies = realloc(state->policies, new_count * sizeof(policy_t));
  if (new_policies == NULL) return CRABS_ERR_OOM;
  state->policies = new_policies;
  // Zero-init the new slot so allowed_scheme_count / min_key_version are
  // not left as garbage (realloc does not zero-fill the grown region).
  memset(&state->policies[state->policy_count], 0, sizeof(policy_t));
  uint32_t idx = state->policy_count;
  state->policy_count = new_count;
  strncpy(state->policies[idx].operation, operation, CRABS_MAX_OP_NAME - 1);
  state->policies[idx].operation[CRABS_MAX_OP_NAME - 1] = '\0';
  strncpy(state->policies[idx].expression, expression, CRABS_MAX_POLICY_EXPR - 1);
  state->policies[idx].expression[CRABS_MAX_POLICY_EXPR - 1] = '\0';
  return CRABS_SUCCESS;
}

const char* state_find_policy(state_t* state, const char* operation) {
  if (state == NULL || operation == NULL) return NULL;
  for (uint32_t i = 0; i < state->policy_count; i++) {
    if (strcmp(state->policies[i].operation, operation) == 0) {
      return state->policies[i].expression;
    }
  }
  return NULL;
}

// ============================================================
// Operation type definition registry (v1.4 §7)
// ============================================================
const dedup_spec_t* state_find_op_type_def(const state_t* state, const char* op_type) {
  if (state == NULL || op_type == NULL) return NULL;
  for (uint32_t i = 0; i < state->op_type_def_count; i++) {
    if (strcmp(state->op_type_defs[i].op_type, op_type) == 0) {
      return &state->op_type_defs[i].dedup;
    }
  }
  return NULL;
}

crabs_error_e state_register_op_type_def(state_t* state, const char* op_type, const dedup_spec_t* dedup) {
  if (state == NULL || op_type == NULL || dedup == NULL) return CRABS_ERR_INVALID_PARAM;

  // Check if already registered — update if so
  for (uint32_t i = 0; i < state->op_type_def_count; i++) {
    if (strcmp(state->op_type_defs[i].op_type, op_type) == 0) {
      state->op_type_defs[i].dedup = *dedup;
      return CRABS_SUCCESS;
    }
  }

  // Check capacity
  if (state->op_type_def_count >= CRABS_MAX_OP_TYPE_DEFS) return CRABS_ERR_OOM;

  uint32_t new_count = state->op_type_def_count + 1;
  op_type_def_t* new_defs = realloc(state->op_type_defs, new_count * sizeof(op_type_def_t));
  if (new_defs == NULL) return CRABS_ERR_OOM;
  state->op_type_defs = new_defs;
  uint32_t idx = state->op_type_def_count;
  state->op_type_def_count = new_count;
  memset(&state->op_type_defs[idx], 0, sizeof(op_type_def_t));

  strncpy(state->op_type_defs[idx].op_type, op_type, CRABS_MAX_OP_NAME - 1);
  state->op_type_defs[idx].op_type[CRABS_MAX_OP_NAME - 1] = '\0';
  state->op_type_defs[idx].dedup = *dedup;
  return CRABS_SUCCESS;
}

// ============================================================
// Write-domain item helpers (write-domains v1, spec 2026-10-08)
// ============================================================
crabs_write_domain_e state_item_domain(const data_item_t* item) {
  // NULL item reports the zero default, matching pre-v14 load semantics.
  if (item == NULL) return CRABS_DOMAIN_FREE_MERGE;
  return item->write_domain;
}

crabs_error_e state_append_fork_evidence(data_item_t* item,
                                         const char* writer,
                                         const uint8_t evidence_digest[CRABS_HASH_SIZE]) {
  if (item == NULL || writer == NULL || writer[0] == '\0' ||
      evidence_digest == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (strlen(writer) >= CRABS_MAX_USER_ID) return CRABS_ERR_INVALID_PARAM;
  // Monotone union: an entry already convicts, so a repeat of either half of
  // the pair (same writer OR same evidence digest) is a duplicate — the
  // signal of idempotent re-delivery, not growth.
  for (uint32_t fork_index = 0; fork_index < item->fork_count; fork_index++) {
    if (strcmp(item->fork_writers[fork_index], writer) == 0 ||
        memcmp(item->fork_evidence_digests[fork_index], evidence_digest,
               CRABS_HASH_SIZE) == 0) {
      return CRABS_ERR_DUPLICATE_OPERATION;
    }
  }
  if (item->fork_count >= CRABS_MAX_FORK_WRITERS) {
    // Capacity exhaustion (same convention as state_register_op_type_def).
    // The cap bounds griefing; the audit log remains the authoritative
    // evidence store and DOMAIN_CHECK honors what is present.
    return CRABS_ERR_OOM;
  }
  strncpy(item->fork_writers[item->fork_count], writer, CRABS_MAX_USER_ID - 1);
  item->fork_writers[item->fork_count][CRABS_MAX_USER_ID - 1] = '\0';
  memcpy(item->fork_evidence_digests[item->fork_count], evidence_digest,
         CRABS_HASH_SIZE);
  item->fork_count++;
  return CRABS_SUCCESS;
}

bool state_item_is_quarantined(const data_item_t* item, const char* writer) {
  // NULL/empty writer cannot be in the set. DOMAIN_CHECK consults this set
  // FIRST (cheap, before the writer-attribution check), so an unattributable
  // signer on an item with fork evidence reports CRABS_ERR_QUARANTINED, not
  // NOT_ITEM_WRITER — check order, not this helper, enforces attribution.
  if (item == NULL || writer == NULL || writer[0] == '\0') return false;
  for (uint32_t fork_index = 0; fork_index < item->fork_count; fork_index++) {
    if (strcmp(item->fork_writers[fork_index], writer) == 0) return true;
  }
  return false;
}

// Serialize the item's chain-preimage form to buf (cap bytes) for hashing —
// the content-only per-item shape (crabs_serialize_data_item_chain_preimage).
// Runtime protocol_state is excluded: replica-local lock state must NOT move
// the digest; only writer-mutable content distinguishes heads. buf may be
// NULL to only query the required length via out_len.
//
// Distinct from the state serializer's durable integrity form (which DOES
// include protocol_state — the state file's checksum covers durable state):
// the chain digest answers "same content across replicas?", and any answer
// keyed to runtime state manufactures false fork evidence at merge.
static crabs_error_e _state_item_digest_serialize(const data_item_t* item,
                                                  uint8_t* buf, size_t cap,
                                                  size_t* out_len) {
  if (item == NULL || out_len == NULL) return CRABS_ERR_INVALID_PARAM;
  serialized_buffer_t* serialized =
      crabs_serialize_data_item_chain_preimage(item);
  if (serialized == NULL) return CRABS_ERR_SERIALIZATION_ERROR;
  *out_len = serialized->len;
  crabs_error_e status = CRABS_SUCCESS;
  if (buf != NULL) {
    if (cap < serialized->len) {
      status = CRABS_ERR_INVALID_PARAM;
    } else {
      memcpy(buf, serialized->data, serialized->len);
    }
  }
  serialized_buffer_destroy(serialized);
  return status;
}

crabs_error_e state_item_digest_compute(const data_item_t* item,
                                        uint8_t out_digest[CRABS_HASH_SIZE]) {
  if (item == NULL || out_digest == NULL) return CRABS_ERR_INVALID_PARAM;
  // Two passes through _state_item_digest_serialize: size, then bytes. The
  // serialized form is small (v1 sovereign types are fixed-width scalars),
  // so repeating the serialization is cheaper than a grow-buffer here.
  size_t digest_form_len = 0;
  crabs_error_e status = _state_item_digest_serialize(item, NULL, 0,
                                                      &digest_form_len);
  if (status != CRABS_SUCCESS) return status;
  uint8_t* digest_form = get_memory(digest_form_len);
  status = _state_item_digest_serialize(item, digest_form, digest_form_len,
                                        &digest_form_len);
  if (status != CRABS_SUCCESS) {
    free(digest_form);
    return status;
  }
  status = crypto_sha256(digest_form, digest_form_len, out_digest);
  free(digest_form);
  return status;
}
