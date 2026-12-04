//
// wasm_helpers.c — Emscripten-only helpers for the crabs-wasm JS wrapper.
//
// These functions expose safe accessors/setters so the JS wrapper does not
// need to hardcode struct offsets or pointer sizes.
//

#ifdef __EMSCRIPTEN__

#include <emscripten.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/crypto.h>

#include "../CRABS/crabs.h"
#include "../CRABS/data_model.h"
#include "../Attribute/attribute_machine.h"
#include "../StateMachine/state_machine.h"
#include "../Serialization/serialization.h"
#include "../Crypto/crypto.h"
#include "../Crypto/crypto_dispatch.h"
#include "../HLC/hlc.h"
#include "../CRDT/crdt_merge.h"
#include "../CRDT/one_shot.h"
#include "../Scheduler/scheduler.h"
#include "../Lineage/lineage.h"
#include "../TimeSource/time_source.h"
#include "../Raft/raft_module.h"
#include "../OT/ot_execution.h"
#include "allocator.h"
#include "../OT/ot_ordered_set.h"
#include "../OT/ot_document.h"
#include "../OT/ot_tree.h"
#include "../Crypto/content_container.h"
#include "../TxManager/tx_manager.h"
#include "../TxManager/tx_manager_memory.h"

#ifdef CRABS_ENABLE_DEVTOOLS
#include "../Devtools/devtools.h"
#endif

// ============================================================
// Change-event forwarding to JS
// ============================================================
// A single module-wide JS trampoline receives one JSON string per change
// event. Registered once per module by any Node via
// crabs_wasm_set_change_trampoline. The per-node hook forwards to the
// devtools ring (dev builds) and to JS (all builds).

static void (*s_js_change_trampoline)(const char* json) = NULL;

// Fixed literal overhead of the change-event JSON envelope: all the keys,
// quotes, and the result field beyond the escaped string bodies (measured
// ~68 bytes; margin included for kind-name growth).
#define JSON_FIXED_OVERHEAD 160

// Serialize a string as a JSON string body (without quotes), escaping
// backslashes, double quotes, and control characters (<0x20). Truncates to
// fit; output is always NUL-terminated.
static void _json_escape_into(const char* src, char* out, size_t out_size) {
  size_t out_index = 0;
  for (const char* cursor = (src != NULL) ? src : ""; *cursor != '\0'; cursor++) {
    char escaped_pair[3];
    switch (*cursor) {
      case '"':  escaped_pair[0] = '\\'; escaped_pair[1] = '"';  break;
      case '\\': escaped_pair[0] = '\\'; escaped_pair[1] = '\\'; break;
      case '\n': escaped_pair[0] = '\\'; escaped_pair[1] = 'n';  break;
      case '\r': escaped_pair[0] = '\\'; escaped_pair[1] = 'r';  break;
      case '\t': escaped_pair[0] = '\\'; escaped_pair[1] = 't';  break;
      default:
        if ((unsigned char)*cursor < 0x20) {
          // Other control chars: \u00XX (4 hex digits after a backslash-u).
          if (out_index + 6 >= out_size) goto done;
          static const char hex_chars[] = "0123456789abcdef";
          out[out_index++] = '\\';
          out[out_index++] = 'u';
          out[out_index++] = '0';
          out[out_index++] = '0';
          out[out_index++] = hex_chars[((unsigned char)*cursor) >> 4];
          out[out_index++] = hex_chars[((unsigned char)*cursor) & 0x0F];
          continue;
        }
        escaped_pair[0] = *cursor; escaped_pair[1] = '\0'; break;
    }
    if (out_index + 3 >= out_size) break;
    out[out_index++] = escaped_pair[0];
    if (escaped_pair[1] != '\0') out[out_index++] = escaped_pair[1];
  }
done:
  out[out_index] = '\0';
}

// Serialize a change event as a JSON object string (malloc'd; caller frees).
static char* _change_event_json(const crabs_change_event_t* event) {
  char type_buf[CRABS_MAX_OP_NAME + 8];
  char signer_buf[CRABS_MAX_USER_ID + 8];
  char node_buf[CRABS_MAX_USER_ID + 8];
  char target_buf[CRABS_MAX_USER_ID + 8];
  char preview_buf[128];
  _json_escape_into(event->type, type_buf, sizeof(type_buf));
  _json_escape_into(event->signer_id, signer_buf, sizeof(signer_buf));
  _json_escape_into(event->node_id, node_buf, sizeof(node_buf));
  _json_escape_into(event->target, target_buf, sizeof(target_buf));
  _json_escape_into(event->preview, preview_buf, sizeof(preview_buf));

  char uuid_hex[CRABS_UUID_SIZE * 2 + 1];
  uuid_hex[0] = '\0';
  if (event->uuid != NULL) {
    static const char hex_chars[] = "0123456789abcdef";
    for (uint32_t uuid_byte_index = 0; uuid_byte_index < CRABS_UUID_SIZE;
         uuid_byte_index++) {
      uuid_hex[uuid_byte_index * 2] = hex_chars[event->uuid[uuid_byte_index] >> 4];
      uuid_hex[uuid_byte_index * 2 + 1] =
          hex_chars[event->uuid[uuid_byte_index] & 0x0F];
    }
    uuid_hex[CRABS_UUID_SIZE * 2] = '\0';
  }

  const char* kind_name = "op";
  switch (event->kind) {
    case CRABS_CHANGE_SCHEDULE:  kind_name = "schedule"; break;
    case CRABS_CHANGE_TRIGGER:   kind_name = "trigger"; break;
    case CRABS_CHANGE_ATTRIBUTE: kind_name = "attribute"; break;
    case CRABS_CHANGE_SPAWN:     kind_name = "spawn"; break;
    case CRABS_CHANGE_LINEAGE:   kind_name = "lineage"; break;
    case CRABS_CHANGE_MERGE:     kind_name = "merge"; break;  // write-domains v1 divergence
    default: break;
  }

  size_t needed = strlen(type_buf) + strlen(signer_buf) + strlen(node_buf) +
                  strlen(target_buf) + strlen(preview_buf) + JSON_FIXED_OVERHEAD;
  char* json = (char*)malloc(needed);
  if (json == NULL) return NULL;
  snprintf(json, needed,
           "{\"kind\":\"%s\",\"type\":\"%s\",\"uuid\":\"%s\","
           "\"signer\":\"%s\",\"node\":\"%s\",\"target\":\"%s\","
           "\"preview\":\"%s\",\"result\":%u}",
           kind_name, type_buf, uuid_hex, signer_buf, node_buf, target_buf,
           preview_buf, (unsigned)event->result);
  return json;
}

static void _forward_change_to_js(state_t* state,
                                  const crabs_change_event_t* event,
                                  void* user_data) {
  (void)state; (void)user_data;
  if (s_js_change_trampoline == NULL || event == NULL) return;
  char* json = _change_event_json(event);
  if (json == NULL) return;
  s_js_change_trampoline(json);
  free(json);
}

// Per-node hook registered on every node's base state: every mutation the
// state reports (executes, schedules, triggers, attribute changes) is
// recorded into the devtools ring (dev builds) and forwarded to JS.
static void _node_change_hook(state_t* state,
                              const crabs_change_event_t* event,
                              void* user_data) {
  (void)state;
#ifdef CRABS_ENABLE_DEVTOOLS
  devtools_record_change(state, event);
#endif
  _forward_change_to_js(state, event, user_data);
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_set_change_trampoline(void (*trampoline)(const char* json)) {
  s_js_change_trampoline = trampoline;
}

// ============================================================
// Authenticated time source (module-scoped owned slot)
// ============================================================
// A wasm module instance owns ONE time source: every machine that selects
// mode=https attaches to the same owned ops object (per-module, not
// per-machine). crabs_wasm_set_time_source manages the slot:
//   - set-https replaces the slot: the fresh ops is attached to every
//     machine in the attached-set PLUS the target machine, and only THEN is
//     the previous ops destroyed (attach-before-retire, so no machine ever
//     observes a dangling ops pointer).
//   - set-system detaches the target machine and drops it from the
//     attached-set; when the last attached machine leaves, the owned ops is
//     destroyed (registry empty = nothing references it).
// The attached-set holds raw machine pointers. In the wasm build machines
// are never truly freed (crabs_wasm_node_destroy intentionally leaks — see
// its comment), so these pointers stay valid for the module's lifetime; the
// destroy path still detaches the machine state and drops its registry
// entry so the shared ops can be retired before a leaked (but destroyed)
// machine could observe it dangling.

#define CRABS_WASM_TIME_SOURCE_URL_MAX 255
#define CRABS_WASM_TIME_SOURCE_SYSTEM  0
#define CRABS_WASM_TIME_SOURCE_HTTPS   1

static crabs_time_source_ops_t* s_time_source_ops = NULL;
static attribute_machine_t** s_time_source_machines = NULL;
static uint32_t s_time_source_machine_count = 0;
static uint32_t s_time_source_machine_capacity = 0;

static uint32_t _time_source_machine_index(attribute_machine_t* am) {
  for (uint32_t index = 0; index < s_time_source_machine_count; index++) {
    if (s_time_source_machines[index] == am) return index;
  }
  return UINT32_MAX;
}

static crabs_error_e _time_source_register_machine(attribute_machine_t* am) {
  if (_time_source_machine_index(am) != UINT32_MAX) return CRABS_SUCCESS;
  if (s_time_source_machine_count == s_time_source_machine_capacity) {
    uint32_t fresh_capacity = s_time_source_machine_capacity == 0
        ? 4 : s_time_source_machine_capacity * 2;
    attribute_machine_t** fresh_registry = (attribute_machine_t**)realloc(
        s_time_source_machines, fresh_capacity * sizeof(attribute_machine_t*));
    if (fresh_registry == NULL) return CRABS_ERR_OOM;
    s_time_source_machines = fresh_registry;
    s_time_source_machine_capacity = fresh_capacity;
  }
  s_time_source_machines[s_time_source_machine_count++] = am;
  return CRABS_SUCCESS;
}

// Drop a machine from the attached-set. The caller detaches the machine's
// state FIRST; once the last attached machine leaves, the owned ops has no
// remaining references and is destroyed.
static void _time_source_unregister_machine(attribute_machine_t* am) {
  uint32_t index = _time_source_machine_index(am);
  if (index == UINT32_MAX) return;
  s_time_source_machines[index] =
      s_time_source_machines[s_time_source_machine_count - 1];
  s_time_source_machine_count--;
  if (s_time_source_machine_count == 0 && s_time_source_ops != NULL) {
    crabs_time_source_destroy(s_time_source_ops);
    s_time_source_ops = NULL;
  }
}

// ============================================================
// Node lifecycle (HLC-enabled)
// ============================================================

// Shared node creation used by the fixed-default and skew-configured
// keepalive entries below. The ordering-config fields (strategy window,
// replay-ingest policy and replay-clamp age horizon) are the caller's
// decision; everything else mirrors the original crabs_wasm_node_create body
// verbatim.
static attribute_machine_t* _wasm_node_create_configured(
    const char* admin_id,
    crabs_hlc_strategy_e strategy,
    uint64_t max_skew_ms,
    crabs_hlc_replay_policy_e replay_policy,
    uint64_t replay_max_age_ms) {
  ecdsa_keypair_t* node_key = crypto_ecdsa_generate();
  if (!node_key) return NULL;

  attribute_machine_t* am = attribute_machine_create(admin_id, node_key->public_key);
  if (!am) {
    crypto_ecdsa_keypair_destroy(node_key);
    return NULL;
  }

  am->base_state.attr_machine = am;
  state_set_node_key(&am->base_state, node_key->private_key, node_key->public_key);

  crabs_ordering_config_t* ordering_config = (crabs_ordering_config_t*)malloc(sizeof(crabs_ordering_config_t));
  if (!ordering_config) {
    crypto_ecdsa_keypair_destroy(node_key);
    attribute_machine_destroy(am);
    return NULL;
  }
  crabs_ordering_config_init_hlc(ordering_config, strategy);
  ordering_config->hlc.max_skew_ms =
      max_skew_ms != 0 ? max_skew_ms : CRABS_HLC_DEFAULT_MAX_SKEW_MS;
  ordering_config->hlc.replay_policy = replay_policy;
  ordering_config->hlc.replay_clamp_max_age_ms = replay_max_age_ms;
  state_set_ordering_config(&am->base_state, ordering_config);

  crabs_hlc_state_init(&am->base_state.hlc_state, admin_id);
  am->base_state.hlc_state_initialized = true;

  state_set_change_hook(&am->base_state, _node_change_hook, am);

  crypto_ecdsa_keypair_destroy(node_key);
  return am;
}

EMSCRIPTEN_KEEPALIVE
attribute_machine_t* crabs_wasm_node_create(const char* admin_id) {
  // Defaults mirror the pre-skew-options behavior exactly (BOUNDED/5000/reject/unbounded-ceiling).
  return _wasm_node_create_configured(admin_id, HLC_STRATEGY_BOUNDED,
                                      CRABS_HLC_DEFAULT_MAX_SKEW_MS,
                                      CRABS_HLC_REPLAY_REJECT, 0);
}

// Skew-configured creation (bounded-skew replay fix):
//   strategy          — HLC_STRATEGY_* enum value (0x00 naive … 0x04 trusted)
//   max_skew_ms       — BOUNDED window in ms; 0 keeps the 5000 default
//   replay_policy     — CRABS_HLC_REPLAY_* replay-ingest policy
//   replay_max_age_ms — replay-clamp age horizon in ms; 0 = unbounded (the
//                       shipped v1 behavior). i64 wasm ABI param like
//                       max_skew_ms → JS callers pass a BigInt.
EMSCRIPTEN_KEEPALIVE
attribute_machine_t* crabs_wasm_node_create_ex(const char* admin_id,
                                               crabs_hlc_strategy_e strategy,
                                               uint64_t max_skew_ms,
                                               crabs_hlc_replay_policy_e replay_policy,
                                               uint64_t replay_max_age_ms) {
  return _wasm_node_create_configured(admin_id, strategy, max_skew_ms, replay_policy,
                                      replay_max_age_ms);
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_node_destroy(attribute_machine_t* am) {
  // Intentional near-no-op. Full C teardown (attribute_machine_destroy)
  // triggers a memory-access crash in the Emscripten build during
  // ABE/OpenABE cleanup. The browser demo creates one Node per page load;
  // leaking it is harmless because the process ends on navigation. A future
  // fix can safely tear down the ABE context first.
  //
  // The machine IS released from the module time-source attached-set even
  // though its memory leaks: detaching keeps the shared ops honest about who
  // references it (so set-system on the last live machine can retire it) and
  // guarantees a hypothetical future full teardown cannot leave a dangling
  // ops pointer behind.
  if (am == NULL) return;
  // The attached tx manager is binding-owned (crabs_wasm_attach_tx_manager):
  // destroy it and clear the state pointer so the still-live (leaked)
  // machine never observes a dangling manager on a later execute.
  if (am->base_state.tx_manager != NULL) {
    ((crabs_tx_manager_t*)am->base_state.tx_manager)->vtable.destroy(
        (crabs_tx_manager_t*)am->base_state.tx_manager);
    am->base_state.tx_manager = NULL;
  }
  // The leaked machine's SECRETS still must not sit in linear memory until the
  // process dies: cleanse the node identity's private half and free its heap
  // material (snapshot v20: the identity is heap-owned — releasing these two
  // small buffers never touches the OpenABE context), and strip the
  // recoverable MSK wire images (serialized authority + public params copies)
  // from the heap via crypto_abe_master_key_cleanse_wire_copies — the API
  // built for exactly this wasm lifetime. The machine STRUCT itself stays
  // allocated (the OpenABE context teardown is the crash path documented
  // above); a borrowed authority pointer belongs to the lending machine and
  // is left untouched.
  state_node_identity_cleanse(&am->base_state.node_identity);
  am->base_state.node_key_valid = false;
  if (am->base_state.abe_mk != NULL && !am->base_state.abe_mk_borrowed) {
    crypto_abe_master_key_cleanse_wire_copies(
        (abe_master_key_t*)am->base_state.abe_mk);
  }
  state_set_time_source(&am->base_state, NULL);
  _time_source_unregister_machine(am);
}

// ============================================================
// Operation field accessors
// ============================================================

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_op_set_type(operation_t* op, const char* type) {
  if (!op || !type) return;
  strncpy(op->type, type, CRABS_MAX_OP_NAME - 1);
  op->type[CRABS_MAX_OP_NAME - 1] = '\0';
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_op_set_signer(operation_t* op, const char* signer) {
  if (!op || !signer) return;
  strncpy(op->signer_id, signer, CRABS_MAX_USER_ID - 1);
  op->signer_id[CRABS_MAX_USER_ID - 1] = '\0';
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_op_set_node(operation_t* op, const char* node) {
  if (!op || !node) return;
  strncpy(op->node_id, node, CRABS_MAX_USER_ID - 1);
  op->node_id[CRABS_MAX_USER_ID - 1] = '\0';
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_op_set_payload(operation_t* op, const uint8_t* data, uint32_t len) {
  if (!op) return;
  if (op->payload) { free(op->payload); op->payload = NULL; }
  op->payload_size = 0;
  if (!data || len == 0) return;
  op->payload = (uint8_t*)malloc(len);
  if (op->payload) {
    memcpy(op->payload, data, len);
    op->payload_size = len;
  }
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_op_get_type(operation_t* op) {
  return op ? op->type : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_op_get_signer(operation_t* op) {
  return op ? op->signer_id : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_op_get_node(operation_t* op) {
  return op ? op->node_id : NULL;
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_op_get_payload_size(operation_t* op) {
  return op ? op->payload_size : 0;
}

EMSCRIPTEN_KEEPALIVE
const uint8_t* crabs_wasm_op_get_payload(operation_t* op) {
  return op ? op->payload : NULL;
}

// The op format version this op carries. Freshly created ops report the
// build's CRABS_OP_FORMAT_VERSION; deserialized ops report the version they
// declared on the wire (validated 1..CRABS_OP_FORMAT_VERSION at parse time).
EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_op_get_wire_version(const operation_t* op) {
  return op ? op->op_version : 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_op_init_uuid(operation_t* op) {
  if (!op) return (int32_t)CRABS_ERR_INVALID_PARAM;
  // A zero/partial uuid feeds op dedup (replay-collision hazard), so the RNG
  // result is surfaced to the caller instead of swallowed.
  return (int32_t)crypto_random_bytes(op->uuid, CRABS_UUID_SIZE);
}

// ============================================================
// Wire-version diagnostics (consumption-fixes finding 5)
// ============================================================
// Mirrors the C-side constants into JS without a handwritten drift-prone
// copy: state wire version (CRABS_SERIAL_VERSION), op format version
// (CRABS_OP_FORMAT_VERSION), signing canonical-form version
// (CRABS_SIGNING_FORMAT_VERSION). Caller passes a 3×u32 buffer; out[0]=state,
// out[1]=op, out[2]=signing.
EMSCRIPTEN_KEEPALIVE
void crabs_wasm_wire_versions(uint32_t* out_versions) {
  if (!out_versions) return;
  out_versions[0] = (uint32_t)CRABS_SERIAL_VERSION;
  out_versions[1] = (uint32_t)CRABS_OP_FORMAT_VERSION;
  out_versions[2] = (uint32_t)CRABS_SIGNING_FORMAT_VERSION;
}

// ============================================================
// Signing
// ============================================================

// Shared body of the legacy (fixed 32-byte secp256k1) signer and the
// scheme-aware _ex signer below. Stamps HLC (R7-15) and the signer's current
// key version (R7-04), then serializes the canonical form and dispatch-signs
// it with the caller's key material.
//
// sig_scheme and key_id are IN the canonical signed bytes (fields 14/15,
// serialization.c), so op->sig_scheme is stamped BEFORE serialization and
// op->key_id per `key_id` (see below). `fill_missing_key_id` controls the
// default-key behavior:
//   - _ex (true): an empty/NULL key_id stamps the signer's keyring DEFAULT
//     key id when one exists (the v1.3 "sign with my default key" reading);
//     a signer with an empty default keeps the field unset, and the v2
//     verify resolves the key by SCHEME (user_key_find_active,
//     crypto.c _verify_user_signature) — the same Mode A/B routing
//     state_machine.c always applies to scheme-tagged ops.
//   - legacy (stamp_sig_fields false): NEVER stamped, and sig_scheme stays
//     SCHEME_UNSPECIFIED — the byte-compat rule. Keyring-holding signers
//     refuse the legacy verify path as unauthorized (R8-C-2), which is the
//     pinned fail-closed shape; silently upgrading a legacy call to the
//     signer's keyring key would break both that gate and legacy bytes
//     (an op stamped sig_scheme=SECP256K1 with an empty key_id would reroute
//     the v1 verifier's keyring-less users onto the v2 default-key path).
// The signature lands on the op's heap block (op-wire v7) via
// operation_signature_set; the staging buffer is cleansed on every path.
static crabs_error_e _crabs_wasm_sign_op_body(attribute_machine_t* am,
                                              operation_t* op,
                                              signature_scheme_e scheme,
                                              const char* key_id,
                                              const uint8_t* private_key,
                                              uint32_t private_key_len,
                                              bool fill_missing_key_id,
                                              bool stamp_sig_fields) {
  if (!am || !op || !private_key) return CRABS_ERR_INVALID_PARAM;

  if (am->base_state.hlc_state_initialized) {
    // R7-15: the wire format now preserves HLC fields, so sign with HLC
    // ordering directly instead of the Lamport workaround.
    op->hlc = crabs_hlc_next(&am->base_state.hlc_state);
    op->ordering_system = CRABS_ORDERING_HLC;
    strncpy(op->node_id, am->base_state.hlc_state.last.node_id, CRABS_MAX_USER_ID - 1);
    op->node_id[CRABS_MAX_USER_ID - 1] = '\0';
  }

  // R7-04: the execute path's key-staleness check is mandatory — the op must
  // declare the signer's current key version or it is rejected as stale. The
  // signer signs with their current key, so stamp it from their user record.
  user_t* signer = attribute_machine_find_user(am, op->signer_id);
  if (signer != NULL) {
    op->signer_key_version = signer->key_version;
  }

  if (key_id != NULL && key_id[0] != '\0') {
    strncpy(op->key_id, key_id, CRABS_MAX_KEY_ID - 1);
    op->key_id[CRABS_MAX_KEY_ID - 1] = '\0';
  } else if (fill_missing_key_id && signer != NULL &&
             signer->default_key_id[0] != '\0') {
    strncpy(op->key_id, signer->default_key_id, CRABS_MAX_KEY_ID - 1);
    op->key_id[CRABS_MAX_KEY_ID - 1] = '\0';
  }
  if (stamp_sig_fields) {
    op->sig_scheme = scheme;
  }

  serialized_buffer_t* ser = crabs_serialize_for_signing(op);
  if (!ser) return CRABS_ERR_SERIALIZATION_ERROR;

  // Sign into a heap staging buffer, then store on the op's signature block
  // (op-wire v7). The signing PRIMITIVE travels through the scheme
  // dispatcher, so the registry owns the signature size (crabs MAX —
  // ML-DSA-65's 3309 does not fit the legacy CRABS_SIG_SIZE stack slot).
  crabs_error_e rc = CRABS_SUCCESS;
  uint32_t signature_cap = crypto_dispatch_signature_size(scheme);
  if (signature_cap == 0) {
    // Unserved scheme: nothing to sign with. (The registry refuses the same
    // id through dispatch_sign, but sizing to 0 would hand it a zero buffer.)
    serialized_buffer_destroy(ser);
    return CRABS_ERR_INVALID_PARAM;
  }
  // get_clear_memory aborts on OOM (the allocator's contract), so there is
  // no NULL path to guard here.
  uint8_t* signature = (uint8_t*)get_clear_memory(signature_cap);
  uint32_t signature_len = 0;
  rc = crypto_dispatch_sign(scheme, private_key, private_key_len,
                            ser->data, (uint32_t)ser->len,
                            signature, signature_cap, &signature_len);
  if (rc == CRABS_SUCCESS && signature_len == 0) {
    // Defensive: the dispatcher guarantees the registry-exact size — a zero
    // length would store a null signature and fail verification downstream.
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (rc == CRABS_SUCCESS) {
    rc = operation_signature_set(op, signature, signature_len);
  }
  OPENSSL_cleanse(signature, signature_cap);
  free(signature);
  serialized_buffer_destroy(ser);
  return rc;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_sign_operation(attribute_machine_t* am, operation_t* op,
                                       const uint8_t* private_key) {
  // P2 Task 5: the signing PRIMITIVE travels through the scheme dispatcher
  // instead of calling crypto_ecdsa_sign directly — for ECDSA_SECP256K1 the
  // dispatcher resolves to that same function/primitive and the same 64-byte
  // raw r||s wire shape as the pre-v7 behavior (ECDSA nonces are randomized,
  // so consecutive signatures differ while each stays verifiable — pinned by
  // TestIdentityDispatch.DispatchEcdsaMatchesLegacy EcdsaSign's
  // cross-verification). This private_key surface stays the fixed 32-byte
  // secp256k1 form (the legacy seam's byte-compat contract) because wasm
  // machines mint legacy secp256k1 identities (binding byte-compat — see
  // _wasm_node_create_configured); other schemes sign through
  // crabs_wasm_sign_operation_ex.
  crabs_error_e rc = _crabs_wasm_sign_op_body(am, op, ECDSA_SECP256K1, NULL,
                                              private_key,
                                              crypto_dispatch_secret_key_size(
                                                  ECDSA_SECP256K1),
                                              false, false);
  // Defensive: the dispatcher guarantees the registry-exact size; the op
  // block and the legacy verify path both assume the secp256k1 slot. The
  // shared body already refuses a zero-length signature; a NON-64-byte
  // secp256k1 signature cannot ship onto the legacy slot either.
  if (rc == CRABS_SUCCESS && (op->signature == NULL ||
                              op->signature_len != CRABS_SIG_SIZE)) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  return rc;
}

// Scheme-aware op signing (snapshot v20 / phase-3a Task 5): the same stamp +
// serialize + dispatch-sign body as the legacy seam, but `scheme` names the
// vtable and `key_id` names the SIGNER'S KEYRING KEY the executing machine
// resolves the v2 verify against (Mode A/B — state_machine.c routes ops
// carrying key_id/sig_scheme through crypto_verify_operation_auth_v2). The
// secret key must be the EXACT registry size for `scheme`.
//
// key_id: an explicit id wins; NULL/empty falls back to the signer's keyring
// default (ex-registered users carry CRABS_USER_BOOTSTRAP_KEY_ID as their
// default). A signer with neither keeps the field unset — the same refusal
// shape the legacy path already surfaces. The scheme argument is range-
// checked like the other scheme seams; unserved ids refuse (the registry has
// no signature size for them).
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_sign_operation_ex(attribute_machine_t* am,
                                           operation_t* op,
                                           int32_t sig_scheme,
                                           const char* key_id,
                                           const uint8_t* private_key,
                                           uint32_t private_key_len) {
  if (!am || !op || !private_key) return CRABS_ERR_INVALID_PARAM;
  if (sig_scheme < SCHEME_UNSPECIFIED || sig_scheme > SCHEME_CUSTOM) {
    return CRABS_ERR_INVALID_PARAM;
  }
  signature_scheme_e scheme = (signature_scheme_e)sig_scheme;
  if (crypto_dispatch_signature_size(scheme) == 0) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (private_key_len == 0 ||
      private_key_len != crypto_dispatch_secret_key_size(scheme)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return _crabs_wasm_sign_op_body(am, op, scheme, key_id, private_key,
                                  private_key_len, true, true);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_sign_with_node_key(attribute_machine_t* am, operation_t* op) {
  if (!am || !op) return CRABS_ERR_INVALID_PARAM;
  // Phase 3b Task 5b: sign with the machine's INSTALLED identity (the
  // state_node_* accessors) through the dispatch layer, whatever its
  // scheme. The former secp-only gate is gone: a PQ re-key (setNodeKeyEx)
  // no longer fail-closes these seams — the scheme tag travels on the op
  // (op-wire v7) and the v2 scheme-aware verify resolves it.
  if (!am->base_state.node_key_valid) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  signature_scheme_e identity_scheme =
      (signature_scheme_e)state_node_sig_scheme(&am->base_state);
  uint32_t secret_len = 0;
  const uint8_t* secret = state_node_private_key(&am->base_state, &secret_len);
  if (secret == NULL || secret_len == 0) {
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (identity_scheme == ECDSA_SECP256K1) {
    // Legacy continuity: on a keyring-less admin (the default wasm mint —
    // attribute_machine_create registers the bootstrap admin in the fixed
    // slot with NO keyring) the legacy unstamped secp path is byte-identical
    // to the pre-Phase-3b seam, so route through it unchanged. Once the
    // admin carries a keyring (attribute_machine_admin_track_node_identity
    // installs the setNodeKey identity there), the legacy path is refused
    // under R7-04 and the op stamps sig_scheme instead.
    const user_t* admin = attribute_machine_find_user(am, op->signer_id);
    if (admin != NULL && admin->keys == NULL) {
      return crabs_wasm_sign_operation(am, op, secret);
    }
  }
  // Stamp decision shared with the node binding: stamp when the identity is
  // not secp, or when the signer admin carries a keyring (the fixed-slot
  // legacy verify would refuse the unstamped op anyway).
  bool stamp_sig_fields = identity_scheme != ECDSA_SECP256K1;
  if (!stamp_sig_fields) {
    const user_t* admin = attribute_machine_find_user(am, op->signer_id);
    stamp_sig_fields = admin != NULL && admin->keys != NULL;
  }
  return _crabs_wasm_sign_op_body(am, op, identity_scheme, NULL, secret,
                                  secret_len, false, stamp_sig_fields);
}

// ============================================================
// v20 node identity surfaces (phase-3a Task 6)
//
// Machine-scoped accessors + install over the state's scheme-tagged
// identity block. Reads go through the data_model.c state_node_* accessors
// (never a struct-field reach-in); writes go through state_set_node_key_ex.
// The SECRET half is readable only inside the C state — no export hands it
// to JS. Custody: node identity material NEVER rides the snapshot wire, and
// crabs_wasm_deserialize_state only ever RE-APPLIES the previous in-process
// machine's identity (continuity); the {dropNodeKey} JS option drives
// crabs_wasm_node_identity_drop below so a custody-restart host ends up
// keyless and re-injects via the setNodeKey seam.
// ============================================================

// Whether the machine carries a USEABLE identity (installed AND accessors
// resolve both registry-exact halves). An explicit flag beside the scheme
// readback: SCHEME_UNSPECIFIED (0) could mean "invalid" or "an identity
// whose scheme id really is 0", and the flag keeps the JS surface from
// overloading the sentinel.
EMSCRIPTEN_KEEPALIVE
bool crabs_wasm_node_identity_valid(attribute_machine_t* am) {
  if (!am || !am->base_state.node_key_valid) return false;
  uint32_t public_key_len = 0;
  return state_node_public_key(&am->base_state, &public_key_len) != NULL &&
         public_key_len != 0;
}

// The identity's signature scheme (signature_scheme_e id, int32). A keyless
// machine reads back SCHEME_UNSPECIFIED (0). The JS wrapper maps served
// scheme ids to their registry NAMES (the name-or-id convention).
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_node_identity_scheme(attribute_machine_t* am) {
  if (!am) return (int32_t)SCHEME_UNSPECIFIED;
  return (int32_t)state_node_sig_scheme(&am->base_state);
}

// The identity's PUBLIC half, copied into out (capacity cap). Returns the
// copied byte count; 0 = no valid identity or a too-small buffer (callers
// stage CRABS_MAX_PUBLIC_KEY like the user identity seams do). The private
// half has no readback anywhere in the binding — key custody stays C-side.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_node_identity_public_key(attribute_machine_t* am,
                                            uint8_t* out, uint32_t cap) {
  if (!am || !out) return 0;
  uint32_t public_key_len = 0;
  const uint8_t* public_key = state_node_public_key(&am->base_state,
                                                    &public_key_len);
  if (public_key == NULL || public_key_len == 0 || public_key_len > cap) {
    return 0;
  }
  memcpy(out, public_key, public_key_len);
  return (int32_t)public_key_len;
}

// Install / replace the machine's identity (state_set_node_key_ex): both
// buffers must be the EXACT registry sizes for the scheme and the public
// half must pass the dispatch validator — the C surface owns every check.
// The config's sig write scheme re-pins to the installed identity (the C
// setter's identity-derived contract). `sig_scheme` is range-checked like
// the other scheme seams.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_node_key_ex(attribute_machine_t* am,
                                         int32_t sig_scheme,
                                         const uint8_t* private_key,
                                         uint32_t private_key_len,
                                         const uint8_t* public_key,
                                         uint32_t public_key_len) {
  if (!am || !private_key || !public_key) return CRABS_ERR_INVALID_PARAM;
  if (sig_scheme < SCHEME_UNSPECIFIED || sig_scheme > SCHEME_CUSTOM) {
    return CRABS_ERR_INVALID_PARAM;
  }
  const crabs_error_e install_result =
      state_set_node_key_ex(&am->base_state, (signature_scheme_e)sig_scheme,
                            private_key, private_key_len,
                            public_key, public_key_len);
  if (install_result != CRABS_SUCCESS) return install_result;
  // Phase 3b Task 5b: the bootstrap admin's registered capability IS the
  // node identity by design (the register_user H-1 exception), so the
  // install re-keys that registration too — the createTrigger-idiom seams
  // sign under the admin id and must verify against the installed identity.
  // Keyring-less secp admin: the fixed 33-byte slot re-keys (no keyring —
  // legacy unstamped ops still verify); any other shape installs the
  // identity as the admin's 'bootstrap' keyring key.
  return attribute_machine_admin_track_node_identity(am);
}

// Custody-restart drop: cleanse the machine's identity heap material and
// mark the identity invalid, so the machine reads back keyless and every
// identity-gated signing surface fails closed until the host re-injects.
// The deserialize JS option {dropNodeKey: true} drives this AFTER the C
// restore ran (the restore's continuity re-apply is in-process identity
// migration, not a wire restore — the wire never carried the key). NULL-
// tolerant; mirrors _wasm_cleanse_abandoned_machine's identity teardown.
EMSCRIPTEN_KEEPALIVE
void crabs_wasm_node_identity_drop(attribute_machine_t* am) {
  if (!am) return;
  state_node_identity_cleanse(&am->base_state.node_identity);
  am->base_state.node_key_valid = false;
}

// ============================================================
// Execution
// ============================================================

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_execute(attribute_machine_t* am, operation_t* op) {
  if (!am || !op) return CRABS_ERR_INVALID_PARAM;
  return state_machine_execute(&am->base_state, op);
}

// Replay-ingest execution: feeds an ALREADY-EXECUTED historic op back through
// the executor (crabs-wasm bounded-skew replay fix). The node's ordering
// config decides the HLC disposition (crabs_hlc_replay_policy_e); the live
// path above is untouched.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_execute_replay(attribute_machine_t* am, operation_t* op) {
  if (!am || !op) return CRABS_ERR_INVALID_PARAM;
  return state_machine_execute_replay(&am->base_state, op);
}

// Forward declaration: the op type registration below reuses the shared
// resources-array growth helper (defined lower, with the write-domains
// surfaces).
crabs_error_e crabs_wasm_op_add_resource(operation_t* op, const char* name);

// ============================================================
// DedupSpec op-type registration (v1.4 §7)
// ============================================================
// Compose, sign and execute a __define_operation_type__ op in one call:
// resources[0] carries the op-type name being registered, op->dedup carries
// the spec (state_machine_op_define_operation copies it into the machine
// registry via state_register_op_type_def). Signing uses the machine's node
// key with the bootstrap admin as the signer — the same
// __create_trigger__/__report_equivocation__ admin-op idiom; the caller
// installs the type's own policy first (setPolicy('__define_operation_type__',
// 'role:admin')) or the executor refuses the op with unauthorized.
//
// Exposed dedup types are the machine-enforceable ones (per-user tracker /
// global flag registrations whose guard+mutation are C-native) plus a 'none'
// registration, which is the documented way to replace (unregister the guard
// of) a previously defined spec — state_register_op_type_def updates the
// entry in place. DEDUP_CUSTOM is deliberately NOT surfaceable from JS: a
// custom spec is guarded AND mutated through the C condition evaluator and
// the spec's state_mutation_t update field, whose targets are C-native
// surfaces (the JS binding would mint specs whose post-handler mutation it
// cannot reason about). The `condition` parameter is therefore dead for
// every surfaced type — it is kept in the signature so the export mirrors
// the dedup_spec_t layout end to end and a future C-side decision to expose
// 'custom' does not change the ABI.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_define_operation_type(attribute_machine_t* am,
                                               const char* op_type,
                                               int32_t dedup_type,
                                               const char* tracker_path,
                                               const char* flag_path,
                                               const char* condition,
                                               const char* rejection_message) {
  if (!am || !op_type || op_type[0] == '\0') return CRABS_ERR_INVALID_PARAM;
  dedup_type_e type = (dedup_type_e)dedup_type;
  if (type != DEDUP_NONE && type != DEDUP_PER_USER && type != DEDUP_GLOBAL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (type == DEDUP_PER_USER &&
      (!tracker_path || tracker_path[0] == '\0')) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (type == DEDUP_GLOBAL && (!flag_path || flag_path[0] == '\0')) {
    return CRABS_ERR_INVALID_PARAM;
  }

  operation_t* op = operation_create(CRABS_OP_DEFINE_OPERATION);
  if (!op) return CRABS_ERR_OOM;
  crabs_error_e rc = crabs_wasm_op_add_resource(op, op_type);
  if (rc != CRABS_SUCCESS) {
    operation_destroy(op);
    return rc;
  }
  op->dedup.type = type;
  if (type == DEDUP_PER_USER) {
    strncpy(op->dedup.tracker_path, tracker_path, CRABS_MAX_DEDUP_PATH - 1);
    op->dedup.tracker_path[CRABS_MAX_DEDUP_PATH - 1] = '\0';
  } else if (type == DEDUP_GLOBAL) {
    strncpy(op->dedup.flag_path, flag_path, CRABS_MAX_DEDUP_PATH - 1);
    op->dedup.flag_path[CRABS_MAX_DEDUP_PATH - 1] = '\0';
  }
  // rejection_message is metadata carried on the spec (serialized with it);
  // the enforcement error itself is still the type's domain error.
  if (rejection_message != NULL && rejection_message[0] != '\0') {
    strncpy(op->dedup.rejection_message, rejection_message,
            CRABS_MAX_DEDUP_MESSAGE - 1);
    op->dedup.rejection_message[CRABS_MAX_DEDUP_MESSAGE - 1] = '\0';
  }
  // The state_mutation_t update field stays zeroed: for the surfaceable
  // types the mutation is built-in (tracker membership / flag set) and is
  // applied by dedup_apply_mutation_spec regardless of the update field.

  // Sign with the node key under the bootstrap admin's identity — the
  // admin-op idiom shared with createTrigger/reportEquivocation. Signing
  // stamps HLC and the signer's key_version (crabs_wasm_sign_operation).
  const char* admin_id = am->base_state.config.bootstrap_admin;
  op->signer_id[0] = '\0';
  op->node_id[0] = '\0';
  if (admin_id != NULL && admin_id[0] != '\0') {
    strncpy(op->signer_id, admin_id, CRABS_MAX_USER_ID - 1);
    strncpy(op->node_id, admin_id, CRABS_MAX_USER_ID - 1);
  }
  rc = crabs_wasm_sign_with_node_key(am, op);
  if (rc != CRABS_SUCCESS) {
    operation_destroy(op);
    return rc;
  }
  rc = state_machine_execute(&am->base_state, op);
  operation_destroy(op);
  return rc;
}

// ============================================================
// Serialization helpers
// ============================================================

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_serialize_operation(const operation_t* op) {
  return crabs_serialize_operation(op);
}

EMSCRIPTEN_KEEPALIVE
operation_t* crabs_wasm_deserialize_operation(const uint8_t* data, uint32_t len) {
  return crabs_deserialize_operation(data, len);
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_buffer_len(serialized_buffer_t* buf) {
  return buf ? (uint32_t)buf->len : 0;
}

EMSCRIPTEN_KEEPALIVE
const uint8_t* crabs_wasm_buffer_data(serialized_buffer_t* buf) {
  return buf ? buf->data : NULL;
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_buffer_destroy(serialized_buffer_t* buf) {
  if (buf) serialized_buffer_destroy(buf);
}

// ============================================================
// State helpers
// ============================================================

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_counter(attribute_machine_t* am, const char* name) {
  data_item_t* item = data_item_create(name, DATA_TYPE_COUNTER, CRDT_G_COUNTER);
  if (!item) return CRABS_ERR_OOM;
  item->value = g_counter_create();
  // Struct-backed value (g_counter_t) — release via crdt_value_destroy.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  return state_add_item(&am->base_state, item);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_pn_counter(attribute_machine_t* am, const char* name) {
  data_item_t* item = data_item_create(name, DATA_TYPE_PN_COUNTER, CRDT_PN_COUNTER);
  if (!item) return CRABS_ERR_OOM;
  item->value = pn_counter_create();
  // Struct-backed value (pn_counter_t) — release via crdt_value_destroy.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  return state_add_item(&am->base_state, item);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_or_set(attribute_machine_t* am, const char* name) {
  data_item_t* item = data_item_create(name, DATA_TYPE_SET, CRDT_OR_SET);
  if (!item) return CRABS_ERR_OOM;
  item->value = or_set_create();
  // Struct-backed value (or_set_t) — release via crdt_value_destroy.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  return state_add_item(&am->base_state, item);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_one_shot_set(attribute_machine_t* am, const char* name) {
  data_item_t* item = data_item_create(name, DATA_TYPE_ONE_SHOT_SET, CRDT_ONE_SHOT_SET);
  if (!item) return CRABS_ERR_OOM;
  item->value = one_shot_set_create();
  // Struct-backed value (one_shot_set_t) — release via crdt_value_destroy.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  return state_add_item(&am->base_state, item);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_one_shot_flag(attribute_machine_t* am, const char* name) {
  data_item_t* item = data_item_create(name, DATA_TYPE_ONE_SHOT_FLAG, CRDT_ONE_SHOT_FLAG);
  if (!item) return CRABS_ERR_OOM;
  item->value = one_shot_flag_create();
  // Struct-backed value (one_shot_flag_t) — release via crdt_value_destroy.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  return state_add_item(&am->base_state, item);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_register(attribute_machine_t* am, const char* name, int64_t initial) {
  data_item_t* item = data_item_create(name, DATA_TYPE_REGISTER, CRDT_LWW_REG);
  if (!item) return CRABS_ERR_OOM;
  item->value = lww_register_create((const uint8_t*)&initial, sizeof(int64_t), 0, "system");
  // Struct-backed value (lww_register_t) — release via crdt_value_destroy.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  return state_add_item(&am->base_state, item);
}

// ============================================================
// Crypto config (process-local selection surface, phase-3a parity)
// ============================================================
// state_t.crypto_config is what the machine WRITES and ACCEPTS on reads
// (crypto_config.h). It is runtime-only — never serialized, so a reload
// re-seeds crypto_config_default() and the host must re-apply it.

// Byte-exact wire layout shared with the JS wrappers (bindings-core.js) and
// the N-API binding (crabs_node.cc): 15 bytes, LITTLE-ENDIAN masks — the
// single encode/decode is src/Crypto/crypto_config.c crypto_config_pack /
// crypto_config_unpack (layout contract in crypto_config.h). This file is
// the only wasm-side seam over the shared helpers (wasm_helpers.c is
// Emscripten-gated, so the N-API binding calls the Crypto helpers directly).

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_get_crypto_config(attribute_machine_t* am,
                                           uint8_t* out, uint32_t out_len) {
  if (!am || !out || out_len != CRABS_CRYPTO_CONFIG_PACKED_SIZE) {
    return CRABS_ERR_INVALID_PARAM;
  }
  const crypto_config_t* config = state_get_crypto_config(&am->base_state);
  if (!config) return CRABS_ERR_INTERNAL;
  crypto_config_pack(config, out);
  return CRABS_SUCCESS;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_crypto_config(attribute_machine_t* am,
                                           const uint8_t* packed, uint32_t len) {
  if (!am || !packed) return CRABS_ERR_INVALID_PARAM;
  crypto_config_t config;
  crabs_error_e rc = crypto_config_unpack(packed, len, &config);
  if (rc != CRABS_SUCCESS) return rc;
  // The setter keeps the identity-write-scheme contract itself (an installed
  // identity's scheme overwrites sig_write_scheme — data_model.c).
  state_set_crypto_config(&am->base_state, &config);
  return CRABS_SUCCESS;
}

// ============================================================
// Resource items + the lock protocol surface (recipe 9)
// ============================================================
// A RESOURCE (0x05, "PN-Counter + lock", src/CRABS/data_model.h:29) is the
// only item type whose protocol_state the executor drives through the lock
// ceremony (IDLE → LOCKED → MODIFIED → VERIFIED → IDLE). The item's value is
// a bare heap int64 in the RAW_INT64 representation — the library contract:
// dedup mutations, the lock snapshot, and destroy all take the raw path for
// RESOURCE — which is why the mint here mirrors the node binding's
// Node.addResource (crabs_node.cc AddResource) rather than a pn_counter
// struct.

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_resource(attribute_machine_t* am, const char* name,
                                      int64_t initial) {
  if (!am || !name) return CRABS_ERR_INVALID_PARAM;
  // state_add_item does not detect duplicates for the (typed) caller; a
  // second mint of the same name would shadow the first — refuse before
  // any allocation so a bad call changes nothing.
  if (state_find_item(&am->base_state, name) != NULL) {
    return CRABS_ERR_DUPLICATE_OPERATION;
  }
  data_item_t* item = data_item_create(name, DATA_TYPE_RESOURCE, CRDT_PN_COUNTER);
  if (!item) return CRABS_ERR_OOM;
  int64_t* initial_balance = (int64_t*)malloc(sizeof(int64_t));
  if (!initial_balance) {
    data_item_destroy(item);
    return CRABS_ERR_OOM;
  }
  *initial_balance = initial;
  item->value = initial_balance;
  return state_add_item(&am->base_state, item);
}

// Raw int64 readback of a RESOURCE item. Other types keep their dedicated
// getters (getCounter/getRegister/...); RESOURCE balances were machine-read
// only before this — the JS driver needs the balance to check preconditions
// and to prove apply-once.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_get_resource(attribute_machine_t* am, const char* name,
                                      int64_t* out_balance) {
  if (!am || !name || !out_balance) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->type != DATA_TYPE_RESOURCE) return CRABS_ERR_TYPE_MISMATCH;
  *out_balance = (item->value != NULL) ? *(int64_t*)item->value : 0;
  return CRABS_SUCCESS;
}

// Handler-context form of the same raw arithmetic the C handlers perform
// (state_find_item + the int64 mutation, cookbook/snippets/c/09-treasury.c's
// transfer_handler): a registered JS handler adjusts the RESOURCE balance it
// debits/credits. Overflow-checked addition — an int64 wrap would silently
// invent or erase money, the exact failure recipe 9 exists to prevent; the
// refusal happens before either half of a debit/credit is applied via this
// helper.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_handler_adjust_resource(state_t* state,
                                                 const char* name,
                                                 int64_t delta) {
  if (!state || !name) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = state_find_item(state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->type != DATA_TYPE_RESOURCE) return CRABS_ERR_TYPE_MISMATCH;
  if (item->value == NULL) return CRABS_ERR_INTERNAL;
  int64_t* balance = (int64_t*)item->value;
  // Overflow-checked addition — an int64 wrap would silently invent or
  // erase money, the exact failure recipe 9 exists to prevent.
  if (delta > 0 && *balance > INT64_MAX - delta) return CRABS_ERR_INVALID_PARAM;
  if (delta < 0 && *balance < INT64_MIN - delta) return CRABS_ERR_INVALID_PARAM;
  *balance += delta;
  return CRABS_SUCCESS;
}

// Read back one op resource by index from handler context (HandlerOperation.
// resources in JS): op resources are fixed 64-byte name slots, so the
// returned pointer is the slot itself — valid while the operation lives and
// read synchronously by the JS wrapper.
EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_handler_op_resource(operation_t* op, uint32_t index) {
  if (!op || index >= op->resource_count) return NULL;
  return op->resources[index];
}

// The op's declared resource count — bounds the HandlerOperation.resources
// enumeration in JS.
EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_op_resource_count(operation_t* op) {
  return op ? op->resource_count : 0;
}

// ============================================================
// Lock read / claim / required-state surface (recipe 9)
// ============================================================
// The executor verifies the lock claims an op PRESENTS (state_machine.c
// step 5: token via CRYPTO_memcmp, then the owner) but forces none — the
// driver composes its claims from the item's live state. This packed read
// (one fixed-layout buffer; offsets documented on the JS wrapper) is how JS
// receives the 32-byte bearer token minted by state_machine_op_lock: the
// lock response tokens are consumed inside the executor, so the ITEM is the
// only place the live token is observable.

#define CRABS_WASM_LOCK_STATE_BUF 120

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_lock_state(attribute_machine_t* am, const char* name,
                                    uint8_t* out) {
  if (!am || !name || !out) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->type != DATA_TYPE_RESOURCE) return CRABS_ERR_TYPE_MISMATCH;
  memset(out, 0, CRABS_WASM_LOCK_STATE_BUF);
  uint32_t protocol_state = (uint32_t)item->protocol_state;
  memcpy(out, &protocol_state, sizeof(protocol_state));
  uint32_t token_valid = item->lock_state.lock_token_valid ? 1u : 0u;
  memcpy(out + 4, &token_valid, sizeof(token_valid));
  memcpy(out + 8, &item->lock_state.lock_extensions,
         sizeof(item->lock_state.lock_extensions));
  memcpy(out + 16, &item->lock_state.lock_expiry,
         sizeof(item->lock_state.lock_expiry));
  strncpy((char*)(out + 24), item->lock_state.lock_owner, 63);
  if (token_valid) {
    memcpy(out + 88, item->lock_state.lock_token, CRABS_LOCK_TOKEN_SIZE);
  }
  return CRABS_SUCCESS;
}

// Per-slot protocol state setters: the executor's step 4 checks
// item->protocol_state == op->required_state[index] for EVERY named resource
// before anything moves (_check_transitions). addResource hard-codes the
// slots to PROTOCOL_IDLE; these set one declared slot at a time. Values are
// the protocol_state_e numbers (0..4) — the JS wrapper takes the words.

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_op_set_required_state(operation_t* op, uint32_t index,
                                               int32_t state) {
  if (!op) return CRABS_ERR_INVALID_PARAM;
  if (index >= op->resource_count || state < PROTOCOL_IDLE ||
      state > PROTOCOL_ERROR) {
    return CRABS_ERR_INVALID_PARAM;
  }
  op->required_state[index] = (protocol_state_e)state;
  return CRABS_SUCCESS;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_op_set_next_state(operation_t* op, uint32_t index,
                                           int32_t state) {
  if (!op) return CRABS_ERR_INVALID_PARAM;
  if (index >= op->resource_count || state < PROTOCOL_IDLE ||
      state > PROTOCOL_ERROR) {
    return CRABS_ERR_INVALID_PARAM;
  }
  op->next_state[index] = (protocol_state_e)state;
  return CRABS_SUCCESS;
}

// Append one lock claim: the resource name plus the 32-byte bearer token the
// op claims to hold. Signed (signing format v4 §8) — set BEFORE signing.
// The claim array is grown one slot at a time exactly like the per-resource
// arrays in crabs_wasm_op_add_resource; capacity CRABS_MAX_RESOURCES.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_op_add_lock_claim(operation_t* op, const char* resource,
                                           const uint8_t* lock_token,
                                           uint32_t token_len) {
  if (!op || !resource || resource[0] == '\0' ||
      strlen(resource) >= CRABS_MAX_USER_ID) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (!lock_token || token_len != CRABS_LOCK_TOKEN_SIZE) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (op->lock_claim_count >= CRABS_MAX_RESOURCES) return CRABS_ERR_OOM;
  lock_claim_t* grown_claims = (lock_claim_t*)realloc(
      op->lock_claims, (op->lock_claim_count + 1) * sizeof(lock_claim_t));
  if (grown_claims == NULL) return CRABS_ERR_OOM;
  op->lock_claims = grown_claims;
  lock_claim_t* claim = &op->lock_claims[op->lock_claim_count];
  memset(claim, 0, sizeof(*claim));
  strncpy(claim->resource, resource, CRABS_MAX_USER_ID - 1);
  memcpy(claim->lock_token, lock_token, CRABS_LOCK_TOKEN_SIZE);
  op->lock_claim_count++;
  return CRABS_SUCCESS;
}

// Append one parent attestation to the op (recipe 12's consume half):
// the caller (JS) owns the credential fields — parsed from the parent's
// attestation wire image or carried across the federation seam by its own
// transport — and this fill mirrors attestation_deserialize's field
// discipline: exact signature size, capacity-safe strings, and the
// format_version stamp the verifier requires. The array is grown one slot
// at a time exactly like the claims above; the capacity refusal follows the
// per-state registry precedent (crabs.h has no dedicated limit enumerator —
// CRABS_ERR_OOM, as at CRABS_MAX_CHILD_MACHINES). NOT part of the canonical
// signing form (the attestation carries its own parent ECDSA) — but the
// executor verifies everything here during authorization, so a bad field
// only ever fails closed.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_op_add_attestation(
    operation_t* op, const char* parent_id, const char* child_id,
    const char* user_id, const char* attributes,
    uint64_t not_before, uint64_t expires_at, uint64_t parent_key_version,
    const uint8_t* signature, uint32_t signature_len) {
  if (!op || !parent_id || !child_id || !user_id || !attributes) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // Capacity-bound ids: a field the canonical body writer cannot
  // null-terminate would serialize a body different from the one verified.
  if (strnlen(parent_id, CRABS_MAX_USER_ID) >= CRABS_MAX_USER_ID ||
      strnlen(child_id, CRABS_MAX_USER_ID) >= CRABS_MAX_USER_ID ||
      strnlen(user_id, CRABS_MAX_USER_ID) >= CRABS_MAX_USER_ID ||
      strnlen(attributes, CRABS_MAX_POLICY_EXPR) >= CRABS_MAX_POLICY_EXPR) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (!signature || signature_len != CRABS_SIG_SIZE) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (op->attestation_count >= CRABS_MAX_OP_ATTESTATIONS) {
    return CRABS_ERR_OOM;
  }
  attestation_t* grown_attestations = (attestation_t*)realloc(
      op->attestations,
      (op->attestation_count + 1) * sizeof(attestation_t));
  if (grown_attestations == NULL) return CRABS_ERR_OOM;
  op->attestations = grown_attestations;
  attestation_t* attestation =
      &op->attestations[op->attestation_count];
  memset(attestation, 0, sizeof(*attestation));
  attestation->format_version = CRABS_ATTESTATION_FORMAT_VERSION;
  strncpy(attestation->parent_id, parent_id, CRABS_MAX_USER_ID - 1);
  strncpy(attestation->child_id, child_id, CRABS_MAX_USER_ID - 1);
  strncpy(attestation->user_id, user_id, CRABS_MAX_USER_ID - 1);
  strncpy(attestation->attributes, attributes,
          sizeof(attestation->attributes) - 1);
  attestation->not_before = not_before;
  attestation->expires_at = expires_at;
  attestation->parent_key_version = parent_key_version;
  // Wire v3: the secp256k1 64-byte slot stores as a heap signature block
  // (the attestation struct's single store path), owned by the op.
  crabs_error_e stored = attestation_signature_set(
      attestation, ECDSA_SECP256K1, signature, CRABS_SIG_SIZE);
  if (stored != CRABS_SUCCESS) return stored;
  op->attestation_count++;
  return CRABS_SUCCESS;
}

// ============================================================
// Attachable tx manager (recipe 9)
// ============================================================
// The pluggable replay-protection layer in front of the executor
// (src/TxManager/tx_manager.h): step 3b accept() refuses a duplicate uuid
// with CRABS_ERR_ALREADY_EXECUTED, and step 8c commit() records it after the
// op lands. state->tx_manager is a host-owned void* — the binding attaches
// and owns the object, so a replacement destroys the previous manager and
// crabs_wasm_node_destroy detaches + destroys it before the machine's
// (leaked-on-purpose) state could observe a dangling pointer. kinds:
// 0 = crabs_tx_manager_none (accept-everything), 1 = crabs_tx_manager_memory
// (in-memory committed-uuid store — an AVL tree, unbounded; the capacity
// argument is accepted-and-ignored by the impl).

#define CRABS_WASM_TX_MANAGER_NONE    0
#define CRABS_WASM_TX_MANAGER_MEMORY  1
#define CRABS_WASM_TX_MANAGER_CAPACITY 64

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_attach_tx_manager(attribute_machine_t* am,
                                           int32_t kind) {
  if (!am) return CRABS_ERR_INVALID_PARAM;
  crabs_tx_manager_t* attached = NULL;
  if (kind == CRABS_WASM_TX_MANAGER_NONE) {
    attached = crabs_tx_manager_none();
  } else if (kind == CRABS_WASM_TX_MANAGER_MEMORY) {
    attached = crabs_tx_manager_memory(CRABS_WASM_TX_MANAGER_CAPACITY);
  } else {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (attached == NULL) return CRABS_ERR_OOM;
  if (am->base_state.tx_manager != NULL) {
    ((crabs_tx_manager_t*)am->base_state.tx_manager)->vtable.destroy(
        (crabs_tx_manager_t*)am->base_state.tx_manager);
  }
  am->base_state.tx_manager = attached;
  return CRABS_SUCCESS;
}

// ============================================================
// OT ordered set (v1.5 §5) — recipe 8's JS surface
// ============================================================

// The item creation mirrors crabs_register_ot_type (ot_execution.c): the
// OT wrapper allocates its own crabs_ot_ordered_set_t into item->value and
// its op-log/transform-matrix struct into item->ot_data — crabs_apply_ot_op
// dereferences both unconditionally (a NULL value is CRABS_ERR_INTERNAL),
// so there is no lazy attach. Default domain: FREE_MERGE (sovereign chains
// are COUNTER/REGISTER-only; data_item_create_with_options enforces it).
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_ordered_set(attribute_machine_t* am, const char* name) {
  if (!am || !name) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = data_item_create(name, DATA_TYPE_OT_ORDERED_SET,
                                       CRDT_CUSTOM);
  if (!item) return CRABS_ERR_OOM;
  crabs_ot_ordered_set_t* set = crabs_ot_ordered_set_create();
  item->value = set;
  if (!set) {
    data_item_destroy(item);  // NULL value: destroy is safe on every field
    return CRABS_ERR_OOM;
  }
  item->ot_data = set->ot_data;
  // Struct-backed value (crabs_ot_ordered_set_t) — data_item_destroy
  // dispatches OT destruction by type.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  crabs_error_e rc = state_add_item(&am->base_state, item);
  if (rc != CRABS_SUCCESS) data_item_destroy(item);
  return rc;
}

// Resolve the ordered set behind `name`, failing closed on anything that is
// not a live OT_ORDERED_SET item with its wrapper attached.
static crabs_ot_ordered_set_t* _ot_ordered_set_find(
    attribute_machine_t* am, const char* name) {
  if (!am || !name) return NULL;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->type != DATA_TYPE_OT_ORDERED_SET) return NULL;
  return (crabs_ot_ordered_set_t*)item->value;
}

// deps_wire record layout, one 80-byte record per dependency: node_id as
// 64 NUL-padded bytes + sequence_num (u64 LE) + timestamp (u64 LE). Same
// little-endian discipline as the op-log wire format (ot_execution.c).
#define OT_DEP_RECORD_SIZE (CRABS_MAX_USER_ID + 8 + 8)

static void _ot_dep_read_le(const uint8_t* record, crabs_ot_op_id_t* dep) {
  memcpy(dep->node_id, record, CRABS_MAX_USER_ID);
  dep->node_id[CRABS_MAX_USER_ID - 1] = '\0';
  dep->sequence_num = 0;
  dep->timestamp = 0;
  for (uint32_t byte_index = 0; byte_index < 8; byte_index++) {
    dep->sequence_num |= ((uint64_t)record[CRABS_MAX_USER_ID + byte_index])
                         << (8 * byte_index);
    dep->timestamp |= ((uint64_t)record[CRABS_MAX_USER_ID + 8 + byte_index])
                      << (8 * byte_index);
  }
}

// Read back the materialized, tombstone-free order of item `name`:
// crabs_wasm_ot_ordered_count reports the visible count (-1 for an unknown
// item or a non-ordered-set type), and crabs_wasm_ot_ordered_element copies
// the payload of the element at `visible_pos` — -1 unknown item, -2
// out-of-range position, -3 payload exceeds `cap` (caller retries with a
// larger buffer).
EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_ot_ordered_count(attribute_machine_t* am, const char* name) {
  crabs_ot_ordered_set_t* set = _ot_ordered_set_find(am, name);
  if (!set) return -1;
  return (int64_t)crabs_ot_ordered_set_visible_count(set);
}

EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_ot_ordered_element(attribute_machine_t* am, const char* name,
                                      uint32_t visible_pos, uint8_t* out,
                                      uint32_t cap) {
  if (!out || cap == 0) return -1;
  crabs_ot_ordered_set_t* set = _ot_ordered_set_find(am, name);
  if (!set) return -1;
  crabs_ordered_element_t* element = crabs_ot_ordered_set_get(set, visible_pos);
  if (!element) return -2;
  if (element->value_size > cap) return -3;
  if (element->value_size > 0) memcpy(out, element->value, element->value_size);
  return (int32_t)element->value_size;
}

// Apply ONE ordered-set operation through the machine executor: compose,
// node-key-sign (bootstrap admin — the __create_trigger__ idiom; the caller
// must install the '__execute_ot__' policy first) and execute a
// CRABS_OP_EXECUTE_OT op carrying the wire-encoded crabs_ot_operation_t (via
// crabs_ot_ops_to_wire). `op_kind` is a crabs_ot_op_type_e restricted to the
// ordered-set vocabulary (INSERT..SWAP, 1..5); `id_node_id`/`id_sequence`/
// `id_timestamp` are the element's OT identity; `deps_wire` is
// dep_count × 80 bytes of (node_id[64] + seq/8 + ts/8 LE) causal context
// carried on cross-replica replays. Positions are validated against the
// item's visible count BEFORE anything is signed.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_ot_apply(attribute_machine_t* am, const char* name,
                                  int op_kind, uint64_t visible_pos,
                                  uint64_t visible_pos_2,
                                  const char* element, uint32_t element_len,
                                  const char* id_node_id, uint64_t id_sequence,
                                  uint64_t id_timestamp,
                                  const uint8_t* deps_wire,
                                  uint32_t dep_count) {
  if (!am || !name) return CRABS_ERR_INVALID_PARAM;
  if (op_kind < CRABS_OT_OP_INSERT || op_kind > CRABS_OT_OP_SWAP) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (!id_node_id || id_node_id[0] == '\0' ||
      strlen(id_node_id) >= CRABS_MAX_USER_ID) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (element_len > 0 && (!element || element_len > CRABS_OT_MAX_PAYLOAD)) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (dep_count > CRABS_OT_MAX_DEPS) return CRABS_ERR_INVALID_PARAM;

  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->type != DATA_TYPE_OT_ORDERED_SET) return CRABS_ERR_NOT_OT_TYPE;
  crabs_ot_ordered_set_t* set = (crabs_ot_ordered_set_t*)item->value;
  if (!set) return CRABS_ERR_INTERNAL;

  // crabs_apply_ot_op silently no-ops an out-of-range apply (get returns
  // NULL), which would mint a signed, logged op that did nothing — refuse
  // the position pair up front against the live visible count.
  uint32_t visible_count = crabs_ot_ordered_set_visible_count(set);
  if (op_kind == CRABS_OT_OP_INSERT) {
    if (visible_pos > visible_count) return CRABS_ERR_OT_POSITION_BOUNDS;
  } else {
    if (visible_count == 0) return CRABS_ERR_OT_POSITION_BOUNDS;
    if (visible_pos > visible_count - 1) return CRABS_ERR_OT_POSITION_BOUNDS;
    if ((op_kind == CRABS_OT_OP_MOVE || op_kind == CRABS_OT_OP_SWAP) &&
        visible_pos_2 > visible_count - 1) {
      return CRABS_ERR_OT_POSITION_BOUNDS;
    }
  }

  crabs_ot_operation_t ot_op;
  crabs_ot_operation_init(&ot_op);
  ot_op.op_type = (crabs_ot_op_type_e)op_kind;
  ot_op.visible_pos = visible_pos;
  ot_op.visible_pos_2 = visible_pos_2;
  crabs_ot_op_id_init(&ot_op.id, id_node_id, id_sequence, id_timestamp);
  if (element_len > 0 && element) {
    if (!crabs_ot_operation_set_payload(
        &ot_op, (const uint8_t*)element, element_len)) {
      return CRABS_ERR_INVALID_PARAM;
    }
  }
  if (dep_count > 0) {
    for (uint32_t dep_index = 0; dep_index < dep_count; dep_index++) {
      crabs_ot_op_id_t dep;
      _ot_dep_read_le(deps_wire + (size_t)dep_index * OT_DEP_RECORD_SIZE, &dep);
      if (!crabs_ot_operation_add_dep(&ot_op, &dep)) {
        free(ot_op.payload);
        return CRABS_ERR_INVALID_PARAM;
      }
    }
  }

  uint8_t wire[4 + 4 + CRABS_MAX_USER_ID + 8 * 5 + 4 + CRABS_OT_MAX_PAYLOAD +
               4 + CRABS_OT_MAX_DEPS * (CRABS_MAX_USER_ID + 8 + 8)];
  uint32_t wire_size = crabs_ot_ops_to_wire(&ot_op, 1, wire, sizeof(wire));
  free(ot_op.payload);
  if (wire_size == 0) return CRABS_ERR_INTERNAL;

  operation_t* op = operation_create(CRABS_OP_EXECUTE_OT);
  if (!op) return CRABS_ERR_OOM;
  crabs_error_e rc = crabs_wasm_op_add_resource(op, name);
  if (rc != CRABS_SUCCESS) {
    operation_destroy(op);
    return rc;
  }
  op->payload = (uint8_t*)malloc(wire_size);
  if (!op->payload) {
    operation_destroy(op);
    return CRABS_ERR_OOM;
  }
  memcpy(op->payload, wire, wire_size);
  op->payload_size = wire_size;
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    operation_destroy(op);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const char* admin_id = am->base_state.config.bootstrap_admin;
  if (admin_id != NULL && admin_id[0] != '\0') {
    strncpy(op->signer_id, admin_id, CRABS_MAX_USER_ID - 1);
    strncpy(op->node_id, admin_id, CRABS_MAX_USER_ID - 1);
  }
  rc = crabs_wasm_sign_with_node_key(am, op);
  if (rc != CRABS_SUCCESS) {
    operation_destroy(op);
    return rc;
  }
  rc = state_machine_execute(&am->base_state, op);
  operation_destroy(op);
  return rc;
}

// ============================================================
// OT document + OT tree (v1.5 §6 / §7) — parity-fill P6
//
// PRESENT but UNBLESSED: the document/tree op paths are real (the executor
// routes DATA_TYPE_OT_DOCUMENT and DATA_TYPE_OT_TREE items through
// crabs_apply_ot_op already) and now bound, but NO benchmark exists for the
// O(N) span/ops cost of document-style concurrency, and NEITHER type has a
// merge function (a mergeState of an OT_DOCUMENT/OT_TREE item is HELD —
// __merge_held__ + CRABS_ERR_TYPE_MISMATCH — crdt_merge.c has no dispatch).
// Do not build rich text on this until a benchmark exists.
// ============================================================

// Item creation mirrors crabs_register_ot_type (ot_execution.c) and
// crabs_wasm_add_ordered_set above: the OT wrapper allocates its own
// struct into item->value (document/tree structs create their own
// op-log + transform-matrix ot_data) and item->ot_data aliases it —
// crabs_apply_ot_op dereferences both unconditionally. Default domain:
// FREE_MERGE (data_item_create enforces COUNTER/REGISTER-only for
// SOVEREIGN; OT types are FREE_MERGE-legal, and held on merge anyway).
// Every failure path destroys the item (which destroys the struct by
// type), never leaks either side.

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_ot_document(attribute_machine_t* am,
                                         const char* name) {
  if (!am || !name) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = data_item_create(name, DATA_TYPE_OT_DOCUMENT,
                                       CRDT_CUSTOM);
  if (!item) return CRABS_ERR_OOM;
  crabs_ot_document_t* doc = crabs_ot_document_create();
  item->value = doc;
  if (!doc) {
    data_item_destroy(item);  // NULL value: destroy is safe on every field
    return CRABS_ERR_OOM;
  }
  item->ot_data = doc->ot_data;
  // Struct-backed value (crabs_ot_document_t) — data_item_destroy
  // dispatches OT destruction by type.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  crabs_error_e rc = state_add_item(&am->base_state, item);
  if (rc != CRABS_SUCCESS) data_item_destroy(item);
  return rc;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_add_ot_tree(attribute_machine_t* am,
                                     const char* name) {
  if (!am || !name) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = data_item_create(name, DATA_TYPE_OT_TREE, CRDT_CUSTOM);
  if (!item) return CRABS_ERR_OOM;
  crabs_ot_tree_t* tree = crabs_ot_tree_create();
  item->value = tree;
  if (!tree) {
    data_item_destroy(item);  // NULL value: destroy is safe on every field
    return CRABS_ERR_OOM;
  }
  item->ot_data = tree->ot_data;
  // Struct-backed value (crabs_ot_tree_t) — data_item_destroy
  // dispatches OT destruction by type.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  crabs_error_e rc = state_add_item(&am->base_state, item);
  if (rc != CRABS_SUCCESS) data_item_destroy(item);
  return rc;
}

static crabs_ot_document_t* _ot_document_find(attribute_machine_t* am,
                                              const char* name) {
  if (!am || !name) return NULL;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->type != DATA_TYPE_OT_DOCUMENT) return NULL;
  return (crabs_ot_document_t*)item->value;
}

static crabs_ot_tree_t* _ot_tree_find(attribute_machine_t* am,
                                      const char* name) {
  if (!am || !name) return NULL;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->type != DATA_TYPE_OT_TREE) return NULL;
  return (crabs_ot_tree_t*)item->value;
}

// ---- Document readback -----------------------------------------------------
//
// crabs_wasm_ot_document_span_count reports the VISIBLE (tombstone-free)
// span count, and crabs_wasm_ot_document_span packs span `index` (over the
// visible spans, in document order) into `out`:
//   [u32 LE style_count][u32 LE text_len][text bytes]
//   [per style: u32 LE name_len][name][u32 LE value_len][value]
// Return: -1 unknown item / bad params; -2 index out of range; otherwise
// the packed byte size — when `cap` is too small the caller gets the size
// to allocate WITHOUT the buffer being written (a probe-first idiom).

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_ot_document_span_count(attribute_machine_t* am,
                                          const char* name) {
  crabs_ot_document_t* doc = _ot_document_find(am, name);
  if (!doc) return -1;
  uint32_t visible = 0;
  for (const crabs_span_t* span = doc->head; span != NULL; span = span->next) {
    if (span->deleted) continue;
    visible++;
  }
  return (int64_t)visible;
}

static int64_t _ot_document_span_pack(const crabs_span_t* span,
                                      uint8_t* out, uint32_t cap) {
  uint64_t needed = 8 + span->text_size;
  for (uint32_t style_index = 0; style_index < span->style_count;
       style_index++) {
    const crabs_style_t* style = &span->styles[style_index];
    // The C structs carry NUL-padded fixed arrays; the record stores
    // lengths, so the NULs are not copied.
    needed += 4 + strnlen(style->name, CRABS_STYLE_NAME_MAX);
    needed += 4 + strnlen(style->value, CRABS_STYLE_VALUE_MAX);
  }
  if (out == NULL || cap < needed) return (int64_t)needed;  // probe answer

  uint64_t offset = 0;
  uint32_t text_len = span->text_size;
  memcpy(out + offset, &span->style_count, 4);
  memcpy(out + offset + 4, &text_len, 4);
  offset = 8;
  if (text_len > 0) memcpy(out + offset, span->text, text_len);
  offset += text_len;
  for (uint32_t style_index = 0; style_index < span->style_count;
       style_index++) {
    const crabs_style_t* style = &span->styles[style_index];
    uint32_t name_len = (uint32_t)strnlen(style->name, CRABS_STYLE_NAME_MAX);
    uint32_t value_len =
        (uint32_t)strnlen(style->value, CRABS_STYLE_VALUE_MAX);
    memcpy(out + offset, &name_len, 4);
    offset += 4;
    memcpy(out + offset, style->name, name_len);
    offset += name_len;
    memcpy(out + offset, &value_len, 4);
    offset += 4;
    memcpy(out + offset, style->value, value_len);
    offset += value_len;
  }
  return (int64_t)offset;
}

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_ot_document_span(attribute_machine_t* am, const char* name,
                                    uint32_t visible_index, uint8_t* out,
                                    uint32_t cap) {
  crabs_ot_document_t* doc = _ot_document_find(am, name);
  if (!doc) return -1;
  if (out != NULL && cap == 0) return -1;
  uint32_t seen = 0;
  for (const crabs_span_t* span = doc->head; span != NULL; span = span->next) {
    if (span->deleted) continue;
    if (seen == visible_index) return _ot_document_span_pack(span, out, cap);
    seen++;
  }
  return -2;
}

// ---- Tree readback ---------------------------------------------------------
//
// crabs_wasm_ot_tree_count reports the VISIBLE node count, and
// crabs_wasm_ot_tree_node packs visible node `index` in DFS order
// (roots first, then each node's children left to right, skipping
// tombstones):
//   [id 64 NUL-padded][parent_id 64 NUL-padded][u32 LE value_len][value]
// Empty parent_id = the node is a root. Return codes as the span export.

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_ot_tree_count(attribute_machine_t* am, const char* name) {
  crabs_ot_tree_t* tree = _ot_tree_find(am, name);
  if (!tree) return -1;
  return (int64_t)tree->visible_count;
}

// The visible node list in DFS order — an explicit worklist (children
// pushed in reverse so the leftmost pops first) keeps an
// attacker-shaped deep tree from overflowing the C stack.
static const crabs_tree_node_t* _ot_tree_visible_at(
    const crabs_ot_tree_t* tree, uint32_t visible_index) {
  crabs_tree_node_t** stack = NULL;
  uint32_t cap = 0;
  uint32_t top = 0;
  uint32_t ordinal = 0;
  uint32_t root_span_top = 0;
  for (crabs_tree_node_t* root = tree->root; root != NULL;
       root = root->next_sibling) {
    void* grown = realloc(stack, sizeof(crabs_tree_node_t*) * (cap + 1));
    if (!grown) { free(stack); return NULL; }
    stack = grown;
    cap++;
    stack[top++] = root;
  }
  // The stack pops what was pushed LAST — reverse the root span so the
  // FIRST root pops first (multi-root trees would otherwise read back in
  // reversed root order).
  for (uint32_t left_index = root_span_top, right_index = top;
       left_index < right_index; left_index++, right_index--) {
    crabs_tree_node_t* swing = stack[left_index];
    stack[left_index] = stack[right_index - 1];
    stack[right_index - 1] = swing;
  }
  const crabs_tree_node_t* found = NULL;
  while (top > 0) {
    crabs_tree_node_t* node = stack[--top];
    if (node->deleted) continue;
    // Push children in reverse so the leftmost pops first.
    uint32_t child_top = top;
    for (crabs_tree_node_t* child = node->first_child; child != NULL;
         child = child->next_sibling) {
      if (top == cap) {
        crabs_tree_node_t** grown = (crabs_tree_node_t**)realloc(
            stack, sizeof(crabs_tree_node_t*) * cap * 2);
        if (!grown) { free(stack); return NULL; }
        stack = grown;
        cap *= 2;
      }
      stack[top++] = child;
    }
    for (uint32_t left_index = child_top, right_index = top;
         left_index < right_index; left_index++, right_index--) {
      crabs_tree_node_t* swing = stack[left_index];
      stack[left_index] = stack[right_index - 1];
      stack[right_index - 1] = swing;
    }
    if (ordinal == visible_index) { found = node; break; }
    ordinal++;
  }
  free(stack);
  return found;
}

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_ot_tree_node(attribute_machine_t* am, const char* name,
                                uint32_t visible_index, uint8_t* out,
                                uint32_t cap) {
  crabs_ot_tree_t* tree = _ot_tree_find(am, name);
  if (!tree) return -1;
  if (out != NULL && cap == 0) return -1;
  const crabs_tree_node_t* node = _ot_tree_visible_at(tree, visible_index);
  if (!node) return -2;
  uint64_t needed = 2 * (uint64_t)CRABS_TREE_NODE_ID_MAX + 4 +
                    node->value_size;
  if (out == NULL || cap < needed) return (int64_t)needed;  // probe answer

  memset(out, 0, 2 * CRABS_TREE_NODE_ID_MAX);
  memcpy(out, node->id, strnlen(node->id, CRABS_TREE_NODE_ID_MAX));
  memcpy(out + CRABS_TREE_NODE_ID_MAX, node->parent_id,
         strnlen(node->parent_id, CRABS_TREE_NODE_ID_MAX));
  uint32_t value_len = node->value_size;
  memcpy(out + 2 * CRABS_TREE_NODE_ID_MAX, &value_len, 4);
  if (value_len > 0) {
    memcpy(out + 2 * CRABS_TREE_NODE_ID_MAX + 4, node->value, value_len);
  }
  return (int64_t)needed;
}

// ---- Apply exports ---------------------------------------------------------

// Compose, node-key-sign (bootstrap admin — the __create_trigger__ idiom;
// the caller must install the '__execute_ot__' policy first) and execute
// ONE op through the machine executor (CRABS_OP_EXECUTE_OT carrying the
// wire-encoded crabs_ot_operation_t via crabs_ot_ops_to_wire). Shared by
// the document and tree exporters below; `payload` is the per-op body the
// executor parses (the type-gated cases in crabs_apply_ot_op).
static crabs_error_e _ot_struct_apply_execute(
    attribute_machine_t* am, const char* name,
    const crabs_ot_operation_t* ot_op) {
  uint8_t wire[4 + 4 + CRABS_MAX_USER_ID + 8 * 5 + 4 +
               CRABS_OT_MAX_PAYLOAD + 2 * CRABS_TREE_NODE_ID_MAX +
               4 + CRABS_OT_MAX_DEPS * (CRABS_MAX_USER_ID + 8 + 8)];
  uint32_t wire_size = crabs_ot_ops_to_wire(ot_op, 1, wire, sizeof(wire));
  if (wire_size == 0) return CRABS_ERR_INTERNAL;

  operation_t* op = operation_create(CRABS_OP_EXECUTE_OT);
  if (!op) return CRABS_ERR_OOM;
  crabs_error_e rc = crabs_wasm_op_add_resource(op, name);
  if (rc != CRABS_SUCCESS) {
    operation_destroy(op);
    return rc;
  }
  op->payload = (uint8_t*)malloc(wire_size);
  if (!op->payload) {
    operation_destroy(op);
    return CRABS_ERR_OOM;
  }
  memcpy(op->payload, wire, wire_size);
  op->payload_size = wire_size;
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    operation_destroy(op);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  const char* admin_id = am->base_state.config.bootstrap_admin;
  if (admin_id != NULL && admin_id[0] != '\0') {
    strncpy(op->signer_id, admin_id, CRABS_MAX_USER_ID - 1);
    strncpy(op->node_id, admin_id, CRABS_MAX_USER_ID - 1);
  }
  rc = crabs_wasm_sign_with_node_key(am, op);
  if (rc != CRABS_SUCCESS) {
    operation_destroy(op);
    return rc;
  }
  rc = state_machine_execute(&am->base_state, op);
  operation_destroy(op);
  return rc;
}

// Shared pre-flight: argument sanity, item lookup and type gate, op id and
// dep reconstruction. Returns the resolved item through `out_item`; the
// freshly init'ed op through `ot_op`. Positions are VALIDATED CALLER-SIDE
// (each exporter against its own live semantics) — nothing is signed here.
static crabs_error_e _ot_struct_apply_preflight(
    attribute_machine_t* am, const char* name, data_type_e expected_type,
    const char* id_node_id, uint64_t id_sequence, uint64_t id_timestamp,
    const uint8_t* deps_wire, uint32_t dep_count,
    crabs_ot_operation_t* ot_op, data_item_t** out_item) {
  if (!am || !name) return CRABS_ERR_INVALID_PARAM;
  if (!id_node_id || id_node_id[0] == '\0' ||
      strlen(id_node_id) >= CRABS_MAX_USER_ID) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (dep_count > CRABS_OT_MAX_DEPS) return CRABS_ERR_INVALID_PARAM;

  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->type != expected_type) return CRABS_ERR_NOT_OT_TYPE;
  if (item->value == NULL) return CRABS_ERR_INTERNAL;

  crabs_ot_operation_init(ot_op);
  crabs_ot_op_id_init(&ot_op->id, id_node_id, id_sequence, id_timestamp);
  if (dep_count > 0) {
    for (uint32_t dep_index = 0; dep_index < dep_count; dep_index++) {
      crabs_ot_op_id_t dep;
      _ot_dep_read_le(deps_wire + (size_t)dep_index * OT_DEP_RECORD_SIZE,
                      &dep);
      if (!crabs_ot_operation_add_dep(ot_op, &dep)) {
        return CRABS_ERR_INVALID_PARAM;
      }
    }
  }
  *out_item = item;
  return CRABS_SUCCESS;
}

// Apply ONE document op. `op_kind` is a crabs_ot_op_type_e restricted to
// the document vocabulary (0x11-0x15). Position pairs are validated against
// the LIVE document before anything is signed:
//   INSERT_TEXT  pos = char offset (<= char_count), text 1..MAX_PAYLOAD bytes
//   DELETE_RANGE pos = char offset, pos2 = length (pos+pos2 <= char_count)
//   APPLY_STYLE  pos = char offset, pos2 = length, style_name/style_value
//                packed into the executor's fixed crabs_style_t payload
//   MERGE_SPANS  pos/pos2 = VISIBLE SPAN indexes (distinct)
//   SPLIT_SPAN   pos = char offset strictly inside a span
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_ot_document_apply(
    attribute_machine_t* am, const char* name, int op_kind, uint64_t pos,
    uint64_t pos2, const uint8_t* text, uint32_t text_len,
    const char* style_name, const char* style_value, const char* id_node_id,
    uint64_t id_sequence, uint64_t id_timestamp, const uint8_t* deps_wire,
    uint32_t dep_count) {
  crabs_ot_document_t* doc = _ot_document_find(am, name);
  if (!doc) return CRABS_ERR_RESOURCE_NOT_FOUND;
  uint32_t char_count = crabs_ot_document_char_count(doc);

  if (text_len > 0 && (!text || text_len > CRABS_OT_MAX_PAYLOAD)) {
    return CRABS_ERR_INVALID_PARAM;
  }

  crabs_ot_operation_t ot_op;
  crabs_ot_operation_init(&ot_op);
  data_item_t* item = NULL;
  crabs_error_e rc = _ot_struct_apply_preflight(
      am, name, DATA_TYPE_OT_DOCUMENT, id_node_id, id_sequence, id_timestamp,
      deps_wire, dep_count, &ot_op, &item);
  if (rc != CRABS_SUCCESS) return rc;
  doc = (crabs_ot_document_t*)item->value;  // resolved through the executor item

  ot_op.op_type = (crabs_ot_op_type_e)op_kind;
  ot_op.visible_pos = pos;

  switch (op_kind) {
    case CRABS_OT_OP_INSERT_TEXT: {
      if (pos > char_count) return CRABS_ERR_OT_POSITION_BOUNDS;
      if (text == NULL || text_len == 0 || text_len > CRABS_OT_MAX_PAYLOAD) {
        return CRABS_ERR_INVALID_PARAM;
      }
      if (!crabs_ot_operation_set_payload(&ot_op, text, text_len)) {
        return CRABS_ERR_INVALID_PARAM;
      }
      break;
    }
    case CRABS_OT_OP_DELETE_RANGE: {
      if (pos2 == 0) return CRABS_ERR_INVALID_PARAM;
      if (pos > char_count || pos2 > char_count || pos + pos2 > char_count) {
        return CRABS_ERR_OT_POSITION_BOUNDS;
      }
      ot_op.visible_pos_2 = pos2;
      break;
    }
    case CRABS_OT_OP_STYLE: {
      if (!style_name || strlen(style_name) == 0 ||
          strlen(style_name) >= CRABS_STYLE_NAME_MAX) {
        return CRABS_ERR_INVALID_PARAM;
      }
      if (style_value != NULL &&
          strlen(style_value) >= CRABS_STYLE_VALUE_MAX) {
        return CRABS_ERR_INVALID_PARAM;
      }
      if (pos2 == 0) return CRABS_ERR_INVALID_PARAM;
      if (pos > char_count || pos2 > char_count || pos + pos2 > char_count) {
        return CRABS_ERR_OT_POSITION_BOUNDS;
      }
      ot_op.visible_pos_2 = pos2;
      crabs_style_t style;
      memset(&style, 0, sizeof(style));
      strncpy(style.name, style_name, CRABS_STYLE_NAME_MAX - 1);
      if (style_value != NULL) {
        strncpy(style.value, style_value, CRABS_STYLE_VALUE_MAX - 1);
      }
      if (!crabs_ot_operation_set_payload(
              &ot_op, (const uint8_t*)&style, sizeof(style))) {
        return CRABS_ERR_INVALID_PARAM;
      }
      break;
    }
    case CRABS_OT_OP_MERGE_SPANS: {
      // Span indexes are VISIBLE-span ordinals (crabs_apply_ot_op resolves
      // them through _get_at_visible) — the C core's span_count includes
      // tombstones and would admit a signed no-op past the visible tail.
      uint32_t visible_spans = 0;
      for (const crabs_span_t* span = doc->head; span != NULL;
           span = span->next) {
        if (!span->deleted) visible_spans++;
      }
      if (pos >= visible_spans || pos2 >= visible_spans || pos == pos2) {
        return CRABS_ERR_OT_POSITION_BOUNDS;
      }
      ot_op.visible_pos_2 = pos2;
      break;
    }
    case CRABS_OT_OP_SPLIT_SPAN: {
      uint32_t offset = 0;
      const crabs_span_t* span = NULL;
      uint64_t remaining = pos;
      for (const crabs_span_t* s = doc->head; s != NULL; s = s->next) {
        if (s->deleted) continue;
        if (remaining < s->text_size) { span = s; offset = (uint32_t)remaining; break; }
        remaining -= s->text_size;
      }
      // A split at a span boundary (offset 0) or past the end is a silent
      // no-op in the C op — refuse instead of signing a null op.
      if (span == NULL || offset == 0) return CRABS_ERR_OT_POSITION_BOUNDS;
      break;
    }
    default:
      return CRABS_ERR_INVALID_PARAM;
  }

  rc = _ot_struct_apply_execute(am, name, &ot_op);
  free(ot_op.payload);
  return rc;
}

// Apply ONE tree op. `op_kind` is a crabs_ot_op_type_e restricted to the
// tree vocabulary (0x21-0x24). Validated against the LIVE tree before
// anything is signed:
//   INSERT_NODE  parent_id '' = a root; else the parent must exist;
//                node_id must be NEW; pos = child ordinal (0 prepends)
//   DELETE_NODE  node must exist and still be visible
//   REPARENT     node_id -> new_parent_id ('' = becomes a root) at pos;
//                cycles (a self/descendant parent) are refused
//   REORDER      node's position among its siblings (root-level nodes are
//                refused — the C op requires a parent)
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_ot_tree_apply(
    attribute_machine_t* am, const char* name, int op_kind, uint64_t pos,
    const char* node_id, const char* parent_id, const uint8_t* value,
    uint32_t value_len, const char* id_node_id, uint64_t id_sequence,
    uint64_t id_timestamp, const uint8_t* deps_wire, uint32_t dep_count) {
  if (!node_id || strlen(node_id) == 0 ||
      strlen(node_id) >= CRABS_TREE_NODE_ID_MAX) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (parent_id != NULL && strlen(parent_id) >= CRABS_TREE_NODE_ID_MAX) {
    return CRABS_ERR_INVALID_PARAM;
  }
  // The insert payload = parent_id + node_id + value must fit ONE op's
  // MAX_PAYLOAD budget (the wire extractor refuses anything larger).
  if (value_len > 0 && (!value ||
        value_len > CRABS_OT_MAX_PAYLOAD - 2 * CRABS_TREE_NODE_ID_MAX)) {
    return CRABS_ERR_INVALID_PARAM;
  }

  crabs_ot_tree_t* tree = _ot_tree_find(am, name);
  if (!tree) return CRABS_ERR_RESOURCE_NOT_FOUND;

  crabs_ot_operation_t ot_op;
  crabs_ot_operation_init(&ot_op);
  data_item_t* item = NULL;
  crabs_error_e rc = _ot_struct_apply_preflight(
      am, name, DATA_TYPE_OT_TREE, id_node_id, id_sequence, id_timestamp,
      deps_wire, dep_count, &ot_op, &item);
  if (rc != CRABS_SUCCESS) return rc;
  tree = (crabs_ot_tree_t*)item->value;  // resolved through the executor item

  ot_op.op_type = (crabs_ot_op_type_e)op_kind;
  ot_op.visible_pos = pos;

  uint8_t payload[2 * CRABS_TREE_NODE_ID_MAX + CRABS_OT_MAX_PAYLOAD];
  uint32_t payload_size = 0;

  switch (op_kind) {
    case CRABS_OT_OP_INSERT_NODE: {
      if (crabs_ot_tree_find(tree, node_id) != NULL) {
        // A duplicate id would mint a second pool node the find-by-id
        // surface can never address.
        return CRABS_ERR_INVALID_PARAM;
      }
      uint64_t sibling_count;
      memset(payload, 0, 2 * CRABS_TREE_NODE_ID_MAX);
      if (parent_id == NULL || parent_id[0] == '\0') {
        // Root level: positions are ordinals along the root chain. The
        // payload's parent_id field stays ZEROED — the executor maps an
        // empty parent_id to a NULL parent (a root).
        sibling_count = 0;
        for (const crabs_tree_node_t* root_node = tree->root; root_node != NULL;
             root_node = root_node->next_sibling) {
          if (!root_node->deleted) sibling_count++;
        }
        if (pos > sibling_count) return CRABS_ERR_OT_POSITION_BOUNDS;
        memcpy(payload + CRABS_TREE_NODE_ID_MAX, node_id, strlen(node_id));
      } else {
        const crabs_tree_node_t* parent_node =
            crabs_ot_tree_find(tree, parent_id);
        if (parent_node == NULL) return CRABS_ERR_INVALID_PARAM;
        sibling_count = 0;
        for (const crabs_tree_node_t* child = parent_node->first_child;
             child != NULL; child = child->next_sibling) {
          if (!child->deleted) sibling_count++;
        }
        if (pos > sibling_count) return CRABS_ERR_OT_POSITION_BOUNDS;
        memcpy(payload, parent_id, strlen(parent_id));
        memcpy(payload + CRABS_TREE_NODE_ID_MAX, node_id, strlen(node_id));
      }
      payload_size = 2 * CRABS_TREE_NODE_ID_MAX;
      if (value_len > 0) {
        memcpy(payload + payload_size, value, value_len);
        payload_size += value_len;
      }
      break;
    }
    case CRABS_OT_OP_DELETE_NODE: {
      const crabs_tree_node_t* doomed = crabs_ot_tree_find(tree, node_id);
      if (doomed == NULL || doomed->deleted) {
        // Both are signed no-ops in the C op (delete returns the deleted
        // node unchanged) — refuse before anything is signed.
        return CRABS_ERR_INVALID_PARAM;
      }
      memset(payload, 0, CRABS_TREE_NODE_ID_MAX);
      memcpy(payload, node_id, strlen(node_id));
      payload_size = CRABS_TREE_NODE_ID_MAX;
      break;
    }
    case CRABS_OT_OP_REPARENT: {
      crabs_tree_node_t* moved = crabs_ot_tree_find(tree, node_id);
      if (moved == NULL || moved->deleted) {
        // A missing (or tombstoned) node is a signed no-op in the C op.
        return CRABS_ERR_INVALID_PARAM;
      }
      const crabs_tree_node_t* new_parent = NULL;
      bool to_root = (parent_id == NULL || parent_id[0] == '\0');
      if (!to_root) {
        new_parent = crabs_ot_tree_find(tree, parent_id);
        if (new_parent == NULL) return CRABS_ERR_INVALID_PARAM;
        // Mirror the cycles check the C op applies (it returns NULL, a
        // silent no-op on the executor path — refuse before signing).
        if (new_parent == moved) return CRABS_ERR_INVALID_PARAM;
        uint32_t steps = 0;
        const crabs_tree_node_t* ancestor = new_parent->parent;
        while (ancestor != NULL && steps <= tree->node_count) {
          if (ancestor == moved) return CRABS_ERR_INVALID_PARAM;
          ancestor = ancestor->parent;
          steps++;
        }
      }
      // Position along the target sibling list.
      if (to_root) {
        uint64_t sibling_count = 0;
        for (const crabs_tree_node_t* root_node = tree->root; root_node != NULL;
             root_node = root_node->next_sibling) {
          if (!root_node->deleted) sibling_count++;
        }
        if (pos > sibling_count) return CRABS_ERR_OT_POSITION_BOUNDS;
      } else if (new_parent != NULL) {
        uint64_t sibling_count = 0;
        for (const crabs_tree_node_t* child = new_parent->first_child;
             child != NULL; child = child->next_sibling) {
          if (!child->deleted) sibling_count++;
        }
        if (pos > sibling_count) return CRABS_ERR_OT_POSITION_BOUNDS;
      }
      memset(payload, 0, 2 * CRABS_TREE_NODE_ID_MAX);
      memcpy(payload, node_id, strlen(node_id));
      if (!to_root) memcpy(payload + CRABS_TREE_NODE_ID_MAX, parent_id, strlen(parent_id));
      payload_size = 2 * CRABS_TREE_NODE_ID_MAX;
      break;
    }
    case CRABS_OT_OP_REORDER: {
      const crabs_tree_node_t* moved = crabs_ot_tree_find(tree, node_id);
      if (moved == NULL || moved->deleted) {
        return CRABS_ERR_INVALID_PARAM;
      }
      if (moved->parent == NULL) {
        // The C op refuses a parentless (root-level) node — refuse here so
        // no signed no-op is minted.
        return CRABS_ERR_INVALID_PARAM;
      }
      uint64_t sibling_count = 0;
      for (const crabs_tree_node_t* sibling = moved->parent->first_child;
           sibling != NULL; sibling = sibling->next_sibling) {
        if (!sibling->deleted) sibling_count++;
      }
      if (pos > sibling_count) return CRABS_ERR_OT_POSITION_BOUNDS;
      memset(payload, 0, CRABS_TREE_NODE_ID_MAX);
      memcpy(payload, node_id, strlen(node_id));
      payload_size = CRABS_TREE_NODE_ID_MAX;
      break;
    }
    default:
      return CRABS_ERR_INVALID_PARAM;
  }

  if (!crabs_ot_operation_set_payload(&ot_op, payload, payload_size)) {
    return CRABS_ERR_INVALID_PARAM;
  }

  rc = _ot_struct_apply_execute(am, name, &ot_op);
  free(ot_op.payload);
  return rc;
}

// Item creation with an explicit write-domain declaration. The options
// mirror data_item_options_t as scalars: write_domain is the
// crabs_write_domain_e wire number (0 free / 1 sovereign / 2 group), writer
// is NULL-or-empty for none, ordering_module 0 for unset. v1 restricts this
// surface to COUNTER/REGISTER — the SOVEREIGN-legal types (their canonical
// serializations back the hash-chain digest); other shapes keep their
// dedicated add exports. On failure the item is destroyed, not leaked.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_define_item(attribute_machine_t* am,
                                     const char* name, int data_type,
                                     int crdt_type, int write_domain,
                                     const char* writer,
                                     int ordering_module) {
  if (!am || !name) return CRABS_ERR_INVALID_PARAM;
  if (data_type != DATA_TYPE_COUNTER && data_type != DATA_TYPE_REGISTER) {
    return CRABS_ERR_TYPE_MISMATCH;
  }
  // Final-review fix: the JS caller picks the crdt_type word freely, and the
  // value install below keys on data_type ALONE — COUNTER + CRDT_PN_COUNTER
  // minted a g_counter value tagged CRDT_PN_COUNTER, which destroy (and
  // every other repr/crdt-dispatched consumer) miscast as pn_counter_t.
  // Refuse any non-canonical (data_type, crdt_type) pair BEFORE allocating;
  // data_item_create_with_options enforces the same pairing as the
  // fail-closed backstop for every other caller.
  if (!data_item_type_crdt_pair_canonical((data_type_e)data_type,
                                          (crdt_type_e)crdt_type)) {
    return CRABS_ERR_TYPE_MISMATCH;
  }
  data_item_options_t options;
  memset(&options, 0, sizeof(options));
  options.write_domain = (crabs_write_domain_e)write_domain;
  options.writer = (writer != NULL && writer[0] != '\0') ? writer : NULL;
  options.ordering_module = (uint8_t)ordering_module;
  data_item_t* item = NULL;
  crabs_error_e rc = data_item_create_with_options(
      name, (data_type_e)data_type, (crdt_type_e)crdt_type, &options, &item);
  if (rc != CRABS_SUCCESS) return rc;
  if (data_type == DATA_TYPE_COUNTER) {
    item->value = g_counter_create();
  } else {
    int64_t initial = 0;
    item->value = lww_register_create((const uint8_t*)&initial,
                                      sizeof(int64_t), 0, "system");
  }
  // Struct-backed value (g_counter_t / lww_register_t) — release via
  // crdt_value_destroy.
  item->value_repr = DATA_VALUE_REPR_CRDT_STRUCT;
  rc = state_add_item(&am->base_state, item);
  if (rc != CRABS_SUCCESS) data_item_destroy(item);
  return rc;
}

// Append a resource name to an op, growing the three per-resource arrays
// (resources / required_state / next_state) in lockstep — the signing
// canonical form and the executor index them all up to resource_count.
// Zeroed states = PROTOCOL_IDLE, matching the deserializer's default.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_op_add_resource(operation_t* op, const char* name) {
  if (!op || !name || name[0] == '\0' || strlen(name) >= CRABS_MAX_USER_ID) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (op->resource_count >= CRABS_MAX_RESOURCES) return CRABS_ERR_OOM;
  uint32_t grown_count = op->resource_count + 1;
  char (*grown_resources)[CRABS_MAX_USER_ID] = realloc(
      op->resources, grown_count * CRABS_MAX_USER_ID);
  if (grown_resources == NULL) return CRABS_ERR_OOM;
  op->resources = grown_resources;
  protocol_state_e* grown_required = realloc(
      op->required_state, grown_count * sizeof(protocol_state_e));
  if (grown_required == NULL) return CRABS_ERR_OOM;
  op->required_state = grown_required;
  protocol_state_e* grown_next = realloc(
      op->next_state, grown_count * sizeof(protocol_state_e));
  if (grown_next == NULL) return CRABS_ERR_OOM;
  op->next_state = grown_next;
  memset(op->resources[op->resource_count], 0, CRABS_MAX_USER_ID);
  strncpy(op->resources[op->resource_count], name, CRABS_MAX_USER_ID - 1);
  op->required_state[op->resource_count] = PROTOCOL_IDLE;
  op->next_state[op->resource_count] = PROTOCOL_IDLE;
  op->resource_count = grown_count;
  return CRABS_SUCCESS;
}

// Set the sovereign chain prefix at `prefix_index` (item_seq + 32-byte
// prev_item_digest). The prefix array is parallel to the op's sovereign
// resources in declaration order; setting index i grows the count to i + 1.
// Sign AFTER setting — signing format v4 binds the prefixes.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_op_set_sovereign_prefix(operation_t* op,
                                                 uint32_t prefix_index,
                                                 uint64_t item_seq,
                                                 const uint8_t* digest) {
  if (!op || !digest) return CRABS_ERR_INVALID_PARAM;
  if (prefix_index >= CRABS_MAX_RESOURCES) return CRABS_ERR_INVALID_PARAM;
  op->sovereign_prefixes[prefix_index].item_seq = item_seq;
  memcpy(op->sovereign_prefixes[prefix_index].prev_item_digest, digest,
         CRABS_HASH_SIZE);
  if (op->sovereign_prefix_count < prefix_index + 1) {
    op->sovereign_prefix_count = prefix_index + 1;
  }
  return CRABS_SUCCESS;
}

// Chain-head read pair for SOVEREIGN writers composing their next op: a
// signed prefix must claim the item's CURRENT item_seq and item_digest
// (DOMAIN_CHECK compares both). The devtools snapshot ships only the first
// 8 digest bytes (an eyeball head), so the full 32 bytes come from here.
// crabs_wasm_item_chain_seq returns -1 for an unknown item (the digest
// getter reports the failure as CRABS_ERR_RESOURCE_NOT_FOUND).
EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_item_chain_seq(attribute_machine_t* am, const char* name) {
  if (!am || !name) return -1;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return -1;
  return (int64_t)item->item_seq;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_item_chain_digest(attribute_machine_t* am,
                                           const char* name,
                                           uint8_t* out_digest) {
  if (!am || !name || !out_digest) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  memcpy(out_digest, item->item_digest, CRABS_HASH_SIZE);
  return CRABS_SUCCESS;
}

// Fill a caller-created __report_equivocation__ op with the evidence
// payload for `item_name`: u8 version + string16 item + string16 writer
// (read from the item — a forged writer field can never parse) + bytes32
// op_a + bytes32 op_b, plus a fresh uuid. The caller then sets the signer,
// signs (crabs_wasm_sign_with_node_key or a KeyPair) and executes — the
// same compose/sign/execute idiom as every other wasm op.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_report_equivocation(attribute_machine_t* am,
                                             operation_t* op,
                                             const char* item_name,
                                             const uint8_t* op_a,
                                             uint32_t op_a_len,
                                             const uint8_t* op_b,
                                             uint32_t op_b_len) {
  if (!am || !op || !item_name || !op_a || !op_b) {
    return CRABS_ERR_INVALID_PARAM;
  }
  if (op_a_len == 0 || op_b_len == 0) return CRABS_ERR_INVALID_PARAM;
  data_item_t* item = state_find_item(&am->base_state, item_name);
  if (item == NULL) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->write_domain != CRABS_DOMAIN_SOVEREIGN ||
      item->writer[0] == '\0') {
    return CRABS_ERR_INVALID_PARAM;
  }

  uint32_t item_len = (uint32_t)strlen(item_name);
  uint32_t writer_len = (uint32_t)strlen(item->writer);
  if (item_len == 0 || item_len > UINT16_MAX || writer_len > UINT16_MAX) {
    return CRABS_ERR_INVALID_PARAM;
  }
  uint64_t payload_len64 = 1ull + 2 + item_len + 2 + writer_len +
                           4 + op_a_len + 4 + op_b_len;
  if (payload_len64 > UINT32_MAX) return CRABS_ERR_OOM;
  uint32_t payload_len = (uint32_t)payload_len64;
  uint8_t* payload = (uint8_t*)malloc(payload_len);
  if (payload == NULL) return CRABS_ERR_OOM;
  uint32_t offset = 0;
  payload[offset++] = 0x01;
  payload[offset++] = (uint8_t)(item_len & 0xFF);
  payload[offset++] = (uint8_t)((item_len >> 8) & 0xFF);
  memcpy(payload + offset, item_name, item_len);
  offset += item_len;
  payload[offset++] = (uint8_t)(writer_len & 0xFF);
  payload[offset++] = (uint8_t)((writer_len >> 8) & 0xFF);
  memcpy(payload + offset, item->writer, writer_len);
  offset += writer_len;
  for (int byte_index = 0; byte_index < 4; byte_index++) {
    payload[offset++] = (uint8_t)((op_a_len >> (8 * byte_index)) & 0xFF);
  }
  memcpy(payload + offset, op_a, op_a_len);
  offset += op_a_len;
  for (int byte_index = 0; byte_index < 4; byte_index++) {
    payload[offset++] = (uint8_t)((op_b_len >> (8 * byte_index)) & 0xFF);
  }
  memcpy(payload + offset, op_b, op_b_len);
  offset += op_b_len;

  // A zero/partial uuid feeds the dedup layer (replay-collision hazard), so
  // a CSPRNG failure refuses the op.
  if (crypto_random_bytes(op->uuid, CRABS_UUID_SIZE) != CRABS_SUCCESS) {
    free(payload);
    return CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  if (op->payload != NULL) free(op->payload);
  op->payload = payload;
  op->payload_size = payload_len;
  return CRABS_SUCCESS;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_policy(attribute_machine_t* am, const char* op_type, const char* expr) {
  return state_add_policy(&am->base_state, op_type, expr);
}

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_get_counter(attribute_machine_t* am, const char* name) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_G_COUNTER) return 0;
  return g_counter_value((g_counter_t*)item->value);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_increment_counter(attribute_machine_t* am, const char* name,
                                           int64_t delta, const char* node_id) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_G_COUNTER) return CRABS_ERR_RESOURCE_NOT_FOUND;
  return g_counter_increment((g_counter_t*)item->value, node_id, delta);
}

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_get_pn_counter(attribute_machine_t* am, const char* name) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_PN_COUNTER) return 0;
  return pn_counter_value((pn_counter_t*)item->value);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_increment_pn_counter(attribute_machine_t* am, const char* name,
                                              int64_t delta, const char* node_id) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_PN_COUNTER) return CRABS_ERR_RESOURCE_NOT_FOUND;
  return pn_counter_increment((pn_counter_t*)item->value, node_id, delta);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_decrement_pn_counter(attribute_machine_t* am, const char* name,
                                              int64_t delta, const char* node_id) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_PN_COUNTER) return CRABS_ERR_RESOURCE_NOT_FOUND;
  return pn_counter_decrement((pn_counter_t*)item->value, node_id, delta);
}

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_get_register(attribute_machine_t* am, const char* name) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_LWW_REG) return 0;
  lww_register_t* reg = (lww_register_t*)item->value;
  if (!reg || !reg->value || reg->value_size < sizeof(int64_t)) return 0;
  return *(int64_t*)reg->value;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_register(attribute_machine_t* am, const char* name,
                                      int64_t value, const char* node_id) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_LWW_REG) return CRABS_ERR_RESOURCE_NOT_FOUND;
  lww_register_t* reg = (lww_register_t*)item->value;
  if (!reg) return CRABS_ERR_INTERNAL;
  if (reg->value) free(reg->value);
  reg->value = (uint8_t*)malloc(sizeof(int64_t));
  if (!reg->value) return CRABS_ERR_OOM;
  memcpy(reg->value, &value, sizeof(int64_t));
  reg->value_size = sizeof(int64_t);
  reg->timestamp = am->base_state.version + 1;
  strncpy(reg->node_id, node_id, CRABS_MAX_USER_ID - 1);
  reg->node_id[CRABS_MAX_USER_ID - 1] = '\0';
  am->base_state.version++;
  return CRABS_SUCCESS;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_register_bytes(attribute_machine_t* am, const char* name,
                                            const uint8_t* data, uint32_t len,
                                            const char* node_id) {
  if (len > 0 && !data) return CRABS_ERR_INTERNAL;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_LWW_REG) return CRABS_ERR_RESOURCE_NOT_FOUND;
  lww_register_t* reg = (lww_register_t*)item->value;
  if (!reg) return CRABS_ERR_INTERNAL;
  uint8_t* copy = NULL;
  if (len > 0) {
    copy = (uint8_t*)malloc(len);
    if (!copy) return CRABS_ERR_OOM;
    memcpy(copy, data, len);
  }
  if (reg->value) free(reg->value);
  reg->value = copy;
  reg->value_size = len;
  reg->timestamp = am->base_state.version + 1;
  strncpy(reg->node_id, node_id, CRABS_MAX_USER_ID - 1);
  reg->node_id[CRABS_MAX_USER_ID - 1] = '\0';
  am->base_state.version++;
  return CRABS_SUCCESS;
}

EMSCRIPTEN_KEEPALIVE
bool crabs_wasm_set_contains(attribute_machine_t* am, const char* name, const char* element) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return false;
  if (item->crdt_type == CRDT_OR_SET)
    return or_set_contains((or_set_t*)item->value, element);
  if (item->crdt_type == CRDT_ONE_SHOT_SET)
    return one_shot_set_contains((one_shot_set_t*)item->value, element);
  return false;
}


EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_add(attribute_machine_t* am, const char* name,
                                 const char* element, const char* tag) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->crdt_type == CRDT_OR_SET)
    return or_set_add((or_set_t*)item->value, element, tag ? tag : element);
  if (item->crdt_type == CRDT_ONE_SHOT_SET)
    return one_shot_set_add((one_shot_set_t*)item->value, element);
  return CRABS_ERR_TYPE_MISMATCH;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_remove(attribute_machine_t* am, const char* name, const char* element) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item) return CRABS_ERR_RESOURCE_NOT_FOUND;
  if (item->crdt_type == CRDT_OR_SET)
    or_set_remove((or_set_t*)item->value, element);
  return CRABS_SUCCESS;
}

EMSCRIPTEN_KEEPALIVE
bool crabs_wasm_one_shot_flag_value(attribute_machine_t* am, const char* name) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_ONE_SHOT_FLAG) return false;
  return one_shot_flag_value((one_shot_flag_t*)item->value);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_one_shot_flag_set(attribute_machine_t* am, const char* name,
                                           const char* set_by, uint64_t set_at) {
  data_item_t* item = state_find_item(&am->base_state, name);
  if (!item || item->crdt_type != CRDT_ONE_SHOT_FLAG) return CRABS_ERR_RESOURCE_NOT_FOUND;
  one_shot_flag_set((one_shot_flag_t*)item->value, set_by, set_at);
  return CRABS_SUCCESS;
}

// ============================================================
// Time / temp attrs
// ============================================================

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_set_time(attribute_machine_t* am, uint64_t now_ms) {
  if (am) attribute_machine_set_time(am, now_ms);
}

// HLC watermark readback: reports the machine's LAST-issued HLC timestamp
// WITHOUT advancing the clock (a diagnostic — the restore tests pin HLC
// continuity with it; since the parity-fill alignment the NATIVE binding's
// getHLC is this same read-only watermark, so the semantics are now
// binding-agnostic). The out-params carry the node binding's readback shape:
// u64le seconds | u64le nanos | u64le logical counter + the HLC identity
// string and `crabs_hlc_format` rendering (out_node_id/out_formatted are
// caller-provided buffers; a NULL buffer or zero cap skips that field).
// Returns 0 and leaves the out-params untouched on a NULL machine or an
// uninitialized clock (the JS wrapper turns that into undefined).
EMSCRIPTEN_KEEPALIVE
bool crabs_wasm_get_hlc(attribute_machine_t* am, uint64_t* out_seconds,
                        uint64_t* out_nanos, uint64_t* out_logical_counter,
                        char* out_node_id, uint32_t node_id_cap,
                        char* out_formatted, uint32_t formatted_cap) {
  if (am == NULL || !am->base_state.hlc_state_initialized) return false;
  const crabs_hlc_t* hlc = &am->base_state.hlc_state.last;
  if (out_seconds != NULL) *out_seconds = hlc->physical_seconds;
  if (out_nanos != NULL) *out_nanos = hlc->physical_nanos;
  if (out_logical_counter != NULL) *out_logical_counter = hlc->logical_counter;
  if (out_node_id != NULL && node_id_cap > 0) {
    strncpy(out_node_id, hlc->node_id, node_id_cap - 1);
    out_node_id[node_id_cap - 1] = '\0';
  }
  if (out_formatted != NULL && formatted_cap > 0) {
    crabs_hlc_format(hlc, out_formatted, formatted_cap);
  }
  return true;
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_prune_expired_temp_attrs(attribute_machine_t* am) {
  if (!am) return 0;
  return attribute_machine_prune_expired_temporary(am);
}

// Direct temporary-attribute issuance (Amendment 1 §7.1). `audience_role` is
// the audience ATTRIBUTE NAME (the C fan-out matches names, not 'name:value'
// tokens), and the blocklist / token-injection guards are the C machine's own
// (privileged names → unauthorized, unsafe values → invalid_param) — the
// export adds nothing but NULL-arg translation so JS sees the same typed
// errors the wire ops get.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_issue_temporary(attribute_machine_t* am,
                                         const char* attribute,
                                         const char* value,
                                         const char* audience_role,
                                         uint64_t duration_ms) {
  if (am == NULL) return CRABS_ERR_INVALID_PARAM;
  return attribute_machine_issue_temporary(am, attribute, value,
                                           audience_role, duration_ms);
}

// ============================================================
// Attribute-write primitives (parity-fill P10 — binding alignment)
// ============================================================
//
// The node binding's selfAssert/verifyIdentity (attribute_machine.c:624 /
// :697) mirrored over: NON-replicated attribute-writing primitives driven
// directly against the machine — no op, no signature, no policy. The
// exporter adds nothing but NULL-arg translation: the privileged-name
// blocklist (audit C-5), the safe-charset gates (R4-5) and the
// verified-attribute overwrite rule are the C machine's own, so JS sees
// the same typed errors the node binding reports.

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_self_assert(attribute_machine_t* am,
                                     const char* attribute,
                                     const char* value,
                                     const char* signer_id) {
  if (am == NULL) return CRABS_ERR_INVALID_PARAM;
  return attribute_machine_self_assert(am, attribute, value, signer_id);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_verify_identity(attribute_machine_t* am,
                                         const char* target_user,
                                         const char* attribute,
                                         const char* value,
                                         const char* signer_id) {
  if (am == NULL) return CRABS_ERR_INVALID_PARAM;
  return attribute_machine_verify_identity(am, target_user, attribute,
                                           value, signer_id);
}

// The explicit trigger tick — the C primitive the executor's post-execute
// pass runs (trigger_process_all, Trigger/trigger.h:81), driven by hand.
// The previous wrapper composed a zero-resource 'noop' op and executed it;
// a policy-less zero-resource op refuses resource_not_found on ANY machine,
// so the surface was unusable as shipped. Ticking here is unconditional:
// the machine's own time source stamps now_ms (an unreadable clock fails
// closed with -1, mirroring state_machine.c step 9's typed refusal — the JS
// wrapper turns that into the same 'cryptographic_error' the node binding
// throws), the reentrancy guard makes a nested tick a no-op, and the
// non-negative return tells the host how many triggers fired. Returns 0 on
// a NULL machine.
EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_evaluate_triggers(attribute_machine_t* am) {
  if (am == NULL) return 0;
  uint64_t now_ms = 0;
  if (!state_get_time_ms(&am->base_state, &now_ms)) return -1;
  return (int64_t)trigger_process_all(&am->base_state,
                                      am->base_state.triggers,
                                      am->base_state.trigger_count, am,
                                      now_ms);
}

// Select the time source for this machine (mirrors the CLI's
// `time-source https [url]` / `time-source system` and the node binding's
// setTimeSource). `mode` is CRABS_WASM_TIME_SOURCE_SYSTEM or
// CRABS_WASM_TIME_SOURCE_HTTPS; anything else changes nothing. `url` is a
// (pointer, length) byte pair — a NULL pointer or zero length selects the
// default endpoint (the JS wrapper passes UTF-8 bytes without a NUL, so the
// string is bounded-copied into a local buffer before use).
//
// The u64 scalars are passed through AS-IS: a NON-NULL config's values have
// no defaults applied by crabs_time_source_https_create (resync 0 = re-query
// every fetch; max_skew 0 disables the plausibility bound), so the JS
// wrapper spells CRABS_TIME_SOURCE_DEFAULT_* out for omitted options. See
// the module-scoped slot contract in the section comment above
// _time_source_register_machine. No fetch happens at attach time; the first
// query runs lazily inside authenticated-time checks, and a fetch failure
// fails closed (R7-02) — a machine with an unreachable source reports
// invalid time, never local-clock fallback.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_set_time_source(attribute_machine_t* am, int mode,
                                         const uint8_t* url, uint32_t url_len,
                                         uint64_t resync_ms,
                                         uint64_t timeout_ms,
                                         uint64_t max_skew_ms) {
  if (am == NULL) return CRABS_ERR_INVALID_PARAM;

  if (mode == CRABS_WASM_TIME_SOURCE_SYSTEM) {
    state_set_time_source(&am->base_state, NULL);
    _time_source_unregister_machine(am);
    return CRABS_SUCCESS;
  }
  if (mode != CRABS_WASM_TIME_SOURCE_HTTPS) return CRABS_ERR_INVALID_PARAM;

  // Defensive URL validation: the JS wrapper already rejects bad URLs before
  // calling in, but a rejected call must change NOTHING (mirrors the CLI's
  // reject-before-mutating contract) so the shape check is repeated here —
  // https scheme, non-empty host, bounded length. The native transport's
  // _parse_url is not compiled into the wasm build, so the checks must live
  // in this helper (the JS glue's js_fetch_server_time also enforces
  // https:// as the last line of defense).
  char url_buffer[CRABS_WASM_TIME_SOURCE_URL_MAX + 1];
  const char* configured_url = NULL;
  if (url != NULL && url_len > 0) {
    if (url_len > CRABS_WASM_TIME_SOURCE_URL_MAX) return CRABS_ERR_INVALID_PARAM;
    memcpy(url_buffer, url, url_len);
    url_buffer[url_len] = '\0';
    if (strncmp(url_buffer, "https://", 8) != 0 || url_buffer[8] == '\0' ||
        url_buffer[8] == '/' || url_buffer[8] == ':') {
      return CRABS_ERR_INVALID_PARAM;
    }
    configured_url = url_buffer;
  }

  crabs_time_source_config_t config;
  config.server_url = configured_url;  // create() copies it before returning
  config.resync_interval_ms = resync_ms;
  config.timeout_ms = timeout_ms;
  config.max_skew_ms = max_skew_ms;
  crabs_time_source_ops_t* fresh = crabs_time_source_https_create(&config);
  if (fresh == NULL) {
    // Allocation failure: leave the target machine on NO source rather than
    // silently falling back to the system clock (fail closed, R7-02).
    // Machines that were already attached keep the existing module ops.
    state_set_time_source(&am->base_state, NULL);
    _time_source_unregister_machine(am);
    return CRABS_ERR_OOM;
  }
  crabs_error_e registered = _time_source_register_machine(am);
  if (registered != CRABS_SUCCESS) {
    crabs_time_source_destroy(fresh);
    state_set_time_source(&am->base_state, NULL);
    _time_source_unregister_machine(am);
    return registered;
  }
  // Attach the fresh ops to the whole attached-set (the target machine is in
  // it now), THEN retire the previous module-owned ops.
  for (uint32_t index = 0; index < s_time_source_machine_count; index++) {
    state_set_time_source(&s_time_source_machines[index]->base_state, fresh);
  }
  if (s_time_source_ops != NULL) {
    crabs_time_source_destroy(s_time_source_ops);
  }
  s_time_source_ops = fresh;
  return CRABS_SUCCESS;
}

// Honest per-machine view for the JS getTimeSource echo: whether this
// machine's HLC state currently has a time source attached (in the wasm
// build that source is always the module-owned ops).
EMSCRIPTEN_KEEPALIVE
bool crabs_wasm_time_source_attached(attribute_machine_t* am) {
  return am != NULL && am->base_state.hlc_state.time_source_ops != NULL;
}

// ============================================================
// User queries
// ============================================================

EMSCRIPTEN_KEEPALIVE
user_t* crabs_wasm_find_user(attribute_machine_t* am, const char* user_id) {
  return am ? attribute_machine_find_user(am, user_id) : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_id(user_t* user) {
  return user ? user->user_id : NULL;
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_user_attr_count(user_t* user) {
  return user ? user->attribute_count : 0;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_attr_value(user_t* user, uint32_t i) {
  if (!user || i >= user->attribute_count) return NULL;
  return user->attributes[i].value;
}

// Temporary-attribute readback. The C temp list is a per-user linked list
// which can hold MORE than one entry (every grant appends), so the readback
// is count + by-index instead of the single-head probes this section started
// with — the JS mapper mirrors the node binding's full-list walk
// (crabs_node.cc's GetUser).
EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_user_temp_attr_count(user_t* user) {
  if (!user) return 0;
  uint32_t count = 0;
  for (temp_attr_list_t* temp = user->temp_attrs; temp != NULL;
       temp = temp->next) {
    count++;
  }
  return count;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_temp_attr_name_at(user_t* user, uint32_t index) {
  if (!user) return NULL;
  uint32_t walked = 0;
  for (temp_attr_list_t* temp = user->temp_attrs; temp != NULL;
       temp = temp->next, walked++) {
    if (walked == index) return temp->name;
  }
  return NULL;
}

EMSCRIPTEN_KEEPALIVE
int64_t crabs_wasm_user_key_version(user_t* user) {
  return user ? (int64_t)user->key_version : 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_user_status(user_t* user) {
  return user ? (int32_t)user->status : 0;
}

// Copies the user's legacy 33-byte ECDSA public key into out (the caller
// allocates 33 bytes). Returns the byte count copied, 0 on failure.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_user_public_key(user_t* user, uint8_t* out) {
  if (!user || !out) return 0;
  memcpy(out, user->public_key, 33);
  return 33;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_attr_verified_by(user_t* user, uint32_t i) {
  if (!user || i >= user->attribute_count) return NULL;
  return user->attributes[i].verified_by;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_user_temp_attr_expires_at_at(user_t* user, uint32_t index) {
  if (!user) return 0;
  uint32_t walked = 0;
  for (temp_attr_list_t* temp = user->temp_attrs; temp != NULL;
       temp = temp->next, walked++) {
    if (walked == index) return temp->expires_at;
  }
  return 0;
}

// ============================================================
// Keyring lifecycle (parity-fill P2, v1.3 §9)
//
// The C keyring API is user_t-SCOPED (user_key_suspend/activate/rotate take
// the resolved user record — attribute_machine.h:219-221) and intentionally
// carries no signer/policy gate: the gate story lives on the WIRE ops
// (__register_key__ / __suspend_key__ / __activate_key__ /
// __rotate_key__, state_machine.c). The JS surface resolves the user id with
// attribute_machine_find_user and drives these primitives directly, reading
// the same per-key fields the C tests assert (test/test_key_lifecycle.cpp).
// The readbacks below walk the user's linked key list by index — indices are
// stable for a read-only scan performed without intervening keyring writes.
// ============================================================

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_user_key_count(user_t* user) {
  return user ? user->key_count : 0;
}

// Index i of the user's key list (0 = most recently registered, matching the
// list-prepend order in user_key_register). Out of range returns NULL and
// the callers treat it as "gone".
EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_key_id(user_t* user, uint32_t i) {
  if (!user) return NULL;
  user_key_t* iter = user->keys;
  for (uint32_t index = 0; iter != NULL; index++, iter = iter->next) {
    if (index == i) return iter->key_id;
  }
  return NULL;
}

EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_user_key_scheme(user_t* user, uint32_t i) {
  user_key_t* iter = user ? user->keys : NULL;
  for (uint32_t index = 0; iter != NULL; index++, iter = iter->next) {
    if (index == i) return (int32_t)iter->scheme;
  }
  return -1;
}

// Mirrors user_key_status_name's words (attribute_machine.c:1352-1361).
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_user_key_status(user_t* user, uint32_t i) {
  user_key_t* iter = user ? user->keys : NULL;
  for (uint32_t index = 0; iter != NULL; index++, iter = iter->next) {
    if (index == i) return (int32_t)iter->status;
  }
  return -1;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_key_label(user_t* user, uint32_t i) {
  user_key_t* iter = user ? user->keys : NULL;
  for (uint32_t index = 0; iter != NULL; index++, iter = iter->next) {
    if (index == i) return iter->label;
  }
  return NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_key_predecessor(user_t* user, uint32_t i) {
  user_key_t* iter = user ? user->keys : NULL;
  for (uint32_t index = 0; iter != NULL; index++, iter = iter->next) {
    if (index == i) return iter->predecessor_key_id;
  }
  return NULL;
}

// Copies the key's public bytes into out (capacity cap); returns the copied
// byte count, or 0 when the index is out of range / the buffer is too small.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_user_key_public_key(user_t* user, uint32_t i,
                                        uint8_t* out, uint32_t cap) {
  if (!user || !out || cap == 0) return 0;
  user_key_t* iter = user->keys;
  for (uint32_t index = 0; iter != NULL; index++, iter = iter->next) {
    if (index == i) {
      if (iter->public_key_len > cap) return 0;
      memcpy(out, iter->public_key, iter->public_key_len);
      return (int32_t)iter->public_key_len;
    }
  }
  return 0;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_user_default_key_id(user_t* user) {
  return (user && user->default_key_id[0] != '\0') ? user->default_key_id : NULL;
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_user_key_suspend(user_t* user, const char* key_id) {
  return user_key_suspend(user, key_id);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_user_key_activate(user_t* user, const char* key_id) {
  return user_key_activate(user, key_id);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_user_key_rotate(user_t* user, const char* old_key_id,
                                          const char* new_key_id,
                                          int32_t new_scheme,
                                          const uint8_t* new_public_key,
                                          uint32_t new_public_key_len,
                                          const char* new_label) {
  if (new_scheme < SCHEME_UNSPECIFIED || new_scheme > SCHEME_CUSTOM) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return user_key_rotate(user, old_key_id, new_key_id,
                          (signature_scheme_e)new_scheme,
                          new_public_key, new_public_key_len, new_label);
}

// ============================================================
// Scheme-aware user identity (snapshot v20, phase-3a Task 5)
//
// The v20 identity story: a secp256k1 user's key lives in the legacy [33]
// slot; an ex-registered non-secp user's key lives in the keyring as their
// bootstrap DEFAULT key (attribute_machine_register_user_ex); the v20 user
// slot itself only ever encodes ECDSA_SECP256K1 + 33 bytes or the absent
// marker (SCHEME_UNSPECIFIED + len 0 — serialization.c
// _serialize_user). These seams read the SAME identity the wire encodes,
// plus the keyring default identity the slot leaves out.
// ============================================================

// Scheme-generic user registration (attribute_machine_register_user_ex):
// the key is stored in the user's keyring as their bootstrap DEFAULT key;
// for ECDSA_SECP256K1 the legacy [33] slot is ALSO filled (same identity
// bytes register_user installs). The C surface owns every validation —
// exact registry size per scheme, dispatch validator presence, the
// privileged-attribute gate, cross-identity exclusivity — so the JS wrapper
// only stage-gates the hex shape. `scheme` is range-checked like the other
// scheme seams; SCHEME_UNSPECIFIED (0) is the legacy sentinel and refuses.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_register_user_ex(attribute_machine_t* am,
                                          const char* user_id,
                                          int32_t sig_scheme,
                                          const uint8_t* public_key,
                                          uint32_t public_key_len,
                                          const char* initial_attrs) {
  if (!am || !user_id || !public_key) return CRABS_ERR_INVALID_PARAM;
  if (sig_scheme < SCHEME_UNSPECIFIED || sig_scheme > SCHEME_CUSTOM) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return attribute_machine_register_user_ex(am, user_id,
                                            (signature_scheme_e)sig_scheme,
                                            public_key, public_key_len,
                                            initial_attrs);
}

// Keyring key registration (user_key_register — v1.3 Amendment 3 §4.1):
// adds a NEW key to an existing user's keyring (first key becomes the
// default; later keys need an explicit user_key_set_default). Scheme-aware
// from the start — variable-length key bytes pinned by the registry, no
// legacy fixed-33 wrapper to stay compatible with. The C surface owns the
// per-scheme validation; `scheme` is range-checked here. user_key_revoke /
// user_key_set_default stay C-only: the wire ops (__revoke_key__ and the
// rotate/suspend/activate family) own their policy story, and a bare
// user_t-scoped revoke seam would let a wrapper strand a user with no
// default key and no machine-level gate.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_user_key_register(user_t* user,
                                           const char* key_id,
                                           int32_t sig_scheme,
                                           const uint8_t* public_key,
                                           uint32_t public_key_len,
                                           const char* label) {
  if (!user || !key_id || !public_key) return CRABS_ERR_INVALID_PARAM;
  if (sig_scheme < SCHEME_UNSPECIFIED || sig_scheme > SCHEME_CUSTOM) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return user_key_register(user, key_id, (signature_scheme_e)sig_scheme,
                            public_key, public_key_len, label);
}

// The identity scheme readback (int32, signature_scheme_e; -1 on NULL):
//   - a non-zero legacy [33] slot identifies the user as ECDSA_SECP256K1 —
//     the v20 slot's only non-absent form;
//   - otherwise the keyring DEFAULT key's scheme (the ex-registered
//     convention);
//   - otherwise SCHEME_UNSPECIFIED (no identity to name, e.g. the default
//     vacated by a suspend).
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_user_identity_scheme(user_t* user) {
  if (!user) return -1;
  for (uint32_t slot_index = 0; slot_index < sizeof(user->public_key);
       slot_index++) {
    if (user->public_key[slot_index] != 0) {
      return (int32_t)ECDSA_SECP256K1;
    }
  }
  user_key_t* default_key = user_key_find(user, user->default_key_id);
  if (default_key != NULL) {
    return (int32_t)default_key->scheme;
  }
  return (int32_t)SCHEME_UNSPECIFIED;
}

// The identity key bytes readback (same resolution order as
// crabs_wasm_user_identity_scheme): the legacy [33] slot when non-zero, else
// the keyring DEFAULT key's bytes (variable-length, up to
// CRABS_MAX_PUBLIC_KEY). Returns the copied byte count; 0 = absent (zeroed
// slot, no default key) or a too-small buffer — callers stage
// CRABS_MAX_PUBLIC_KEY capacity and distinguish via the scheme readback.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_user_identity_public_key(user_t* user, uint8_t* out,
                                            uint32_t cap) {
  if (!user || !out) return 0;
  bool slot_zeroed = true;
  for (uint32_t slot_index = 0; slot_index < sizeof(user->public_key);
       slot_index++) {
    if (user->public_key[slot_index] != 0) {
      slot_zeroed = false;
      break;
    }
  }
  if (!slot_zeroed) {
    if (sizeof(user->public_key) > cap) return 0;
    memcpy(out, user->public_key, sizeof(user->public_key));
    return (int32_t)sizeof(user->public_key);
  }
  user_key_t* default_key = user_key_find(user, user->default_key_id);
  if (default_key == NULL) return 0;
  if (default_key->public_key_len > cap) return 0;
  memcpy(out, default_key->public_key, default_key->public_key_len);
  return (int32_t)default_key->public_key_len;
}

// ============================================================
// ABE helpers
// ============================================================

EMSCRIPTEN_KEEPALIVE
abe_ciphertext_t* crabs_wasm_abe_encrypt(attribute_machine_t* am,
                                         const uint8_t* data, uint32_t len,
                                         const char* policy) {
  if (!am || !data || !policy) return NULL;
  return crypto_abe_encrypt((abe_master_key_t*)am->base_state.abe_mk, data, len, policy);
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_abe_ciphertext_policy(abe_ciphertext_t* ct) {
  return crypto_abe_ciphertext_get_policy(ct);
}

EMSCRIPTEN_KEEPALIVE
const uint8_t* crabs_wasm_abe_ciphertext_data(abe_ciphertext_t* ct, uint32_t* out_len) {
  size_t len = 0;
  const uint8_t* data = crypto_abe_ciphertext_get_data(ct, &len);
  if (out_len) *out_len = (uint32_t)len;
  return data;
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_abe_ciphertext_destroy(abe_ciphertext_t* ct) {
  if (ct) crypto_abe_ciphertext_destroy(ct);
}

// ABE keygen + decrypt (gap-fill A11): derive a reader key from the
// MACHINE'S OWN master authority (state->abe_mk) — the MSK itself never
// leaves the machine; no JS handle for it exists. Whoever controls the
// machine can mint a key for any attribute set it names: that is the trust
// statement of this export (the C keygen refuses nothing beyond the
// master's presence).
EMSCRIPTEN_KEEPALIVE
abe_user_key_t* crabs_wasm_abe_keygen(attribute_machine_t* am, const char* attrs) {
  if (!am || !attrs || !am->base_state.abe_mk) return NULL;
  return crypto_abe_keygen((abe_master_key_t*)am->base_state.abe_mk, attrs);
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_abe_key_destroy(abe_user_key_t* sk) {
  crypto_abe_user_key_destroy(sk);
}

// Rebuild the opaque ciphertext from the container halves the JS side
// carries (policy string + packed ct bytes — same layout encrypt's
// serialized container exposes). Returns NULL on malformed input.
EMSCRIPTEN_KEEPALIVE
abe_ciphertext_t* crabs_wasm_abe_ciphertext_load(const char* policy,
                                                 const uint8_t* data, uint32_t len) {
  if (!policy || !data || len == 0) return NULL;
  return crypto_abe_ciphertext_load(policy, data, (size_t)len);
}

// Decrypt under a machine-derived user key. On success *out holds the
// plaintext (caller COPIES it JS-side, then M._free(*out)) and returns
// CRABS_SUCCESS (0); otherwise returns the crabs_error_e code
// (CRABS_ERR_UNAUTHORIZED when the key's attributes do not satisfy the
// container's policy) and stages NOTHING — the out pointer/length go back
// zeroed, so the failure path leaves no plaintext and no buffer to free.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_abe_decrypt(abe_user_key_t* sk, abe_ciphertext_t* ct,
                               uint8_t** out, uint32_t* out_len) {
  if (!out || !out_len) return (int32_t)CRABS_ERR_INVALID_PARAM;
  *out = NULL;
  *out_len = 0;
  size_t plain_len = 0;
  uint8_t* plain = NULL;
  crabs_error_e rc = crypto_abe_decrypt(sk, ct, &plain, &plain_len);
  if (rc != CRABS_SUCCESS) return (int32_t)rc;  // crypto_abe_decrypt cleansed+freed plain itself
  if (plain_len > 0xFFFFFFFFu) {
    free(plain);
    return (int32_t)CRABS_ERR_INTERNAL;
  }
  *out = plain;
  *out_len = (uint32_t)plain_len;
  return (int32_t)CRABS_SUCCESS;
}

// ============================================================
// ABE key transport (parity-fill P4)
// ============================================================

// Key-transport staging buffers carry key material (the reader-key or 'MK'
// wire IS the secret). They are destroyed ONLY after JS has copied the bytes
// out — at which point the payload must be cleansed, not merely freed (P4
// review: the shared crabs_wasm_buffer_destroy above is the general
// checksummed-op/protocol-blob teardown and stays untouchable; key-transport
// call sites use this cleansed teardown instead, on the export's internal
// failure paths and as the dedicated export JS calls after its copy-out).
static void _key_wire_buffer_destroy_cleansed(serialized_buffer_t* buf) {
  if (!buf) return;
  if (buf->data) OPENSSL_cleanse(buf->data, buf->len);
  serialized_buffer_destroy(buf);
}

// The JS-copy-out companion: call this (NOT _crabs_wasm_buffer_destroy) after
// reading the bytes of a reader-key or master-key serialized buffer.
EMSCRIPTEN_KEEPALIVE
void crabs_wasm_key_wire_buffer_destroy(serialized_buffer_t* buf) {
  _key_wire_buffer_destroy_cleansed(buf);
}

// Serialize a machine-derived reader key into the portable wire form
// (crypto_abe_user_key_serialize — the OpenABE key bytestring). The wire IS
// the bearer reader key: transport it only over an AUTHENTICATED channel
// (it carries no integrity check of its own).
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_abe_key_serialize(abe_user_key_t* sk) {
  if (!sk) return NULL;
  size_t needed = crypto_abe_user_key_serialize(sk, NULL, 0);
  if (needed == 0) return NULL;
  serialized_buffer_t* buffer = serialized_buffer_create(needed);
  if (!buffer) return NULL;
  size_t written = crypto_abe_user_key_serialize(sk, buffer->data, buffer->len);
  if (written != needed) {
    _key_wire_buffer_destroy_cleansed(buffer);
    return NULL;
  }
  return buffer;
}

// Deserialize a reader-key wire image on THIS machine (crypto_abe_user_key_
// deserialize takes the master key — required, but it only supplies the
// public params: OpenABE's key import binds the CAPABILITY to the key's own
// minting domain, so a wire restored on a foreign-authority machine still
// opens exactly what its minting authority sealed — and refuses others; a
// wire wearing the 'MK' master-key magic is refused as cross-wire
// confusion, crypto.c). Returns NULL on a refused wire or a machine without
// authority; on a refusal *out_rc carries the typed crabs_error_e.
EMSCRIPTEN_KEEPALIVE
abe_user_key_t* crabs_wasm_abe_key_deserialize(attribute_machine_t* am,
                                               const uint8_t* wire,
                                               uint32_t wire_len,
                                               int32_t* out_rc) {
  if (!out_rc) return NULL;
  *out_rc = (int32_t)CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (!am || !am->base_state.abe_mk || !wire || wire_len == 0) {
    return NULL;
  }
  abe_user_key_t* sk = crypto_abe_user_key_deserialize(
      (abe_master_key_t*)am->base_state.abe_mk, wire, (size_t)wire_len);
  *out_rc = (sk != NULL) ? (int32_t)CRABS_SUCCESS
                         : (int32_t)CRABS_ERR_INVALID_PARAM;
  return sk;
}

// Mint a key envelope for a REGISTERED user (parity-fill P4 — the refresh_key
// materialization shape, state_machine.c, without the protocol
// bookkeeping): the machine's own authority + node identity sign a real
// CP-ABE key for the user's CURRENT attributes, and the key travels
// ECIES-wrapped to the recipient's registered classical key (never in
// cleartext). Phase 3b Task 4: the mint ALWAYS emits the unified v4 wire —
// signed with the node identity's scheme (PQ rekey machines mint through
// the same seam) and sealed per the recipient capability
// (crypto_mint_recipient_for_user: secp 33 B → v4 enc_alg 0x00, P-384 49 B
// → enc_alg 0x01). Fail-closed gates mirrored from the refresh path:
// ACTIVE users only (suspension refuses user_suspended), a live node key,
// a live authority, and a resolvable classical recipient (a defaulted PQ
// key refuses — PQ-recipient minting is follow-on scope). Mutates NOTHING
// (no key_version bump — this is the transport primitive, not the refresh
// protocol op). On refusal *out_rc carries the typed crabs_error_e and NULL
// is returned.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_mint_key_envelope(attribute_machine_t* am,
                                                  const char* user_id,
                                                  uint64_t expires_at,
                                                  int32_t* out_rc) {
  serialized_buffer_t* buffer = NULL;
  key_envelope_t* envelope = NULL;
  uint8_t wire[CRABS_KEY_ENVELOPE_MAX_SIZE];
  size_t wire_len = 0;
  user_t* user = NULL;
  uint64_t now_ms = 0;
  crabs_error_e rc = CRABS_ERR_INVALID_PARAM;

  if (!am || !user_id || !out_rc) goto stage_fail;
  *out_rc = (int32_t)CRABS_ERR_INTERNAL;
  if (!am->base_state.abe_mk) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto stage_fail;
  }
  user = attribute_machine_find_user(am, user_id);
  if (!user) {
    rc = CRABS_ERR_USER_NOT_FOUND;
    goto stage_fail;
  }
  // Mirror refresh_key's whitelist (audit H-C): only ACTIVE users may
  // receive a fresh key envelope.
  if (user->status != USER_ACTIVE) {
    rc = (user->status == USER_SUSPENDED) ? CRABS_ERR_USER_SUSPENDED
                                          : CRABS_ERR_USER_NOT_FOUND;
    goto stage_fail;
  }
  if (!state_get_time_ms(&am->base_state, &now_ms)) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto stage_fail;
  }
  // Same mint selection as state_machine_op_refresh_key, through the shared
  // composition seam (crypto_key_envelope_mint_compose): sign with the NODE
  // IDENTITY scheme and seal per the recipient capability (recipient
  // capability > config write default; refresh/mint always emits v4).
  uint32_t envelope_signing_key_len = 0;
  const uint8_t* envelope_signing_key =
      state_node_private_key(&am->base_state, &envelope_signing_key_len);
  signature_scheme_e node_scheme =
      (signature_scheme_e)state_node_sig_scheme(&am->base_state);
  if (envelope_signing_key == NULL ||
      !state_node_key_is_scheme(&am->base_state, node_scheme)) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto stage_fail;
  }
  const crypto_config_t* live_config =
      state_get_crypto_config(&am->base_state);
  if (!live_config) {
    rc = CRABS_ERR_INTERNAL;
    goto stage_fail;
  }
  crypto_mint_recipient_t mint_recipient;
  crypto_recipient_pub_t recipient;
  crypto_config_t mint_config;
  rc = crypto_key_envelope_mint_compose(user, node_scheme, live_config,
                                        &mint_config, &mint_recipient,
                                        &recipient);
  if (rc != CRABS_SUCCESS) goto stage_fail;

  char attribute_string[CRABS_ATTR_STRING_MAX];
  if (crypto_user_attrs_string(user, now_ms, attribute_string,
                               sizeof(attribute_string)) != CRABS_SUCCESS) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto stage_fail;
  }
  envelope = crypto_key_envelope_create_ex(
      &mint_config, (abe_master_key_t*)am->base_state.abe_mk,
      envelope_signing_key, envelope_signing_key_len, &recipient,
      mint_recipient.recipient_key_id, user->user_id, attribute_string,
      am->base_state.version, now_ms, expires_at);
  if (!envelope) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto stage_fail;
  }
  wire_len = crypto_key_envelope_serialize_v4(envelope, wire, sizeof(wire));
  crypto_key_envelope_destroy(envelope);   // cleanses the embedded ECIES copy
  envelope = NULL;
  if (wire_len == 0) {
    rc = CRABS_ERR_INTERNAL;
    goto stage_fail;
  }
  buffer = serialized_buffer_create(wire_len);
  if (!buffer) {
    rc = CRABS_ERR_OOM;
    goto stage_fail;
  }
  memcpy(buffer->data, wire, wire_len);
  OPENSSL_cleanse(wire, sizeof(wire));  // ECIES-wrapped — defense in depth
  *out_rc = (int32_t)CRABS_SUCCESS;
  return buffer;

stage_fail:
  OPENSSL_cleanse(wire, sizeof(wire));
  if (envelope) crypto_key_envelope_destroy(envelope);
  *out_rc = (int32_t)rc;
  return NULL;
}

// Import a key envelope the C battery documents (test_crypto.cpp KeyEnvelope
// flow): parse (against THIS machine's authority — the envelope carries no
// public params of its own), verify the ISSUER's ECDSA signature
// (node_public_key; NULL verifies against the machine's OWN node key, so an
// envelope from a different machine refuses fail-closed), then open the
// ECIES blob with the recipient's private key and import the recovered
// reader key against the machine's authority. Both tamper paths (wire
// tamper → signature, recipient key or blob tamper → GCM tag) refuse with
// the typed CRABS_ERR_UNAUTHORIZED. The recovered plaintext ABE key exists
// only inside this frame and is CLEANSED on every path before returning.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_key_envelope_import(attribute_machine_t* am,
                                       const uint8_t* wire,
                                       uint32_t wire_len,
                                       const uint8_t* user_private_key,
                                       const uint8_t* node_public_key,
                                       abe_user_key_t** out_key) {
  key_envelope_t* envelope = NULL;
  abe_user_key_t* sk = NULL;
  uint8_t plain[4096];
  size_t plain_len = 0;
  const uint8_t* verify_pub = node_public_key;
  uint64_t now_ms = 0;
  crabs_error_e rc;

  if (!am || !wire || wire_len == 0 || !user_private_key || !out_key) {
    return (int32_t)CRABS_ERR_INVALID_PARAM;
  }
  *out_key = NULL;
  if (!am->base_state.abe_mk) return (int32_t)CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  if (verify_pub == NULL) {
    verify_pub = state_node_public_key(&am->base_state, NULL);
    if (!am->base_state.node_key_valid || verify_pub == NULL) {
      return (int32_t)CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    }
  }

  rc = CRABS_ERR_INTERNAL;
  // Phase 3b Task 4: the mint wire is now the unified v4 form. Route on the
  // self-describing format_version byte — v3 keeps the frozen legacy flow,
  // v4 goes through the scheme-tagged _ex family (sig scheme from the
  // envelope's own byte, config gate = THIS machine's live accept mask,
  // seal dispatch per enc_alg).
  bool v4_wire = (wire_len >= 1 && wire[0] == KEY_ENVELOPE_FORMAT_V4);
  if (v4_wire) {
    envelope = crypto_key_envelope_deserialize_v4(wire, (size_t)wire_len);
  } else {
    envelope = crypto_key_envelope_deserialize(
        (abe_master_key_t*)am->base_state.abe_mk, wire, (size_t)wire_len);
  }
  if (!envelope) {
    rc = CRABS_ERR_INVALID_PARAM;   // malformed envelope wire
  } else if (!state_get_time_ms(&am->base_state, &now_ms)) {
    // No usable clock: expiry cannot be checked — fail closed.
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  } else if (v4_wire) {
    // v4 verify: the explicit issuer key (when given) is the 33-byte secp
    // shape — verify_ex length-gates it against the envelope's scheme, so a
    // PQ-signed envelope refuses under a secp-shaped key without ever
    // reading past the buffer.
    uint32_t verify_pub_len = 33;
    if (node_public_key == NULL) {
      verify_pub = state_node_public_key(&am->base_state, &verify_pub_len);
    }
    const crypto_config_t* live_config =
        state_get_crypto_config(&am->base_state);
    if (verify_pub == NULL || live_config == NULL) {
      rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    } else if (!crypto_key_envelope_verify_ex(
                   live_config, verify_pub, verify_pub_len,
                   (signature_scheme_e)envelope->signature_scheme,
                   envelope, now_ms)) {
      rc = CRABS_ERR_UNAUTHORIZED;  // wrong issuer key, expired, or tampered
    } else if (crypto_key_envelope_decrypt_sk_ex(
                   live_config, envelope, user_private_key, 32, NULL, 0,
                   plain, sizeof(plain), &plain_len) != CRABS_SUCCESS) {
      // The recipient scalars registered through this JS seam are the
      // secp256k1 shape; a v4 envelope sealed to a P-384 recipient fails
      // its length gate inside decrypt_sk_ex (wrong-key indistinguishable
      // by design).
      rc = CRABS_ERR_UNAUTHORIZED;  // tag mismatch: wrong recipient or tamper
    } else {
      sk = crypto_abe_user_key_deserialize(
          (abe_master_key_t*)am->base_state.abe_mk, plain, plain_len);
      rc = (sk != NULL) ? CRABS_SUCCESS : CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    }
  } else if (!crypto_key_envelope_verify(verify_pub, envelope, now_ms)) {
    rc = CRABS_ERR_UNAUTHORIZED;    // wrong issuer key, expired, or tampered
  } else if (crypto_key_envelope_decrypt_sk(envelope, user_private_key, plain,
                                            sizeof(plain), &plain_len)
               != CRABS_SUCCESS) {
    rc = CRABS_ERR_UNAUTHORIZED;    // tag mismatch: wrong recipient or tamper
  } else {
    sk = crypto_abe_user_key_deserialize(
        (abe_master_key_t*)am->base_state.abe_mk, plain, plain_len);
    rc = (sk != NULL) ? CRABS_SUCCESS : CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  // Audit M-2: the envelope's signed state_version is CONSUMED here — after
  // signature verification and ECIES opening both succeeded, immediately
  // before the key is handed out. A stale (replayed/rolled-back) envelope
  // refuses with KEY_STALE and hands out nothing; the gate's monotonic
  // watermark only advances once the recipient work completed.
  if (rc == CRABS_SUCCESS) {
    rc = attribute_machine_envelope_import_gate(am, envelope);
    if (rc != CRABS_SUCCESS) {
      crypto_abe_user_key_destroy(sk);
      sk = NULL;
    }
  }
  // The recovered plaintext key bytes never linger past this frame — whether
  // the import succeeded, failed a gate, or never started.
  OPENSSL_cleanse(plain, sizeof(plain));
  crypto_key_envelope_destroy(envelope);   // cleanses the embedded ECIES copy
  if (rc != CRABS_SUCCESS) return (int32_t)rc;
  *out_key = sk;
  return (int32_t)CRABS_SUCCESS;
}

// ============================================================
// Key envelope v4 `_ex` seams (phase-3a bindings parity, Task 2)
// ============================================================
// Scheme-parameterized transport primitives over the C v4 envelope API
// (src/Crypto/crypto.h). Unlike crabs_wasm_mint_key_envelope (the refresh
// materialization FLOW: registered ACTIVE users, the machine's own node key,
// the frozen v3 wire), these take the ISSUER'S signing key, the RECIPIENT'S
// P-384 / ML-KEM public material and the config SELECTION explicitly — the
// JS wrapper (bindings-core.js KeyEnvelope class) owns the scheme-name
// mapping, C stays name-free.
//
// The crypto_config_t arrives as the 15-byte packed image
// (the crabs_wasm_get_crypto_config layout comment above); a NULL packed
// pointer routes to the machine's LIVE config — the binding contract "the
// JS surface passes a crypto config option or defaults to the machine's
// current config". Verify/decrypt carry no machine at all (the C seams take
// no master key), so their packed config is REQUIRED.
//
// create/deserialize failures surface only through the C seam's NULL return
// (those entry points have no error code), so the *out_rc channel reports
// the REFUSAL codes: invalid_param for a refusal the JS layer could have
// named (length gates, malformed wire, the legacy-alg write refusal), and
// cryptographic_error specifically when the machine has no live authority
// to mint from. decrypt surfaces its C seam code VERBATIM (unauthorized on
// tag mismatch, alg_disabled when the config mask refuses the format).

EMSCRIPTEN_KEEPALIVE
key_envelope_t* crabs_wasm_key_envelope_create_ex(
    attribute_machine_t* am,
    const uint8_t* packed_config, uint32_t packed_config_len,
    const uint8_t* signing_sk, uint32_t signing_sk_len,
    const uint8_t* classical_pub, uint32_t classical_pub_len,
    const uint8_t* kem_pub, uint32_t kem_pub_len,
    const uint8_t* recipient_key_id, uint32_t recipient_key_id_len,
    const char* user_id,
    const char* attribute_string,
    uint64_t state_version,
    uint64_t issued_at,
    uint64_t expires_at,
    int32_t* out_rc) {
  if (out_rc == NULL) return NULL;
  *out_rc = (int32_t)CRABS_ERR_INVALID_PARAM;
  if (!am || !signing_sk || !classical_pub || !recipient_key_id ||
      !user_id || !attribute_string) {
    return NULL;
  }
  if (!am->base_state.abe_mk) {
    // No live authority: the ABE key inside the envelope cannot be minted.
    *out_rc = (int32_t)CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    return NULL;
  }
  crypto_config_t config_storage;
  const crypto_config_t* config = NULL;
  if (packed_config != NULL) {
    if (packed_config_len != CRABS_CRYPTO_CONFIG_PACKED_SIZE ||
        crypto_config_unpack(packed_config, packed_config_len,
                              &config_storage) != CRABS_SUCCESS) {
      return NULL;   // *out_rc stays invalid_param
    }
    config = &config_storage;
  } else {
    config = state_get_crypto_config(&am->base_state);
    if (!config) {
      *out_rc = (int32_t)CRABS_ERR_INTERNAL;
      return NULL;
    }
  }
  crypto_recipient_pub_t recipient;
  memset(&recipient, 0, sizeof(recipient));
  recipient.classical_pub = classical_pub;
  recipient.classical_pub_len = classical_pub_len;
  // A zero kem length means "no KEM key" — hybrid mode refuses downstream
  // in the C seam (no silent downgrade to classical confidentiality).
  recipient.kem_pub = (kem_pub_len > 0) ? kem_pub : NULL;
  if (recipient_key_id_len != CRABS_ENVELOPE_RECIPIENT_ID_SIZE) return NULL;

  key_envelope_t* envelope = crypto_key_envelope_create_ex(
      config, (const abe_master_key_t*)am->base_state.abe_mk,
      signing_sk, signing_sk_len, &recipient, recipient_key_id,
      user_id, attribute_string, state_version, issued_at, expires_at);
  *out_rc = (envelope != NULL) ? (int32_t)CRABS_SUCCESS
                               : (int32_t)CRABS_ERR_INVALID_PARAM;
  return envelope;
}

EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_key_envelope_verify_ex(
    const uint8_t* packed_config, uint32_t packed_config_len,
    const uint8_t* node_public_key, uint32_t node_public_key_len,
    uint8_t expected_scheme,
    key_envelope_t* envelope,
    uint64_t now_ms) {
  crypto_config_t config_storage;
  if (!packed_config ||
      packed_config_len != CRABS_CRYPTO_CONFIG_PACKED_SIZE ||
      crypto_config_unpack(packed_config, packed_config_len,
                            &config_storage) != CRABS_SUCCESS ||
      !node_public_key || !envelope) {
    return 0;   // a refusal IS the verify answer (the C seam returns bool)
  }
  return crypto_key_envelope_verify_ex(&config_storage, node_public_key,
                                       node_public_key_len,
                                       (signature_scheme_e)expected_scheme,
                                       envelope, now_ms) ? 1 : 0;
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_key_envelope_decrypt_sk_ex(
    const uint8_t* packed_config, uint32_t packed_config_len,
    key_envelope_t* envelope,
    const uint8_t* classical_sk, uint32_t classical_sk_len,
    const uint8_t* kem_sk, uint32_t kem_sk_len,
    int32_t* out_rc) {
  uint8_t plain[4096];   // the keygen-side serialize cap (crypto.c create_ex)
  size_t plain_len = 0;
  serialized_buffer_t* buffer = NULL;
  crypto_config_t config_storage;

  if (!out_rc) return NULL;
  *out_rc = (int32_t)CRABS_ERR_INVALID_PARAM;
  if (!packed_config ||
      packed_config_len != CRABS_CRYPTO_CONFIG_PACKED_SIZE ||
      crypto_config_unpack(packed_config, packed_config_len,
                            &config_storage) != CRABS_SUCCESS ||
      !envelope || !classical_sk) {
    return NULL;
  }
  crabs_error_e rc = crypto_key_envelope_decrypt_sk_ex(
      &config_storage, envelope, classical_sk, classical_sk_len,
      (kem_sk_len > 0) ? kem_sk : NULL, kem_sk_len,
      plain, sizeof(plain), &plain_len);
  if (rc != CRABS_SUCCESS) {
    // The C decrypt cleanses its own failure paths; the scratch is cleansed
    // here on every exit so no plaintext fragment outlives the frame.
    OPENSSL_cleanse(plain, sizeof(plain));
    // The C decrypt's refusal code VERBATIM: alg_disabled (the config mask
    // gate), unauthorized (AEAD tag mismatch / missing kem key for hybrid),
    // cryptographic_error (mode/length), invalid_param (this layer's gates).
    *out_rc = (int32_t)rc;
    return NULL;
  }
  buffer = serialized_buffer_create(plain_len);
  if (!buffer) {
    OPENSSL_cleanse(plain, sizeof(plain));
    *out_rc = (int32_t)CRABS_ERR_OOM;
    return NULL;
  }
  memcpy(buffer->data, plain, plain_len);
  OPENSSL_cleanse(plain, sizeof(plain));
  *out_rc = (int32_t)CRABS_SUCCESS;
  return buffer;
}

// ============================================================
// Scheme-generic signature dispatch seams (phase-3a bindings parity,
// Task 4) — thin forwards onto src/Crypto/crypto_dispatch.c
// ============================================================
// The binding layer must NOT re-implement dispatch: the scheme id byte
// (signature_scheme_e, src/Crypto/sig_scheme.h — 0x01 secp256k1 /
// 0x09 mldsa65 / 0x0E p384 for the built-ins) crosses as a u32 argument and
// every size/operation resolves over the sig_scheme registry, exactly as the
// native surface does. Failure surfacing is the C codes VERBATIM
// (invalid_param for an unknown scheme / wrong-length blobs / an empty
// message; a refused signature surfaces the scheme's own refusal code —
// cryptographic_error on the ECDSA vtables, unauthorized on the ML-DSA
// path per the op-signature convention) — JS maps BOTH wrong-signature
// codes to `false` on verify and rethrows everything else.

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_dispatch_keygen(
    uint32_t scheme,
    uint8_t* pk, uint32_t pk_cap, uint32_t* pk_len,
    uint8_t* sk, uint32_t sk_cap, uint32_t* sk_len) {
  return crypto_dispatch_keygen((signature_scheme_e)scheme,
                                pk, pk_cap, pk_len, sk, sk_cap, sk_len);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_dispatch_sign(
    uint32_t scheme,
    const uint8_t* sk, uint32_t sk_len,
    const uint8_t* message, uint32_t message_len,
    uint8_t* sig, uint32_t sig_cap, uint32_t* sig_len) {
  return crypto_dispatch_sign((signature_scheme_e)scheme,
                              sk, sk_len, message, message_len,
                              sig, sig_cap, sig_len);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_dispatch_verify(
    uint32_t scheme,
    const uint8_t* pk, uint32_t pk_len,
    const uint8_t* message, uint32_t message_len,
    const uint8_t* sig, uint32_t sig_len) {
  return crypto_dispatch_verify((signature_scheme_e)scheme,
                                pk, pk_len, message, message_len,
                                sig, sig_len);
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_dispatch_signature_size(uint32_t scheme) {
  return crypto_dispatch_signature_size((signature_scheme_e)scheme);
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_dispatch_public_key_size(uint32_t scheme) {
  return crypto_dispatch_public_key_size((signature_scheme_e)scheme);
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_dispatch_secret_key_size(uint32_t scheme) {
  return crypto_dispatch_secret_key_size((signature_scheme_e)scheme);
}

// Boolean (true = well-formed public key for the scheme) as an int32 for a
// stable wasm ABI. Unknown scheme → 0; wrong length → 0 (validate is a
// QUESTION, not an error, at every layer).
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_dispatch_validate_public_key(
    uint32_t scheme, const uint8_t* pk, uint32_t pk_len) {
  return crypto_dispatch_validate_public_key((signature_scheme_e)scheme,
                                             pk, pk_len) ? 1 : 0;
}

// ============================================================
// Dual-split content container seams (phase-3a bindings parity, Task 3)
// ============================================================
// The at-rest/transit envelope over src/Crypto/content_container.c (see that
// header for the frozen wire layout and the WHY of the HKDF-split CEK — the
// payload key survives EITHER a pairing break OR an ML-KEM break, never
// either half alone). Config handling mirrors the envelope `_ex` seams
// directly above: seal is machine-scoped and takes the OPTIONAL packed
// 15-byte config → the machine's live config default (the create_ex
// pattern); open carries NO machine, so its packed config is REQUIRED and
// its reader key arrives as an abe_user_key_t handle (an AbeKey wrapper's
// pointer — the SAME handle Node.abeDecrypt takes). Both seams surface the
// C code VERBATIM: alg_disabled for a refused config/mask, unauthorized for
// the no-oracle refusals (a missing seal sk refuses BEFORE the container is
// parsed, a non-qualifying key is indistinguishable from tampering),
// invalid_param for the shape/truncation gates.

// Seal scratch sizing (named so the node seam documents the same numbers):
// the first attempt stages plaintext + policy + INITIAL_HEADROOM, and a
// capacity refusal multiplies the scratch by GROW_FACTOR for up to MAX_GROWS
// attempts — growth is 1× → 4× → 16× of the first-attempt cap (an earlier
// comment miscounted it as 32x). The loop cannot mask a real shape refusal:
// the wrappers pre-gate every non-capacity invalid_param crypto_content_seal
// can produce.
#define CONTENT_SEAL_INITIAL_HEADROOM 8192
#define CONTENT_SEAL_GROW_FACTOR 4
#define CONTENT_SEAL_MAX_GROWS 3

// Seal `plaintext` into a dual-split container under the ABE policy +
// the reader's ML-KEM-768 `seal_pub`. The machine's own authority wraps the
// WHO half (the same abe_mk encrypt/abeKeygen mint from — whoever controls
// the machine can seal to whatever policy it names, the same trust
// position). The container length is NOT knowable before sealing (the
// CP-ABE part's framing is policy-dependent), so the seam stages a
// generous scratch and re-seals on the capacity refusal: the JS wrapper
// pre-gates the empty/overlong policy and the >INT_MAX plaintext shapes,
// so a capacity-rejection is the only invalid_param crypto_content_seal can
// produce past that gate. Ownership of the malloc'd container transfers to
// the JS wrapper on success (the wrapper copies it into JS, wipes the wasm
// -heap copy and frees it); every failed attempt's scratch is freed, and
// the C seal cleanses its own partial-write paths.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_content_seal(attribute_machine_t* am,
                                const uint8_t* packed_config,
                                uint32_t packed_config_len,
                                const char* policy,
                                const uint8_t* seal_pub,
                                uint32_t seal_pub_len,
                                const uint8_t* plaintext,
                                uint32_t plaintext_len,
                                uint8_t** out, uint32_t* out_len) {
  if (!out || !out_len) return (int32_t)CRABS_ERR_INVALID_PARAM;
  *out = NULL;
  *out_len = 0;
  if (!am || !policy || !seal_pub ||
      seal_pub_len != (uint32_t)CRABS_MLKEM768_PK_SIZE ||
      (!plaintext && plaintext_len != 0)) {
    return (int32_t)CRABS_ERR_INVALID_PARAM;
  }
  if (!am->base_state.abe_mk) {
    // No live authority: the ABE half cannot be sealed.
    return (int32_t)CRABS_ERR_CRYPTOGRAPHIC_ERROR;
  }
  crypto_config_t config_storage;
  const crypto_config_t* config = NULL;
  if (packed_config != NULL) {
    if (packed_config_len != CRABS_CRYPTO_CONFIG_PACKED_SIZE ||
        crypto_config_unpack(packed_config, packed_config_len,
                              &config_storage) != CRABS_SUCCESS) {
      return (int32_t)CRABS_ERR_INVALID_PARAM;
    }
    config = &config_storage;
  } else {
    config = state_get_crypto_config(&am->base_state);
    if (!config) return (int32_t)CRABS_ERR_INTERNAL;
  }
  size_t scratch_cap = (size_t)plaintext_len + strlen(policy) +
                       CONTENT_SEAL_INITIAL_HEADROOM;
  for (int grow_attempt = 0; grow_attempt < CONTENT_SEAL_MAX_GROWS;
       grow_attempt++) {
    uint8_t* scratch = (uint8_t*)malloc(scratch_cap);
    if (!scratch) return (int32_t)CRABS_ERR_OOM;
    size_t written = scratch_cap;
    crabs_error_e rc = crypto_content_seal(
        config, (const abe_master_key_t*)am->base_state.abe_mk, policy,
        seal_pub, plaintext, (size_t)plaintext_len, scratch, &written);
    if (rc == CRABS_SUCCESS) {
      *out = scratch;
      *out_len = (uint32_t)written;
      return (int32_t)CRABS_SUCCESS;
    }
    free(scratch);
    if (rc != CRABS_ERR_INVALID_PARAM) return (int32_t)rc;   // verbatim refusal
    scratch_cap *= CONTENT_SEAL_GROW_FACTOR;
  }
  // Still capacity-bound after the full ladder (attempt caps at
  // 1× → 4× → 16× of the first cap): the container genuinely exceeds every
  // staged scratch — invalid_param verbatim.
  return (int32_t)CRABS_ERR_INVALID_PARAM;
}

// Open a dual-split container with the reader's CP-ABE key (the WHO half)
// and the ML-KEM-768 seal secret (the PQ half). The config is the REQUIRED
// packed image (open carries no machine — the verify/decrypt pattern), and
// its content ACCEPT mask gates BEFORE the container is touched
// (alg_disabled). A MISSING seal secret is the no-oracle refusal: the C
// seam refuses unauthorized before the container is parsed, so a caller
// holding the reader key alone learns nothing beyond "not authorized".
// On success *out carries the malloc'd plaintext (the payload decrypted
// into it only after its GCM tag verified) — the caller copies, wipes and
// frees it. Every refusal is the C code VERBATIM: unauthorized for a
// non-qualifying key / tamper / missing half (indistinguishable by
// design), invalid_param for a malformed or truncated container, and
// alg_disabled for a mask that refuses the dual-split format.
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_content_open(const uint8_t* packed_config,
                                uint32_t packed_config_len,
                                abe_user_key_t* reader_key,
                                const uint8_t* seal_sk, uint32_t seal_sk_len,
                                const uint8_t* container,
                                uint32_t container_len,
                                uint8_t** out, uint32_t* out_len) {
  if (!out || !out_len) return (int32_t)CRABS_ERR_INVALID_PARAM;
  *out = NULL;
  *out_len = 0;
  crypto_config_t config_storage;
  if (!packed_config ||
      packed_config_len != CRABS_CRYPTO_CONFIG_PACKED_SIZE ||
      crypto_config_unpack(packed_config, packed_config_len,
                            &config_storage) != CRABS_SUCCESS ||
      !reader_key || !container || container_len == 0) {
    return (int32_t)CRABS_ERR_INVALID_PARAM;
  }
  // A wrong-length staged secret degrades to MISSING (NULL) — the same
  // no-oracle unauthorized a withheld half produces; the JS wrapper pins
  // the exact 2400-byte shape, this floor keeps the C API contract.
  const uint8_t* seal_sk_bytes =
      (seal_sk != NULL && seal_sk_len == (uint32_t)CRABS_MLKEM768_SK_SIZE)
          ? seal_sk : NULL;
  // The payload plaintext is sealed INSIDE the container (iv + ct + tag),
  // so container_len is always a sufficient output cap.
  uint8_t* plain = (uint8_t*)malloc(container_len);
  if (!plain) return (int32_t)CRABS_ERR_OOM;
  size_t plain_len = 0;
  crabs_error_e rc = crypto_content_open(
      &config_storage, reader_key, seal_sk_bytes, container,
      (size_t)container_len, plain, container_len, &plain_len);
  if (rc != CRABS_SUCCESS) {
    // Refused opens release no bytes: the scratch is wiped, not merely
    // freed (the GCM paths keep their own failure hygiene).
    OPENSSL_cleanse(plain, container_len);
    free(plain);
    return (int32_t)rc;   // verbatim refusal
  }
  *out = plain;
  *out_len = (uint32_t)plain_len;
  return (int32_t)CRABS_SUCCESS;
}

// Master-key durability (§11.5 — the C battery's backup/recovery round trip,
// TestDurability.MasterKeySerializeRoundTripPreservesAuthority): the 'MK'
// wire form of the machine's OWN authority. THIS IS THE CROWN JEWEL —
// whoever holds this wire mints keys for ANY policy and decrypts EVERYTHING
// the authority ever sealed. The machine-bound wrappers keep it behind an
// explicit, documented step, and a machine whose authority is merely BORROWED
// (a SHARED_ROOT lineage child) refuses protocol_violation: only the machine
// that owns the authority may export it — the child USES the pointer, it is
// not entrusted with the machine's MSK bytes at rest.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_master_key_serialize(attribute_machine_t* am,
                                                     int32_t* out_rc) {
  const abe_master_key_t* master_key;
  size_t needed = 0;
  serialized_buffer_t* buffer = NULL;
  size_t written = 0;
  crabs_error_e rc = CRABS_ERR_INVALID_PARAM;   // covers !am / !out_rc fallback

  if (!am || !out_rc) goto stage_fail;
  *out_rc = (int32_t)CRABS_ERR_INTERNAL;
  if (!am->base_state.abe_mk) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto stage_fail;
  }
  if (am->base_state.abe_mk_borrowed) {
    rc = CRABS_ERR_PROTOCOL_VIOLATION;   // a borrower never exports 'MK' wire
    goto stage_fail;
  }
  master_key = (const abe_master_key_t*)am->base_state.abe_mk;
  needed = crypto_master_key_serialize(master_key, NULL, 0);
  if (needed == 0) {
    rc = CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    goto stage_fail;
  }
  buffer = serialized_buffer_create(needed);
  if (!buffer) {
    rc = CRABS_ERR_OOM;
    goto stage_fail;
  }
  written = crypto_master_key_serialize(master_key, buffer->data, buffer->len);
  if (written != needed) {
    _key_wire_buffer_destroy_cleansed(buffer);
    *out_rc = (int32_t)CRABS_ERR_CRYPTOGRAPHIC_ERROR;
    return NULL;
  }
  *out_rc = (int32_t)CRABS_SUCCESS;
  return buffer;

stage_fail:
  *out_rc = (int32_t)rc;
  return NULL;
}

// Plant a serialized authority into THIS machine (the recovery path the C
// restore already runs for a sealed snapshot's MSK section,
// serialization.c:2862-2866): the deserialized full authority REPLACES the
// machine's current one (the current authority is destroyed — never a
// borrowed one). A machine whose authority is merely borrowed refuses
// without mutating anything; malformed wire refuses (garbage, bad magic,
// overrun-length blobs all fail closed per the C battery).
EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_master_key_restore(attribute_machine_t* am,
                                      const uint8_t* wire,
                                      uint32_t wire_len) {
  abe_master_key_t* restored = NULL;

  if (!am || !wire || wire_len == 0) return (int32_t)CRABS_ERR_INVALID_PARAM;
  if (am->base_state.abe_mk != NULL && am->base_state.abe_mk_borrowed) {
    return (int32_t)CRABS_ERR_PROTOCOL_VIOLATION;   // authority is not ours to replace
  }
  restored = crypto_master_key_deserialize(wire, (size_t)wire_len);
  if (!restored) return (int32_t)CRABS_ERR_INVALID_PARAM;
  if (am->base_state.abe_mk != NULL) {
    // The replaced authority's serialized MPK + MSK bytestrings are cleansed
    // + released BEFORE the pointer swap (P4 review): they are exactly the
    // bytes the wire form carries — the recoverable copies — but zeroing
    // them costs the machine nothing, because the replaced authority is
    // abandoned anyway. THE CONTEXT IS LEFT ALONE: in the wasm build
    // oabe_context_cp_free of an in-use ABE context poisons later OpenABE
    // calls (a memory trap — the same teardown hazard
    // crabs_wasm_node_destroy documents above, where full C teardown is
    // avoided for exactly this reason), so the old authority's context —
    // and the struct holding its leaked pointer — still leaks by wasm
    // policy (module-lifetime allocations); the native binding runs the
    // real destroy + cleanse in its own counterpart. What no longer leaks
    // is the recoverable wire material: cleanse_wire_copies zeroes the
    // serialized MPK/MSK heap copies, so the only recoverable authority
    // image is the wire the RESTORE step itself planted (the machine's new
    // live authority). Keygen on the restored authority is pinned usable
    // (key-transport.js's durability round trip).
    crypto_abe_master_key_cleanse_wire_copies(
        (abe_master_key_t*)am->base_state.abe_mk);
  }
  am->base_state.abe_mk = restored;
  return (int32_t)CRABS_SUCCESS;
}

// ============================================================
// State serialization (for future catch-up; not required for v1)
// ============================================================

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_serialize_state(attribute_machine_t* am) {
  return am ? crabs_serialize_state(&am->base_state) : NULL;
}

// ============================================================
// State restore + merge (snapshot round trips from JS)
//
// The three serialize exports map 1:1 onto the C families
// (serialization.h:55-90): plain (checksummed), node-key-signed (ECDSA
// trailer), sealed (AES-256-GCM-wrapped master key — requires the
// machine's live authority), and their compositions. Sealed/signed
// serialization fails by returning NULL (the JS wrapper raises) when the
// machine has no live master key or no node key to sign with.
// ============================================================

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_serialize_state_sealed(
    attribute_machine_t* am, const uint8_t* seal_key) {
  if (am == NULL || seal_key == NULL) return NULL;
  return crabs_serialize_state_sealed(&am->base_state, seal_key);
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_serialize_state_signed(
    attribute_machine_t* am) {
  return am ? crabs_serialize_state_signed(&am->base_state) : NULL;
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_serialize_state_sealed_signed(
    attribute_machine_t* am, const uint8_t* seal_key) {
  if (am == NULL || seal_key == NULL) return NULL;
  return crabs_serialize_state_sealed_signed(&am->base_state, seal_key);
}

// The raft module registry (defined beside crabs_wasm_raft_create) tracks
// which MACHINE an attached module currently drives so
// crabs_wasm_raft_destroy can detach the correct state; a restore migrates
// the module onto the restored machine, so the registry entry must move too.
static void _raft_module_registry_repoint(crabs_raft_module_t* module,
                                          attribute_machine_t* machine);

// A restored-over machine stays allocated (wasm machines leak by policy) with
// its JS reference dropped — its recoverable secrets must not linger in
// linear memory for the process lifetime. Mirrors crabs_wasm_node_destroy's
// cleanse, with one guard: resident SHARED_ROOT children borrow this
// machine's authority POINTER — if any live resident child exists, the
// authority is left alone (its serialized MSK/MPK wire copies stay usable for
// the children's encrypt path, matching the REPLACE-and-forget contract);
// only a childless abandoned machine gets the wire-copy cleanse. The node
// private key copy is always cleansed (children borrow the authority and the
// attribute registry, never the node's signing key), and the machine is
// detached from the module-shared time-source attached-set so the leaked body
// stops claiming liveness.
static void _wasm_cleanse_abandoned_machine(attribute_machine_t* machine) {
  if (machine == NULL) return;
  state_set_time_source(&machine->base_state, NULL);
  _time_source_unregister_machine(machine);
  // Snapshot v20: the node identity's private half cleanses before its heap
  // release (state_node_identity_cleanse), and the identity is marked invalid
  // so the abandoned machine can never re-read it.
  state_node_identity_cleanse(&machine->base_state.node_identity);
  machine->base_state.node_key_valid = false;
  if (machine->base_state.abe_mk != NULL && !machine->base_state.abe_mk_borrowed &&
      machine->base_state.resident_child_count == 0) {
    crypto_abe_master_key_cleanse_wire_copies(
        (abe_master_key_t*)machine->base_state.abe_mk);
  }
}

// State snapshot restore: verify the node-key signature FIRST when
// verify_signed is set (the ECDSA trailer covers the WHOLE sealed or plain
// body — an attacker cannot mount a parse on unverified bytes), then parse
// the BODY with the same keys-reported core the CLI load path uses. The
// seal key (32 staged bytes) or NULL restores a sealed MSK section; the
// report out-params surface whether authority actually came back (the
// wrong-key path still loads a substrate-only machine, never NULL).
//
// The PREVIOUS machine's memory stays allocated — wasm machines are never
// destroyed (crabs_wasm_node_destroy's leak policy) — and the caller drops
// its JS reference, so restore DETACHES it (time-source attached-set) and
// CLEANSES its recoverable secrets in place (see
// _wasm_cleanse_abandoned_machine): the abandoned machine's node key copy
// and, when its authority is not lent to a live resident SHARED_ROOT child,
// the authority's serialized MSK/MPK wire copies.
// Continuity rewiring happens here so the wrapper keeps
// its identity across the restore: node key from the previous machine (the
// wire format serializes no secrets), change hook, the module-shared
// attached time source, a live raft module (the new state's parsed v16
// module snapshot imports into it in the attach call; the module registry
// pairing is re-pointed to the restored machine so a later
// crabs_wasm_raft_destroy detaches the CORRECT state), the previous
// machine's ordering config (state-side config is wrapper-created and never
// serialized), and the previous machine's HLC clock (the restored state's
// hlc_state is zeroed — the restored machine's clock CONTINUES the previous
// machine's HLC so the inbound-op skew validation stays engaged).
EMSCRIPTEN_KEEPALIVE
attribute_machine_t* crabs_wasm_deserialize_state(
    const attribute_machine_t* previous,
    const uint8_t* data, uint32_t len,
    const uint8_t* seal_key, int32_t verify_signed,
    bool* out_authority_restored, bool* out_msk_section_present) {
  if (data == NULL || len < CRABS_HASH_SIZE + CRABS_SIG_SIZE + 16) {
    return NULL;
  }

  size_t body_len = len;
  if (verify_signed != 0) {
    // R7-03: the signature is checked by the node public key BEFORE any
    // parse. Snapshot v20: the trailer is scheme-tagged (scheme(1) +
    // len(4le) + sig) while v19 and earlier blobs keep the fixed 64-byte
    // ECDSA slot — crabs_state_signed_trailer_view resolves the shape from
    // the payload's serial version byte, so a legacy blob verifies exactly
    // as before and a v20 blob verifies under the restoring machine's own
    // identity scheme.
    if (previous == NULL) return NULL;
    crabs_state_signature_view_t wasm_trailer_view;
    uint32_t previous_public_key_len = 0;
    const uint8_t* previous_public_key = NULL;
    if (!previous->base_state.node_key_valid) {
      return NULL;
    }
    previous_public_key =
        state_node_public_key(&previous->base_state, &previous_public_key_len);
    if (previous_public_key == NULL ||
        !crabs_state_signed_trailer_view(data, len, &wasm_trailer_view) ||
        wasm_trailer_view.sig_scheme !=
            state_node_sig_scheme(&previous->base_state) ||
        crypto_dispatch_verify(
            (signature_scheme_e)wasm_trailer_view.sig_scheme,
            previous_public_key, previous_public_key_len,
            data, wasm_trailer_view.payload_len,
            wasm_trailer_view.sig, wasm_trailer_view.sig_len)
            != CRABS_SUCCESS) {
      return NULL;
    }
    body_len = wasm_trailer_view.payload_len;
  }

  bool authority_restored = false;
  bool msk_section_present = false;
  state_t* loaded = crabs_deserialize_state_keys_reported(
      data, body_len, seal_key, &authority_restored, &msk_section_present);
  if (loaded == NULL) return NULL;
  if (out_authority_restored != NULL) *out_authority_restored = authority_restored;
  if (out_msk_section_present != NULL) *out_msk_section_present = msk_section_present;

  // Adoption mirrors the CLI's load (cli.c): a deserialized blob that
  // carried a user registry arrives as an attribute-machine SHELL (its
  // attr_machine points back at its own allocation) — adopt wholesale; a
  // bare state is wrapped in a fresh machine that takes over the state's
  // owned members. In both outcomes the base state keeps ownership of
  // whatever came off the wire and `previous` keeps everything it owns.
  attribute_machine_t* restored_machine;
  if (loaded->attr_machine != NULL &&
      loaded->attr_machine == (attribute_machine_t*)loaded) {
    restored_machine = (attribute_machine_t*)loaded;
    restored_machine->base_state.attr_machine = restored_machine;
  } else {
    restored_machine = (attribute_machine_t*)get_clear_memory(
        sizeof(attribute_machine_t));
    if (restored_machine == NULL) {
      state_destroy(loaded);
      return NULL;
    }
    restored_machine->base_state = *loaded;
    restored_machine->base_state.attr_machine = restored_machine;
    restored_machine->users = NULL;
    restored_machine->user_count = 0;
    restored_machine->current_time_ms = 0;
    free(loaded);
  }

  if (previous != NULL) {
    // The restored state carries no node key (secrets never serialize);
    // re-apply the wrapper's identity so signing keeps working. Snapshot v20:
    // the identity is scheme-tagged, so the copy carries the scheme and exact
    // key lengths through state_set_node_key_ex (deep copies of the borrowed
    // previous-machine buffers).
    if (previous->base_state.node_key_valid) {
      // Read both halves through the accessors — reaching into node_identity
      // directly is forbidden (data_model.h). The two pointers borrow from
      // the same identity; the NULL gate keeps a degenerate identity from
      // reaching the setter.
      uint32_t previous_private_key_len = 0;
      uint32_t previous_public_key_len = 0;
      const uint8_t* previous_private_key =
          state_node_private_key(&previous->base_state,
                                 &previous_private_key_len);
      const uint8_t* previous_public_key =
          state_node_public_key(&previous->base_state,
                                &previous_public_key_len);
      if (previous_private_key != NULL && previous_public_key != NULL) {
        crabs_error_e identity_err =
            state_set_node_key_ex(&restored_machine->base_state,
                                  (signature_scheme_e)state_node_sig_scheme(
                                      &previous->base_state),
                                  previous_private_key, previous_private_key_len,
                                  previous_public_key, previous_public_key_len);
        if (identity_err != CRABS_SUCCESS) {
          // Refused install (registry-size/validate/OOM): skip it — the
          // restore degrades all-or-nothing: state_set_node_key_ex mutates
          // only after validation, so a refusal can never leave a HALF-
          // restored identity. The restored machine is left KEYLESS and
          // fail-closed (every identity-gated signing surface refuses)
          // until the host re-injects via setNodeKey; hosts discover the
          // gap through nodeKeyValid() (false, crabs_wasm_node_identity_
          // valid) / nodeScheme() / nodePublicKey().
        }
      }
    }
    // The wrapper-owned raft module migrates to the restored machine; the
    // attach call imports the restored state's runtime-only module snapshot
    // (its durable raft history) into the module object first. The registry
    // entry re-points to the restored machine so crabs_wasm_raft_destroy
    // detaches THIS state, not the stale previous one.
    if (previous->base_state.raft_module != NULL) {
      if (state_attach_raft_module(&restored_machine->base_state,
                                   previous->base_state.raft_module) ==
          CRABS_SUCCESS) {
        state_attach_raft_module((state_t*)&previous->base_state, NULL);
        _raft_module_registry_repoint(previous->base_state.raft_module,
                                      restored_machine);
      }
    }
    // Ordering config: wrapper-created and state-set, never serialized —
    // the restored state carries none. Clone the previous config (a POD
    // struct with no pointers) into fresh heap for the restored machine so
    // lock-expiry and other ordering checks keep their configuration.
    if (previous->base_state.ordering_config != NULL) {
      crabs_ordering_config_t* restored_config =
          (crabs_ordering_config_t*)malloc(sizeof(crabs_ordering_config_t));
      if (restored_config != NULL) {
        memcpy(restored_config, previous->base_state.ordering_config,
               sizeof(crabs_ordering_config_t));
        state_set_ordering_config(&restored_machine->base_state, restored_config);
      }
    }
    // HLC continuity: the restored state's hlc_state is zeroed (the wire
    // serializes no clock). The restored machine's clock CONTINUES the
    // previous machine's HLC — last-issued timestamp, logical counter and
    // stats ride over — so the inbound-op skew validation stays at the
    // previous machine's watermark instead of restarting from zero.
    restored_machine->base_state.hlc_state = previous->base_state.hlc_state;
    restored_machine->base_state.hlc_state_initialized =
        previous->base_state.hlc_state_initialized;
    // Re-attach the module-shared time source when the previous machine had
    // it attached (the restore must not silently drop authenticated time).
    // The struct copy above carried the pointer; set is idempotent.
    if (previous->base_state.hlc_state.time_source_ops != NULL) {
      state_set_time_source(&restored_machine->base_state,
                            previous->base_state.hlc_state.time_source_ops);
      _time_source_register_machine(restored_machine);
    }
    // Every migration read from `previous` happened above; from here the
    // abandoned machine no longer owns anything the restore needs.
    _wasm_cleanse_abandoned_machine((attribute_machine_t*)previous);
  }
  state_set_change_hook(&restored_machine->base_state, _node_change_hook,
                        restored_machine);
  return restored_machine;
}

// Foreign-snapshot merge into THIS machine: crdt_merge_state's item rules
// (counters max-per-node/sum-across-nodes, register LWW, OR/2P-set union,
// one-shot take-any, sovereign chain judgment, ordered-set merge — recipe
// 8's layer, in place via crabs_ot_ordered_set_merge). The source state is
// deserialized fresh on every call and destroyed before returning — merge
// leaves no C-side residue.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_merge_state(attribute_machine_t* am,
                                     const uint8_t* data, uint32_t len) {
  if (am == NULL || data == NULL || len < CRABS_HASH_SIZE + CRABS_SIG_SIZE) {
    return CRABS_ERR_INVALID_PARAM;
  }
  state_t* source_state = crabs_deserialize_state(data, len);
  if (source_state == NULL) return CRABS_ERR_SERIALIZATION_ERROR;
  crabs_error_e rc = crdt_merge_state(&am->base_state, source_state);
  state_destroy(source_state);
  return rc;
}

// ============================================================
// User-defined operation handler registry
// ============================================================

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_register_handler(attribute_machine_t* am,
                                           const char* op_type,
                                           op_handler_fn handler) {
  if (am == NULL || op_type == NULL || handler == NULL) return CRABS_ERR_INVALID_PARAM;
  return state_machine_register_handler(&am->base_state, op_type, handler);
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_unregister_handler(attribute_machine_t* am, const char* op_type) {
  if (am == NULL || op_type == NULL) return;
  state_machine_unregister_handler(&am->base_state, op_type);
}

// ============================================================
// Handler context helpers
//
// User-defined handlers receive (state_t*, operation_t*). The state helpers
// below let a JS handler obtain the attribute_machine_t* needed by the
// name-based mutation helpers and read the operation fields.
// ============================================================

EMSCRIPTEN_KEEPALIVE
attribute_machine_t* crabs_wasm_handler_get_am(state_t* state) {
  return state ? state->attr_machine : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_handler_op_get_payload_str(operation_t* op) {
  if (op == NULL || op->payload == NULL || op->payload_size == 0) return NULL;
  // Ensure null termination for JSON/string payloads. The operation payload
  // is a byte buffer; if it is not null-terminated we cannot safely expose it
  // as a C string. Demo payloads are null-terminated JSON strings.
  if (op->payload[op->payload_size - 1] != '\0') return NULL;
  return (const char*)op->payload;
}

// ============================================================
// Handler-state read APIs (consumption findings 3-4)
//
// Bounded, paged enumerators for OR-sets / one-shot sets from handler
// context, plus byte-register access. The C helpers hand results back
// through the existing serialized_buffer_t idiom so the JS side can reuse
// _crabs_wasm_buffer_data/_crabs_wasm_buffer_len/_crabs_wasm_buffer_destroy
// verbatim.
//
// String-list wire protocol (used by _set_elements and _set_tags):
//   u16le  count
//   then `count` entries of: u16le byte_length + raw bytes (no NUL).
// Both u16 fields bound the payload: lists longer than 65535 entries and
// strings longer than 65535 bytes are REJECTED by the encoder
// (_handler_encode_string_list returns NULL and the caller surfaces an
// error) rather than silently truncated or mis-decoded JS-side. Strings
// arriving over the wire are already u16-bounded by _write_string16.
//
// Visibility: an OR-set (element, tag) pair is LIVE iff it is not present
// in the set's tombstone list. Enumeration is at the ELEMENT level — i.e.
// DISTINCT visible elements, sorted ascending by byte-wise strcmp for
// cross-replica pagination stability (OR-set insertion order is per-replica
// and is NOT stable under merge). `getSetSize` is the total of that
// distinct-visible-element list, for pagination math.
// ============================================================

#define CRABS_WASM_HANDLER_SET_PAGE_CAP 256u

// One-shot sets already store unique elements; OR-sets may carry the same
// element under several tags (post-Task-1 pair semantics), so the
// distinct-element pass dedupes by element string after tombstone filtering.
static uint32_t _handler_set_live_distinct(const data_item_t* item,
                                           const char*** out_elements) {
  *out_elements = NULL;
  if (item == NULL) return 0;

  uint32_t capacity = 0;
  if (item->crdt_type == CRDT_OR_SET) {
    capacity = ((or_set_t*)item->value)->element_count;
  } else if (item->crdt_type == CRDT_ONE_SHOT_SET) {
    capacity = ((one_shot_set_t*)item->value)->element_count;
  } else {
    return 0;
  }
  if (capacity == 0) return 0;

  const char** elements = (const char**)malloc(capacity * sizeof(const char*));
  if (elements == NULL) return 0;
  uint32_t count = 0;

  if (item->crdt_type == CRDT_OR_SET) {
    const or_set_t* set = (const or_set_t*)item->value;
    for (uint32_t entry_index = 0; entry_index < set->element_count; entry_index++) {
      const char* element = set->elements[entry_index].element;
      const char* tag = set->elements[entry_index].tag;
      // Pair-tombstoned entries are invisible.
      bool tombstoned = false;
      for (uint32_t tombstone_index = 0; tombstone_index < set->tombstone_count;
           tombstone_index++) {
        if (strcmp(set->tombstones[tombstone_index].element, element) == 0 &&
            strcmp(set->tombstones[tombstone_index].tag, tag) == 0) {
          tombstoned = true;
          break;
        }
      }
      if (tombstoned) continue;
      bool seen = false;
      for (uint32_t seen_index = 0; seen_index < count; seen_index++) {
        if (strcmp(elements[seen_index], element) == 0) { seen = true; break; }
      }
      if (!seen) elements[count++] = element;
    }
  } else { // CRDT_ONE_SHOT_SET
    const one_shot_set_t* set = (const one_shot_set_t*)item->value;
    for (uint32_t entry_index = 0; entry_index < set->element_count; entry_index++) {
      bool seen = false;
      for (uint32_t seen_index = 0; seen_index < count; seen_index++) {
        if (strcmp(elements[seen_index], set->elements[entry_index]) == 0) {
          seen = true;
          break;
        }
      }
      if (!seen) elements[count++] = set->elements[entry_index];
    }
  }

  if (count == 0) {
    free(elements);
    return 0;
  }
  *out_elements = elements;
  return count;
}

static int _handler_cstr_cmp(const void* a, const void* b) {
  return strcmp(*(const char* const*)a, *(const char* const*)b);
}

// Encode a string list using the u16-count prefix + u16-length-prefixed
// entries protocol documented above. Returns NULL on failure with *out_rc
// set: CRABS_ERR_SERIALIZATION_ERROR on u16 overflow (count > 65535, any
// string longer than 65535 bytes — overflowing the u16 fields would produce
// a list the JS decoder mis-parses, so oversize is a hard failure, not a
// truncation) or CRABS_ERR_OOM on allocation failure.
static serialized_buffer_t* _handler_encode_string_list(const char** strings,
                                                        uint32_t count,
                                                        uint32_t* out_rc) {
  if (count > 0xFFFF) {
    *out_rc = CRABS_ERR_SERIALIZATION_ERROR;
    return NULL;
  }
  size_t total = 2;
  for (uint32_t entry_index = 0; entry_index < count; entry_index++) {
    const size_t length = strlen(strings[entry_index]);
    if (length > 0xFFFF) {
      *out_rc = CRABS_ERR_SERIALIZATION_ERROR;
      return NULL;
    }
    total += 2 + length;
  }
  serialized_buffer_t* buffer = serialized_buffer_create(total);
  if (buffer == NULL) {
    *out_rc = CRABS_ERR_OOM;
    return NULL;
  }
  uint8_t* cursor = (uint8_t*)buffer->data;
  cursor[0] = (uint8_t)(count & 0xFF);
  cursor[1] = (uint8_t)((count >> 8) & 0xFF);
  cursor += 2;
  for (uint32_t entry_index = 0; entry_index < count; entry_index++) {
    const size_t length = strlen(strings[entry_index]);
    cursor[0] = (uint8_t)(length & 0xFF);
    cursor[1] = (uint8_t)((length >> 8) & 0xFF);
    cursor += 2;
    memcpy(cursor, strings[entry_index], length);
    cursor += length;
  }
  buffer->len = total;
  return buffer;
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_handler_set_size(attribute_machine_t* am, const char* name) {
  if (am == NULL || name == NULL) return 0;
  data_item_t* item = state_find_item(&am->base_state, name);
  if (item == NULL) return 0;
  const char** elements = NULL;
  const uint32_t count = _handler_set_live_distinct(item, &elements);
  if (elements != NULL) free(elements);
  return count;
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_handler_set_elements(attribute_machine_t* am,
                                                     const char* name,
                                                     uint32_t offset,
                                                     uint32_t limit,
                                                     uint32_t* out_rc) {
  if (out_rc == NULL) return NULL;
  *out_rc = CRABS_ERR_INTERNAL;
  if (am == NULL || name == NULL) {
    *out_rc = CRABS_ERR_INVALID_PARAM;
    return NULL;
  }
  if (limit == 0 || limit > CRABS_WASM_HANDLER_SET_PAGE_CAP) {
    *out_rc = CRABS_ERR_INVALID_PARAM;
    return NULL;
  }
  data_item_t* item = state_find_item(&am->base_state, name);
  if (item == NULL) {
    *out_rc = CRABS_ERR_RESOURCE_NOT_FOUND;
    return NULL;
  }
  if (item->crdt_type != CRDT_OR_SET && item->crdt_type != CRDT_ONE_SHOT_SET) {
    *out_rc = CRABS_ERR_TYPE_MISMATCH;
    return NULL;
  }

  const char** elements = NULL;
  const uint32_t total = _handler_set_live_distinct(item, &elements);
  if (total == 0) {
    // Empty (or unallocatable) set — encode an empty page.
    return _handler_encode_string_list(NULL, 0, out_rc);
  }
  qsort(elements, total, sizeof(const char*), _handler_cstr_cmp);

  const uint32_t start = offset < total ? offset : total;
  const uint32_t remaining = total - start;
  const uint32_t page_count = remaining < limit ? remaining : limit;

  serialized_buffer_t* buffer =
      _handler_encode_string_list(elements + start, page_count, out_rc);
  free(elements);
  if (buffer == NULL) return NULL;
  *out_rc = CRABS_SUCCESS;
  return buffer;
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_handler_set_tags(attribute_machine_t* am,
                                                 const char* name,
                                                 const char* element,
                                                 uint32_t* out_rc) {
  if (out_rc == NULL) return NULL;
  *out_rc = CRABS_ERR_INTERNAL;
  if (am == NULL || name == NULL || element == NULL) {
    *out_rc = CRABS_ERR_INVALID_PARAM;
    return NULL;
  }
  data_item_t* item = state_find_item(&am->base_state, name);
  if (item == NULL) {
    *out_rc = CRABS_ERR_RESOURCE_NOT_FOUND;
    return NULL;
  }
  if (item->crdt_type != CRDT_OR_SET) {
    // Tags are pair-semantics data: only OR-sets carry them. A one-shot set
    // has an element list but no tag axis, so the call is a type mismatch.
    *out_rc = CRABS_ERR_TYPE_MISMATCH;
    return NULL;
  }
  const or_set_t* set = (const or_set_t*)item->value;

  const char** tags = (const char**)malloc(
      (set->element_count ? set->element_count : 1) * sizeof(const char*));
  if (tags == NULL) {
    *out_rc = CRABS_ERR_OOM;
    return NULL;
  }
  uint32_t count = 0;
  for (uint32_t entry_index = 0; entry_index < set->element_count; entry_index++) {
    if (strcmp(set->elements[entry_index].element, element) != 0) continue;
    const char* tag = set->elements[entry_index].tag;
    bool tombstoned = false;
    for (uint32_t tombstone_index = 0; tombstone_index < set->tombstone_count;
         tombstone_index++) {
      if (strcmp(set->tombstones[tombstone_index].element, element) == 0 &&
          strcmp(set->tombstones[tombstone_index].tag, tag) == 0) {
        tombstoned = true;
        break;
      }
    }
    if (tombstoned) continue;
    tags[count++] = tag;
  }
  // Sort ascending so a JS consumer can compare tag lists across replicas
  // without depending on insertion order.
  if (count > 1) qsort(tags, count, sizeof(const char*), _handler_cstr_cmp);
  serialized_buffer_t* buffer = _handler_encode_string_list(tags, count, out_rc);
  free(tags);
  if (buffer == NULL) return NULL;
  *out_rc = CRABS_SUCCESS;
  return buffer;
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_handler_get_register_bytes(
    attribute_machine_t* am, const char* name, uint32_t* out_rc) {
  if (out_rc == NULL) return NULL;
  *out_rc = CRABS_ERR_INTERNAL;
  if (am == NULL || name == NULL) {
    *out_rc = CRABS_ERR_INVALID_PARAM;
    return NULL;
  }
  data_item_t* item = state_find_item(&am->base_state, name);
  if (item == NULL) {
    *out_rc = CRABS_ERR_RESOURCE_NOT_FOUND;
    return NULL;
  }
  if (item->crdt_type != CRDT_LWW_REG) {
    *out_rc = CRABS_ERR_TYPE_MISMATCH;
    return NULL;
  }
  const lww_register_t* reg = (const lww_register_t*)item->value;
  if (reg == NULL) {
    *out_rc = CRABS_ERR_INTERNAL;
    return NULL;
  }
  if (reg->value_size == 0) {
    serialized_buffer_t* empty = serialized_buffer_create(0);
    if (empty == NULL) {
      *out_rc = CRABS_ERR_OOM;
      return NULL;
    }
    *out_rc = CRABS_SUCCESS;
    return empty;
  }
  serialized_buffer_t* buffer = serialized_buffer_create(reg->value_size);
  if (buffer == NULL) {
    *out_rc = CRABS_ERR_OOM;
    return NULL;
  }
  memcpy(buffer->data, reg->value, reg->value_size);
  buffer->len = reg->value_size;
  *out_rc = CRABS_SUCCESS;
  return buffer;
}

// ============================================================
// Timed transactions (v1)
// ============================================================

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_schedule(attribute_machine_t* am, operation_t* inner_op,
                             uint64_t execute_at_ms) {
  if (!am || !inner_op) return 0;
  // Submission-time authorization: the op must already be signed by an
  // authorized signer (mirrors the __schedule__ op path). Read-only checks.
  if (state_machine_validate(&am->base_state, inner_op) != CRABS_SUCCESS) {
    return 0;
  }
  return scheduler_schedule(&am->base_state, execute_at_ms,
                            inner_op->signer_id, inner_op);
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_schedule_recurring(attribute_machine_t* am, operation_t* inner_op,
                                       uint64_t start_at_ms, uint64_t interval_ms,
                                       uint64_t repeat_count, uint64_t end_at_ms) {
  if (!am || !inner_op) return 0;
  // Submission-time authorization (mirrors crabs_wasm_schedule). Read-only.
  if (state_machine_validate(&am->base_state, inner_op) != CRABS_SUCCESS) {
    return 0;
  }
  return scheduler_schedule_recurring(&am->base_state, start_at_ms, interval_ms,
                                      repeat_count, end_at_ms,
                                      inner_op->signer_id, inner_op);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_cancel_schedule(attribute_machine_t* am, uint64_t schedule_id) {
  if (!am) return CRABS_ERR_INVALID_PARAM;
  return scheduler_cancel(&am->base_state, schedule_id);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_process_schedules(attribute_machine_t* am, uint64_t now_ms) {
  if (!am) return CRABS_ERR_INVALID_PARAM;
  return scheduler_process_due(&am->base_state, now_ms);
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_schedule_count(attribute_machine_t* am) {
  return am ? scheduler_count(&am->base_state) : 0;
}

EMSCRIPTEN_KEEPALIVE
const scheduled_operation_t* crabs_wasm_schedule_first(attribute_machine_t* am) {
  return am ? scheduler_first(&am->base_state) : NULL;
}

EMSCRIPTEN_KEEPALIVE
const scheduled_operation_t* crabs_wasm_schedule_next(const scheduled_operation_t* entry) {
  return entry ? entry->next : NULL;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_schedule_id(const scheduled_operation_t* entry) {
  return entry ? entry->schedule_id : 0;
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_set_schedule_occurrence_budget(attribute_machine_t* am,
                                               uint32_t max_occurrences) {
  if (!am) return;
  scheduler_set_max_occurrences_per_tick(&am->base_state, max_occurrences);
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_schedule_occurrence_budget(attribute_machine_t* am) {
  return am ? am->base_state.max_occurrences_per_tick : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_schedule_execute_at(const scheduled_operation_t* entry) {
  return entry ? entry->execute_at_ms : 0;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_schedule_submitter(const scheduled_operation_t* entry) {
  return entry ? entry->submitter : NULL;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_schedule_interval(const scheduled_operation_t* entry) {
  return entry ? entry->interval_ms : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_schedule_repeat_count(const scheduled_operation_t* entry) {
  return entry ? entry->repeat_count : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_schedule_end_at(const scheduled_operation_t* entry) {
  return entry ? entry->end_at_ms : 0;
}

// ============================================================
// Lineage (v1.7: machines mint machines)
// ============================================================
// Blueprint authoring, spawn, child-manifest accessors, and attestation
// issuance for the JS wrapper. Lineage is CORE data — none of the exports
// below are devtools-gated and both wasm build variants carry them.
//
// Pointer ownership across the JS boundary:
//   - machine_blueprint_t*       — owned by the JS Blueprint wrapper, which
//                                  releases it via ..._blueprint_destroy.
//   - attribute_machine_t*       — never owned by JS. Every spawned child
//                                  stays in the PARENT's resident-children
//                                  registry (lineage_spawn_machine registers
//                                  it); the returned pointer is borrowed for
//                                  immediate use and the registry is the
//                                  lifetime anchor — re-resolve through
//                                  crabs_wasm_lineage_query_resident_child
//                                  instead of stashing pointers.
//   - child manifest strings     — owned by the parent state; borrow within
//                                  the call that obtained the index.
//
// Int-valued enums (trust mode, data type, CRDT strategy) are ints on the
// wire to keep the JS side free of C enum tables; the same numeric values
// the header comments document (e.g. LINEAGE_DELEGATED_COPY = 0x02) apply.

EMSCRIPTEN_KEEPALIVE
machine_blueprint_t* crabs_wasm_lineage_blueprint_new(
    attribute_machine_t* am, const char* child_id, int trust_mode,
    const char* bootstrap_admin, uint64_t attestation_ttl_ms) {
  // `am` is accepted for call-site symmetry with the other lineage exports
  // (spawn / attest), which do take the parent machine; blueprint authoring
  // is a standalone object build and does not read the parent.
  (void)am;
  if (child_id == NULL || bootstrap_admin == NULL) return NULL;
  machine_blueprint_t* blueprint = machine_blueprint_create();
  if (blueprint == NULL) return NULL;
  strncpy(blueprint->child_id, child_id, CRABS_MAX_USER_ID - 1);
  blueprint->child_id[CRABS_MAX_USER_ID - 1] = '\0';
  blueprint->trust_mode = (lineage_trust_mode_e)trust_mode;
  strncpy(blueprint->bootstrap_admin, bootstrap_admin, CRABS_MAX_USER_ID - 1);
  blueprint->bootstrap_admin[CRABS_MAX_USER_ID - 1] = '\0';
  blueprint->attestation_ttl_ms = attestation_ttl_ms;
  return blueprint;
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_lineage_blueprint_destroy(machine_blueprint_t* blueprint) {
  if (blueprint) machine_blueprint_destroy(blueprint);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_lineage_blueprint_add_item(
    machine_blueprint_t* blueprint, const char* name, int data_type,
    int crdt_type) {
  if (!blueprint || !name) return CRABS_ERR_INVALID_PARAM;
  return blueprint_add_item(blueprint, name, (data_type_e)data_type,
                            (crdt_type_e)crdt_type);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_lineage_blueprint_add_policy(
    machine_blueprint_t* blueprint, const char* operation,
    const char* expression) {
  if (!blueprint || !operation || !expression) return CRABS_ERR_INVALID_PARAM;
  return blueprint_add_policy(blueprint, operation, expression);
}

// Write-domains v1 blueprint authoring (blueprint_add_item_with_domain,
// lineage.h:147): declare the item's write domain (and, for SOVEREIGN, its
// writer) at MINT time so the spawned child's item is born domain-declared
// (_spawn_apply_blueprint rides the declaration through
// data_item_create_with_options). `writer` may be NULL/empty for the
// domains that carry none; the C helper mirrors the item-creation domain
// rules and fails with the SAME typed errors (invalid_param / type_mismatch
// / duplicate_operation) — JS sees them via wrapRc unchanged.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_lineage_blueprint_add_item_domain(
    machine_blueprint_t* blueprint, const char* name, int data_type,
    int crdt_type, int write_domain, const char* writer,
    int ordering_module) {
  if (!blueprint || !name) return CRABS_ERR_INVALID_PARAM;
  return blueprint_add_item_with_domain(
      blueprint, name, (data_type_e)data_type, (crdt_type_e)crdt_type,
      (crabs_write_domain_e)write_domain, writer, (uint8_t)ordering_module);
}

// Carried dedup-spec authoring (blueprint_add_op_type_def, lineage.h:157):
// a spec registered in the BLUEPRINT installs into the spawned child's
// op-type registry at spawn (_spawn_apply_blueprint →
// state_register_op_type_def), so recipe-2 semantics exist on a child that
// never ran defineOperationType. The 'custom' dedup shape stays C-native —
// the binding surfaces the same per-user / global / none subset
// defineOperationType does. The spec serializes through the blueprint's
// canonical body (<dedup_spec> mirrors serialization.c's state-wire layout
// exactly, lineage.c _blueprint_write_body's section comment) and the
// stamped hash covers it.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_lineage_blueprint_add_op_type(
    machine_blueprint_t* blueprint, const char* op_type, int dedup_type,
    const char* tracker_path, const char* flag_path,
    const char* rejection_message) {
  if (!blueprint || !op_type) return CRABS_ERR_INVALID_PARAM;
  dedup_spec_t spec;
  memset(&spec, 0, sizeof(spec));
  spec.type = (dedup_type_e)dedup_type;
  // Fixed-capacity copies are the C append helper's own contract; the JS
  // layer (blueprint.addOpType) already refuses a path/message past the
  // buffer length so truncation cannot happen silently.
  if (tracker_path && tracker_path[0] != '\0') {
    strncpy(spec.tracker_path, tracker_path, sizeof(spec.tracker_path) - 1);
  }
  if (flag_path && flag_path[0] != '\0') {
    strncpy(spec.flag_path, flag_path, sizeof(spec.flag_path) - 1);
  }
  if (rejection_message && rejection_message[0] != '\0') {
    strncpy(spec.rejection_message, rejection_message,
            sizeof(spec.rejection_message) - 1);
  }
  return blueprint_add_op_type_def(blueprint, op_type, &spec);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_lineage_blueprint_stamp_hash(
    machine_blueprint_t* blueprint) {
  if (!blueprint) return CRABS_ERR_INVALID_PARAM;
  return machine_blueprint_stamp_hash(blueprint);
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_lineage_blueprint_serialize(
    machine_blueprint_t* blueprint) {
  if (!blueprint) return NULL;
  serialized_buffer_t* buffer = serialized_buffer_create(CRABS_BLUEPRINT_WIRE_MAX);
  if (buffer == NULL) return NULL;
  size_t written = blueprint_serialize(blueprint, buffer->data,
                                       CRABS_BLUEPRINT_WIRE_MAX);
  if (written == 0) {
    serialized_buffer_destroy(buffer);
    return NULL;
  }
  buffer->len = written;
  return buffer;
}

EMSCRIPTEN_KEEPALIVE
machine_blueprint_t* crabs_wasm_lineage_blueprint_deserialize(
    const uint8_t* data, uint32_t len) {
  if (data == NULL || len == 0) return NULL;
  return blueprint_deserialize(data, (size_t)len);
}

EMSCRIPTEN_KEEPALIVE
attribute_machine_t* crabs_wasm_lineage_spawn(attribute_machine_t* am,
                                             machine_blueprint_t* blueprint) {
  if (am == NULL || blueprint == NULL) return NULL;
  attribute_machine_t* child = NULL;
  if (lineage_spawn_machine(&am->base_state, blueprint, &child) !=
      CRABS_SUCCESS) {
    return NULL;
  }
  // Child ownership stays in the parent's resident-children registry (the
  // lifetime anchor); JS borrows the pointer from the registry via
  // crabs_wasm_lineage_query_resident_child instead of stashing it.
  return child;
}

EMSCRIPTEN_KEEPALIVE
attribute_machine_t* crabs_wasm_lineage_query_resident_child(
    attribute_machine_t* am, const char* child_id) {
  if (am == NULL || child_id == NULL) return NULL;
  return lineage_query_resident_child(&am->base_state, child_id);
}

// Borrowed entry accessor for the flat index accessors below. Returns the
// manifest entry at `index`, or NULL when the index is out of range.
static const child_manifest_entry_t* _lineage_children_at(
    attribute_machine_t* am, uint32_t index) {
  if (am == NULL) return NULL;
  const child_manifest_entry_t* entries = NULL;
  const uint32_t count = lineage_query_children(&am->base_state, &entries);
  if (entries == NULL || index >= count) return NULL;
  return &entries[index];
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_lineage_children_count(attribute_machine_t* am) {
  if (am == NULL) return 0;
  const child_manifest_entry_t* entries = NULL;
  return lineage_query_children(&am->base_state, &entries);
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_lineage_children_get_id(attribute_machine_t* am,
                                              uint32_t index) {
  const child_manifest_entry_t* entry = _lineage_children_at(am, index);
  return entry ? entry->child_id : NULL;
}

// Mode / status are rendered through lineage_mode_name / lineage_status_name
// (the single human-name source shared with the CLI and devtools); values
// outside the enums render as "unknown".

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_lineage_children_get_mode(attribute_machine_t* am,
                                                uint32_t index) {
  const child_manifest_entry_t* entry = _lineage_children_at(am, index);
  return entry ? lineage_mode_name(entry->mode) : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_lineage_children_get_status(attribute_machine_t* am,
                                                  uint32_t index) {
  const child_manifest_entry_t* entry = _lineage_children_at(am, index);
  return entry ? lineage_status_name(entry->status) : NULL;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_lineage_children_get_ttl_ms(attribute_machine_t* am,
                                               uint32_t index) {
  const child_manifest_entry_t* entry = _lineage_children_at(am, index);
  return entry ? entry->attestation_ttl_ms : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_lineage_children_get_spawned_at(attribute_machine_t* am,
                                                   uint32_t index) {
  const child_manifest_entry_t* entry = _lineage_children_at(am, index);
  return entry ? entry->spawned_at : 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t crabs_wasm_lineage_find_manifest_entry(attribute_machine_t* am,
                                              const char* child_id) {
  if (am == NULL || child_id == NULL) return -1;
  // The manifest scan is the landed accessor's job (single source, shared
  // with the CLI); the export only translates the borrowed entry pointer
  // into the flat index the JS surface accesses entries through.
  const child_manifest_entry_t* matched =
      lineage_find_manifest_entry(&am->base_state, child_id);
  if (matched == NULL) return -1;
  const child_manifest_entry_t* entries = NULL;
  const uint32_t count = lineage_query_children(&am->base_state, &entries);
  if (entries == NULL || count == 0) return -1;
  return (int32_t)(matched - entries);
}

// Issue a parent-signed attestation for an ACTIVE manifest child and return
// its wire image (u32le length + canonical body + signature) as a
// serialized_buffer_t. now_ms comes from the parent's time source
// (state_get_time_ms); when no source reports a valid time the attestation is
// minted with now_ms = 0, so its window starts at epoch 0 and ends at
// now + ttl — usable for local testing, but consumers needing an
// authenticated window must configure a time source on the node first.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_lineage_attest(attribute_machine_t* am,
                                              const char* child_id,
                                              const char* user_id,
                                              const char* attributes) {
  if (am == NULL || child_id == NULL || user_id == NULL ||
      attributes == NULL) {
    return NULL;
  }
  uint64_t now_ms = 0;
  (void)state_get_time_ms(&am->base_state, &now_ms);
  attestation_t attestation = {0};
  if (crabs_issue_attestation(&am->base_state, &attestation, child_id, user_id,
                              attributes, now_ms) != CRABS_SUCCESS) {
    return NULL;
  }
  serialized_buffer_t* buffer = serialized_buffer_create(CRABS_ATTESTATION_WIRE_MAX);
  if (buffer == NULL) {
    attestation_clear(&attestation);
    return NULL;
  }
  size_t written = attestation_serialize(&attestation, buffer->data,
                                         CRABS_ATTESTATION_WIRE_MAX);
  attestation_clear(&attestation);
  if (written == 0) {
    serialized_buffer_destroy(buffer);
    return NULL;
  }
  buffer->len = written;
  return buffer;
}

// Mint a dissolution tombstone for a DISSOLVED manifest child and return its
// wire image (tagged canonical body `u8 body version 0x10 + u8 tag
// LINEAGE_DISSOLVED + string16 child_id + u64le parent_key_version` + the
// scheme-tagged signature region sig_scheme(1) + sig_len(4le) + bytes, NO
// length prefix) as a
// serialized_buffer_t. There is deliberately no JS-visible honesty precheck:
// resolving the manifest entry and refusing anything but DISSOLVED is the C
// gate inside lineage_dissolution_serialize, so a non-dissolved child simply
// yields NULL (JS throws) exactly like the attest refusal does.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_lineage_tombstone(attribute_machine_t* am,
                                                 const char* child_id) {
  if (am == NULL || child_id == NULL) {
    return NULL;
  }
  serialized_buffer_t* buffer =
      serialized_buffer_create(CRABS_DISSOLUTION_WIRE_MAX);
  if (buffer == NULL) return NULL;
  size_t written = 0;
  if (lineage_dissolution_serialize(&am->base_state, child_id, buffer->data,
                                    CRABS_DISSOLUTION_WIRE_MAX,
                                    &written) != CRABS_SUCCESS) {
    serialized_buffer_destroy(buffer);
    return NULL;
  }
  buffer->len = written;
  return buffer;
}

// Parent-key rotation (lineage_key_rotate, lineage.h:285) with the C
// contract's pairing done HERE: the header's "Does NOT install the new key
// — the caller pairs this with state_set_node_key AFTER this call" is the
// wrapper's job, so JS cannot half-rotate the parent (a stashed record
// whose new private key never landed would sign the NEXT transition with a
// retired key and strand every child). Returns the signed transition
// record (old_pk + new_pk + created_at + 64-byte ECDSA over the body) as a
// serialized_buffer_t for broadcast to every child of this parent; NULL on
// any C refusal (missing node key, invalid keys, ... — JS throws).
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_lineage_key_rotate(
    attribute_machine_t* am, const uint8_t* new_private_key,
    const uint8_t* new_public_key) {
  if (am == NULL || new_private_key == NULL || new_public_key == NULL) {
    return NULL;
  }
  // The record's created_at is informational (never validated) but should
  // be the machine's own authenticated clock, exactly like attest stamps.
  uint64_t now_ms = 0;
  (void)state_get_time_ms(&am->base_state, &now_ms);
  uint8_t* record = NULL;
  size_t record_len = 0;
  if (lineage_key_rotate(&am->base_state, new_private_key, new_public_key,
                         now_ms, &record, &record_len) != CRABS_SUCCESS) {
    return NULL;
  }
  state_set_node_key(&am->base_state, new_private_key, new_public_key);
  // The staging frame is the caller's JS-side buffer, but its 32 private-key
  // bytes live in module heap either way — strip them at the last C-side use
  // (the JS wrapper wipes the same bytes again before its own free).
  OPENSSL_cleanse((void*)new_private_key, 32);
  serialized_buffer_t* buffer = serialized_buffer_create(record_len);
  if (buffer == NULL) {
    free(record);
    return NULL;
  }
  memcpy(buffer->data, record, record_len);
  buffer->len = record_len;
  free(record);
  return buffer;
}

// Child side of the chain (lineage_child_accept_key_transition,
// lineage.h:318): ingest a parent-minted transition record wire image.
// Every refusal is the C gate's own and surfaces typed through wrapRc —
// invalid_param (malformed / wrong parent / rollback-replay), unauthorized
// (unbound machine or dissolved lineage), cryptographic_error (tip or
// signature mismatch), already_performed (an exact re-delivery of an
// accepted record, A11-L5).
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_lineage_child_accept_key_transition(
    attribute_machine_t* am, const uint8_t* record, uint32_t record_len) {
  if (am == NULL || record == NULL || record_len == 0) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return lineage_child_accept_key_transition(&am->base_state, record,
                                             (size_t)record_len);
}

// ============================================================
// Attestation wire parse (attestation_deserialize, lineage.h:666)
// ============================================================
// Parse-ONLY access to a parent-issued attestation wire image: JS gets the
// canonical fields (exactly what Operation.addAttestation consumes) but no
// verdict — verification happens at op attach/execution (state_machine.c's
// _verify_parent_endorsements re-verifies the chain-TIP ECDSA, ids, window,
// coverage). The returned handle is JS-OWNED: release it with
// crabs_wasm_attestation_free. NULL on malformed input (JS throws).
EMSCRIPTEN_KEEPALIVE
attestation_t* crabs_wasm_attestation_parse(const uint8_t* data,
                                            uint32_t len) {
  if (data == NULL || len == 0) return NULL;
  return attestation_deserialize(data, (size_t)len);
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_attestation_free(attestation_t* attestation) {
  if (attestation) attestation_destroy(attestation);
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_attestation_parent_id(attestation_t* attestation) {
  return attestation ? attestation->parent_id : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_attestation_child_id(attestation_t* attestation) {
  return attestation ? attestation->child_id : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_attestation_user_id(attestation_t* attestation) {
  return attestation ? attestation->user_id : NULL;
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_attestation_attributes(attestation_t* attestation) {
  return attestation ? attestation->attributes : NULL;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_attestation_not_before(attestation_t* attestation) {
  return attestation ? attestation->not_before : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_attestation_expires_at(attestation_t* attestation) {
  return attestation ? attestation->expires_at : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_attestation_parent_key_version(
    attestation_t* attestation) {
  return attestation ? attestation->parent_key_version : 0;
}

EMSCRIPTEN_KEEPALIVE
const uint8_t* crabs_wasm_attestation_signature(attestation_t* attestation) {
  return attestation ? attestation->signature : NULL;
}

// Register the four lineage ops (__spawn_machine__ / __revoke_attestation__ /
// __dissolve_machine__ / __withdraw_genesis__) + their default admin policies
// on this machine. After this, JS submits those ops through the ordinary
// crabs_wasm_execute path, composing __spawn_machine__ ops by stamping
// crabs_wasm_lineage_blueprint_serialize bytes into the op payload.
EMSCRIPTEN_KEEPALIVE
void crabs_wasm_register_lineage_ops(attribute_machine_t* am) {
  if (am == NULL) return;
  lineage_install(&am->base_state);
}

// ============================================================
// Raft ordering module surface
// ============================================================
// The module is a pure reactor (Raft/raft_module.h): the wasm host (the
// bindings-core reference host, or the embedding app replacing its seams)
// drives tick/inbound/propose/persist_complete and drains the outbound
// queues here. Export/import of the module's durable state is NOT a raw
// struct transfer to JS — the state serializer already carries the module's
// state in the v16 machine section (crabs_serialize_state), and attaching a
// fresh module via crabs_raft_create re-imports it through
// state_attach_raft_module. crabs_wasm_raft_recover_from_persist covers the
// remaining restart duty: replaying the host's stored persist batches.
//
// Drain disposal conventions (mirroring raft_module.h):
//   - poll_outbound / poll_notification TRANSFER a copy: the returned
//     envelope buffer is JS-owned, freed with _crabs_wasm_buffer_destroy,
//     and the next poll moves to the next event (drain until NULL).
//   - poll_persist reports a copy of the OUTSTANDING window — the handle
//     stays un-resolved on the module until persist_complete(handle, ok),
//     and the same handle is re-reported while pending. JS must poll ONE
//     window per async storage round and never drain-loop this queue.
//
// Module registry: exports address modules by pointer (this file's idiom —
// raw C object pointers, no integer handles). The registry only remembers
// the machine each module was created for so crabs_raft_destroy can detach
// it from the state before teardown (the state never owns the module
// object).

typedef struct {
  crabs_raft_module_t* module;
  attribute_machine_t* machine;
} raft_module_registry_entry_t;

static raft_module_registry_entry_t* s_raft_modules = NULL;
static uint32_t s_raft_module_count = 0;
static uint32_t s_raft_module_capacity = 0;

static uint32_t _raft_module_index(crabs_raft_module_t* module) {
  for (uint32_t index = 0; index < s_raft_module_count; index++) {
    if (s_raft_modules[index].module == module) return index;
  }
  return UINT32_MAX;
}

static crabs_error_e _raft_module_registry_add(crabs_raft_module_t* module,
                                               attribute_machine_t* am) {
  if (s_raft_module_count == s_raft_module_capacity) {
    uint32_t fresh_capacity = s_raft_module_capacity == 0
        ? 4 : s_raft_module_capacity * 2;
    raft_module_registry_entry_t* fresh_registry =
        (raft_module_registry_entry_t*)realloc(
            s_raft_modules,
            fresh_capacity * sizeof(raft_module_registry_entry_t));
    if (fresh_registry == NULL) return CRABS_ERR_OOM;
    s_raft_modules = fresh_registry;
    s_raft_module_capacity = fresh_capacity;
  }
  s_raft_modules[s_raft_module_count].module = module;
  s_raft_modules[s_raft_module_count].machine = am;
  s_raft_module_count++;
  return CRABS_SUCCESS;
}

static void _raft_module_registry_remove(crabs_raft_module_t* module) {
  uint32_t index = _raft_module_index(module);
  if (index == UINT32_MAX) return;
  s_raft_modules[index] = s_raft_modules[s_raft_module_count - 1];
  s_raft_module_count--;
}

// A state restore migrates its module onto the restored machine; the
// registry pairing must follow or crabs_wasm_raft_destroy would detach the
// STALE previous machine's state while the restored state kept the module
// pointer into dead-adjacent territory. Unknown modules are a no-op.
static void _raft_module_registry_repoint(crabs_raft_module_t* module,
                                          attribute_machine_t* machine) {
  uint32_t index = _raft_module_index(module);
  if (index == UINT32_MAX) return;
  s_raft_modules[index].machine = machine;
}

// Copy the peer id pointer array out of wasm linear memory has already
// happened on the JS side: peer_ids arrives as a C array of char* built by
// the JS wrapper (a malloc'd block of u32 pointers, each a wasm string).
// The module copies the id strings itself, so nothing here needs to retain
// the array.
static void _raft_config_fill(crabs_raft_config_t* config, const char* node_id,
                              const char* const* peer_ids,
                              uint32_t peer_count) {
  crabs_raft_config_defaults(config);
  strncpy(config->node_id, node_id != NULL ? node_id : "",
          CRABS_MAX_USER_ID - 1);
  config->node_id[CRABS_MAX_USER_ID - 1] = '\0';
  // The export already validated peer_count <= CRABS_RAFT_MAX_PEERS, so no
  // clamping — an over-cap config is refused, never silently truncated.
  config->peer_count = peer_count;
  for (uint32_t peer_index = 0; peer_index < peer_count; peer_index++) {
    const char* peer_id = peer_ids[peer_index];
    strncpy(config->peer_ids[peer_index],
            peer_id != NULL ? peer_id : "", CRABS_MAX_USER_ID - 1);
    config->peer_ids[peer_index][CRABS_MAX_USER_ID - 1] = '\0';
  }
}

// Create a raft module for the machine and attach it to the node's state
// (the pipeline seam: group-item writes route through the module's
// two-phase path only while the module is attached). Attaching also
// imports any v16 module snapshot the state carried from a deserialize.
// The timers in the config arrive from JS with C defaults pre-filled
// (crabs_raft_config_defaults ran inside _raft_config_fill), so the JS
// reference host passes 0 only when it has not filled its own values.
EMSCRIPTEN_KEEPALIVE
crabs_raft_module_t* crabs_wasm_raft_create(
    attribute_machine_t* am, const char* node_id,
    const char* const* peer_ids, uint32_t peer_count,
    uint64_t election_timeout_min_ms, uint64_t election_timeout_max_ms,
    uint64_t heartbeat_interval_ms, uint64_t seed, uint8_t module_id) {
  if (am == NULL || node_id == NULL ||
      (peer_ids == NULL && peer_count > 0) ||
      peer_count > CRABS_RAFT_MAX_PEERS) {
    return NULL;
  }
  // One module per machine (the state's module pointer is single-slot): a
  // second create would silently orphan the previous module in the registry.
  if (state_raft_module(&am->base_state) != NULL) return NULL;
  crabs_raft_config_t config;
  _raft_config_fill(&config, node_id, peer_ids, peer_count);
  if (election_timeout_min_ms > 0) config.election_timeout_min_ms = election_timeout_min_ms;
  if (election_timeout_max_ms > 0) config.election_timeout_max_ms = election_timeout_max_ms;
  if (heartbeat_interval_ms > 0)  config.heartbeat_interval_ms = heartbeat_interval_ms;
  config.seed = seed;
  config.module_id = module_id;

  crabs_raft_module_t* module = crabs_raft_module_create(&config);
  if (module == NULL) return NULL;
  crabs_error_e attach_rc = state_attach_raft_module(&am->base_state, module);
  if (attach_rc != CRABS_SUCCESS) {
    crabs_raft_module_destroy(module);
    return NULL;
  }
  if (_raft_module_registry_add(module, am) != CRABS_SUCCESS) {
    state_attach_raft_module(&am->base_state, NULL);
    crabs_raft_module_destroy(module);
    return NULL;
  }
  return module;
}

// Detach the module from its machine's state and destroy it. The node
// object itself stays alive (see crabs_wasm_node_destroy's leak note).
EMSCRIPTEN_KEEPALIVE
void crabs_wasm_raft_destroy(crabs_raft_module_t* module) {
  if (module == NULL) return;
  uint32_t index = _raft_module_index(module);
  if (index != UINT32_MAX) {
    state_attach_raft_module(&s_raft_modules[index].machine->base_state, NULL);
  }
  _raft_module_registry_remove(module);
  crabs_raft_module_destroy(module);
}

// Inbound events. All return a crabs_error_e.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_raft_tick(crabs_raft_module_t* module,
                                   uint64_t now_ms) {
  if (module == NULL) return CRABS_ERR_INVALID_PARAM;
  return crabs_raft_module_tick(module, now_ms);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_raft_inbound(crabs_raft_module_t* module,
                                      const char* peer_id,
                                      const uint8_t* blob, uint32_t len,
                                      uint64_t now_ms) {
  if (module == NULL || peer_id == NULL || blob == NULL) {
    return CRABS_ERR_INVALID_PARAM;
  }
  return crabs_raft_module_inbound(module, peer_id, blob, (size_t)len, now_ms);
}

// Propose a (pre-validated) op directly on the module handle — the raw
// reactor path used by hosts that drive the module WITHOUT the state
// pipeline. The assigned proposal id (log index) lands in *out_proposal_id.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_raft_propose(crabs_raft_module_t* module,
                                      operation_t* op, uint64_t* out_proposal_id) {
  if (module == NULL || op == NULL) return CRABS_ERR_INVALID_PARAM;
  return crabs_raft_module_propose(module, op, out_proposal_id);
}

// Joint-consensus membership change on the module's own config log.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_raft_change_membership(
    crabs_raft_module_t* module, const char* const* new_member_ids,
    uint32_t member_count, uint64_t* out_proposal_id) {
  if (module == NULL) return CRABS_ERR_INVALID_PARAM;
  return crabs_raft_module_change_membership(module, new_member_ids,
                                             member_count, out_proposal_id);
}

EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_raft_persist_complete(crabs_raft_module_t* module,
                                               uint64_t handle, uint32_t ok) {
  if (module == NULL) return CRABS_ERR_INVALID_PARAM;
  return crabs_raft_module_persist_complete(module, handle, ok != 0);
}

// Crash recovery: replay one stored persist batch into the module's
// durable state (the host's storage outlived the instance).
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_raft_recover_from_persist(
    crabs_raft_module_t* module, const uint8_t* batch, uint32_t batch_len) {
  if (module == NULL || batch == NULL) return CRABS_ERR_INVALID_PARAM;
  return crabs_raft_module_recover_from_persist(module, batch,
                                                (size_t)batch_len);
}

// Materialize the module's committed notifications through the state's
// pipeline (state_raft_process_notifications_at): deserializes each
// COMMITTED_OP, executes it (change events fire through the module-wide
// change hook), and shelves ordered retries. Leadership-change
// notifications are consumed here — hosts observe leadership through the
// query exports below.
EMSCRIPTEN_KEEPALIVE
crabs_error_e crabs_wasm_raft_pump(attribute_machine_t* am,
                                   uint64_t now_ms) {
  if (am == NULL) return CRABS_ERR_INVALID_PARAM;
  return state_raft_process_notifications_at(&am->base_state, now_ms);
}

// Wrap one outbound event as a JS-owned wire envelope:
//   message:     [u32 kind][u16 to_peer_len][to_peer][u32 blob_len][blob]
//   notification:[u32 kind][u16 peer_len][peer][u64 proposal_id][u64
//                 commit_index][u32 op_len][op_bytes]
//   persist view:[u64 handle][u32 blob_len][blob]  (copied; handle stays
//                 module-open until crabs_wasm_raft_persist_complete)
// Returns a serialized_buffer_t (the file's list-encode idiom) that the JS
// wrapper reads once and frees with _crabs_wasm_buffer_destroy.
static serialized_buffer_t* _raft_envelope(size_t body_len,
                                           const uint8_t* body) {
  serialized_buffer_t* buffer =
      (serialized_buffer_t*)malloc(sizeof(serialized_buffer_t));
  if (buffer == NULL) return NULL;
  buffer->data = (uint8_t*)malloc(body_len);
  if (buffer->data == NULL) {
    free(buffer);
    return NULL;
  }
  memcpy(buffer->data, body, body_len);
  buffer->len = body_len;
  return buffer;
}

static serialized_buffer_t* _raft_message_envelope(
    const crabs_raft_outbound_message_t* message) {
  size_t peer_len = strlen(message->to_peer);
  if (peer_len > 0xFFFF) peer_len = 0xFFFF;
  size_t body_len = 4 + 2 + peer_len + 4 + message->len;
  uint8_t* body = (uint8_t*)malloc(body_len);
  if (body == NULL) return NULL;
  size_t cursor = 0;
  uint32_t kind = (uint32_t)message->kind;
  memcpy(body + cursor, &kind, 4); cursor += 4;
  uint16_t len16 = (uint16_t)peer_len;
  memcpy(body + cursor, &len16, 2); cursor += 2;
  memcpy(body + cursor, message->to_peer, peer_len); cursor += peer_len;
  uint32_t blob_len = (uint32_t)message->len;
  memcpy(body + cursor, &blob_len, 4); cursor += 4;
  if (message->len > 0) {
    memcpy(body + cursor, message->bytes, message->len);
  }
  serialized_buffer_t* buffer = _raft_envelope(body_len, body);
  free(body);
  return buffer;
}

static serialized_buffer_t* _raft_notification_envelope(
    const crabs_raft_notification_t* notification) {
  size_t peer_len = strlen(notification->peer_id);
  if (peer_len > 0xFFFF) peer_len = 0xFFFF;
  size_t op_len = notification->op_len > 0 ? notification->op_len : 0;
  size_t body_len = 4 + 2 + peer_len + 8 + 8 + 4 + op_len;
  uint8_t* body = (uint8_t*)malloc(body_len);
  if (body == NULL) return NULL;
  size_t cursor = 0;
  uint32_t kind = (uint32_t)notification->kind;
  memcpy(body + cursor, &kind, 4); cursor += 4;
  uint16_t len16 = (uint16_t)peer_len;
  memcpy(body + cursor, &len16, 2); cursor += 2;
  memcpy(body + cursor, notification->peer_id, peer_len); cursor += peer_len;
  uint64_t proposal_id = notification->proposal_id;
  memcpy(body + cursor, &proposal_id, 8); cursor += 8;
  uint64_t commit_index = notification->commit_index;
  memcpy(body + cursor, &commit_index, 8); cursor += 8;
  uint32_t op_len32 = (uint32_t)op_len;
  memcpy(body + cursor, &op_len32, 4); cursor += 4;
  if (op_len > 0) {
    memcpy(body + cursor, notification->op_bytes, op_len);
  }
  serialized_buffer_t* buffer = _raft_envelope(body_len, body);
  free(body);
  return buffer;
}

static serialized_buffer_t* _raft_persist_view_envelope(
    const crabs_raft_persist_request_t* request) {
  size_t body_len = 8 + 4 + request->len;
  uint8_t* body = (uint8_t*)malloc(body_len);
  if (body == NULL) return NULL;
  size_t cursor = 0;
  uint64_t handle = request->handle;
  memcpy(body + cursor, &handle, 8); cursor += 8;
  uint32_t blob_len = (uint32_t)request->len;
  memcpy(body + cursor, &blob_len, 4); cursor += 4;
  if (request->len > 0) {
    memcpy(body + cursor, request->bytes, request->len);
  }
  serialized_buffer_t* buffer = _raft_envelope(body_len, body);
  free(body);
  return buffer;
}

// Drain one outbound message; returns NULL when the queue is empty. Each
// call moves the head out (ownership transfer semantics): the module hands
// the blob over, so this copies it into the self-contained envelope for JS
// and releases the transferred bytes.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_raft_poll_outbound(
    crabs_raft_module_t* module) {
  if (module == NULL) return NULL;
  crabs_raft_outbound_message_t message;
  if (!crabs_raft_module_poll_outbound(module, &message)) return NULL;
  serialized_buffer_t* envelope = _raft_message_envelope(&message);
  free((void*)message.bytes);   // poll transferred ownership; envelope owns the copy
  return envelope;
}

// Report the CURRENT outstanding persist window (a copy). Re-reports the
// same handle while it is unresolved — see the section header for the
// disposal convention.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_raft_poll_persist_request(
    crabs_raft_module_t* module) {
  if (module == NULL) return NULL;
  crabs_raft_persist_request_t request;
  if (!crabs_raft_module_poll_persist(module, &request)) return NULL;
  return _raft_persist_view_envelope(&request);
}

// Raw notification drain — ONLY for hosts driving the module without the
// state pipeline; the state-attached reference host uses
// crabs_wasm_raft_pump (which consumes this queue itself) and must never
// poll here.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_raft_poll_notification(
    crabs_raft_module_t* module) {
  if (module == NULL) return NULL;
  crabs_raft_notification_t notification;
  if (!crabs_raft_module_poll_notification(module, &notification)) return NULL;
  return _raft_notification_envelope(&notification);
}

// Queries for the host loop and diagnostics.
EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_raft_is_leader(crabs_raft_module_t* module) {
  return module != NULL && crabs_raft_module_is_leader(module) ? 1u : 0u;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_raft_committed_tip(crabs_raft_module_t* module) {
  return module != NULL ? crabs_raft_module_committed_tip(module) : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_raft_current_term(crabs_raft_module_t* module) {
  return module != NULL ? crabs_raft_module_current_term(module) : 0;
}

EMSCRIPTEN_KEEPALIVE
uint64_t crabs_wasm_raft_log_length(crabs_raft_module_t* module) {
  return module != NULL ? crabs_raft_module_log_length(module) : 0;
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_raft_config_change_pending(crabs_raft_module_t* module) {
  return module != NULL &&
         crabs_raft_module_config_change_pending(module) ? 1u : 0u;
}

EMSCRIPTEN_KEEPALIVE
uint32_t crabs_wasm_raft_rejected_message_count(
    crabs_raft_module_t* module) {
  return module != NULL ? crabs_raft_module_rejected_message_count(module) : 0;
}

// Committed-config member ids into a flat wasm buffer: u32 count +
// count × [u16 len][id bytes], max CRABS_RAFT_MAX_PEERS entries.
static serialized_buffer_t* _raft_members_envelope(
    uint32_t count, const char (*ids)[CRABS_MAX_USER_ID]) {
  size_t body_len = 4;
  for (uint32_t index = 0; index < count; index++) {
    body_len += 2 + strlen(ids[index]);
  }
  uint8_t* body = (uint8_t*)malloc(body_len);
  if (body == NULL) return NULL;
  memcpy(body, &count, 4);
  size_t cursor = 4;
  for (uint32_t index = 0; index < count; index++) {
    uint16_t len16 = (uint16_t)strlen(ids[index]);
    memcpy(body + cursor, &len16, 2); cursor += 2;
    memcpy(body + cursor, ids[index], len16); cursor += len16;
  }
  serialized_buffer_t* buffer = _raft_envelope(body_len, body);
  free(body);
  return buffer;
}

EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_raft_committed_members(
    crabs_raft_module_t* module) {
  if (module == NULL) return NULL;
  char ids[CRABS_RAFT_MAX_PEERS][CRABS_MAX_USER_ID];
  uint32_t count = crabs_raft_module_committed_members(module, ids);
  return _raft_members_envelope(count, ids);
}

// The SECOND list of an active joint consensus (empty while a plain single
// consensus runs), same flat wire shape as the committed list.
EMSCRIPTEN_KEEPALIVE
serialized_buffer_t* crabs_wasm_raft_joint_members(
    crabs_raft_module_t* module) {
  if (module == NULL) return NULL;
  char ids[CRABS_RAFT_MAX_PEERS][CRABS_MAX_USER_ID];
  uint32_t count = crabs_raft_module_joint_members(module, ids);
  return _raft_members_envelope(count, ids);
}

// ============================================================
// Devtools (only present in builds with CRABS_ENABLE_DEVTOOLS)
// ============================================================

#ifdef CRABS_ENABLE_DEVTOOLS

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_devtools_snapshot(attribute_machine_t* am) {
  if (!am) return NULL;
  return devtools_snapshot_json(&am->base_state);
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_devtools_drain_events(void) {
  return devtools_events_json();
}

EMSCRIPTEN_KEEPALIVE
const char* crabs_wasm_devtools_drain_events_for(const char* node_id) {
  return devtools_events_json_for(node_id);
}

EMSCRIPTEN_KEEPALIVE
void crabs_wasm_devtools_string_destroy(const char* str) {
  free((void*)str);
}

#endif // CRABS_ENABLE_DEVTOOLS

#endif /* __EMSCRIPTEN__ */
